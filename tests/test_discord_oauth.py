"""Bot-free authority, private credentials and fail-closed OAuth lifecycle."""

import json
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from io import BytesIO
from threading import Barrier
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs

import pytest
from flask import Flask

from logscan_web import support
from logscan_web.discord_oauth import token_payload
from logscan_web.storage import ScanStore


def tokens(**changes):
    return {"access_token": "private-access", "refresh_token": "private-refresh", "token_type": "Bearer", "expires_in": 3600, "scope": "identify guilds.members.read", **changes}


@pytest.fixture
def oauth(tmp_path, monkeypatch):
    app = Flask(__name__)
    app.secret_key = "test-secret"
    app.config.update(
        TESTING=True,
        DISCORD_CLIENT_ID="client",
        DISCORD_CLIENT_SECRET="secret",
        DISCORD_GUILD_ID="123",
        DISCORD_SUPPORT_ROLE_IDS={"999"},
        DISCORD_REDIRECT_URI="https://example.test/support/callback",
        LOGSCAN_SECRET_KEY="test-secret",
    )
    app.register_blueprint(support.create_support_blueprint(ScanStore(tmp_path), 3600))

    @app.get("/")
    def index():
        return {"user": support.discord_public_user()}

    @app.get("/member")
    def member():
        try:
            value = support.people_session_member()
            return {"name": value["name"], "maintainer": support.support_session_authorized()}
        except support.PeopleAuthorizationError as error:
            return {"error": str(error)}, error.status

    calls = []
    state = {"roles": ["999"], "user": {"id": "111222333444555666", "username": "Member"}}

    def discord(path, *, data=None, headers=None):
        calls.append((path, data, headers))
        if path == "/oauth2/token":
            return tokens()
        if path == "/users/@me":
            return state["user"].copy()
        assert path == "/users/@me/guilds/123/member"
        return {"user": state["user"].copy(), "roles": state["roles"][:]}

    monkeypatch.setattr(support, "_discord_request", discord)
    client = app.test_client()
    store = app.extensions["discord_oauth"]
    sid = store.create(state["user"], app.config, token_payload(tokens()))
    with client.session_transaction() as cookie:
        cookie["discord_oauth"] = sid
        cookie["people_csrf"] = "preserved-csrf"
    return app, client, store, sid, state, calls


def test_bot_free_membership_and_current_role_removal(oauth):
    _, client, _, _, state, calls = oauth
    assert client.get("/member").json == {"name": "Member", "maintainer": True}
    state["roles"] = []
    assert client.get("/member").json["maintainer"] is False
    assert len(calls) == 2  # One fresh lookup per HTTP request, never role cache.
    assert all(headers == {"Authorization": "Bearer private-access"} for _, _, headers in calls)


def expire(store, sid):
    with store.store._transaction() as connection:
        envelope, expiry = connection.execute("SELECT payload, expires FROM discord_oauth WHERE reference = ?", (store.reference(sid),)).fetchone()
        raw = store.require_cipher().decrypt(store.reference(sid), expiry, envelope)
        raw["expires_at"] = 0
        connection.execute("UPDATE discord_oauth SET payload = ? WHERE reference = ?", (store.require_cipher().encrypt(store.reference(sid), expiry, raw), store.reference(sid)))


def test_expiry_refresh_rotates_credentials_and_checks_identity(oauth, monkeypatch):
    app, client, store, sid, _, calls = oauth
    expire(store, sid)
    monkeypatch.setattr(support, "_discord_token", lambda **kwargs: tokens(access_token="rotated-access", refresh_token="rotated-refresh"))
    assert client.get("/member").status_code == 200
    current = store.get(sid, app.config)
    assert current["access_token"] == "rotated-access" and current["refresh_token"] == "rotated-refresh"
    assert [path for path, _, _ in calls] == ["/users/@me", "/users/@me/guilds/123/member"]
    assert all(h["Authorization"] == "Bearer rotated-access" for _, _, h in calls)


def test_refresh_form_uses_existing_application(oauth):
    app, _, _, _, _, calls = oauth
    with app.app_context():
        support._discord_token(refresh_token="old-refresh")
    form = parse_qs(calls[0][1].decode())
    assert form == {"client_id": ["client"], "client_secret": ["secret"], "grant_type": ["refresh_token"], "refresh_token": ["old-refresh"]}


@pytest.mark.parametrize("status,expected", [(404, 403), (403, 401), (429, 503), (500, 503)])
def test_membership_removed_missing_scope_and_outages_fail_closed(oauth, monkeypatch, status, expected):
    app, client, store, sid, _, _ = oauth
    monkeypatch.setattr(
        support, "_discord_request", lambda *a, **kw: (_ for _ in ()).throw(HTTPError("https://discord.com", status, "private-token", {}, BytesIO(b"private-refresh")))
    )
    response = client.get("/member")
    assert response.status_code == expected
    assert "private-" not in response.get_data(as_text=True)
    assert bool(store.get(sid, app.config)) is (status != 403)


@pytest.mark.parametrize("response", [tokens(scope="identify"), tokens(scope=None), tokens(token_type="Basic"), tokens(refresh_token=""), tokens(expires_in=-1)])
def test_invalid_refreshed_scope_or_credentials_require_reauthorization(oauth, monkeypatch, response):
    app, client, store, sid, _, _ = oauth
    expire(store, sid)
    monkeypatch.setattr(support, "_discord_token", lambda **kw: response)
    assert client.get("/member").status_code == 401
    assert store.get(sid, app.config) is None


@pytest.mark.parametrize("status,expected", [(400, 401), (401, 401), (403, 401), (429, 503), (503, 503)])
def test_revoked_consent_and_refresh_outages(oauth, monkeypatch, status, expected):
    app, client, store, sid, _, _ = oauth
    expire(store, sid)
    monkeypatch.setattr(support, "_discord_token", lambda **kw: (_ for _ in ()).throw(HTTPError("https://discord.com", status, "private", {}, None)))
    assert client.get("/member").status_code == expected
    assert bool(store.get(sid, app.config)) is (expected == 503)


def test_rejected_access_token_refreshes_once(oauth, monkeypatch):
    _, client, _, _, state, calls = oauth

    def discord(path, **kwargs):
        calls.append(path)
        if path == "/oauth2/token":
            return tokens(access_token="new-token")
        if path == "/users/@me":
            return state["user"]
        if kwargs["headers"]["Authorization"] == "Bearer private-access":
            raise HTTPError("https://discord.com", 401, "expired", {}, None)
        return {"roles": []}

    monkeypatch.setattr(support, "_discord_request", discord)
    assert client.get("/member").status_code == 200
    assert calls.count("/oauth2/token") == 1


def test_refresh_mismatched_identity_is_rejected(oauth, monkeypatch):
    app, client, store, sid, state, _ = oauth
    expire(store, sid)
    state["user"]["id"] = "222"
    assert client.get("/member").status_code == 401
    assert store.get(sid, app.config) is None


def test_network_failure_never_authorizes_or_logs_raw_diagnostics(oauth, monkeypatch, caplog):
    _, client, _, _, _, _ = oauth
    monkeypatch.setattr(support, "_discord_request", lambda *a, **kw: (_ for _ in ()).throw(URLError("private-access")))
    assert client.get("/member").status_code == 503
    assert "private-access" not in caplog.text


def test_refresh_races_and_logout_fence_stale_results(oauth):
    app, _, store, sid, _, _ = oauth
    barrier = Barrier(2)

    def race():
        barrier.wait(timeout=5)
        return store.acquire_refresh(sid, "private-access")

    with ThreadPoolExecutor(2) as executor:
        results = list(executor.map(lambda _: race(), range(2)))
    assert sum(bool(result) for result in results) == 1
    lease = next(result for result in results if result)
    assert store.get(sid, app.config)["refreshing"]
    store.delete(sid)
    assert not store.finish_refresh(sid, lease, token_payload(tokens()))
    assert store.get(sid, app.config) is None


def test_logout_during_membership_lookup_cannot_authorize(oauth, monkeypatch):
    _, client, store, sid, _, _ = oauth

    def discord(*a, **kw):
        store.delete(sid)
        return {"roles": ["999"]}

    monkeypatch.setattr(support, "_discord_request", discord)
    assert client.get("/member").status_code == 401


def test_legacy_session_reauthorization_preserves_csrf_and_account_state(oauth):
    app, client, store, _, state, _ = oauth
    with client.session_transaction() as cookie:
        cookie.clear()
        cookie.update(discord_user=state["user"], support_authorized_at=time.time(), support_access=True, people_csrf="csrf", draft="keep")
    assert client.get("/member").status_code == 401
    client.get("/support/authorize?next=/people")
    with client.session_transaction() as cookie:
        oauth_state = cookie["oauth_state"]
        assert cookie["people_csrf"] == "csrf" and cookie["draft"] == "keep"
        assert "discord_user" not in cookie
        old_sid = cookie["discord_oauth"]
    response = client.get(f"/support/callback?state={oauth_state}&code=authorization")
    assert response.location == "/people"
    assert store.get(old_sid, app.config) is None
    assert client.get("/member").status_code == 200
    with client.session_transaction() as cookie:
        assert cookie["people_csrf"] == "csrf" and cookie["draft"] == "keep"
        assert not cookie.get("discord_reauthorize")


def test_oauth_failure_preserves_existing_session_and_never_leaks_secrets(oauth, monkeypatch, caplog):
    app, client, store, sid, state, _ = oauth
    client.get("/support/authorize?next=/people")
    with client.session_transaction() as cookie:
        oauth_state = cookie["oauth_state"]
    monkeypatch.setattr(
        support, "_discord_token", lambda *a: (_ for _ in ()).throw(HTTPError("https://discord.com", 400, "private-access", {}, BytesIO(json.dumps(state["user"]).encode())))
    )
    assert client.get(f"/support/callback?state={oauth_state}&code=private-code").status_code == 302
    assert store.get(sid, app.config)
    assert "private-access" not in caplog.text and state["user"]["id"] not in caplog.text


def test_cookie_public_identity_logout_and_config_binding(oauth):
    app, client, store, sid, state, _ = oauth
    assert client.get("/").json == {"user": {"username": "Member", "avatar": "/support/avatar"}}
    with client.session_transaction() as cookie:
        assert state["user"]["id"] not in json.dumps(dict(cookie))
        assert "private-access" not in json.dumps(dict(cookie)) and "private-refresh" not in json.dumps(dict(cookie))
    app.config["DISCORD_GUILD_ID"] = "other"
    assert client.get("/member").status_code == 401
    app.config["DISCORD_GUILD_ID"] = "123"
    assert client.post("/support/logout").status_code == 302
    assert store.get(sid, app.config) is None
    with client.session_transaction() as cookie:
        cookie["discord_oauth"] = sid
    assert client.get("/member").status_code == 401


@pytest.mark.parametrize("case", ["expired", "missing", "replayed"])
def test_oauth_state_lifetime_and_replay(oauth, case):
    _, client, _, _, _, calls = oauth
    client.get("/support/authorize")
    with client.session_transaction() as cookie:
        state = cookie["oauth_state"]
        if case == "expired":
            cookie["oauth_started"] = 0
        elif case == "missing":
            cookie.pop("oauth_started")
    if case == "replayed":
        assert client.get(f"/support/callback?state={state}&code=one").status_code == 302
        calls.clear()
    assert client.get(f"/support/callback?state={state}&code=two").status_code == 400
    assert not calls


def test_database_failure_does_not_acknowledge_login(oauth, monkeypatch):
    _, client, store, sid, _, _ = oauth
    client.get("/support/authorize")
    with client.session_transaction() as cookie:
        state = cookie["oauth_state"]
    monkeypatch.setattr(store, "create", lambda *a, **kw: (_ for _ in ()).throw(sqlite3.OperationalError("private")))
    assert client.get(f"/support/callback?state={state}&code=code").location.startswith("/support/login?")
    with client.session_transaction() as cookie:
        assert cookie["discord_oauth"] == sid


def test_missing_scope_at_login_never_replaces_existing_grant(oauth, monkeypatch):
    app, client, store, sid, _, _ = oauth
    client.get("/support/authorize")
    with client.session_transaction() as cookie:
        state = cookie["oauth_state"]
    monkeypatch.setattr(support, "_discord_token", lambda *a: tokens(scope="identify"))
    assert client.get(f"/support/callback?state={state}&code=code").location.startswith("/support/login?")
    assert store.get(sid, app.config)
    with client.session_transaction() as cookie:
        assert cookie["discord_oauth"] == sid


def test_legacy_migration_does_not_extend_account_expiry(oauth):
    app, client, store, _, state, _ = oauth
    with client.session_transaction() as cookie:
        cookie.clear()
        cookie.update(discord_user=state["user"], support_authorized_at=time.time() - 29 * 86400)
    client.get("/")
    with client.session_transaction() as cookie:
        sid = cookie["discord_oauth"]
    with store.store._transaction() as connection:
        expiry = connection.execute("SELECT expires FROM discord_oauth WHERE reference = ?", (store.reference(sid),)).fetchone()[0]
    assert 86380 < expiry - time.time() <= 86400
    assert store.get(sid, app.config)
