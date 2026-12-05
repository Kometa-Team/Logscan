"""Dispatch survives browser logout, but never revoked Discord authority."""

import io
import time
from urllib.error import HTTPError, URLError

import pytest

from logscan_web import support
from logscan_web.discord_oauth import token_payload
from test_people_jobs import FakeWorker, human, image_bytes, service as queue_service


@pytest.fixture
def service(tmp_path, monkeypatch):
    return queue_service.__wrapped__(tmp_path, monkeypatch)


def queued(service):
    app, store, _ = service
    client, headers = human(app)
    response = client.post("/api/people/tmdb-777/jobs", data={"source": (io.BytesIO(image_bytes()), "source.jpg")}, headers=headers)
    assert response.status_code == 201
    with client.session_transaction() as cookie:
        sid = cookie["discord_oauth"]
    return client, sid, FakeWorker(app, store)


def test_browser_logout_preserves_dispatch_but_invalidates_copied_session(service):
    app, store, _ = service
    app.add_url_rule("/", "index", lambda: "ok")
    client, sid, worker = queued(service)
    oauth = app.extensions["discord_oauth"]
    copied = app.test_client()
    with copied.session_transaction() as cookie:
        cookie["discord_oauth"] = sid
    assert client.post("/support/logout").status_code == 302
    assert oauth.get(sid, app.config) is None
    assert client.get("/api/people/tmdb-777/jobs").status_code == copied.get("/api/people/tmdb-777/jobs").status_code == 401
    assert worker.lease()["attempt"] == 1
    assert store.people.ownership([777])[777]["owner"]["id"] == "111"


def test_several_days_queued_and_expired_access_refresh_after_logout(service, monkeypatch):
    app, store, _ = service
    _, sid, worker = queued(service)
    oauth = app.extensions["discord_oauth"]
    reference = oauth.reference(sid)
    with oauth.store._transaction() as db:
        envelope, expires = db.execute("SELECT payload,expires FROM discord_oauth WHERE reference=?", (reference,)).fetchone()
        value = oauth.require_cipher().decrypt(reference, expires, envelope)
        value["expires_at"] = 0
        db.execute("UPDATE discord_oauth SET payload=? WHERE reference=?", (oauth.require_cipher().encrypt(reference, expires, value), reference))
        db.execute("UPDATE people_jobs SET created=?", (time.time() - 5 * 86400,))
    oauth.end_session(sid)
    retained = store.next_authorization(worker.token)["grant_reference"]
    assert retained != reference
    calls = []

    def discord(path, **kwargs):
        calls.append(path)
        return {"id": "111", "username": "Owner"} if path == "/users/@me" else {"roles": []}

    monkeypatch.setattr(support, "_discord_request", discord)
    monkeypatch.setattr(
        support,
        "_discord_token",
        lambda **kw: {"access_token": "rotated-access", "refresh_token": "rotated-refresh", "token_type": "Bearer", "expires_in": 3600, "scope": "identify guilds.members.read"},
    )
    assert worker.lease()["attempt"] == 1
    assert calls == ["/users/@me", "/users/@me/guilds/12345/member"]
    assert oauth.get(sid, app.config) is None  # Refresh never resurrects logout.
    assert oauth.get(None, app.config, server_reference=retained)["access_token"] == "rotated-access"


@pytest.mark.parametrize(
    "condition,reason",
    [("outage", "service_unavailable"), ("removed", "membership_denied"), ("revoked", "reauthorization_required"), ("session_expired", "reauthorization_required")],
)
def test_unavailable_or_revoked_authority_does_not_consume_attempt(service, monkeypatch, condition, reason):
    app, store, _ = service
    _, sid, worker = queued(service)
    oauth = app.extensions["discord_oauth"]
    if condition == "session_expired":
        with oauth.store._transaction() as db:
            reference = oauth.reference(sid)
            envelope, expires = db.execute("SELECT payload,expires FROM discord_oauth WHERE reference=?", (reference,)).fetchone()
            value = oauth.require_cipher().decrypt(reference, expires, envelope)
            # AAD also binds absolute expiry; use a valid expired envelope.
            db.execute("UPDATE discord_oauth SET payload=?,expires=0 WHERE reference=?", (oauth.require_cipher().encrypt(reference, 0.0, value), reference))
    elif condition == "revoked":
        monkeypatch.setattr(support, "_discord_request", lambda *a, **kw: (_ for _ in ()).throw(HTTPError("https://discord.com", 401, "revoked", {}, None)))
        monkeypatch.setattr(support, "_discord_token", lambda **kw: (_ for _ in ()).throw(HTTPError("https://discord.com", 400, "revoked", {}, None)))
    else:
        error = URLError("private diagnostic") if condition == "outage" else HTTPError("https://discord.com", 404, "removed", {}, None)
        monkeypatch.setattr(support, "_discord_request", lambda *a, **kw: (_ for _ in ()).throw(error))
    response = worker.poll()
    assert response.status_code == 200 and response.json["lease"] is None and response.json["held"] == reason
    assert store.status(777)[0]["attempts"] == 0
    assert store.status(777)[0]["status"] == "queued"
    assert "private diagnostic" not in response.text


def test_normal_reauthorization_does_not_destroy_old_queued_dispatch(service):
    app, _, _ = service
    _, sid, worker = queued(service)
    oauth = app.extensions["discord_oauth"]
    new_sid = oauth.create(
        {"id": "111", "username": "Owner"},
        app.config,
        token_payload({"access_token": "next-access", "refresh_token": "next-refresh", "token_type": "Bearer", "expires_in": 3600, "scope": "identify guilds.members.read"}),
        previous_sid=sid,
    )
    assert oauth.get(sid, app.config) is None and oauth.get(new_sid, app.config)
    assert worker.lease()["attempt"] == 1


def test_logout_during_refresh_retries_without_losing_rotated_dispatch_tokens(service):
    app, store, _ = service
    app.add_url_rule("/", "index", lambda: "ok")
    client, sid, worker = queued(service)
    oauth = app.extensions["discord_oauth"]
    lease = oauth.acquire_refresh(sid, "fixture-access")
    assert lease
    assert client.post("/support/logout").status_code == 503
    assert oauth.get(sid, app.config)["refreshing"]
    tokens = token_payload(
        {"access_token": "rotated-access", "refresh_token": "rotated-refresh", "token_type": "Bearer", "expires_in": 3600, "scope": "identify guilds.members.read"}
    )
    assert oauth.finish_refresh(sid, lease, tokens)
    assert client.post("/support/logout").status_code == 302
    assert oauth.get(sid, app.config) is None
    reference = store.next_authorization(worker.token)["grant_reference"]
    assert oauth.get(None, app.config, server_reference=reference)["refresh_token"] == "rotated-refresh"
    assert worker.lease()["attempt"] == 1
