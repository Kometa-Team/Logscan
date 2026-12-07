"""Safe diagnostic states do not replace current server-side authorization."""

import logging
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from urllib.error import HTTPError, URLError

import pytest

from logscan_web import support
from logscan_web.storage import PeopleStore
from test_people_search import service as service, visitor


@pytest.mark.parametrize(
    "mode,expected,status",
    [
        ("anonymous", "anonymous", 401),
        ("legacy", "reauthorization_required", 401),
        (403, "reauthorization_required", 401),
        (404, "membership_denied", 403),
        (429, "rate_limited", 503),
        ("offline", "service_unavailable", 503),
        ("key", "credential_storage_unavailable", 503),
    ],
)
def test_optional_membership_reports_safe_reason_and_claims_still_fail_closed(service, monkeypatch, caplog, mode, expected, status):
    _, create, root, _ = service
    store = PeopleStore(root)
    store.upsert({"key": "tmdb-777", "tmdb_id": 777, "name": "Test person"})
    app = create()
    client, headers = visitor(app, None if mode == "anonymous" else {"id": "111222333444555666", "username": "Member"})
    oauth = app.extensions["discord_oauth"]
    with client.session_transaction() as cookie:
        sid = cookie.get("discord_oauth")
        if mode == "legacy":
            cookie["discord_oauth"] = oauth.create({"id": "111222333444555666", "username": "Member"}, app.config, previous_sid=sid)
        if mode == "key":
            monkeypatch.setattr(oauth, "_cipher", None)

    def unavailable(*args, **kwargs):
        if isinstance(mode, int):
            raise HTTPError("https://discord.com/private", mode, "private-token", {}, None)
        raise URLError("private-token")

    if isinstance(mode, int) or mode == "offline":
        monkeypatch.setattr(support, "_discord_request", unavailable)
    caplog.set_level(logging.INFO)
    response = client.get("/api/people")
    assert response.status_code == 200
    payload = response.json
    assert payload["authorization"]["state"] == expected
    assert payload["actions_enabled"] is False
    person = next(item for item in payload["people"] if item["tmdb_id"] == 777)
    assert "ownership_visible" not in person and "can_claim" not in person
    assert ("reauthorize_url" in payload["authorization"]) is (expected == "reauthorization_required")
    assert "111222333444555666" not in response.text + caplog.text
    assert "private-token" not in response.text + caplog.text
    assert response.headers["Cache-Control"] == "private, no-store" and "Cookie" in response.headers["Vary"]
    result = client.post("/api/people/tmdb-777/claim", json={}, headers=headers)
    assert result.status_code == status
    assert result.json["authorization"]["state"] == expected
    if mode == 429:
        assert 1 <= int(result.headers["Retry-After"]) <= 30
        assert result.json["authorization"]["retry_after"] <= 30
    assert store.ownership([777])[777]["owner"] is None
    if mode == "key":
        with client.session_transaction() as cookie:
            assert cookie["discord_oauth"] == sid
        assert b"Verify Discord membership" in client.get("/people").data


def test_contributor_claim_eligibility_is_independent_of_maintainer_actions_and_roles_are_fresh(service, monkeypatch):
    _, create, root, _ = service
    PeopleStore(root).upsert({"key": "tmdb-777", "tmdb_id": 777, "name": "Person"})
    client, headers = visitor(create(), {"id": "111", "username": "Contributor"})
    roles = ["54321"]
    monkeypatch.setattr(support, "_discord_request", lambda *a, **kw: {"roles": roles[:]})
    maintainer = client.get("/api/people").json
    assert maintainer["actions_enabled"] is True and maintainer["authorization"]["maintainer"] is True
    roles.clear()
    response = client.get("/api/people").json
    assert response["actions_enabled"] is False
    assert response["authorization"] == {"state": "verified", "contributor": True, "maintainer": False}
    person = next(item for item in response["people"] if item["tmdb_id"] == 777)
    assert person["ownership_visible"] and person["can_claim"]
    assert client.post("/api/people/tmdb-777/claim", json={}, headers=headers).status_code == 200
    monkeypatch.setattr(support, "_discord_request", lambda *a, **kw: (_ for _ in ()).throw(HTTPError("https://discord.com", 404, "gone", {}, None)))
    assert client.post("/api/people/tmdb-777/claim", json={}, headers=headers).status_code == 403


def test_each_claim_still_checks_live_discord_membership(service, monkeypatch):
    _, create, root, _ = service
    store = PeopleStore(root)
    for person_id in (777, 778):
        store.upsert({"key": f"tmdb-{person_id}", "tmdb_id": person_id, "name": "Person"})
    client, headers = visitor(create(), {"id": "111", "username": "Contributor"})
    calls = []
    monkeypatch.setattr(support, "_discord_request", lambda *a, **kw: calls.append(a[0]) or {"roles": []})
    for person_id in (777, 778):
        assert client.post(f"/api/people/tmdb-{person_id}/claim", json={}, headers=headers).status_code == 200
    assert calls == ["/users/@me/guilds/12345/member"] * 2


def test_repository_poll_completion_does_not_repeat_discord_verification(service, monkeypatch):
    _, create, root, _ = service
    store = PeopleStore(root)
    store.upsert({"key": "tmdb-4705772", "tmdb_id": 4705772, "name": "Sara Boustany"})
    app = create()
    client, _ = visitor(app, {"id": "111", "username": "Contributor"})
    loading = {"refreshing": True, "phase": "repositories"}
    monkeypatch.setattr(app.extensions["people_loader"], "read", lambda **kw: ([{"tmdb_id": 4705772, "person_key": "tmdb-4705772", "name": "Sara Boustany"}], loading.copy()))
    calls = []

    def member(*args, **kwargs):
        calls.append(args[0])
        if len(calls) > 1:
            raise URLError("simulated intermittent outage, not a rate limit")
        return {"roles": []}

    monkeypatch.setattr(support, "_discord_request", member)
    initial = client.get("/api/people?background=1").json
    assert initial["people"][0]["can_claim"]
    loading.update(refreshing=False, phase="complete")
    final = client.get("/api/people?background=1").json
    assert store.ownership([4705772])[4705772]["owner"] is None
    assert final["people"][0].get("can_claim"), final["authorization"]
    assert calls == ["/users/@me/guilds/12345/member"]


@pytest.mark.parametrize(
    "failure,expected",
    [("offline", "service_unavailable"), (429, "rate_limited"), (404, "membership_denied"), (403, "reauthorization_required"), ("refresh", "service_unavailable")],
)
def test_poll_expiry_reports_authorization_failure_without_changing_ownership(service, monkeypatch, caplog, failure, expected):
    _, create, root, _ = service
    store = PeopleStore(root)
    store.upsert({"key": "tmdb-777", "tmdb_id": 777, "name": "Person"})
    app = create()
    client, headers = visitor(app, {"id": "111", "username": "Contributor"})
    loading = {"refreshing": True, "phase": "repositories"}
    monkeypatch.setattr(app.extensions["people_loader"], "read", lambda **kw: ([{"tmdb_id": 777, "name": "Person"}], loading.copy()))
    calls = []
    mode = [None]

    def member(*args, **kwargs):
        calls.append(args[0])
        if isinstance(mode[0], int):
            raise HTTPError("https://discord.com", mode[0], "private-token", {}, None)
        if mode[0] == "offline":
            raise URLError("private-token")
        return {"roles": []}

    monkeypatch.setattr(support, "_discord_request", member)
    initial = client.get("/api/people?background=1").json
    assert initial["people"][0]["can_claim"] and initial["authorization"]["verification"] == "current"
    for _ in range(4):
        recent = client.get("/api/people?background=1").json
        assert recent["people"][0]["can_claim"] and recent["authorization"]["verification"] == "recent"
    assert len(calls) == 1
    entries = app.extensions["people_membership_preview"]["entries"]
    for key, value in list(entries.items()):
        entries[key] = (0, *value[1:])  # Simulate TTL expiry without sleeping.
    mode[0] = failure
    if failure == "refresh":
        with client.session_transaction() as cookie:
            sid = cookie["discord_oauth"]
        oauth = app.extensions["discord_oauth"]
        assert oauth.acquire_refresh(sid, oauth.get(sid, app.config)["access_token"])
    loading.update(refreshing=False, phase="complete")
    caplog.set_level(logging.INFO)
    final = client.get("/api/people?background=1").json
    assert final["authorization"]["state"] == expected
    assert "ownership_visible" not in final["people"][0] and "can_claim" not in final["people"][0]
    assert store.ownership([777])[777]["owner"] is None
    assert not entries  # Failed fresh checks cannot leave a successful preview.
    if failure == 429:
        assert "People guild membership failed: Discord HTTP 429" in caplog.text
    assert "private-token" not in caplog.text
    assert client.post("/api/people/tmdb-777/claim", json={}, headers=headers).status_code != 200


def test_fresh_mutations_ignore_preview_and_invalidate_it_on_guild_removal(service, monkeypatch):
    _, create, root, _ = service
    PeopleStore(root).upsert({"key": "tmdb-777", "tmdb_id": 777, "name": "Person"})
    app = create()
    client, headers = visitor(app, {"id": "111", "username": "Member"})
    monkeypatch.setattr(app.extensions["people_loader"], "read", lambda **kw: ([{"tmdb_id": 777, "name": "Person"}], {"refreshing": True}))
    monkeypatch.setattr(support, "_discord_request", lambda *a, **kw: {"roles": ["54321"]})
    assert client.get("/api/people?background=1").json["people"][0]["can_claim"]
    # Losing a Maintainer role immediately denies maintenance, even with a
    # cached Maintainer preview and the polling query supplied to the mutation.
    monkeypatch.setattr(support, "_discord_request", lambda *a, **kw: {"roles": []})
    assert client.post("/api/people/tmdb-777/check?background=1", headers=headers).status_code == 404  # Existing concealed-maintenance denial.
    assert not app.extensions["people_membership_preview"]["entries"]
    client.get("/api/people?background=1")
    monkeypatch.setattr(support, "_discord_request", lambda *a, **kw: (_ for _ in ()).throw(HTTPError("https://discord.com", 404, "gone", {}, None)))
    assert client.post("/api/people/tmdb-777/claim?background=1", json={}, headers=headers).status_code == 403
    final = client.get("/api/people?background=1").json
    assert final["authorization"]["state"] == "membership_denied" and "can_claim" not in final["people"][0]


@pytest.mark.parametrize("change", ["session", "token", "configuration", "logout", "key"])
def test_poll_preview_is_bound_to_live_grant_and_configuration(service, monkeypatch, change):
    _, create, _, _ = service
    app = create()
    client, _ = visitor(app, {"id": "111", "username": "Member"})
    monkeypatch.setattr(app.extensions["people_loader"], "read", lambda **kw: ([], {"refreshing": False}))
    calls = []
    monkeypatch.setattr(support, "_discord_request", lambda *a, **kw: calls.append(a[0]) or {"roles": []})
    assert client.get("/api/people?background=1").json["authorization"]["state"] == "verified"
    oauth = app.extensions["discord_oauth"]
    with client.session_transaction() as cookie:
        sid = cookie["discord_oauth"]
        if change == "session":
            cookie["discord_oauth"] = oauth.create(
                {"id": "222", "username": "Other"}, app.config, {"access_token": "other", "refresh_token": "other-refresh", "expires_at": 9999999999}
            )
    if change == "token":
        lease = oauth.acquire_refresh(sid, "access-token")
        assert oauth.finish_refresh(sid, lease, {"access_token": "rotated", "refresh_token": "rotated-refresh", "expires_at": 9999999999})
    elif change == "configuration":
        app.config["DISCORD_SUPPORT_ROLE_IDS"] = {"changed"}
    elif change == "logout":
        client.post("/support/logout")
    elif change == "key":
        monkeypatch.setattr(oauth, "_cipher", None)
    final = client.get("/api/people?background=1").json["authorization"]
    if change in {"logout", "key"}:
        assert final["state"] == ("anonymous" if change == "logout" else "credential_storage_unavailable")
        assert len(calls) == 1
    else:
        assert len(calls) == 2 and final["verification"] == "current"


def test_late_poll_success_cannot_repopulate_preview_after_newer_mutation_denial(service, monkeypatch):
    _, create, root, _ = service
    PeopleStore(root).upsert({"key": "tmdb-777", "tmdb_id": 777, "name": "Person"})
    app = create()
    first, headers = visitor(app, {"id": "111", "username": "Member"})
    second = app.test_client()
    with first.session_transaction() as cookie:
        saved = dict(cookie)
    with second.session_transaction() as cookie:
        cookie.update(saved)
    monkeypatch.setattr(app.extensions["people_loader"], "read", lambda **kw: ([], {"refreshing": True}))
    started, release, waiting = Event(), Event(), Event()
    calls = []

    def member(*args, **kwargs):
        calls.append(args[0])
        if len(calls) == 1:
            started.set()
            assert release.wait(5)
            return {"roles": []}
        raise HTTPError("https://discord.com", 404, "gone", {}, None)

    monkeypatch.setattr(support, "_discord_request", member)
    oauth = app.extensions["discord_oauth"]
    acquire = oauth.acquire_membership

    def observe_gate():
        result = acquire()
        if result[1] == -1:
            waiting.set()
        return result

    monkeypatch.setattr(oauth, "acquire_membership", observe_gate)
    with ThreadPoolExecutor(max_workers=2) as executor:
        pending = executor.submit(first.get, "/api/people?background=1")
        try:
            assert started.wait(5)
            mutation = executor.submit(second.post, "/api/people/tmdb-777/claim", headers=headers, json={})
            assert waiting.wait(5)
        finally:
            release.set()
        assert pending.result(timeout=5).status_code == 200
        assert mutation.result(timeout=5).status_code == 403
    assert not app.extensions["people_membership_preview"]["entries"]
