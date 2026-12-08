"""Safe diagnostic states do not replace current server-side authorization."""

import logging
import time
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Event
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
    app = create()
    client, headers = visitor(app, {"id": "111", "username": "Contributor"})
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
    with app.extensions["discord_oauth"].store._transaction() as db:
        db.execute("UPDATE discord_claim_verification SET expires=0")
    assert client.post("/api/people/tmdb-777/claim", json={}, headers=headers).status_code == 403


def test_claims_share_a_non_sliding_five_minute_verification(service, monkeypatch):
    _, create, root, _ = service
    store = PeopleStore(root)
    for person_id in range(777, 783):
        store.upsert({"key": f"tmdb-{person_id}", "tmdb_id": person_id, "name": "Person"})
    app = create()
    client, headers = visitor(app, {"id": "111", "username": "Contributor"})
    calls = []
    monkeypatch.setattr(support, "_discord_request", lambda *a, **kw: calls.append(a[0]) or {"roles": []})
    assert client.post("/api/people/tmdb-777/claim", json={}, headers=headers).status_code == 200
    with app.extensions["discord_oauth"].store._transaction() as db:
        expiry = db.execute("SELECT expires FROM discord_claim_verification").fetchone()[0]
    for person_id in range(778, 782):
        assert client.post(f"/api/people/tmdb-{person_id}/claim", json={}, headers=headers).status_code == 200
    assert calls == ["/users/@me/guilds/12345/member"]
    with app.extensions["discord_oauth"].store._transaction() as db:
        assert db.execute("SELECT expires FROM discord_claim_verification").fetchone()[0] == expiry
        db.execute("UPDATE discord_claim_verification SET expires=0")
    monkeypatch.setattr(support, "_discord_request", lambda *a, **kw: (_ for _ in ()).throw(HTTPError("https://discord.com", 404, "gone", {}, None)))
    assert client.post("/api/people/tmdb-782/claim", json={}, headers=headers).status_code == 403


def test_public_page_navigation_never_checks_discord_membership(service, monkeypatch):
    _, create, _, _ = service
    app = create()
    client, _ = visitor(app, {"id": "111", "username": "Member"})
    calls = []
    monkeypatch.setattr(support, "_discord_request", lambda *a, **kw: calls.append(a[0]) or {"roles": []})
    for path in ("/", "/people", "/", "/people"):
        assert client.get(path).status_code == 200
    assert calls == []


def test_claim_cache_is_bound_to_session_and_does_not_authorize_maintenance(service, monkeypatch):
    _, create, root, _ = service
    store = PeopleStore(root)
    for person_id in (777, 778):
        store.upsert({"key": f"tmdb-{person_id}", "tmdb_id": person_id, "name": "Person"})
    app = create()
    first, first_headers = visitor(app, {"id": "111", "username": "First"})
    second, second_headers = visitor(app, {"id": "222", "username": "Second"})
    calls = []
    monkeypatch.setattr(support, "_discord_request", lambda *a, **kw: calls.append(a[0]) or {"roles": []})
    assert first.post("/api/people/tmdb-777/claim", json={}, headers=first_headers).status_code == 200
    assert second.post("/api/people/tmdb-778/claim", json={}, headers=second_headers).status_code == 200
    assert len(calls) == 2
    assert first.post("/api/people/tmdb-777/check", headers=first_headers).status_code == 404
    assert len(calls) == 3
    with first.session_transaction() as cookie:
        reference = app.extensions["discord_oauth"].reference(cookie["discord_oauth"])
    assert first.post("/support/logout").status_code in (302, 303)
    assert first.post("/api/people/tmdb-777/claim", json={}, headers=first_headers).status_code in (401, 403)
    with app.extensions["discord_oauth"].store._transaction() as db:
        assert db.execute("SELECT 1 FROM discord_claim_verification WHERE reference=?", (reference,)).fetchone() is None


def test_claim_cache_is_shared_by_independent_application_instances(service, monkeypatch):
    _, create, root, _ = service
    store = PeopleStore(root)
    for person_id in (777, 778):
        store.upsert({"key": f"tmdb-{person_id}", "tmdb_id": person_id, "name": "Person"})
    first_app, second_app = create(), create()
    first, headers = visitor(first_app, {"id": "111", "username": "Member"})
    second = second_app.test_client()
    with first.session_transaction() as cookie:
        saved = dict(cookie)
    with second.session_transaction() as cookie:
        cookie.update(saved)
    calls = []
    monkeypatch.setattr(support, "_discord_request", lambda *a, **kw: calls.append(a[0]) or {"roles": []})
    assert first.post("/api/people/tmdb-777/claim", json={}, headers=headers).status_code == 200
    assert second.post("/api/people/tmdb-778/claim", json={}, headers=headers).status_code == 200
    assert len(calls) == 1


def test_display_polls_and_claim_share_non_sliding_verification_across_processes(service, monkeypatch):
    _, create, root, _ = service
    PeopleStore(root).upsert({"key": "tmdb-777", "tmdb_id": 777, "name": "Person"})
    first_app, second_app = create(), create()
    first, headers = visitor(first_app, {"id": "111", "username": "Member"})
    second = second_app.test_client()
    with first.session_transaction() as cookie:
        saved = dict(cookie)
    with second.session_transaction() as cookie:
        cookie.update(saved)
    calls = []
    monkeypatch.setattr(support, "_discord_request", lambda *a, **kw: calls.append(a[0]) or {"roles": []})
    assert first.get("/api/people/ownership?ids=777").json["authorization"]["state"] == "verified"
    with first_app.extensions["discord_oauth"].store._transaction() as db:
        expiry = db.execute("SELECT expires FROM discord_claim_verification").fetchone()[0]
    for _ in range(5):
        assert second.get("/api/people/ownership?ids=777").json["authorization"]["state"] == "verified"
    assert first.post("/api/people/tmdb-777/claim", json={}, headers=headers).status_code == 200
    assert len(calls) == 1
    with first_app.extensions["discord_oauth"].store._transaction() as db:
        assert db.execute("SELECT expires FROM discord_claim_verification").fetchone()[0] == expiry
        db.execute("UPDATE discord_claim_verification SET expires=0")
    # A new process has no in-memory preview and must verify again after expiry.
    third_app = create()
    third = third_app.test_client()
    with third.session_transaction() as cookie:
        cookie.update(saved)
    assert third.get("/api/people/ownership?ids=777").json["authorization"]["state"] == "verified"
    assert len(calls) == 2


def test_valid_display_cache_is_reused_during_other_users_discord_cooldown(service, monkeypatch):
    _, create, root, _ = service
    PeopleStore(root).upsert({"key": "tmdb-777", "tmdb_id": 777, "name": "Person"})
    app = create()
    client, _ = visitor(app, {"id": "111", "username": "Member"})
    other, _ = visitor(app, {"id": "222", "username": "Other"})
    calls = []
    monkeypatch.setattr(support, "_discord_request", lambda *a, **kw: calls.append(a[0]) or {"roles": []})
    first = client.get("/api/people/ownership?ids=777").json["authorization"]
    assert first["state"] == "verified" and 0 < first["valid_for_seconds"] <= 60
    oauth = app.extensions["discord_oauth"]
    with oauth.store._transaction() as db:
        expiry = db.execute("SELECT expires FROM discord_claim_verification").fetchone()[0]
        db.execute("UPDATE discord_membership_gate SET retry_at=? WHERE id=1", (time.time() + 268,))
    cached = client.get("/api/people/ownership?ids=777").json["authorization"]
    assert cached["state"] == "verified"
    assert 0 < cached["valid_for_seconds"] <= first["valid_for_seconds"]
    denied = other.get("/api/people/ownership?ids=777").json["authorization"]
    assert denied["state"] == "rate_limited" and 1 <= denied["retry_after"] <= 268
    assert len(calls) == 1
    with oauth.store._transaction() as db:
        assert db.execute("SELECT expires FROM discord_claim_verification").fetchone()[0] == expiry


def test_changing_visible_people_reuses_same_verification_without_sliding(service, monkeypatch):
    _, create, root, _ = service
    store = PeopleStore(root)
    for person_id in (777, 778, 779):
        store.upsert({"key": f"tmdb-{person_id}", "tmdb_id": person_id, "name": "Person"})
    app = create()
    client, _ = visitor(app, {"id": "111", "username": "Member"})
    calls = []
    monkeypatch.setattr(support, "_discord_request", lambda *a, **kw: calls.append(a[0]) or {"roles": []})
    oauth = app.extensions["discord_oauth"]
    for ids in ("777", "778,779", "779", "777,778"):
        response = client.get(f"/api/people/ownership?ids={ids}").json
        assert response["authorization"]["state"] == "verified"
        assert len(response["people"]) == len(ids.split(","))
        with oauth.store._transaction() as db:
            expiry = db.execute("SELECT expires FROM discord_claim_verification").fetchone()[0]
        if ids == "777":
            original_expiry = expiry
        assert expiry == original_expiry
    assert len(calls) == 1


def test_concurrent_cache_arrival_cannot_extend_preview_past_original_expiry(service, monkeypatch):
    _, create, root, _ = service
    PeopleStore(root).upsert({"key": "tmdb-777", "tmdb_id": 777, "name": "Person"})
    app = create()
    client, _ = visitor(app, {"id": "111", "username": "Member"})
    monkeypatch.setattr(support, "_discord_request", lambda *a, **kw: {"roles": []})
    assert client.get("/api/people/ownership?ids=777").json["authorization"]["state"] == "verified"
    oauth = app.extensions["discord_oauth"]
    with client.session_transaction() as cookie:
        sid = cookie["discord_oauth"]
    with app.app_context():
        grant = oauth.get(sid, app.config)
        binding = support._claim_cache_binding(grant)
        member = oauth.claim_verification(sid, binding)
        oauth.save_claim_verification(sid, binding, time.time() + 4, member)
    app.extensions["people_membership_preview"]["entries"].clear()
    original = oauth.claim_verification
    first = True

    def concurrent_arrival(*args, **kwargs):
        nonlocal first
        if first:
            first = False
            return None
        return original(*args, **kwargs)

    monkeypatch.setattr(oauth, "claim_verification", concurrent_arrival)
    authorization = client.get("/api/people/ownership?ids=777").json["authorization"]
    assert authorization["state"] == "verified"
    assert 0 < authorization["valid_for_seconds"] <= 4


def test_status_counts_never_start_discord_verification(service, monkeypatch):
    _, create, root, _ = service
    PeopleStore(root).upsert({"key": "tmdb-777", "tmdb_id": 777, "name": "Person"})
    app = create()
    client, _ = visitor(app, {"id": "111", "username": "Maintainer"})
    calls = []
    monkeypatch.setattr(support, "_discord_request", lambda *a, **kw: calls.append(a[0]) or {"roles": ["54321"]})
    assert client.get("/api/people/ownership?ids=777").json["authorization"]["state"] == "verified"
    assert len(calls) == 1
    assert client.get("/api/people/processing?counts_only=1").status_code == 200
    with app.extensions["discord_oauth"].store._transaction() as db:
        db.execute("UPDATE discord_claim_verification SET expires=0")
    assert client.get("/api/people/processing?counts_only=1").status_code == 503
    assert len(calls) == 1


def test_concurrent_claims_share_one_verification(service, monkeypatch):
    _, create, root, _ = service
    store = PeopleStore(root)
    for person_id in range(777, 782):
        store.upsert({"key": f"tmdb-{person_id}", "tmdb_id": person_id, "name": "Person"})
    app = create()
    original, headers = visitor(app, {"id": "111", "username": "Member"})
    with original.session_transaction() as cookie:
        saved = dict(cookie)
    barrier = Barrier(5)
    calls = []
    monkeypatch.setattr(support, "_discord_request", lambda *a, **kw: calls.append(a[0]) or {"roles": []})

    def claim(person_id):
        client = app.test_client()
        with client.session_transaction() as cookie:
            cookie.update(saved)
        barrier.wait(timeout=10)
        return client.post(f"/api/people/tmdb-{person_id}/claim", json={}, headers=headers).status_code

    with ThreadPoolExecutor(max_workers=5) as executor:
        assert list(executor.map(claim, range(777, 782))) == [200] * 5
    assert len(calls) == 1


def test_claim_cache_is_invalidated_by_oauth_token_rotation(service, monkeypatch):
    _, create, root, _ = service
    store = PeopleStore(root)
    for person_id in (777, 778):
        store.upsert({"key": f"tmdb-{person_id}", "tmdb_id": person_id, "name": "Person"})
    app = create()
    client, headers = visitor(app, {"id": "111", "username": "Member"})
    monkeypatch.setattr(support, "_discord_request", lambda *a, **kw: {"roles": []})
    assert client.post("/api/people/tmdb-777/claim", json={}, headers=headers).status_code == 200
    with client.session_transaction() as cookie:
        sid = cookie["discord_oauth"]
    oauth = app.extensions["discord_oauth"]
    grant = oauth.get(sid, app.config)
    lease = oauth.acquire_refresh(sid, grant["access_token"])
    assert oauth.finish_refresh(sid, lease, {"access_token": "rotated", "refresh_token": "rotated-refresh", "expires_at": grant["expires_at"]})
    monkeypatch.setattr(support, "_discord_request", lambda *a, **kw: (_ for _ in ()).throw(HTTPError("https://discord.com", 404, "gone", {}, None)))
    assert client.post("/api/people/tmdb-778/claim", json={}, headers=headers).status_code == 403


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
    with app.extensions["discord_oauth"].store._transaction() as db:
        db.execute("UPDATE discord_claim_verification SET expires=0")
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
    with app.extensions["discord_oauth"].store._transaction() as db:
        db.execute("UPDATE discord_claim_verification SET expires=0")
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
            mutation = executor.submit(second.post, "/api/people/tmdb-777/check", headers=headers)
            assert waiting.wait(5)
        finally:
            release.set()
        assert pending.result(timeout=5).status_code == 200
        assert mutation.result(timeout=5).status_code == 403
    assert not app.extensions["people_membership_preview"]["entries"]
