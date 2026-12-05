"""Human claims are fresh guild-authorized, atomic and independent of discovery."""

import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Barrier
from urllib.error import HTTPError, URLError

import pytest

from logscan_web import support
from logscan_web.people_images import PEOPLE_IMAGE_STYLES, PeopleImageInventory, assess_people_images, parse_people_inventory, person_from_image_url
from logscan_web.storage import PeopleStore
from test_people_search import service as service, submit, visitor


def discovered(root):
    store = PeopleStore(root)
    store.upsert({"key": "tmdb-777", "tmdb_id": 777, "name": "Lupita Nyong'o", "requested_by": [{"id": "111", "name": "Log uploader"}]})
    return store


def claim(client, headers, **payload):
    return client.post("/api/people/tmdb-777/claim", json=payload, headers=headers)


def test_direct_submissions_preserve_events_and_never_steal(service):
    _, create, root, _ = service
    app = create()
    anonymous, headers = visitor(app)
    assert submit(anonymous, headers).json["owner"] is None
    first, headers = visitor(app, {"id": "111", "username": "Same name"})
    result = submit(first, headers)
    assert result.json["owner"]["id"] == "111"
    original = result.json["submission_events"][:]
    second, headers = visitor(app, {"id": "222", "username": "Same name"})
    assert submit(second, headers).json["owner"]["id"] == "111"
    assert claim(second, headers).status_code == 409
    restarted = PeopleStore(root).ownership([777])[777]
    assert restarted["submission_events"][:2] == original
    assert [event["id"] for event in restarted["submission_events"]] == [None, "111", "222"]
    assert len(restarted["ownership_history"]) == 1
    assert PeopleStore(root).list()[0]["manual_requests"][0]["id"] is None


def test_claim_is_explicit_for_log_and_automated_discovery(service):
    _, create, root, _ = service
    store = discovered(root)
    assert store.ownership([777])[777]["owner"] is None
    client, headers = visitor(create(), {"id": "222", "username": "Contributor"})
    result = claim(client, headers)
    assert result.status_code == 200 and result.json["owner"]["id"] == "222"
    assert claim(client, headers).json == result.json
    assert len(store.ownership([777])[777]["ownership_history"]) == 1
    assert store.list()[0]["requested_by"] == [{"id": "111", "name": "Log uploader"}]


def test_claim_race_across_independent_stores(service):
    _, _, root, _ = service
    discovered(root)
    barrier = Barrier(4)

    def attempt(number):
        store = PeopleStore(root)
        barrier.wait(timeout=10)
        identity = str(number + 100)
        try:
            store.claim("tmdb-777", {"id": identity, "name": "Contributor"})
            return 200, identity
        except ValueError:
            return 409, identity

    with ThreadPoolExecutor(max_workers=4) as executor:
        results = list(executor.map(attempt, range(4)))
    assert sorted(code for code, _ in results) == [200, 409, 409, 409]
    state = PeopleStore(root).ownership([777])[777]
    assert state["owner"]["id"] == next(identity for code, identity in results if code == 200)
    assert len(state["ownership_history"]) == 1


@pytest.mark.parametrize("failure,status", [(404, 403), (403, 503), (429, 503), (500, 503), ("offline", 503), ("mismatch", 503), ("roles", 503), ("pending", 403)])
def test_uncertain_membership_denies_submission_and_claim(service, monkeypatch, failure, status):
    _, create, root, _ = service
    store = discovered(root)
    client, headers = visitor(create(), {"id": "111", "username": "Contributor"})

    def lookup(*args, **kwargs):
        if type(failure) is int:
            raise HTTPError("https://discord.com", failure, "unavailable", {}, None)
        if failure == "offline":
            raise URLError("private diagnostic")
        return {"user": {"id": "222" if failure == "mismatch" else "111"}, "roles": None if failure == "roles" else [], "pending": failure == "pending"}

    monkeypatch.setattr(support, "_discord_request", lookup)
    for response in (claim(client, headers), submit(client, headers)):
        assert response.status_code == status
        assert "private diagnostic" not in response.get_data(as_text=True)
    assert store.ownership([777])[777] == {"owner": None, "ownership_history": [], "submission_events": []}


def test_cached_support_or_expired_identity_cannot_grant_claim(service):
    _, create, root, _ = service
    discovered(root)
    app = create()
    client, headers = visitor(app, {"id": "111", "username": "Contributor"})
    with client.session_transaction() as session:
        session.update(support_access=True, support_role_verified_at=time.time())
    app.config["DISCORD_BOT_TOKEN"] = ""
    assert claim(client, headers).status_code == 503
    app.config["DISCORD_BOT_TOKEN"] = "test-only-token"
    with client.session_transaction() as session:
        session["support_authorized_at"] = 0
    assert claim(client, headers).status_code == 401
    assert submit(client, headers).status_code == 401


@pytest.mark.parametrize("payload", [{"id": "222"}, {"owner": "222"}, {"maintainer": True}, {"discord_user": {"id": "222"}}])
def test_claim_rejects_client_authority(service, payload):
    _, create, root, _ = service
    discovered(root)
    client, headers = visitor(create(), {"id": "111", "username": "Contributor"})
    assert claim(client, headers, **payload).status_code == 400
    assert PeopleStore(root).ownership([777])[777]["owner"] is None


def test_claim_requires_csrf_login_and_existing_canonical_work(service):
    _, create, root, _ = service
    app = create()
    anonymous, headers = visitor(app)
    assert claim(anonymous, headers).status_code == 401
    client, headers = visitor(app, {"id": "111", "username": "Contributor"})
    assert claim(client, {}).status_code == 403
    assert claim(client, headers).status_code == 404
    result = client.get("/api/people/search?q=777").json["people"][0]
    assert not result["can_claim"]
    discovered(root)
    assert client.post("/api/people/name-777/claim", json={}, headers=headers).status_code == 400


def test_people_maintenance_roles_are_fresh_and_cannot_reassign(service, monkeypatch):
    _, create, root, _ = service
    discovered(root)
    app = create()
    client, headers = visitor(app, {"id": "111", "username": "Contributor"})
    assert client.post("/api/people/tmdb-777/flag", json={"reason": "Review"}, headers=headers).status_code == 404
    roles = ["54321"]  # Fixture-only configured support role, never a production default.
    monkeypatch.setattr(support, "_discord_request", lambda *args, **kwargs: {"user": {"id": "111", "username": "Maintainer"}, "roles": roles[:]})
    assert client.get("/api/people").json["actions_enabled"]
    assert claim(client, headers).status_code == 200
    roles.clear()
    assert not client.get("/api/people").json["actions_enabled"]
    assert client.post("/api/people/tmdb-777/check", headers=headers).status_code == 404


def test_history_is_append_only_and_delete_rediscovery_cannot_steal(service):
    _, _, root, _ = service
    store = discovered(root)
    store.claim("tmdb-777", {"id": "111", "name": "Owner"})
    assert store.delete("tmdb-777")
    discovered(root)
    with pytest.raises(ValueError, match="already claimed"):
        store.claim("tmdb-777", {"id": "222", "name": "Other"})
    with pytest.raises(sqlite3.IntegrityError, match="immutable"):
        with store.transactions._transaction() as connection:
            connection.execute("DELETE FROM people_ownership_history")
    assert store.ownership([777])[777]["owner"]["id"] == "111"


def test_discovery_metadata_cannot_supply_owner_or_reassign_identity(service):
    _, _, root, _ = service
    store = discovered(root)
    store.upsert({"key": "tmdb-777", "owner": {"id": "222"}, "can_claim": True})
    assert "owner" not in store.list()[0]
    assert store.ownership([777])[777]["owner"] is None
    with pytest.raises(ValueError, match="cannot be reassigned"):
        store.upsert({"key": "tmdb-777", "tmdb_id": 778})


def test_canonical_pair_and_legacy_sources_are_distinct():
    assert [style.repository for style in PEOPLE_IMAGE_STYLES if style.required] == ["People-Images-1500", "People-Images-transparent-1500"]
    inventories = {}
    for style in PEOPLE_IMAGE_STYLES:
        if style.required:
            inventories[style.label] = parse_people_inventory(
                style, {"sha": "fixture", "truncated": False, "tree": [{"type": "blob", "mode": "100644", "path": "P/Images/Person" + style.extensions[0]}]}
            )
    assert assess_people_images({"name": "Person"}, inventories)["people_image_status"] == "complete"
    primary = PEOPLE_IMAGE_STYLES[0]
    historical_url = "https://raw.githubusercontent.com/Kometa-Team/People-Images/master/P/Images/Person.jpg"
    assert person_from_image_url(historical_url)
    inventories[primary.label] = PeopleImageInventory({"person": historical_url}, "old")
    assert assess_people_images({"name": "Person"}, inventories)["style_availability"]["primary"]["status"] == "unknown"


@pytest.mark.parametrize("condition", ["stale", "future", "partial", "symlink", "collision"])
def test_uncertain_inventory_is_not_verified_absence(condition):
    style = PEOPLE_IMAGE_STYLES[0]
    tree = {"sha": "fixture", "truncated": False, "tree": []}
    if condition == "symlink":
        tree["tree"] = [{"type": "blob", "mode": "120000", "path": "P/Images/Person.jpg"}]
    if condition == "collision":
        tree["tree"] = [{"type": "blob", "mode": "100644", "path": f"P/Images/{name}.jpg"} for name in ("Person", "PERSON")]
    inventory = parse_people_inventory(style, tree)
    if inventory is not None:
        if condition == "partial":
            inventory.complete = False
        else:
            inventory.checked_at = (datetime.now(UTC) + timedelta(hours=2 if condition == "future" else -2)).isoformat()
    assert assess_people_images({"name": "Person"}, {style.label: inventory})["style_availability"]["primary"]["status"] == "unknown"
