"""Human claims are fresh guild-authorized, atomic and independent of discovery."""

import sqlite3
import time
import json
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Barrier
from urllib.error import HTTPError, URLError
from unittest.mock import patch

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
    assert "owner" not in submit(anonymous, headers).json
    first, headers = visitor(app, {"id": "111", "username": "Same name"})
    result = submit(first, headers)
    assert result.json["owner"] == {"name": "Same name"}
    original = PeopleStore(root).ownership([777])[777]["submission_events"][:]
    second, headers = visitor(app, {"id": "222", "username": "Same name"})
    assert submit(second, headers).json["owner"] == {"name": "Same name"}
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
    assert result.status_code == 200 and result.json["owner"] == {"name": "Contributor"}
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


@pytest.mark.parametrize("authenticated", [False, True])
def test_public_payloads_minimize_identity_and_event_details(service, authenticated):
    _, create, root, _ = service
    app = create()
    user_id = "111222333444555666"
    client, headers = visitor(app, {"id": user_id, "username": "Display name"})
    response = submit(client, headers)
    assert response.status_code == 201
    if not authenticated:
        client, _ = visitor(app)
    payloads = [response.json, client.get("/api/people").json, client.get("/api/people/search?q=777").json]
    for payload in payloads:
        text = json.dumps(payload)
        assert user_id not in text
        assert "ownership_history" not in text and "submission_events" not in text
        assert "claimed_at" not in text and "requested_at" not in text
    person = next(person for person in payloads[1]["people"] if person["tmdb_id"] == 777)
    if authenticated:
        assert person["owner"] == {"name": "Display name"}
        assert person["is_owner"] and person["ownership_visible"]
    else:
        assert not {"owner", "ownership_visible", "is_owner", "can_claim"} & person.keys()
    assert person["requested_by"] == [{"name": "Display name"}]
    assert person["submission_count"] == 1
    # Minimization is a response boundary, never a destructive data migration.
    state = PeopleStore(root).ownership([777])[777]
    assert state["owner"]["id"] == user_id and state["submission_events"][0]["id"] == user_id


@pytest.mark.parametrize("audience", ["anonymous", "contributor", "owner", "other_owner", "maintainer", "failed_membership", "unavailable"])
def test_ownership_visibility_requires_current_guild_authority(service, monkeypatch, audience):
    _, create, root, _ = service
    store = discovered(root)
    if audience in {"anonymous", "owner", "other_owner", "failed_membership", "unavailable"}:
        store.claim("tmdb-777", {"id": "111", "name": "Private owner"})
    app = create()
    identity = "111" if audience == "owner" else "222"
    client, headers = visitor(app, None if audience == "anonymous" else {"id": identity, "username": "Viewer"})

    def membership(*args, **kwargs):
        if audience == "failed_membership":
            raise HTTPError("https://discord.com", 404, "Not a member", {}, None)
        if audience == "unavailable":
            raise URLError("private failure detail")
        return {"user": {"id": identity}, "roles": ["54321"] if audience == "maintainer" else []}

    monkeypatch.setattr(support, "_discord_request", membership)
    listing = client.get("/api/people").json
    search = client.get("/api/people/search?q=777").json
    visible = audience not in {"anonymous", "failed_membership", "unavailable"}
    for payload in (listing, search):
        person = next(item for item in payload["people"] if item["tmdb_id"] == 777)
        assert not {"ownership_history", "submission_events"} & person.keys()
        if visible:
            assert person["ownership_visible"]
            assert person["can_claim"] is (audience in {"contributor", "maintainer"})
            assert person["is_owner"] is (audience == "owner")
            if audience in {"owner", "other_owner"}:
                assert person["owner"] == {"name": "Private owner"}
        else:
            assert not {"owner", "ownership_visible", "can_claim", "is_owner"} & person.keys()
            assert "Private owner" not in json.dumps(person)
    assert listing["actions_enabled"] is (audience == "maintainer")
    if audience in {"anonymous", "failed_membership", "unavailable"}:
        assert claim(client, headers).status_code == {"anonymous": 401, "failed_membership": 403, "unavailable": 503}[audience]
    assert (store.ownership([777])[777]["owner"] is not None) is (audience not in {"contributor", "maintainer"})


def test_anonymous_duplicate_submission_does_not_disclose_existing_owner(service):
    _, create, root, _ = service
    app = create()
    owner, headers = visitor(app, {"id": "111", "username": "Owner"})
    assert submit(owner, headers).status_code == 201
    anonymous, headers = visitor(app)
    result = submit(anonymous, headers)
    assert result.status_code == 200 and result.json["submission_count"] == 2
    assert not {"owner", "ownership_visible", "can_claim", "is_owner"} & result.json.keys()
    state = PeopleStore(root).ownership([777])[777]
    assert state["owner"]["id"] == "111" and len(state["submission_events"]) == 2


@pytest.mark.parametrize("failure", ["missing_token", "missing_guild", 401, 403, 429, 503, "network", "malformed"])
def test_signed_in_search_does_not_offer_request_when_guild_verification_fails(service, monkeypatch, caplog, failure):
    _, create, root, _ = service
    app = create()
    client, headers = visitor(app, {"id": "111", "username": "Maintainer"})
    with client.session_transaction() as session:
        session.update(support_access=True, support_role_verified_at=time.time())
    if failure == "missing_token":
        app.config["DISCORD_BOT_TOKEN"] = ""
    elif failure == "missing_guild":
        app.config["DISCORD_GUILD_ID"] = ""

    def lookup(*args, **kwargs):
        if type(failure) is int:
            raise HTTPError("https://discord.com/private", failure, "PRIVATE_FIXTURE_DETAIL", {}, None)
        if failure == "network":
            raise URLError("PRIVATE_FIXTURE_DETAIL")
        if failure == "malformed":
            return {"user": {"id": "wrong"}, "roles": ["54321"]}
        pytest.fail("Missing configuration should not call Discord")

    monkeypatch.setattr(support, "_discord_request", lookup)
    person = client.get("/api/people/search?q=777").json["people"][0]
    assert person["people_image_status"] == "incomplete" and person["tmdb_image_status"] == "available"
    assert not person["can_add"] and "Discord membership verification is unavailable" in person["request_unavailable_reason"]
    assert not {"owner", "can_claim", "ownership_visible"} & person.keys()
    response = submit(client, headers)
    assert response.status_code == 503 and response.json["error"] == person["request_unavailable_reason"]
    assert not PeopleStore(root).list()  # Never downgrade a signed-in request to anonymous.
    assert "PRIVATE_FIXTURE_DETAIL" not in caplog.text and "test-only-token" not in caplog.text
    expected = (
        "DISCORD_BOT_TOKEN"
        if failure == "missing_token"
        else "DISCORD_GUILD_ID" if failure == "missing_guild" else str(failure) if type(failure) is int else "network_error" if failure == "network" else "invalid_response"
    )
    assert expected in caplog.text


def test_missing_bot_does_not_block_anonymous_request_or_grant_ownership(service):
    _, create, root, _ = service
    app = create()
    app.config["DISCORD_BOT_TOKEN"] = ""
    client, headers = visitor(app)
    assert client.get("/api/people/search?q=777").json["people"][0]["can_add"]
    assert submit(client, headers).status_code == 201
    state = PeopleStore(root).ownership([777])[777]
    assert state["owner"] is None and len(state["submission_events"]) == 1


def test_verified_maintainer_keeps_request_and_auto_claim_behavior(service, monkeypatch):
    _, create, root, _ = service
    app = create()
    client, headers = visitor(app, {"id": "111", "username": "Maintainer"})
    monkeypatch.setattr(support, "_discord_request", lambda *args, **kwargs: {"user": {"id": "111", "username": "Maintainer"}, "roles": ["54321"]})
    assert client.get("/api/people/search?q=777").json["people"][0]["can_add"]
    assert submit(client, headers).status_code == 201
    assert PeopleStore(root).ownership([777])[777]["owner"]["id"] == "111"
    assert client.get("/api/people").json["actions_enabled"]


def test_ordinary_store_reads_need_no_schema_or_writer_lock(service):
    _, _, root, _ = service
    store = discovered(root)
    with sqlite3.connect(root / "dedup.sqlite3") as writer:
        writer.execute("BEGIN IMMEDIATE")
        with (
            patch.object(store, "_ownership_schema", side_effect=AssertionError("DDL on read")),
            patch.object(store.transactions, "_transaction", side_effect=AssertionError("Writer lock on read")),
        ):
            assert store.ownership([777])[777]["owner"] is None
            assert store.list()[0]["tmdb_id"] == 777


@pytest.mark.parametrize("operation", ["submission", "claim"])
def test_failed_durable_commit_never_acknowledges_or_grants(service, monkeypatch, operation):
    _, create, root, _ = service
    store = discovered(root)
    app = create()
    client, headers = visitor(app, {"id": "111", "username": "Contributor"})
    before = store.path.read_bytes()
    real_connect = sqlite3.connect

    class CommitFailure:
        def __init__(self, connection):
            self.connection = connection

        def __getattr__(self, key):
            return getattr(self.connection, key)

        def commit(self):
            if self.connection.execute("SELECT COUNT(*) FROM people_claims").fetchone()[0]:
                raise sqlite3.OperationalError("injected durable commit failure")
            return self.connection.commit()

    monkeypatch.setattr(sqlite3, "connect", lambda *args, **kwargs: CommitFailure(real_connect(*args, **kwargs)))
    response = submit(client, headers) if operation == "submission" else claim(client, headers)
    assert response.status_code == 503
    assert store.path.read_bytes() == before
    state = store.ownership([777])[777]
    assert state == {"owner": None, "ownership_history": [], "submission_events": []}
    monkeypatch.setattr(sqlite3, "connect", real_connect)
    recovered = PeopleStore(root)
    assert recovered.list()[0]["requested_by"] == [{"id": "111", "name": "Log uploader"}]


def test_committed_submission_recovers_after_json_projection_failure(service):
    _, create, root, _ = service
    store = discovered(root)
    app = create()
    client, headers = visitor(app, {"id": "222", "username": "Contributor"})
    before = store.path.read_bytes()
    with patch.object(PeopleStore, "_write", side_effect=OSError("injected projection failure")):
        response = submit(client, headers)
    assert response.status_code == 503  # Never acknowledge incomplete projection.
    assert store.path.read_bytes() == before
    state = store.ownership([777])[777]
    assert state["owner"]["id"] == "222" and len(state["submission_events"]) == 1
    # Startup replays only the committed snapshot. No receipt/history is invented.
    recovered = PeopleStore(root)
    assert recovered.list()[0]["requested_by"] == [{"id": "111", "name": "Log uploader"}, {"id": "222", "name": "Contributor"}]
    assert recovered.ownership([777])[777] == state
    with sqlite3.connect(root / "dedup.sqlite3") as connection:
        assert connection.execute("SELECT COUNT(*) FROM people_json_pending").fetchone()[0] == 0
    other, headers = visitor(create(), {"id": "333", "username": "Other"})
    assert claim(other, headers).status_code == 409


def test_legacy_metadata_upgrade_does_not_rewrite_requesters_or_claim(service):
    _, _, root, _ = service
    legacy = [
        {
            "key": "tmdb-777",
            "tmdb_id": 777,
            "name": "Person",
            "requested_by": [{"id": "111", "name": "Original"}],
            "manual_requests": [{"id": "111", "name": "Original", "requested_at": "historical"}],
            "source_styles": ["bw", "signature"],
        }
    ]
    path = root / "people.json"
    path.write_text(json.dumps(legacy), encoding="utf-8")
    original = path.read_bytes()
    upgraded = PeopleStore(root)
    assert upgraded.list() == legacy and path.read_bytes() == original
    assert upgraded.ownership([777])[777] == {"owner": None, "ownership_history": [], "submission_events": []}


@pytest.mark.parametrize("action", ["check", "exclude", "flag"])
def test_maintainer_controls_require_csrf_and_remain_functional(service, monkeypatch, action):
    _, create, root, _ = service
    discovered(root)
    client, headers = visitor(create(), {"id": "111", "username": "Maintainer"})
    monkeypatch.setattr(support, "_discord_request", lambda *args, **kwargs: {"user": {"id": "111", "username": "Maintainer"}, "roles": ["54321"]})
    endpoint = f"/api/people/tmdb-777/{action}"
    payload = {"reason": "Needs review"} if action == "flag" else None
    assert client.post(endpoint, json=payload).status_code == 403
    assert client.post(endpoint, headers=headers, json=payload).status_code in {200, 204}
