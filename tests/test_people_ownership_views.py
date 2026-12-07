"""Ownership reads/filters are private, bounded and independent of inventory."""

from urllib.error import HTTPError
from concurrent.futures import ThreadPoolExecutor
from threading import Event

import pytest

from logscan_web import support
from logscan_web.storage import PeopleStore
from test_people_search import service as service, visitor
from test_discord_oauth import expire, tokens


@pytest.fixture
def view(service, monkeypatch):
    _, create, root, _ = service
    store = PeopleStore(root)
    mine = {"id": "111222333444555666", "name": "Contributor"}
    other = {"id": "999888777666555444", "name": "Other Contributor"}
    records = []
    for number in range(701, 707):
        store.upsert({"key": f"tmdb-{number}", "tmdb_id": number, "name": f"Person {number}"})
        records.append(
            {
                "tmdb_id": number,
                "person_key": f"tmdb-{number}",
                "name": f"Person {number}",
                "sources": ["missing"],
                "metadata_tags": ["TMDb Ready"] if number % 2 else ["Missing TMDb"],
                "provenance_tags": ["Log Upload"],
            }
        )
    for number, actor in [(701, mine), (704, mine), (702, other), (705, other)]:
        store.claim(f"tmdb-{number}", actor)
    app = create()
    monkeypatch.setattr(app.extensions["people_loader"], "read", lambda **kw: (records, {"refreshing": False, "phase": "complete"}))
    calls = []
    monkeypatch.setattr(support, "_discord_request", lambda *args, **kw: calls.append(args[0]) or {"roles": []})
    client, headers = visitor(app, {"id": mine["id"], "username": mine["name"]})
    return app, client, headers, store, records, calls


def test_initial_html_and_inventory_polls_never_block_on_discord(view):
    _, client, _, _, _, calls = view
    assert client.get("/people").status_code == 200
    for suffix in ("", "&retry=1", "&page=2&per_page=2"):
        response = client.get("/api/people?background=1&ownership_details=omit" + suffix)
        assert response.status_code == 200 and response.json["authorization"] is None
        assert all("ownership_visible" not in item for item in response.json["people"])
        assert all("id" not in item for item in response.json["people"])
    assert calls == []


def test_independent_ownership_endpoint_does_not_touch_poster_loader(view, monkeypatch):
    app, client, _, _, _, calls = view
    monkeypatch.setattr(app.extensions["people_loader"], "read", lambda **kw: (_ for _ in ()).throw(AssertionError("No inventory dependency")))
    for _ in range(3):
        response = client.get("/api/people/ownership?ids=701,702,703")
        assert response.status_code == 200
        mine, other, unclaimed = response.json["people"]
        assert mine["is_owner"] and mine["owner"] == {"name": "Contributor"}
        assert other["owner"] == {"name": "Other Contributor"} and not other["can_claim"]
        assert unclaimed["owner"] is None and unclaimed["can_claim"]
        assert 0 < response.json["authorization"]["valid_for_seconds"] <= 60
        assert "111222333444555666" not in response.text and "999888777666555444" not in response.text
        assert response.headers["Cache-Control"] == "private, no-store"
    assert calls == ["/users/@me/guilds/12345/member"]


@pytest.mark.parametrize("selection,expected", [("all", [701, 702, 703, 704, 705, 706]), ("mine", [701, 704]), ("others", [702, 705]), ("unclaimed", [703, 706])])
def test_ownership_filter_applies_to_full_dataset_before_pagination(view, selection, expected):
    _, client, _, _, _, _ = view
    actual = []
    for page in range(1, len(expected) + 1):
        response = client.get(f"/api/people?background=1&ownership={selection}&per_page=1&page={page}&ownership_details=omit")
        assert response.status_code == 200
        assert response.json["total"] == len(expected) and response.json["total_pages"] == len(expected)
        actual.extend(item["tmdb_id"] for item in response.json["people"])
    assert actual == expected


def test_ownership_combines_with_tag_search_and_dynamic_tags(view):
    _, client, _, _, _, _ = view
    response = client.get("/api/people?background=1&ownership=mine&tag=TMDb+Ready&tags=Log+Upload&per_page=1")
    assert response.json["total"] == 1 and response.json["people"][0]["tmdb_id"] == 701


@pytest.mark.parametrize("failure,status", [(404, 403), (403, 401), (429, 503)])
def test_private_filters_and_ownership_reads_fail_closed_without_affecting_public_inventory(view, monkeypatch, failure, status):
    _, client, headers, store, _, _ = view
    monkeypatch.setattr(support, "_discord_request", lambda *a, **kw: (_ for _ in ()).throw(HTTPError("https://discord.com", failure, "private-token", {}, None)))
    public = client.get("/api/people?background=1&ownership_details=omit")
    assert public.status_code == 200
    response = client.get("/api/people?background=1&ownership=unclaimed&ownership_details=omit")
    assert response.status_code == status and "people" not in response.json
    assert "private-token" not in response.text
    read = client.get("/api/people/ownership?ids=703")
    assert not read.json["people"][0].get("ownership_visible")
    assert client.post("/api/people/tmdb-703/claim", json={}, headers=headers).status_code != 200
    assert store.ownership([703])[703]["owner"] is None


def test_anonymous_cannot_filter_ownership_and_ids_cannot_be_spoofed(view):
    app, _, _, _, _, _ = view
    client = app.test_client()
    assert client.get("/api/people?background=1&ownership=mine").status_code == 401
    payload = client.get("/api/people/ownership?ids=701").json
    assert payload["authorization"]["state"] == "anonymous" and "owner" not in payload["people"][0]
    for suffix in ("ids=1,2,../3", "ids=0", "ids=" + ",".join(str(n) for n in range(1, 27))):
        assert client.get("/api/people/ownership?" + suffix).status_code == 400
    assert client.get("/api/people?background=1&ownership=999888777666555444").status_code == 400


def test_expired_access_token_refresh_still_provides_a_bounded_preview(view, monkeypatch):
    app, client, _, _, _, _ = view
    with client.session_transaction() as cookie:
        sid = cookie["discord_oauth"]
    expire(app.extensions["discord_oauth"], sid)
    monkeypatch.setattr(support, "_discord_token", lambda **kw: tokens(access_token="rotated"))
    monkeypatch.setattr(support, "_discord_request", lambda path, **kw: {"id": "111222333444555666"} if path == "/users/@me" else {"roles": []})
    first = client.get("/api/people/ownership?ids=703").json
    second = client.get("/api/people/ownership?ids=703").json
    assert first["people"][0]["can_claim"]
    assert 0 < second["authorization"]["valid_for_seconds"] <= first["authorization"]["valid_for_seconds"] <= 60


def test_unresolved_identity_never_becomes_claimable_or_verified_unclaimed(view):
    _, client, _, store, records, _ = view
    store.upsert({"key": "name-unresolved", "name": "Unresolved"})
    records.append({"tmdb_id": None, "name": "Unresolved"})
    public = client.get("/api/people?background=1").json
    assert not public["people"][-1].get("can_claim") and not public["people"][-1].get("ownership_visible")
    filtered = client.get("/api/people?background=1&ownership=unclaimed").json
    assert all(item["tmdb_id"] is not None for item in filtered["people"])


def test_another_users_concurrent_verification_cannot_suppress_initial_claim_eligibility(view, monkeypatch):
    app, client, _, _, _, _ = view
    second, _ = visitor(app, {"id": "222", "username": "Another"})
    started, release, waiting = Event(), Event(), Event()
    calls = []

    def member(*args, **kwargs):
        calls.append(args[0])
        if len(calls) == 1:
            started.set()
            assert release.wait(5)
        return {"roles": []}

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
        pending = executor.submit(client.get, "/api/people/ownership?ids=703")
        try:
            assert started.wait(5)
            other = executor.submit(second.get, "/api/people/ownership?ids=703")
            assert waiting.wait(5)
        finally:
            release.set()
        result = pending.result(timeout=5).json
        assert other.result(timeout=5).json["authorization"]["state"] == "verified"
    assert result["people"][0]["can_claim"] and result["authorization"]["valid_for_seconds"] > 0


def test_processing_card_status_only_for_current_owner(view):
    _, client, _, store, _, calls = view
    with store.transactions._transaction() as db:
        for person_id, owner, status, created in [
            (701, "111222333444555666", "queued", 1),
            (701, "111222333444555666", "processed", 2),
            (702, "999888777666555444", "processed", 3),
        ]:
            db.execute(
                "INSERT INTO people_jobs(id,tmdb_id,owner,manifest,input_sha,created,status) VALUES (?,?,?,?,?,?,?)",
                (str(person_id) + str(created), person_id, owner, "{}", str(created), created, status),
            )
    response = client.get("/api/people/ownership?ids=701,702,703")
    mine, other, unclaimed = response.json["people"]
    assert mine["processing_status"] == "processed"
    assert "processing_status" not in other and "processing_status" not in unclaimed
    assert calls == ["/users/@me/guilds/12345/member"]
    anonymous = view[0].test_client().get("/api/people/ownership?ids=701")
    assert "processing_status" not in anonymous.json["people"][0]
