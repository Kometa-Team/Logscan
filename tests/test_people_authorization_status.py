"""Safe diagnostic states do not replace current server-side authorization."""

import logging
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
        (429, "service_unavailable", 503),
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
