"""Poster Studio account verification and bounded membership reuse."""

from urllib.error import HTTPError

from logscan_web import support
from test_people_search import service as service, visitor


def test_actor_requires_opt_in_and_current_guild_membership(service, monkeypatch):
    _, create, _, _ = service
    app = create()
    actor, _ = visitor(app, {"id": "111", "username": "Contributor"})
    route = "/api/poster-studio/actor"
    assert actor.get(route).status_code == 404
    app.config["POSTER_STUDIO_ENABLED"] = True

    anonymous = app.test_client().get(route, headers={"X-Maintainer": "true"})
    assert anonymous.status_code == 401
    assert "id" not in anonymous.json
    assert anonymous.headers["Cache-Control"] == "private, no-store"
    assert "Cookie" in anonymous.vary

    roles = ["54321"]
    calls = []

    def membership(*args, **kwargs):
        calls.append(1)
        return {"roles": list(roles)}

    monkeypatch.setattr(support, "_discord_request", membership)
    first = actor.get(route + "?access=read")
    assert first.json == {"id": "111", "name": "Contributor", "maintainer": True}
    assert actor.get(route + "?access=read").json == first.json
    assert len(calls) == 1
    roles.clear()
    assert actor.get(route, headers={"X-Maintainer": "true"}).json["maintainer"] is False
    assert len(calls) == 2

    def removed(*args, **kwargs):
        raise HTTPError("https://discord.com", 404, "member gone", {}, None)

    monkeypatch.setattr(support, "_discord_request", removed)
    assert actor.get(route).status_code == 403
    assert actor.get(route + "?access=read").status_code == 403


def test_actor_reports_discord_cooldown(service, monkeypatch):
    _, create, _, _ = service
    app = create()
    app.config["POSTER_STUDIO_ENABLED"] = True
    actor, _ = visitor(app, {"id": "111", "username": "Contributor"})

    def limited(*args, **kwargs):
        raise HTTPError("https://discord.com", 429, "rate limited", {"Retry-After": "137"}, None)

    monkeypatch.setattr(support, "_discord_request", limited)
    response = actor.get("/api/poster-studio/actor?access=read")
    assert response.status_code == 429
    assert response.json == {"error": "rate_limited"}
    assert response.headers["Retry-After"] == "137"
    assert response.headers["Cache-Control"] == "private, no-store"


def test_studio_cooldown_keeps_recent_verification_without_permitting_fresh_checks(service, monkeypatch):
    _, create, _, _ = service
    app = create()
    app.config["POSTER_STUDIO_ENABLED"] = True
    actor, _ = visitor(app, {"id": "111", "username": "Contributor"})
    other, _ = visitor(app, {"id": "222", "username": "Other"})
    route = "/api/poster-studio/actor"
    monkeypatch.setattr(support, "_discord_request", lambda *args, **kwargs: {"roles": ["54321"]})
    verified = actor.get(route + "?access=read")
    assert verified.status_code == 200
    store = app.extensions["discord_oauth"].store
    with store._transaction() as db:
        expiry = db.execute("SELECT expires FROM discord_claim_verification").fetchone()[0]

    def limited(*args, **kwargs):
        raise HTTPError("https://discord.com", 429, "rate limited", {"Retry-After": "137"}, None)

    monkeypatch.setattr(support, "_discord_request", limited)
    fresh = actor.get(route)
    assert fresh.status_code == 429
    assert fresh.headers["Retry-After"] == "137"
    assert actor.get(route + "?access=read").json == verified.json
    assert actor.get(route).status_code == 429
    assert other.get(route + "?access=read").status_code == 429
    with store._transaction() as db:
        assert db.execute("SELECT expires FROM discord_claim_verification").fetchone()[0] == expiry
        db.execute("UPDATE discord_claim_verification SET expires=0")
    assert actor.get(route + "?access=read").status_code == 429


def test_logscan_menu_shows_poster_studio_only_when_enabled(service):
    _, create, _, _ = service
    app = create()
    client = app.test_client()
    menu_link = b'href="/posters/">Poster Studio</a>'

    assert menu_link not in client.get("/").data
    app.config["POSTER_STUDIO_ENABLED"] = True
    assert menu_link in client.get("/").data
    assert menu_link in client.get("/people").data
