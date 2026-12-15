"""Poster Studio sees only the current account and freshly verified People roles."""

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
    monkeypatch.setattr(support, "_discord_request", lambda *args, **kwargs: {"roles": list(roles)})
    first = actor.get(route)
    assert first.json == {"id": "111", "name": "Contributor", "maintainer": True}
    roles.clear()
    assert actor.get(route, headers={"X-Maintainer": "true"}).json["maintainer"] is False

    def removed(*args, **kwargs):
        raise HTTPError("https://discord.com", 404, "member gone", {}, None)

    monkeypatch.setattr(support, "_discord_request", removed)
    assert actor.get(route).status_code == 403


def test_logscan_menu_shows_poster_studio_only_when_enabled(service):
    _, create, _, _ = service
    app = create()
    client = app.test_client()
    menu_link = b'href="/posters/">Poster Studio</a>'

    assert menu_link not in client.get("/").data
    app.config["POSTER_STUDIO_ENABLED"] = True
    assert menu_link in client.get("/").data
    assert menu_link in client.get("/people").data
