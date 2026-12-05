"""The browser can request only its own, bounded, sanitized avatar."""

from email.message import Message
from http.client import IncompleteRead
from io import BytesIO
from urllib.error import HTTPError, URLError

import pytest
from PIL import Image, PngImagePlugin

from logscan_web import discord_avatar, support
from test_discord_oauth import oauth as oauth, expire, tokens


def png(size=(64, 64)):
    output = BytesIO()
    info = PngImagePlugin.PngInfo()
    info.add_text("private", "upstream-private-metadata")
    Image.new("RGBA", size, "red").save(output, "PNG", pnginfo=info)
    return output.getvalue()


class CDNResponse(BytesIO):
    def __init__(self, data, url, *, mime="image/png", length=None, status=200):
        super().__init__(data)
        self.url, self.status = url, status
        self.headers = Message()
        self.headers["Content-Type"] = mime
        self.headers["Content-Length"] = str(len(data) if length is None else length)

    def geturl(self):
        return self.url


@pytest.fixture
def avatar(oauth, monkeypatch):
    *_, state, _calls = oauth
    state["user"]["avatar"] = "a_" + "a" * 32
    calls = []

    def cdn(request, timeout):
        calls.append((request, timeout))
        return CDNResponse(png(), request.full_url)

    monkeypatch.setattr(discord_avatar, "urlopen", cdn)
    return oauth, calls


def test_avatar_is_private_current_account_only_and_sanitized(avatar):
    (app, client, _, _, state, api_calls), calls = avatar
    assert client.get("/").json["user"] == {"username": "Member", "avatar": "/support/avatar"}
    response = client.get("/support/avatar")
    assert response.status_code == 200 and response.mimetype == "image/png"
    assert response.data != discord_avatar.GENERIC_AVATAR
    assert b"upstream-private-metadata" not in response.data
    assert state["user"]["id"].encode() not in response.data
    assert response.headers["Cache-Control"] == "private, no-store"
    assert "Cookie" in response.headers["Vary"]
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    with Image.open(BytesIO(response.data)) as image:
        assert image.size == (64, 64) and not image.info
    request, timeout = calls[0]
    assert request.full_url == f"https://cdn.discordapp.com/avatars/{state['user']['id']}/a_{'a' * 32}.png?size=128"
    assert request.get_header("Authorization") is None and timeout == 3
    assert request.get_header("User-agent") == support.DISCORD_USER_AGENT
    assert response.headers["X-Avatar-Status"] == "available"
    assert [path for path, *_ in api_calls] == ["/users/@me"]  # No guild authority needed for one's own avatar.
    assert client.get("/support/avatar").data == response.data
    assert len(calls) == len(api_calls) == 1
    assert app.test_client().get("/support/avatar").status_code == 401
    assert len(calls) == 1


@pytest.mark.parametrize("query", ["?user_id=222", "?url=http://127.0.0.1/", "?avatar=other", "?size=8192"])
def test_avatar_never_accepts_browser_selectors(avatar, query):
    (_, client, _, _, _, api_calls), calls = avatar
    response = client.get("/support/avatar" + query)
    assert response.status_code == 400 and response.data == discord_avatar.GENERIC_AVATAR
    assert not calls and not api_calls


def test_cross_site_and_logged_out_requests_cannot_read_cached_avatar(avatar):
    (_, client, _, _, _, _), calls = avatar
    assert client.get("/support/avatar").status_code == 200
    assert client.get("/support/avatar", headers={"Sec-Fetch-Site": "cross-site"}).status_code == 400
    client.post("/support/logout")
    response = client.get("/support/avatar")
    assert response.status_code == 401 and response.data == discord_avatar.GENERIC_AVATAR
    assert len(calls) == 1


@pytest.mark.parametrize("hash_value", ["../../x", "https://evil.invalid/avatar", "a" * 33, "A" * 32, 123, ""])
def test_invalid_remote_avatar_hash_cannot_change_destination(avatar, hash_value):
    (_, client, _, _, state, _), calls = avatar
    state["user"]["avatar"] = hash_value
    assert client.get("/support/avatar").data == discord_avatar.GENERIC_AVATAR
    assert not calls


@pytest.mark.parametrize("mode", ["redirect", "url", "mime", "large", "truncated", "html", "dimensions", "animated", "offline", "status", "protocol"])
def test_bad_cdn_responses_are_generic_and_do_not_leak(avatar, monkeypatch, caplog, mode):
    (_, client, _, _, _, _), _ = avatar

    def cdn(request, timeout):
        if mode == "redirect":
            raise HTTPError(request.full_url, 302, "private-token", {}, None)
        if mode == "offline":
            raise URLError("private-token")
        if mode == "protocol":
            raise IncompleteRead(b"private-token")
        data = png((513, 1)) if mode == "dimensions" else b"<html>private-token</html>" if mode == "html" else png()
        if mode == "animated":
            output = BytesIO()
            Image.new("RGB", (8, 8), "red").save(output, "PNG", save_all=True, append_images=[Image.new("RGB", (8, 8), "blue")])
            data = output.getvalue()
        return CDNResponse(
            data,
            "http://127.0.0.1/" if mode == "url" else request.full_url,
            mime="text/html" if mode == "mime" else "image/png",
            length=discord_avatar.MAX_BYTES + 1 if mode == "large" else len(data) + 1 if mode == "truncated" else None,
            status=302 if mode == "status" else 200,
        )

    monkeypatch.setattr(discord_avatar, "urlopen", cdn)
    response = client.get("/support/avatar")
    assert response.data == discord_avatar.GENERIC_AVATAR
    assert "private-token" not in caplog.text + str(response.headers)
    assert discord_avatar.NoRedirect().redirect_request(None) is None


def test_avatar_refresh_preserves_encryption_and_identity_fencing(avatar, monkeypatch):
    (app, client, store, sid, _, _), calls = avatar
    expire(store, sid)
    monkeypatch.setattr(support, "_discord_token", lambda **kw: tokens(access_token="rotated", refresh_token="rotated-refresh"))
    assert client.get("/support/avatar").data != discord_avatar.GENERIC_AVATAR
    assert store.get(sid, app.config)["access_token"] == "rotated"
    assert calls[0][0].get_header("Authorization") is None
    store.delete(sid)
    assert client.get("/support/avatar").status_code == 401


def test_avatar_missing_grant_key_mismatch_and_identity_substitution_fail_closed(avatar, monkeypatch):
    (app, client, store, sid, state, _), calls = avatar
    state["user"]["id"] = "222"
    assert client.get("/support/avatar").data == discord_avatar.GENERIC_AVATAR
    assert not calls
    monkeypatch.setattr(store, "_cipher", None)
    assert client.get("/support/avatar").data == discord_avatar.GENERIC_AVATAR
    with client.session_transaction() as cookie:
        assert cookie["discord_oauth"] == sid
    assert app.extensions["discord_oauth"] is store


def test_avatar_does_not_use_result_if_session_is_invalidated_during_fetch(avatar, monkeypatch):
    (_, client, store, sid, _, _), _ = avatar

    def fetch(user):
        store.delete(sid)
        return png()

    monkeypatch.setattr(support, "fetch_avatar", fetch)
    assert client.get("/support/avatar").data == discord_avatar.GENERIC_AVATAR


def test_avatar_enforces_stream_byte_and_time_limits(avatar, monkeypatch):
    (app, _, _, _, state, _), _ = avatar

    def cdn(request, timeout):
        result = CDNResponse(b"x" * (discord_avatar.MAX_BYTES + 1), request.full_url)
        del result.headers["Content-Length"]
        return result

    monkeypatch.setattr(discord_avatar, "urlopen", cdn)
    with pytest.raises(ValueError, match="size"):
        discord_avatar.fetch_avatar(state["user"])
    clock = iter([0, 6])
    monkeypatch.setattr(discord_avatar.time, "monotonic", lambda: next(clock))
    with pytest.raises(ValueError, match="deadline"):
        discord_avatar.fetch_avatar(state["user"])


def test_avatar_has_generic_fallback_for_no_custom_image(avatar):
    (_, client, _, _, state, _), calls = avatar
    state["user"]["avatar"] = None
    response = client.get("/support/avatar")
    assert response.data == discord_avatar.GENERIC_AVATAR
    assert response.headers["X-Avatar-Status"] == "no_custom_avatar"
    assert not calls


def test_avatar_cache_cannot_be_read_by_another_authenticated_account(avatar):
    (app, client, store, _, _, _), calls = avatar
    image = client.get("/support/avatar").data
    assert image != discord_avatar.GENERIC_AVATAR
    other = app.test_client()
    sid = store.create({"id": "222", "username": "Other"}, app.config, {"access_token": "other-access", "refresh_token": "other-refresh", "expires_at": 9999999999})
    with other.session_transaction() as cookie:
        cookie["discord_oauth"] = sid
    assert other.get("/support/avatar").data == discord_avatar.GENERIC_AVATAR
    assert len(calls) == 1


def test_cdn_user_agent_rejection_is_fixed_and_failures_have_safe_reason_codes(avatar, monkeypatch, caplog):
    (_, client, _, _, state, _), calls = avatar

    def cdn(request, timeout):
        if request.get_header("User-agent") != support.DISCORD_USER_AGENT:
            raise HTTPError(request.full_url, 403, "private-upstream-token", {}, None)
        return CDNResponse(png(), request.full_url)

    monkeypatch.setattr(discord_avatar, "urlopen", cdn)
    assert client.get("/support/avatar").headers["X-Avatar-Status"] == "available"
    # A distinct opaque session avoids the successful image's private cache.
    app = client.application
    second = app.test_client()
    sid = app.extensions["discord_oauth"].create(state["user"], app.config, {"access_token": "private-access", "refresh_token": "private-refresh", "expires_at": 9999999999})
    with second.session_transaction() as cookie:
        cookie["discord_oauth"] = sid
    monkeypatch.setattr(discord_avatar, "urlopen", lambda *a, **kw: (_ for _ in ()).throw(HTTPError("https://cdn.discordapp.com", 403, "private-upstream-token", {}, None)))
    response = second.get("/support/avatar")
    assert response.data == discord_avatar.GENERIC_AVATAR and response.headers["X-Avatar-Status"] == "cdn_http_403"
    assert "cdn_http_403" in caplog.text
    assert all(private not in caplog.text + str(response.headers) for private in [state["user"]["id"], "private-upstream-token", "private-access", "cdn.discordapp.com"])


def test_missing_identity_metadata_is_not_misreported_as_no_custom_avatar(avatar):
    (_, client, _, _, state, _), _ = avatar
    del state["user"]["avatar"]
    assert client.get("/support/avatar").headers["X-Avatar-Status"] == "identity_metadata_missing"
