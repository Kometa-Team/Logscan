from __future__ import annotations

import json
import hashlib
import math
import re
import secrets
import sqlite3
import time
from collections import OrderedDict
from datetime import UTC, datetime, timedelta
from functools import wraps
from http.client import HTTPException
from threading import BoundedSemaphore, Lock
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

from flask import Blueprint, Response, abort, current_app, g, redirect, render_template, request, session, url_for

from .discord_oauth import ACCOUNT_SESSION_SECONDS, DiscordOAuthStore, OAuthSessionBusy, token_payload
from .discord_avatar import DISCORD_USER_AGENT, GENERIC_AVATAR, AvatarError, fetch_avatar
from .oauth_crypto import CredentialStorageError

DISCORD_API_URL = "https://discord.com/api/v10"
DISCORD_AUTHORIZE_URL = "https://discord.com/oauth2/authorize"


class _NoDiscordRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


urlopen = build_opener(_NoDiscordRedirect()).open
INTEGRITY_LABELS = {
    "clean": "Verified / clean",
    "modified": "Modified",
    "check_unavailable": "Check unavailable",
    "check_failed": "Check failed",
    "not_verified": "Not verified",
    "disabled": "Disabled",
    "not_reported": "Not reported",
    "not_applicable": "Not applicable",
    "unknown": "Unknown result",
}


def discord_session_user() -> dict | None:
    """Identity is not guild authorization. Legacy cookies require reauthorization."""
    if session.get("discord_oauth"):
        try:
            grant = _oauth_store().get(session["discord_oauth"], current_app.config)
            return grant["user"] if grant else None
        except (CredentialStorageError, sqlite3.Error, OSError, ValueError, KeyError):
            return None
    if time.time() - session.get("support_authorized_at", 0) > ACCOUNT_SESSION_SECONDS:
        return None
    return session.get("discord_user") or session.get("support_user")


def _oauth_store():
    return current_app.extensions["discord_oauth"]


def discord_public_user():
    user = discord_session_user()
    return {"username": user.get("username", "Discord member"), "avatar": url_for("support.avatar")} if user else None


class PeopleAuthorizationError(Exception):
    def __init__(self, message: str, status: int, code: str | None = None, retry_after: int | None = None):
        super().__init__(message)
        self.status = status
        self.code = code or {401: "reauthorization_required", 403: "membership_denied"}.get(status, "service_unavailable")
        self.retry_after = retry_after


def _membership_limited(delay):
    seconds = max(1, min(86400, math.ceil(delay)))
    return PeopleAuthorizationError(f"Discord verification is rate limited. Retrying in {seconds} seconds.", 503, "rate_limited", seconds)


def _discord_retry_delay(error):
    """Read only bounded numeric Discord hints; never expose or log the body."""
    values = []
    headers = error.headers or {}
    for name in ("Retry-After", "X-RateLimit-Reset-After"):
        try:
            value = float(headers.get(name, ""))
            if math.isfinite(value) and value >= 0:
                values.append(value)
        except (TypeError, ValueError, OverflowError):
            pass
    try:
        value = float(headers.get("X-RateLimit-Reset", "")) - time.time()
        if math.isfinite(value) and value >= 0:
            values.append(value)
    except (TypeError, ValueError, OverflowError):
        pass
    try:
        body = json.loads(error.read(4097)) if error.fp else {}
        value = body.get("retry_after") if isinstance(body, dict) else None
        if type(value) in (int, float) and math.isfinite(value) and value >= 0:
            values.append(value)
    except (OSError, ValueError, TypeError, OverflowError):
        pass
    return max(1, min(86400, math.ceil(max(values, default=30))))


def people_session_member(*, claim_cache=False, keep_cache_on_rate_limit=False) -> dict:
    """Fresh membership by default; opted-in People actions may reuse it for five minutes."""
    if hasattr(g, "people_member"):
        return g.people_member
    if hasattr(g, "people_authorization_error"):
        raise g.people_authorization_error
    # A fresh check (especially a mutation) supersedes any read-only preview.
    preview = current_app.extensions["people_membership_preview"]
    reference = _oauth_store().reference(session.get("discord_oauth"))
    with preview["lock"]:
        if reference:
            preview["revision"] += 1
            preview["revisions"][reference] = preview["revision"]
            preview["revisions"].move_to_end(reference)
            while len(preview["revisions"]) > 128:
                expired, _ = preview["revisions"].popitem(last=False)
                preview["entries"].pop(expired, None)
        g.people_preview_revision = preview["revision"]
        preview["entries"].pop(reference, None)
    try:
        g.people_member = _people_oauth_member(allow_claim_cache=claim_cache)
        return g.people_member
    except PeopleAuthorizationError as error:
        preserve_cache = keep_cache_on_rate_limit and error.code == "rate_limited"
        if session.get("discord_oauth") and not preserve_cache:
            try:
                _oauth_store().clear_claim_verification(session["discord_oauth"])
            except (sqlite3.Error, OSError):
                pass
        g.people_authorization_error = error
        if session.get("discord_oauth") or session.get("discord_reauthorize"):
            current_app.logger.info("People authorization denied: %s", error.code)
        raise
    except CredentialStorageError:
        error = PeopleAuthorizationError(
            "Discord credential storage is unavailable. An administrator must check the encryption key configuration.", 503, "credential_storage_unavailable"
        )
        g.people_authorization_error = error
        current_app.logger.error("People authorization denied: credential_storage_unavailable")
        raise error from None
    except (sqlite3.Error, OSError, HTTPException, ValueError, KeyError, TypeError):
        if session.get("discord_oauth"):
            try:
                _oauth_store().clear_claim_verification(session["discord_oauth"])
            except (sqlite3.Error, OSError):
                pass
        error = PeopleAuthorizationError("Discord membership verification is unavailable. Please try again later.", 503)
        g.people_authorization_error = error
        if session.get("discord_oauth"):
            current_app.logger.info("People authorization denied: service_unavailable")
        raise error from None


def _reauthorize():
    raise PeopleAuthorizationError("Sign in with Discord again to verify your current Kometa membership.", 401)


def people_cached_member():
    """Read existing, bound authority only; background status reads never call Discord."""
    sid = session.get("discord_oauth")
    try:
        grant = _oauth_store().get(sid, current_app.config) if sid else None
        if grant and not grant["refreshing"] and grant.get("expires_at", 0) > time.time() + 30:
            member = _oauth_store().claim_verification(sid, _claim_cache_binding(grant))
            if member:
                return member
    except (CredentialStorageError, sqlite3.Error, OSError, ValueError, KeyError, TypeError):
        pass
    error = PeopleAuthorizationError("Discord verification expired or is unavailable. Verify membership before refreshing status.", 503, "service_unavailable")
    g.people_authorization_error = error
    raise error


def people_display_member():
    """Short-lived display authority for repository polls, NEVER mutations."""
    if request.method != "GET" or not (request.endpoint == "people_ownership" or (request.endpoint == "people" and request.args.get("background") == "1")):
        return people_session_member()
    if hasattr(g, "people_display_member"):
        return g.people_display_member
    try:
        grant = _oauth_store().get(session.get("discord_oauth"), current_app.config)
    except (CredentialStorageError, sqlite3.Error, OSError, ValueError, KeyError, TypeError):
        return people_session_member()  # Existing typed, fail-closed diagnostics.
    if not grant or grant["refreshing"]:
        return people_session_member()
    # Reuse the shared, non-sliding verification for read-only polls as well.
    # Its original expiry bounds the preview and opted-in action authority.
    if grant.get("expires_at", 0) > time.time() + 30:
        cached = _oauth_store().claim_verification(session.get("discord_oauth"), _claim_cache_binding(grant), with_expiry=True)
        if cached:
            member, expires = cached
            g.people_display_member = member
            g.people_display_cached = True
            g.people_display_deadline = time.monotonic() + max(0, expires - time.time())
            return member
    try:
        remaining = _oauth_store().membership_cooldown()
    except (sqlite3.Error, OSError):
        return people_session_member()  # Preserve the existing fail-closed diagnostic.
    if remaining > 0:
        raise _membership_limited(remaining)
    member = None
    if grant.get("expires_at", 0) <= time.time() + 30:
        member = people_session_member()
        grant = _oauth_store().get(session.get("discord_oauth"), current_app.config)
        if not grant:
            _reauthorize()
    reference = _oauth_store().reference(session.get("discord_oauth"))
    identity = (
        hashlib.sha256(grant.get("access_token", "").encode()).digest(),
        current_app.config.get("DISCORD_CLIENT_ID"),
        current_app.config.get("DISCORD_GUILD_ID"),
        frozenset(current_app.config.get("DISCORD_SUPPORT_ROLE_IDS", set())),
    )
    preview = current_app.extensions["people_membership_preview"]
    with preview["lock"]:
        cached = preview["entries"].get(reference)
        if member is None and cached and cached[0] > time.monotonic() and cached[1] == identity:
            g.people_display_member = cached[2]
            g.people_display_cached = True
            g.people_display_deadline = cached[0]
            return cached[2]
    member = member or people_session_member(claim_cache=True)
    # A concurrent request may have populated the shared non-sliding cache
    # while this request waited. Never give that result a new preview lifetime.
    current_grant = _oauth_store().get(session.get("discord_oauth"), current_app.config)
    shared = None
    if current_grant and not current_grant["refreshing"] and current_grant.get("expires_at", 0) > time.time() + 30:
        shared = _oauth_store().claim_verification(session.get("discord_oauth"), _claim_cache_binding(current_grant), with_expiry=True)
    # Only successful verification is cached. Fresh checks invalidate the old
    # entry first, so a denial cannot leave a previously authorized preview.
    with preview["lock"]:
        # A slower read cannot restore a preview after a newer fresh denial.
        if preview["revisions"].get(reference) == g.people_preview_revision:
            remaining = max(0, shared[1] - time.time()) if shared else min(60, grant["expires_at"] - time.time() - 30)
            g.people_display_deadline = time.monotonic() + max(0, remaining)
            preview["entries"][reference] = (g.people_display_deadline, identity, member)
            preview["entries"].move_to_end(reference)
            while len(preview["entries"]) > 128:
                preview["entries"].popitem(last=False)
    g.people_display_member = member
    return member


def _refresh_oauth(sid, grant, *, server_reference=None):
    binding = {"server_reference": server_reference} if server_reference is not None else {}
    lease = _oauth_store().acquire_refresh(sid, grant["access_token"], **binding)
    if not lease:
        raise PeopleAuthorizationError("Discord authorization is being refreshed. Please try again.", 503)
    try:
        tokens = token_payload(_discord_token(refresh_token=grant["refresh_token"]))
        user = _discord_get("/users/@me", tokens["access_token"])
        if not isinstance(user, dict) or user.get("id") != grant["user"]["id"]:
            raise ValueError("Mismatched refreshed identity")
        if not _oauth_store().finish_refresh(sid, lease, tokens, **binding):
            _reauthorize()
        return {**grant, **tokens}
    except HTTPError as error:
        current_app.logger.warning("People OAuth refresh failed: Discord HTTP %s", error.code)
        if error.code in {400, 401, 403}:
            _oauth_store().delete(sid, **binding)
            _reauthorize()
        raise
    except (ValueError, KeyError, TypeError):
        _oauth_store().delete(sid, **binding)
        _reauthorize()
    finally:
        _oauth_store().finish_refresh(sid, lease, **binding)


def _claim_cache_binding(grant):
    value = [
        grant["access_token"],
        grant["user"]["id"],
        current_app.config.get("DISCORD_CLIENT_ID"),
        current_app.config.get("DISCORD_CLIENT_SECRET"),
        current_app.config.get("DISCORD_GUILD_ID"),
        sorted(current_app.config.get("DISCORD_SUPPORT_ROLE_IDS", set())),
    ]
    return hashlib.sha256(json.dumps(value, separators=(",", ":")).encode()).hexdigest()


def _people_oauth_member(*, server_reference=None, allow_claim_cache=False):
    store = _oauth_store()
    sid = session.get("discord_oauth") if server_reference is None else None
    binding = {"server_reference": server_reference} if server_reference is not None else {}
    grant = store.get(sid, current_app.config, **binding) if sid or binding else None
    # Invalid or legacy sessions cannot contact Discord, so retain their exact
    # authorization diagnostics even while another user's request is cooling down.
    if not grant or not grant.get("refresh_token") or grant["refreshing"]:
        return _people_oauth_member_checked(server_reference=server_reference)
    if allow_claim_cache and sid and grant.get("expires_at", 0) > time.time() + 30:
        cached = store.claim_verification(sid, _claim_cache_binding(grant))
        if cached:
            return cached
    deadline = time.monotonic() + 15
    while True:
        lease, delay = store.acquire_membership()
        if lease:
            break
        if delay > 0:
            raise _membership_limited(delay)
        if time.monotonic() >= deadline:
            raise PeopleAuthorizationError("Discord verification is busy. Please try again.", 503)
        time.sleep(0.05)
    cooldown = 0
    try:
        if allow_claim_cache and sid:
            current = store.get(sid, current_app.config)
            if current and not current["refreshing"] and current.get("expires_at", 0) > time.time() + 30:
                cached = store.claim_verification(sid, _claim_cache_binding(current))
                if cached:
                    return cached
        member = _people_oauth_member_checked(server_reference=server_reference)
        if sid:
            current = store.get(sid, current_app.config)
            if current and not current["refreshing"] and current.get("access_token") == grant.get("access_token"):
                expires = min(time.time() + 300, current.get("expires_at", 0) - 30)
                if expires > time.time():
                    store.save_claim_verification(sid, _claim_cache_binding(current), expires, member)
        return member
    except PeopleAuthorizationError as error:
        if error.code == "rate_limited":
            cooldown = error.retry_after
        elif sid and error.code in {"membership_denied", "reauthorization_required"}:
            store.clear_claim_verification(sid)
        raise
    finally:
        store.finish_membership(lease, cooldown)


def _people_oauth_member_checked(*, server_reference=None):
    sid = session.get("discord_oauth") if server_reference is None else None
    binding = {"server_reference": server_reference} if server_reference is not None else {}
    grant = _oauth_store().get(sid, current_app.config, **binding) if sid or binding else None
    user = grant["user"] if grant else discord_session_user() if not sid and not binding else None
    if not isinstance(user, dict) or not isinstance(user.get("id"), str) or not re.fullmatch(r"[0-9]{1,20}", user["id"]):
        if sid or binding or session.get("discord_reauthorize"):
            _reauthorize()
        raise PeopleAuthorizationError("Sign in with Discord before claiming People work.", 401, "anonymous")
    guild = current_app.config.get("DISCORD_GUILD_ID")
    if not guild or not current_app.config.get("DISCORD_CLIENT_SECRET"):
        raise PeopleAuthorizationError(
            "Discord membership verification is not configured. An administrator must check the Discord configuration.", 503, "configuration_unavailable"
        )
    if not grant or not grant.get("refresh_token"):
        _reauthorize()
    if grant["refreshing"]:
        raise PeopleAuthorizationError("Discord authorization is being refreshed. Please try again.", 503)
    try:
        refreshed = grant["expires_at"] <= time.time() + 30
        if refreshed:
            grant = _refresh_oauth(sid, grant, **binding)
        try:
            member = _discord_get(f"/users/@me/guilds/{guild}/member", grant["access_token"])
        except HTTPError as error:
            if error.code != 401 or refreshed:
                raise
            grant = _refresh_oauth(sid, grant, **binding)
            member = _discord_get(f"/users/@me/guilds/{guild}/member", grant["access_token"])
        _validate_member(member, user)
        current = _oauth_store().get(sid, current_app.config, **binding)
        if not current or current.get("access_token") != grant["access_token"] or current["refreshing"]:
            _reauthorize()
    except HTTPError as error:
        current_app.logger.warning("People guild membership failed: Discord HTTP %s", error.code)
        if error.code == 429:
            raise _membership_limited(_discord_retry_delay(error)) from None
        if error.code in {401, 403}:
            _oauth_store().delete(sid, **binding)
            _reauthorize()
        if error.code == 404:
            raise PeopleAuthorizationError("Current Kometa Discord membership is required.", 403) from None
        raise PeopleAuthorizationError("Discord membership verification is unavailable. Please try again later.", 503) from None
    name = (member.get("user") or {}).get("global_name") or (member.get("user") or {}).get("username") or user.get("username") or "Discord member"
    if not isinstance(name, str) or len(name) > 200:
        raise PeopleAuthorizationError("Discord membership verification is unavailable. Please try again later.", 503)
    return {"id": user["id"], "name": name, "maintainer": bool(current_app.config.get("DISCORD_SUPPORT_ROLE_IDS", set()).intersection(member["roles"]))}


def people_job_member(reference):
    """Fresh authority for a server-bound queue grant; never worker input."""
    try:
        return _people_oauth_member(server_reference=reference)
    except PeopleAuthorizationError:
        raise
    except CredentialStorageError:
        raise PeopleAuthorizationError("Discord credential storage is unavailable.", 503, "credential_storage_unavailable") from None
    except (sqlite3.Error, OSError, HTTPException, ValueError, KeyError, TypeError):
        raise PeopleAuthorizationError("Discord membership verification is unavailable. Please try again later.", 503) from None


def people_authorization_status(*, display=False):
    """Safe diagnostics, never an authorization input or a cached role claim."""
    try:
        member = people_display_member() if display else people_session_member()
        result = {"state": "verified", "contributor": True, "maintainer": member["maintainer"]}
        if display:
            result["verification"] = "recent" if getattr(g, "people_display_cached", False) else "current"
            result["valid_for_seconds"] = max(0, min(60, int(getattr(g, "people_display_deadline", time.monotonic()) - time.monotonic())))
        return result
    except PeopleAuthorizationError as error:
        result = {"state": error.code, "message": str(error)}
        if error.retry_after is not None:
            result["retry_after"] = error.retry_after
        if error.code == "reauthorization_required":
            result["reauthorize_url"] = url_for("support.authorize", next="/people")
        return result


def _validate_member(member, user):
    # The endpoint authenticates the current token holder; Discord may omit user.
    if not isinstance(member, dict) or ("user" in member and (not isinstance(member["user"], dict) or member["user"].get("id") != user["id"])):
        raise ValueError("Mismatched guild member identity")
    roles = member.get("roles")
    if not isinstance(roles, list) or any(not isinstance(role, str) for role in roles) or type(member.get("pending", False)) is not bool:
        raise ValueError("Invalid guild member response")
    if member.get("pending"):
        raise PeopleAuthorizationError("Complete Discord community membership before claiming work.", 403)


def support_session_role_hint() -> bool:
    """Return the last verified role for navigation only, never authorization."""
    return bool(discord_session_user() and (session.get("support_access") or session.get("support_user")))


def support_role_refresh_required() -> bool:
    """Legacy sessions have identity but no retained grant: repeat consent."""
    if session.get("discord_reauthorize") or session.get("discord_user") or session.get("support_user"):
        return True
    return bool(session.get("discord_oauth") and getattr(g, "people_authorization_error", None) and g.people_authorization_error.status == 401)


def support_session_authorized() -> bool:
    """Return whether the current Discord member still has a support role."""
    try:
        return people_session_member()["maintainer"]
    except PeopleAuthorizationError:
        return False


SUPPORT_CONFIG_KEYS = (
    "DISCORD_CLIENT_ID",
    "DISCORD_CLIENT_SECRET",
    "DISCORD_GUILD_ID",
    "DISCORD_SUPPORT_ROLE_IDS",
    "LOGSCAN_SECRET_KEY",
)


def create_support_blueprint(store, retention_seconds: int) -> Blueprint:
    blueprint = Blueprint("support", __name__, url_prefix="/support")
    avatar_cache = OrderedDict()
    avatar_lock = Lock()
    avatar_slots = BoundedSemaphore(4)

    @blueprint.get("/avatar")
    def avatar():
        # No user IDs, URLs or selectors are accepted, even for signed-in users.
        image, status, reason, stage = GENERIC_AVATAR, 200, "reauthorization_required", "identity"
        sid = session.get("discord_oauth")
        try:
            if request.args or request.headers.get("Sec-Fetch-Site") == "cross-site":
                status = 400
                reason = "invalid_request"
            else:
                grant = _oauth_store().get(sid, current_app.config) if sid else None
                if not grant:
                    status = 401
                    reason = "authentication_required"
                elif grant["refreshing"]:
                    reason = "refresh_in_progress"
                elif grant.get("access_token") and grant.get("refresh_token") and not grant["refreshing"] and avatar_slots.acquire(blocking=False):
                    try:
                        if grant["expires_at"] <= time.time() + 30:
                            grant = _refresh_oauth(sid, grant)
                        # Cache only pixels, per opaque account session, for one
                        # minute. Always check the live grant before using them.
                        key = _oauth_store().reference(sid)
                        with avatar_lock:
                            cached = avatar_cache.get(key)
                        if cached and cached[0] > time.monotonic():
                            image = cached[1]
                            reason = cached[2]
                        else:
                            try:
                                user = _discord_get("/users/@me", grant["access_token"])
                            except HTTPError as error:
                                if error.code != 401:
                                    raise
                                grant = _refresh_oauth(sid, grant)
                                user = _discord_get("/users/@me", grant["access_token"])
                            if not isinstance(user, dict) or user.get("id") != grant["user"]["id"]:
                                raise AvatarError("identity_mismatch")
                            if "avatar" not in user:
                                raise AvatarError("identity_metadata_missing")
                            stage = "cdn"
                            image = fetch_avatar(user)
                            reason = "no_custom_avatar" if user.get("avatar") is None else "available"
                            with avatar_lock:
                                avatar_cache[key] = (time.monotonic() + 60, image, reason)
                                avatar_cache.move_to_end(key)
                                while len(avatar_cache) > 128:
                                    avatar_cache.popitem(last=False)
                        current = _oauth_store().get(sid, current_app.config)
                        if not current or current.get("access_token") != grant["access_token"] or current["refreshing"]:
                            image = GENERIC_AVATAR
                            reason = "session_changed"
                    finally:
                        avatar_slots.release()
                else:
                    reason = "avatar_busy" if grant.get("access_token") and grant.get("refresh_token") else "reauthorization_required"
        except AvatarError as error:
            reason = str(error)
            image = GENERIC_AVATAR
        except HTTPError as error:
            reason = f"{stage}_http_{error.code}"
            image = GENERIC_AVATAR
        except CredentialStorageError:
            reason = "credential_storage_unavailable"
            image = GENERIC_AVATAR
        except PeopleAuthorizationError as error:
            reason = error.code
            image = GENERIC_AVATAR
        except (OSError, HTTPException, sqlite3.Error, ValueError, KeyError, TypeError):
            # Upstream URLs contain IDs. Never log exceptions or response bodies.
            image = GENERIC_AVATAR
            reason = f"{stage}_unavailable"
        if sid and reason not in {"available", "no_custom_avatar"}:
            current_app.logger.warning("Discord avatar fallback: %s", reason)
        response = Response(image, status=status, mimetype="image/png")
        response.headers.update({"Cache-Control": "private, no-store", "Vary": "Cookie", "X-Content-Type-Options": "nosniff", "Content-Security-Policy": "default-src 'none'"})
        response.headers["X-Avatar-Status"] = reason
        return response

    @blueprint.app_errorhandler(CredentialStorageError)
    def credential_storage_unavailable(error):
        # Never log exceptions, envelopes, token responses, configuration or
        # locals here. Restoring the correct deployment key must recover grants.
        current_app.logger.error("Discord credential encryption unavailable; protected access denied")
        return {"error": str(error)}, 503

    @blueprint.app_errorhandler(OAuthSessionBusy)
    def session_transition_busy(error):
        return {"error": "Discord token refresh is in progress. Wait briefly and retry sign-in or logout; the account transition has not completed."}, 503

    @blueprint.record_once
    def register_oauth(state):
        state.app.extensions["discord_oauth"] = DiscordOAuthStore(store)
        state.app.extensions["people_membership_preview"] = {"entries": OrderedDict(), "revisions": OrderedDict(), "lock": Lock(), "revision": 0}

    @blueprint.before_app_request
    def migrate_legacy_identity():
        # Preserve identity, CSRF and application state, but never turn a cached
        # role assertion into current authority. No tokens existed in old cookies.
        legacy = session.get("discord_user") or session.get("support_user")
        if legacy:
            session["support_access"] = bool(session.get("support_access") or session.get("support_user"))
            user = legacy if time.time() - session.get("support_authorized_at", 0) <= ACCOUNT_SESSION_SECONDS else None
            if user:
                try:
                    sid = _oauth_store().create(
                        {"id": user.get("id"), "username": user.get("username", "Discord member")}, current_app.config, authorized_at=session.get("support_authorized_at", 0)
                    )
                except (sqlite3.Error, OSError):
                    abort(503, description="Discord account storage is unavailable.")
                session["discord_oauth"] = sid
            session["discord_reauthorize"] = True
            session.pop("discord_user", None)
            session.pop("support_user", None)

    def oauth_configured() -> bool:
        configured = all(current_app.config.get(key) for key in SUPPORT_CONFIG_KEYS)
        if configured:
            _oauth_store().require_cipher()
        return configured

    def discord_login_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not oauth_configured():
                missing = [key for key in SUPPORT_CONFIG_KEYS if not current_app.config.get(key)]
                current_app.logger.warning(
                    "Discord sign-in unavailable: missing configuration: %s",
                    ", ".join(missing),
                )
                abort(503, description="Discord sign-in is not configured.")
            if not discord_session_user():
                return redirect(url_for("support.login", next=request.full_path.rstrip("?")))
            return view(*args, **kwargs)

        return wrapped

    @blueprint.get("/login")
    def login():
        if not oauth_configured():
            abort(503, description="Discord sign-in is not configured.")
        return render_template("support_login.html", error=request.args.get("error"), next=request.args.get("next", ""))

    @blueprint.get("/authorize")
    def authorize():
        if not oauth_configured():
            abort(503, description="Discord sign-in is not configured.")
        state = secrets.token_urlsafe(32)
        destination = request.args.get("next", "")
        session["oauth_state"] = state
        session["oauth_started"] = time.time()
        session["oauth_next"] = (
            destination
            if destination.startswith("/") and not destination.startswith("//") and "\\" not in destination and not any(ord(c) < 32 for c in destination)
            else url_for("support.logs", view="mine")
        )
        params = {
            "client_id": current_app.config["DISCORD_CLIENT_ID"],
            "redirect_uri": current_app.config["DISCORD_REDIRECT_URI"],
            "response_type": "code",
            "scope": "identify guilds.members.read",
            "state": state,
        }
        current_app.logger.warning("Discord OAuth authorization started")
        return redirect(f"{DISCORD_AUTHORIZE_URL}?{urlencode(params)}")

    @blueprint.get("/callback")
    def callback():
        if not oauth_configured():
            abort(503, description="Discord sign-in is not configured.")
        expected_state = session.pop("oauth_state", None)
        if not expected_state or not secrets.compare_digest(request.args.get("state", ""), expected_state) or not 0 <= time.time() - session.pop("oauth_started", 0) <= 600:
            current_app.logger.warning("Discord OAuth rejected: invalid or expired state")
            abort(400, description="Discord sign-in state was invalid or expired.")
        code = request.args.get("code")
        if not code:
            current_app.logger.warning("Discord OAuth cancelled")
            return redirect(url_for("support.login", error="Discord sign-in was cancelled."))
        operation = "token exchange"
        try:
            tokens = token_payload(_discord_token(code))
            token = tokens["access_token"]
            operation = "user identity"
            user = _discord_get("/users/@me", token)
            if not isinstance(user, dict) or not isinstance(user.get("id"), str) or not re.fullmatch(r"[0-9]{1,20}", user["id"]):
                raise ValueError("Invalid Discord identity")
            name = user.get("global_name") or user.get("username") or "Discord member"
            if not isinstance(name, str) or len(name) > 200:
                raise ValueError("Invalid Discord display name")
            operation = "guild membership"
            member = _discord_get(f"/users/@me/guilds/{current_app.config['DISCORD_GUILD_ID']}/member", token)
            _validate_member(member, user)
            sid = _oauth_store().create({"id": user["id"], "username": name}, current_app.config, tokens, previous_sid=session.get("discord_oauth"))
        except HTTPError as exc:
            current_app.logger.error(
                "Discord support authorization failed during %s: Discord HTTP %s",
                operation,
                exc.code,
            )
            return redirect(url_for("support.login", error="Discord could not verify your server membership."))
        except (URLError, OSError, sqlite3.Error):
            current_app.logger.error("Discord support authorization failed: service unavailable")
            return redirect(url_for("support.login", error="Discord could not verify your server membership."))
        except (KeyError, ValueError, TypeError, PeopleAuthorizationError):
            current_app.logger.warning("Discord support authorization failed: invalid or incomplete authorization")
            return redirect(url_for("support.login", error="Discord could not verify your server membership."))
        support_access = bool(current_app.config["DISCORD_SUPPORT_ROLE_IDS"].intersection(member.get("roles", [])))
        destination = session.pop("oauth_next", url_for("support.logs", view="mine"))
        session["discord_oauth"] = sid
        session.pop("discord_reauthorize", None)
        session.permanent = True
        session["support_authorized_at"] = int(time.time())
        session["support_access"] = support_access
        session["support_role_verified_at"] = int(time.time())
        current_app.logger.warning("Discord access granted: support_access=%s", support_access)
        return redirect(destination)

    @blueprint.post("/logout")
    def logout():
        _oauth_store().end_session(session.get("discord_oauth"))
        session.clear()
        return redirect(url_for("index"))

    @blueprint.get("/logs")
    @discord_login_required
    def logs():
        query = request.args.get("q", "").strip()
        source_filter = request.args.get("source", "all").casefold()
        tool_filter = request.args.get("tool", "all").casefold()
        launcher_filter = request.args.get("launcher", "all").casefold()
        branch_filter = request.args.get("branch", "all").casefold()
        severity_filter = request.args.get("severity", "all").casefold()
        security_filter = "affected" if request.args.get("security", "all").casefold() == "affected" else "all"
        integrity_filter = request.args.get("integrity", "all").casefold()
        sort_key = request.args.get("sort", "created_at")
        direction = request.args.get("direction", "desc")
        page_size_value = request.args.get("page_size", "25").casefold()
        try:
            page_size = None if page_size_value == "all" else min(100, max(10, int(page_size_value)))
            page = max(1, int(request.args.get("page", 1)))
        except ValueError:
            page_size, page = 25, 1

        now = datetime.now(UTC)
        user = discord_session_user()
        support_access = support_session_authorized()
        view_mode = "all" if request.args.get("view") == "all" and support_access else "mine"
        is_support_console = view_mode == "all"
        records = store.list()
        if not is_support_console:
            records = [record for record in records if store.owns(record, user["id"])]
            for record in records:
                upload = next(upload for upload in store._uploads(record) if str(upload.get("uploaded_by_id") or "") == str(user["id"]))
                record["overview"] = {**(record.get("overview") or {}), **{key: upload.get(key) for key in ("uploaded_by", "uploaded_by_id", "upload_source", "message_url")}}
        rows = [_support_row(record, retention_seconds, now) for record in records]
        total_logs = len(rows)
        tool_counts = {tool: sum(row["tool_name"] == tool for row in rows) for tool in ("kometa", "imagemaid")}
        # Summarize the authorized view before filtering or pagination. Each
        # shortcut resets other filters so its count matches the destination.
        attention_counts = {
            "security": sum(row["security_finding_count"] > 0 for row in rows),
            "critical": sum(row["counts"]["critical"] > 0 for row in rows),
        }
        if tool_filter in tool_counts:
            rows = [row for row in rows if row["tool_name"] == tool_filter]
        else:
            tool_filter = "all"
        query_key = query.casefold()
        if query_key:
            rows = [row for row in rows if query_key in row["search_text"]]
        if source_filter in {"discord", "web"}:
            rows = [row for row in rows if row["source"] == source_filter]
        if launcher_filter == "quickstart":
            rows = [row for row in rows if row["quickstart_run"]]
        elif launcher_filter == "direct":
            rows = [row for row in rows if not row["quickstart_run"]]
        else:
            launcher_filter = "all"
        if branch_filter in {"nightly", "develop", "master"}:
            rows = [row for row in rows if row["kometa_branch"].casefold() == branch_filter]
        else:
            branch_filter = "all"
        if severity_filter in {"critical", "error", "warning", "schema", "advice"}:
            rows = [row for row in rows if row["counts"][severity_filter] > 0]
        elif severity_filter == "none":
            rows = [row for row in rows if row["finding_count"] == 0]
        if security_filter == "affected":
            rows = [row for row in rows if row["security_finding_count"] > 0]
        if integrity_filter in INTEGRITY_LABELS:
            rows = [row for row in rows if row["integrity_state"] == integrity_filter]
        else:
            integrity_filter = "all"

        sorters = {
            "title": lambda row: row["filename"].casefold(),
            "uploader": lambda row: row["uploader"].casefold(),
            "source": lambda row: row["source"],
            "created_at": lambda row: row["created_at"],
            "updated_at": lambda row: row["updated_at"],
            "expires_at": lambda row: row["expires_at"],
            "size": lambda row: row["size_bytes"],
            "lines": lambda row: row["line_count"],
            "findings": lambda row: row["finding_count"],
            "log_counts": lambda row: row["log_entry_count"] or 0,
            "version": lambda row: row["kometa_version"].casefold(),
        }
        if sort_key not in sorters:
            sort_key = "created_at"
        if direction not in {"asc", "desc"}:
            direction = "desc"
        rows.sort(key=sorters[sort_key], reverse=direction == "desc")

        filtered_logs = len(rows)
        page_count = 1 if page_size is None else max(1, (filtered_logs + page_size - 1) // page_size)
        page = min(page, page_count)
        start = 0 if page_size is None else (page - 1) * page_size
        visible_rows = rows if page_size is None else rows[start : start + page_size]
        return render_template(
            "support_logs.html",
            rows=visible_rows,
            total_logs=total_logs,
            filtered_logs=filtered_logs,
            page=page,
            page_count=page_count,
            page_size="all" if page_size is None else page_size,
            query=query,
            source_filter=source_filter,
            tool_filter=tool_filter,
            tool_counts=tool_counts,
            launcher_filter=launcher_filter,
            branch_filter=branch_filter,
            severity_filter=severity_filter,
            security_filter=security_filter,
            attention_counts=attention_counts,
            integrity_filter=integrity_filter,
            integrity_labels=INTEGRITY_LABELS,
            sort_key=sort_key,
            direction=direction,
            discord_user=discord_public_user(),
            support_access=support_access,
            is_support_console=is_support_console,
            view_mode=view_mode,
        )

    @blueprint.post("/logs/delete-selected")
    @discord_login_required
    def delete_selected_logs():
        payload = request.get_json(silent=True) or {}
        supplied_ids = payload.get("scan_ids")
        if not isinstance(supplied_ids, list):
            abort(400, description="Select one or more logs to delete.")
        scan_ids = list(dict.fromkeys(value.strip() for value in supplied_ids if isinstance(value, str) and value.strip()))
        if not scan_ids or len(scan_ids) > 1000:
            abort(400, description="Select between 1 and 1,000 logs to delete.")

        user = discord_session_user()
        support_access = support_session_authorized()
        force_delete = support_access and payload.get("view") != "mine"
        records = []
        for scan_id in scan_ids:
            record = store.get(scan_id)
            owns_log = store.owns(record, user["id"])
            if record is None or (not force_delete and not owns_log):
                abort(404)
            records.append((scan_id, record))

        deleted = sum(store.delete_authorized(scan_id) if force_delete else store.delete_for_owner(scan_id, user["id"]) for scan_id, _record in records)
        current_app.logger.warning(
            "Stored logs bulk deleted: requested=%d deleted=%d support_access=%s",
            len(scan_ids),
            deleted,
            support_access,
        )
        return {"deleted": deleted}

    @blueprint.post("/logs/<scan_id>/delete")
    @discord_login_required
    def delete_log(scan_id):
        user = discord_session_user()
        record = store.get(scan_id)
        owns_log = store.owns(record, user["id"])
        support_access = support_session_authorized()
        force_delete = support_access and request.args.get("view") != "mine"
        if not force_delete and not owns_log:
            abort(404)
        if not (store.delete_authorized(scan_id) if force_delete else store.delete_for_owner(scan_id, user["id"])):
            abort(404)
        current_app.logger.warning(
            "Stored log deleted: scan_id=%s",
            scan_id,
        )
        return redirect(url_for("support.logs", view="all" if request.args.get("view") == "all" and support_session_authorized() else "mine"))

    return blueprint


def _discord_token(code: str | None = None, *, refresh_token: str | None = None) -> dict:
    data = urlencode(
        {
            "client_id": current_app.config["DISCORD_CLIENT_ID"],
            "client_secret": current_app.config["DISCORD_CLIENT_SECRET"],
            **(
                {"grant_type": "refresh_token", "refresh_token": refresh_token}
                if refresh_token
                else {"grant_type": "authorization_code", "code": code, "redirect_uri": current_app.config["DISCORD_REDIRECT_URI"]}
            ),
        }
    ).encode()
    return _discord_request("/oauth2/token", data=data, headers={"Content-Type": "application/x-www-form-urlencoded"})


def _discord_get(path: str, token: str) -> dict:
    return _discord_request(path, headers={"Authorization": f"Bearer {token}"})


def _discord_request(path: str, *, data: bytes | None = None, headers: dict | None = None) -> dict:
    if not path.startswith("/") or path.startswith("//"):
        raise ValueError("Discord API paths must be relative")
    url = f"{DISCORD_API_URL}{path}"
    request_headers = {"User-Agent": DISCORD_USER_AGENT, **(headers or {})}
    with urlopen(Request(url, data=data, headers=request_headers), timeout=10) as response:
        payload = response.read(65537)
        if len(payload) > 65536:
            raise ValueError("Discord response too large")
        return json.loads(payload)


def _parsed_datetime(value, fallback: datetime | None = None) -> datetime:
    try:
        parsed = datetime.fromisoformat(value)
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    except (TypeError, ValueError):
        return fallback or datetime.fromtimestamp(0, UTC)


def _kometa_branch(metadata: dict) -> str:
    branch = str(metadata.get("kometa_branch") or "").casefold()
    if branch in {"nightly", "develop", "master"}:
        return branch
    version = str(metadata.get("kometa_version") or "")
    match = re.search(r"\b(?:docker|git):\s*(nightly|develop|master)\b", version, re.IGNORECASE)
    return match.group(1).casefold() if match else "unknown"


def _support_row(record: dict, retention_seconds: int, now: datetime) -> dict:
    metadata = record.get("metadata") or {}
    overview = record.get("overview") or {}
    recommendations = record.get("recommendations") or []
    security_findings = [
        item
        for item in recommendations
        if item.get("severity") == "critical"
        and ((item.get("security_assessment") or {}).get("status") == "affected" or (item.get("id") == "plex_security" and not item.get("security_assessment")))
    ]
    stored_log_counts = metadata.get("log_counts")
    log_counts = (
        {level: int(stored_log_counts.get(level) or 0) for level in ("critical", "error", "warning", "info", "debug", "trace")} if isinstance(stored_log_counts, dict) else None
    )
    counts = {severity: sum(item.get("severity") == severity for item in recommendations) for severity in ("critical", "error", "warning", "schema", "advice")}
    persisted_schema_count = metadata.get("schema_validation_count")
    schema_count_available = isinstance(persisted_schema_count, int)
    if schema_count_available:
        counts["schema"] = persisted_schema_count
    if metadata.get("schema_directive_missing") and not any(item.get("id") == "live_schema_directive_advice" for item in recommendations):
        counts["advice"] += 1
    created = _parsed_datetime(record.get("created_at"))
    updated = _parsed_datetime(record.get("updated_at"), created)
    expires = created + timedelta(seconds=retention_seconds)
    uploader = overview.get("uploaded_by") or "Web upload"
    source = overview.get("upload_source") or ("discord" if overview.get("message_url") else "web")
    filename = record.get("filename") or "Untitled log"
    integrity = metadata.get("kometa_integrity") or {}
    integrity_state = integrity.get("state", "unknown") if integrity.get("detected") else "not_reported"
    if metadata.get("tool_name", "kometa") != "kometa":
        integrity_state = "not_applicable"
    elif integrity.get("detected"):
        if integrity.get("errors") or integrity_state == "check_failed":
            integrity_state = "check_failed"
        elif any((integrity.get("counts") or {}).get(key) or integrity.get(key) for key in ("modified", "missing", "added")):
            integrity_state = "modified"
    if integrity_state not in INTEGRITY_LABELS:
        integrity_state = "unknown"
    integrity_label = INTEGRITY_LABELS[integrity_state]
    if integrity_state == "clean":
        integrity_label = "Verified" if integrity.get("source") == "kometa" else "Clean"
    row = {
        "tool_name": metadata.get("tool_name", "kometa"),
        "tool_label": "ImageMaid" if metadata.get("tool_name") == "imagemaid" else "Kometa",
        "id": record.get("id", ""),
        "filename": filename,
        "uploader": uploader,
        "uploader_id": overview.get("uploaded_by_id"),
        "source": source,
        "created_at": created,
        "updated_at": updated,
        "expires_at": expires,
        "remaining_seconds": max(0, int((expires - now).total_seconds())),
        "size_bytes": int(metadata.get("size_bytes") or 0),
        "line_count": int(metadata.get("line_count") or 0),
        "archive_compressed_size": int(metadata.get("archive_compressed_size") or 0),
        "archive_uncompressed_size": int(metadata.get("archive_uncompressed_size") or 0),
        "archive_compression_ratio": float(metadata.get("archive_compression_ratio") or 0),
        "archive_reduction_percent": float(metadata.get("archive_reduction_percent") or 0),
        "finding_count": sum(counts.values()),
        "security_finding_count": len(security_findings),
        "log_date_range": metadata.get("log_date_range") or {},
        "schema_count_available": schema_count_available,
        "counts": counts,
        "log_counts": log_counts,
        "log_entry_count": sum(log_counts.values()) if log_counts is not None else None,
        "kometa_version": (metadata.get("imagemaid_version") if metadata.get("tool_name") == "imagemaid" else metadata.get("kometa_version")) or "Unknown",
        "kometa_branch": metadata.get("imagemaid_mode") or "unknown" if metadata.get("tool_name") == "imagemaid" else _kometa_branch(metadata),
        "platform": metadata.get("runtime_platform") or "Unknown",
        "installation": metadata.get("installation_method") or "Unknown",
        "quickstart_run": bool(metadata.get("quickstart_run")),
        "quickstart_version": metadata.get("quickstart_version"),
        "quickstart_branch": metadata.get("quickstart_branch") or "unknown",
        "integrity_state": integrity_state,
        "integrity_label": integrity_label,
        "complete": bool(metadata.get("complete")),
        "message_url": overview.get("message_url"),
    }
    row["search_text"] = " ".join(
        str(row[key])
        for key in (
            "filename",
            "tool_label",
            "uploader",
            "uploader_id",
            "id",
            "kometa_version",
            "platform",
            "kometa_branch",
            "installation",
            "quickstart_version",
            "quickstart_branch",
        )
    ).casefold()
    # Support can locate a server or advisory without opening every result.
    security_terms: list[str] = []
    for finding in security_findings:
        assessment = finding.get("security_assessment") or {}
        security_terms.extend(str(assessment.get(key) or "") for key in ("advisory_id", "server_name", "detected_version"))
        security_terms.extend(str(item.get("detected_version") or "") for item in assessment.get("observations", []))
    row["search_text"] += " " + " ".join(security_terms).casefold()
    return row
