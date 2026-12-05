"""Private OAuth grants in the existing scan-store SQLite database.

The cookie contains only an unguessable reference; credentials and immutable
identities never leave the server. Protect the scan volume and its backups as
secrets. Refresh leases fence concurrent workers without holding a database
transaction open during Discord requests.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import time
from contextlib import closing

ACCOUNT_SESSION_SECONDS = 30 * 24 * 60 * 60
OAUTH_SCOPES = frozenset({"identify", "guilds.members.read"})


def token_payload(value: dict) -> dict:
    if not isinstance(value, dict) or str(value.get("token_type", "")).casefold() != "bearer":
        raise ValueError("Invalid OAuth response")
    if not isinstance(value.get("scope"), str) or not OAUTH_SCOPES <= set(value["scope"].split()):
        raise ValueError("Missing OAuth scope")
    for field in ("access_token", "refresh_token"):
        if not isinstance(value.get(field), str) or not 1 <= len(value[field]) <= 4096 or any(c.isspace() for c in value[field]):
            raise ValueError("Invalid OAuth credential")
    lifetime = value.get("expires_in")
    if type(lifetime) is not int or not 0 < lifetime <= ACCOUNT_SESSION_SECONDS:
        raise ValueError("Invalid OAuth expiry")
    return {"access_token": value["access_token"], "refresh_token": value["refresh_token"], "expires_at": time.time() + lifetime}


class DiscordOAuthStore:
    def __init__(self, scan_store):
        self.store = scan_store
        self.path = (scan_store.root / "dedup.sqlite3").resolve()
        with self.store._transaction() as connection:
            connection.execute("CREATE TABLE IF NOT EXISTS discord_oauth (reference TEXT PRIMARY KEY, expires REAL NOT NULL, payload TEXT NOT NULL, lease TEXT, lease_until REAL)")
            connection.execute("DELETE FROM discord_oauth WHERE expires <= ?", (time.time(),))

    @staticmethod
    def reference(sid):
        return hashlib.sha256(sid.encode()).hexdigest() if isinstance(sid, str) and len(sid) == 43 else ""

    def create(self, user, config, tokens=None, *, previous_sid=None, authorized_at=None):
        sid = secrets.token_urlsafe(32)
        payload = {"user": user, "client": config.get("DISCORD_CLIENT_ID"), "guild": config.get("DISCORD_GUILD_ID"), **(tokens or {})}
        expires = min(time.time(), authorized_at) + ACCOUNT_SESSION_SECONDS if authorized_at is not None else time.time() + ACCOUNT_SESSION_SECONDS
        with self.store._transaction() as connection:
            connection.execute("INSERT INTO discord_oauth VALUES (?, ?, ?, NULL, NULL)", (self.reference(sid), expires, json.dumps(payload)))
            if previous_sid:
                connection.execute("DELETE FROM discord_oauth WHERE reference = ?", (self.reference(previous_sid),))
        return sid

    def get(self, sid, config):
        # Ordinary identity reads do not initialize schema or obtain a write lock.
        with closing(sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True, timeout=5)) as connection:
            row = connection.execute("SELECT payload, expires, lease_until FROM discord_oauth WHERE reference = ?", (self.reference(sid),)).fetchone()
        if not row or row[1] <= time.time():
            return None
        value = json.loads(row[0])
        if value.get("client") != config.get("DISCORD_CLIENT_ID") or value.get("guild") != config.get("DISCORD_GUILD_ID"):
            return None
        return {**value, "refreshing": bool(row[2] and row[2] > time.time())}

    def delete(self, sid):
        with self.store._transaction() as connection:
            connection.execute("DELETE FROM discord_oauth WHERE reference = ?", (self.reference(sid),))

    def acquire_refresh(self, sid, expected_token):
        lease = secrets.token_urlsafe(24)
        with self.store._transaction() as connection:
            row = connection.execute(
                "SELECT payload FROM discord_oauth WHERE reference = ? AND expires > ? AND (lease_until IS NULL OR lease_until <= ?)",
                (self.reference(sid), time.time(), time.time()),
            ).fetchone()
            if not row or json.loads(row[0]).get("access_token") != expected_token:
                return None
            connection.execute("UPDATE discord_oauth SET lease = ?, lease_until = ? WHERE reference = ?", (lease, time.time() + 60, self.reference(sid)))
        return lease

    def finish_refresh(self, sid, lease, tokens=None):
        with self.store._transaction() as connection:
            row = connection.execute(
                "SELECT payload FROM discord_oauth WHERE reference = ? AND lease = ? AND lease_until > ? AND expires > ?", (self.reference(sid), lease, time.time(), time.time())
            ).fetchone()
            if not row:
                return False
            value = json.loads(row[0])
            value.update(tokens or {})
            connection.execute(
                "UPDATE discord_oauth SET payload = ?, lease = NULL, lease_until = NULL WHERE reference = ? AND lease = ?", (json.dumps(value), self.reference(sid), lease)
            )
        return True
