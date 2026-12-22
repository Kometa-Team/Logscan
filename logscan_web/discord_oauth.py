"""Private OAuth grants in the existing scan-store SQLite database.

The cookie contains only an unguessable reference; credentials and immutable
identities never leave the server. Protect the scan volume and its backups as
secrets. Refresh leases fence concurrent workers without holding a database
transaction open during Discord requests.
"""

from __future__ import annotations

import hashlib
import logging
import secrets
import sqlite3
import time
from contextlib import closing

from .oauth_crypto import CredentialCipher, CredentialStorageError

ACCOUNT_SESSION_SECONDS = 30 * 24 * 60 * 60
OAUTH_SCOPES = frozenset({"identify", "guilds.members.read"})


class OAuthSessionBusy(Exception):
    """Retry an account transition after an in-flight token refresh finishes."""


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
        self._cipher = None
        with self.store._transaction() as connection:
            connection.execute("CREATE TABLE IF NOT EXISTS discord_oauth (reference TEXT PRIMARY KEY, expires REAL NOT NULL, payload TEXT NOT NULL, lease TEXT, lease_until REAL)")
            connection.execute(
                "CREATE TABLE IF NOT EXISTS discord_membership_gate (id INTEGER PRIMARY KEY CHECK(id=1), retry_at REAL NOT NULL, lease TEXT, lease_until REAL NOT NULL)"
            )
            connection.execute("INSERT OR IGNORE INTO discord_membership_gate VALUES (1,0,NULL,0)")
            connection.execute(
                "CREATE TABLE IF NOT EXISTS discord_claim_verification (reference TEXT PRIMARY KEY, binding TEXT NOT NULL, expires REAL NOT NULL, payload TEXT NOT NULL)"
            )
        try:
            cipher = CredentialCipher.from_environment(scan_store.root)
        except CredentialStorageError:
            logging.getLogger(__name__).error("Discord OAuth keyring unavailable; protected access disabled")
            return

        # Authenticate each record independently. An unreadable grant must
        # remain available for recovery without disabling other accounts.
        unreadable = 0
        with self.store._transaction() as connection:
            for reference, expires, payload in connection.execute("SELECT reference, expires, payload FROM discord_oauth").fetchall():
                try:
                    cipher.decrypt(reference, expires, payload)
                except CredentialStorageError:
                    unreadable += 1
                    continue
                if expires <= time.time():
                    connection.execute("DELETE FROM discord_oauth WHERE reference = ?", (reference,))
        self._cipher = cipher
        if unreadable:
            logging.getLogger(__name__).warning("Discord OAuth: %d stored grant(s) could not be decrypted; affected sessions require recovery", unreadable)

    def require_cipher(self):
        if self._cipher is None:
            raise CredentialStorageError()
        return self._cipher

    def membership_cooldown(self):
        with closing(sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True, timeout=5)) as connection:
            row = connection.execute("SELECT retry_at FROM discord_membership_gate WHERE id=1").fetchone()
        return max(0, row[0] - time.time())

    def claim_verification(self, sid, binding, *, with_expiry=False):
        reference = self.reference(sid)
        with closing(sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True, timeout=5)) as connection:
            row = connection.execute(
                "SELECT c.expires,c.payload FROM discord_claim_verification c JOIN discord_oauth o ON o.reference=c.reference "
                "WHERE c.reference=? AND c.binding=? AND c.expires>? AND o.expires>? AND (o.lease_until IS NULL OR o.lease_until<=?)",
                (reference, binding, time.time(), time.time(), time.time()),
            ).fetchone()
        if not row:
            return None
        member = self.require_cipher().decrypt("claim:" + reference, row[0], row[1])["user"]
        return (member, row[0]) if with_expiry else member

    def save_claim_verification(self, sid, binding, expires, member):
        reference = self.reference(sid)
        payload = self.require_cipher().encrypt("claim:" + reference, expires, {"user": member, "client": None, "guild": None})
        with self.store._transaction() as connection:
            connection.execute("DELETE FROM discord_claim_verification WHERE expires<=?", (time.time(),))
            # A logout or session replacement must not recreate authority.
            if connection.execute("SELECT 1 FROM discord_oauth WHERE reference=? AND expires>?", (reference, time.time())).fetchone():
                connection.execute("INSERT OR REPLACE INTO discord_claim_verification VALUES (?,?,?,?)", (reference, binding, expires, payload))

    def clear_claim_verification(self, sid):
        with self.store._transaction() as connection:
            connection.execute("DELETE FROM discord_claim_verification WHERE reference=?", (self.reference(sid),))

    def acquire_membership(self):
        now = time.time()
        with self.store._transaction() as connection:
            retry_at, lease_until = connection.execute("SELECT retry_at,lease_until FROM discord_membership_gate WHERE id=1").fetchone()
            if retry_at > now:
                return None, retry_at - now
            if lease_until > now:
                return None, -1
            lease = secrets.token_hex(16)
            connection.execute("UPDATE discord_membership_gate SET lease=?,lease_until=? WHERE id=1", (lease, now + 60))
            return lease, 0

    def finish_membership(self, lease, delay=0):
        with self.store._transaction() as connection:
            connection.execute(
                "UPDATE discord_membership_gate SET retry_at=MAX(retry_at,?),lease=NULL,lease_until=0 WHERE id=1 AND lease=?",
                (time.time() + delay if delay else 0, lease),
            )

    @staticmethod
    def reference(sid):
        return hashlib.sha256(sid.encode()).hexdigest() if isinstance(sid, str) and len(sid) == 43 else ""

    def create(self, user, config, tokens=None, *, previous_sid=None, authorized_at=None):
        sid = secrets.token_urlsafe(32)
        payload = {"user": user, "client": config.get("DISCORD_CLIENT_ID"), "guild": config.get("DISCORD_GUILD_ID"), **(tokens or {})}
        expires = min(time.time(), authorized_at) + ACCOUNT_SESSION_SECONDS if authorized_at is not None else time.time() + ACCOUNT_SESSION_SECONDS
        encrypted = self.require_cipher().encrypt(self.reference(sid), expires, payload)
        with self.store._transaction() as connection:
            connection.execute("INSERT INTO discord_oauth VALUES (?, ?, ?, NULL, NULL)", (self.reference(sid), expires, encrypted))
            if previous_sid:
                self._end_session(connection, self.reference(previous_sid))
        return sid

    def _reference(self, sid, server_reference):
        # Internal queue bindings are hashes, never browser-selected identities.
        if server_reference is None:
            return self.reference(sid)
        if not isinstance(server_reference, str) or len(server_reference) != 64 or any(c not in "0123456789abcdef" for c in server_reference):
            raise CredentialStorageError()
        return server_reference

    def get(self, sid, config, *, server_reference=None):
        reference = self._reference(sid, server_reference)
        # Ordinary identity reads do not initialize schema or obtain a write lock.
        with closing(sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True, timeout=5)) as connection:
            row = connection.execute("SELECT payload, expires, lease_until FROM discord_oauth WHERE reference = ?", (reference,)).fetchone()
        if not row:
            return None
        value = self.require_cipher().decrypt(reference, row[1], row[0])
        if row[1] <= time.time():
            return None
        if value.get("client") != config.get("DISCORD_CLIENT_ID") or value.get("guild") != config.get("DISCORD_GUILD_ID"):
            return None
        return {**value, "refreshing": bool(row[2] and row[2] > time.time())}

    def delete(self, sid, *, server_reference=None):
        with self.store._transaction() as connection:
            reference = self._reference(sid, server_reference)
            connection.execute("DELETE FROM discord_claim_verification WHERE reference = ?", (reference,))
            connection.execute("DELETE FROM discord_oauth WHERE reference = ?", (reference,))

    def _end_session(self, connection, reference):
        # Move a durable dispatch to a fresh server-only reference and re-encrypt
        # its AAD atomically. Delete the browser reference, including on rollback
        # to versions that know nothing about queue-session separation.
        connection.execute("DELETE FROM discord_claim_verification WHERE reference=?", (reference,))
        has_queue = connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='people_job_authorizations'").fetchone()
        queued = (
            has_queue
            and connection.execute(
                "SELECT 1 FROM people_job_authorizations a JOIN people_jobs j ON j.id=a.job WHERE a.grant_reference=? AND j.status IN ('queued','leased') LIMIT 1", (reference,)
            ).fetchone()
        )
        if not queued:
            connection.execute("DELETE FROM discord_oauth WHERE reference=?", (reference,))
            return
        row = connection.execute("SELECT payload,expires,lease_until FROM discord_oauth WHERE reference=?", (reference,)).fetchone()
        if row:
            if row[2] and row[2] > time.time():
                raise OAuthSessionBusy()
            value = self.require_cipher().decrypt(reference, row[1], row[0])
            retained = secrets.token_hex(32)
            encrypted = self.require_cipher().encrypt(retained, row[1], value)
            connection.execute("INSERT INTO discord_oauth VALUES (?,?,?,NULL,NULL)", (retained, row[1], encrypted))
            connection.execute("UPDATE people_job_authorizations SET grant_reference=? WHERE grant_reference=?", (retained, reference))
            connection.execute("DELETE FROM discord_oauth WHERE reference=?", (reference,))

    def end_session(self, sid):
        with self.store._transaction() as connection:
            self._end_session(connection, self.reference(sid))

    def acquire_refresh(self, sid, expected_token, *, server_reference=None):
        reference = self._reference(sid, server_reference)
        lease = secrets.token_urlsafe(24)
        with self.store._transaction() as connection:
            row = connection.execute(
                "SELECT payload, expires FROM discord_oauth WHERE reference = ? AND expires > ? AND (lease_until IS NULL OR lease_until <= ?)",
                (reference, time.time(), time.time()),
            ).fetchone()
            if not row or self.require_cipher().decrypt(reference, row[1], row[0]).get("access_token") != expected_token:
                return None
            connection.execute("UPDATE discord_oauth SET lease = ?, lease_until = ? WHERE reference = ?", (lease, time.time() + 60, reference))
        return lease

    def finish_refresh(self, sid, lease, tokens=None, *, server_reference=None):
        reference = self._reference(sid, server_reference)
        with self.store._transaction() as connection:
            row = connection.execute(
                "SELECT payload, expires FROM discord_oauth WHERE reference = ? AND lease = ? AND lease_until > ? AND expires > ?",
                (reference, lease, time.time(), time.time()),
            ).fetchone()
            if not row:
                return False
            value = self.require_cipher().decrypt(reference, row[1], row[0])
            value.update(tokens or {})
            connection.execute(
                "UPDATE discord_oauth SET payload = ?, lease = NULL, lease_until = NULL WHERE reference = ? AND lease = ?",
                (self.require_cipher().encrypt(reference, row[1], value), reference, lease),
            )
        return True

    def reencrypt(self):
        """Explicit offline rotation. Preserve identity/expiry and reject live leases."""
        cipher = self.require_cipher()
        with self.store._transaction() as connection:
            # Cached claim verifications are disposable; do not retain envelopes
            # encrypted with keys that an operator may remove after rotation.
            connection.execute("DELETE FROM discord_claim_verification")
            rows = connection.execute("SELECT reference, expires, payload, lease_until FROM discord_oauth").fetchall()
            if any(row[3] and row[3] > time.time() for row in rows):
                raise CredentialStorageError()
            for reference, expires, payload, _ in rows:
                encrypted = cipher.encrypt(reference, expires, cipher.decrypt(reference, expires, payload))
                connection.execute("UPDATE discord_oauth SET payload = ? WHERE reference = ?", (encrypted, reference))
        return len(rows)


if __name__ == "__main__":
    import argparse
    import os
    import sys

    from .storage import ScanStore

    parser = argparse.ArgumentParser(description="Offline OAuth credential key rotation; stop all Logscan processes first.")
    parser.add_argument("operation", choices=["reencrypt"])
    parser.add_argument("--scan-store", default=os.environ.get("SCAN_STORE", "/data/scans"))
    args = parser.parse_args()
    try:
        count = DiscordOAuthStore(ScanStore(args.scan_store)).reencrypt()
    except (CredentialStorageError, OSError, sqlite3.Error):
        print("OAuth credential rotation failed; restore the correct keyring and verify storage/leases. No credentials are printed.", file=sys.stderr)
        sys.exit(1)
    print(f"Re-encrypted {count} OAuth grant record(s).")
