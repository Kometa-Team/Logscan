"""Persist only authenticated ciphertext; key failures preserve recoverable grants."""

import base64
import json
import os
import sqlite3
import subprocess
import sys
import traceback
from contextlib import closing

import pytest

from logscan_web.discord_oauth import DiscordOAuthStore
from logscan_web.oauth_crypto import CredentialCipher, CredentialStorageError
from logscan_web.storage import ScanStore
from test_discord_oauth import oauth as oauth, tokens, expire


def keyring(active="old", **keys):
    return json.dumps({"active": active, "keys": {kid: base64.b64encode(key).decode() for kid, key in (keys or {"old": b"o" * 32}).items()}})


def rows(store):
    with closing(sqlite3.connect(store.path)) as connection:
        return connection.execute("SELECT reference, expires, payload, lease, lease_until FROM discord_oauth ORDER BY reference").fetchall()


@pytest.mark.parametrize("field", ["ciphertext", "nonce", "kid", "version", "alg"])
def test_ciphertext_and_envelope_tampering_is_rejected(field):
    cipher = CredentialCipher(keyring())
    payload = {"user": {"id": "123"}, "client": "client", "guild": "guild", "access_token": "access", "refresh_token": "refresh"}
    value = json.loads(cipher.encrypt("record", 123.0, payload))
    if field in {"ciphertext", "nonce"}:
        raw = bytearray(base64.b64decode(value[field]))
        raw[0] ^= 1
        value[field] = base64.b64encode(raw).decode()
    else:
        value[field] = {"kid": "other", "version": 2, "alg": "unsupported"}[field]
    with pytest.raises(CredentialStorageError):
        cipher.decrypt("record", 123.0, json.dumps(value))


def test_nonces_are_random_unique_and_metadata_is_authenticated():
    cipher = CredentialCipher(keyring())
    payload = {"user": {"id": "123"}, "client": "client", "guild": "guild"}
    values = [cipher.encrypt("record", 123.0, payload) for _ in range(128)]
    nonces = {json.loads(value)["nonce"] for value in values}
    assert len(nonces) == 128 and all(len(base64.b64decode(nonce)) == 12 for nonce in nonces)
    assert cipher.decrypt("record", 123.0, values[0]) == payload
    for reference, expiry in (("other-account", 123.0), ("record", 124.0)):
        with pytest.raises(CredentialStorageError):
            cipher.decrypt(reference, expiry, values[0])
    # Even changing only a key ID whose key bytes are identical is authenticated.
    same_keys = CredentialCipher(keyring(old=b"o" * 32, other=b"o" * 32))
    envelope = json.loads(values[0])
    envelope["kid"] = "other"
    with pytest.raises(CredentialStorageError):
        same_keys.decrypt("record", 123.0, json.dumps(envelope))


@pytest.mark.parametrize(
    "bad", ["", "private-not-json", "null", "[]", "{}", '{"active":"unknown","keys":{}}', '{"active":"x","keys":{"x":"private-invalid-base64"}}', keyring(old=b"short")]
)
def test_invalid_keys_never_echo_values_or_parser_context(bad):
    with pytest.raises(CredentialStorageError) as error:
        CredentialCipher(bad)
    diagnostic = "".join(traceback.format_exception(error.value))
    assert "private-" not in diagnostic
    assert error.value.__context__ is None and error.value.__cause__ is None


def test_key_file_is_separate_and_ambiguous_sources_are_rejected(tmp_path, monkeypatch):
    secret = tmp_path / "outside" / "key.json"
    secret.parent.mkdir()
    secret.write_text(keyring(), encoding="utf-8")
    root = tmp_path / "scans"
    monkeypatch.delenv("DISCORD_OAUTH_KEYRING")
    monkeypatch.setenv("DISCORD_OAUTH_KEYRING_FILE", str(secret))
    assert CredentialCipher.from_environment(root).active == "old"
    monkeypatch.setenv("DISCORD_OAUTH_KEYRING", keyring())
    with pytest.raises(CredentialStorageError):
        CredentialCipher.from_environment(root)
    monkeypatch.delenv("DISCORD_OAUTH_KEYRING")
    monkeypatch.setenv("DISCORD_OAUTH_KEYRING_FILE", str(secret))
    with pytest.raises(CredentialStorageError):
        CredentialCipher.from_environment(secret.parent)
    monkeypatch.setenv("DISCORD_OAUTH_KEYRING_FILE", str(tmp_path / "missing"))
    with pytest.raises(CredentialStorageError):
        CredentialCipher.from_environment(root)


@pytest.mark.parametrize("mode", ["missing", "invalid", "wrong", "tampered"])
def test_key_failure_preserves_cookie_grant_and_recovery(oauth, monkeypatch, caplog, mode):
    app, client, original, sid, _, _ = oauth
    saved_keyring = os.environ["DISCORD_OAUTH_KEYRING"]
    before = rows(original)
    if mode == "missing":
        monkeypatch.delenv("DISCORD_OAUTH_KEYRING")
    elif mode == "invalid":
        monkeypatch.setenv("DISCORD_OAUTH_KEYRING", "private-bad-keyring")
    elif mode == "wrong":
        monkeypatch.setenv("DISCORD_OAUTH_KEYRING", keyring(active="test", test=b"w" * 32))
    else:
        with original.store._transaction() as connection:
            envelope = json.loads(before[0][2])
            envelope["nonce"] = base64.b64encode(b"\0" * 12).decode()
            connection.execute("UPDATE discord_oauth SET payload = ?", (json.dumps(envelope),))
    expected = rows(original)
    broken = DiscordOAuthStore(original.store)
    app.extensions["discord_oauth"] = broken
    response = client.get("/member")
    assert response.status_code == 503
    assert rows(original) == expected
    with client.session_transaction() as cookie:
        assert cookie["discord_oauth"] == sid and cookie["people_csrf"] == "preserved-csrf"
    assert "private-" not in response.get_data(as_text=True) + caplog.text
    assert saved_keyring not in caplog.text
    # The missing/correct key, not reauthorization or session replacement, fixes it.
    monkeypatch.setenv("DISCORD_OAUTH_KEYRING", saved_keyring)
    if mode == "tampered":
        with original.store._transaction() as connection:
            connection.execute("UPDATE discord_oauth SET payload = ?", (before[0][2],))
    app.extensions["discord_oauth"] = DiscordOAuthStore(original.store)
    assert client.get("/member").status_code == 200
    assert rows(original) == before


def test_unreadable_grant_does_not_disable_other_sessions(oauth, caplog):
    app, client, original, _, _, _ = oauth
    # Reproduce the production shape: 70 healthy grants and one unreadable.
    for _ in range(69):
        original.create({"id": "999", "username": "Other"}, app.config)
    damaged = original.create({"id": "888", "username": "Damaged"}, app.config)
    reference = original.reference(damaged)
    with original.store._transaction() as connection:
        # Even an apparent expiry must be authenticated before deletion.
        connection.execute("UPDATE discord_oauth SET expires = 0 WHERE reference = ?", (reference,))
    before = rows(original)
    restarted = DiscordOAuthStore(original.store)
    app.extensions["discord_oauth"] = restarted
    assert rows(restarted) == before
    assert client.get("/member").status_code == 200
    with pytest.raises(CredentialStorageError):
        restarted.get(damaged, app.config)
    affected_client = app.test_client()
    with affected_client.session_transaction() as cookie:
        cookie["discord_oauth"] = damaged
    assert affected_client.get("/member").status_code == 503
    assert "1 stored grant(s) could not be decrypted" in caplog.text
    assert reference not in caplog.text
    assert "private-access" not in caplog.text

    # Fresh, authenticated sessions can still be established and used.
    new_client = app.test_client()
    assert new_client.get("/support/authorize?next=/").status_code == 302
    with new_client.session_transaction() as cookie:
        state = cookie["oauth_state"]
    assert new_client.get(f"/support/callback?state={state}&code=authorization").location == "/"
    assert new_client.get("/member").status_code == 200
    assert set(before) <= set(rows(restarted))

    # Explicit key rotation remains atomic when any grant is unreadable.
    before_rotation = rows(restarted)
    with pytest.raises(CredentialStorageError):
        restarted.reencrypt()
    assert rows(restarted) == before_rotation


def test_record_swapping_and_expiry_tampering_cannot_change_identity(oauth):
    app, client, store, sid, _, _ = oauth
    other = store.create({"id": "999", "username": "Other"}, app.config, {"access_token": "other-access", "refresh_token": "other-refresh", "expires_at": 9999999999})
    before = rows(store)
    with store.store._transaction() as connection:
        envelope = connection.execute("SELECT payload FROM discord_oauth WHERE reference = ?", (store.reference(other),)).fetchone()[0]
        connection.execute("UPDATE discord_oauth SET payload = ? WHERE reference = ?", (envelope, store.reference(sid)))
    assert client.get("/member").status_code == 503
    assert len(rows(store)) == 2
    original = next(row for row in before if row[0] == store.reference(sid))
    with store.store._transaction() as connection:
        connection.execute("UPDATE discord_oauth SET payload = ?, expires = ? WHERE reference = ?", (original[2], original[1] + 3600, original[0]))
    assert client.get("/member").status_code == 503


def test_sqlite_backup_journal_and_trace_never_receive_plaintext(oauth, tmp_path, monkeypatch, caplog):
    app, client, store, sid, _, _ = oauth
    saved_keyring = os.environ["DISCORD_OAUTH_KEYRING"]
    expire(store, sid)
    monkeypatch.setattr("logscan_web.support._discord_token", lambda **kw: tokens(access_token="rotated-private-access", refresh_token="rotated-private-refresh"))
    traces = []
    real_connect = sqlite3.connect

    def traced(*a, **kw):
        connection = real_connect(*a, **kw)
        connection.set_trace_callback(traces.append)
        return connection

    monkeypatch.setattr(sqlite3, "connect", traced)
    assert client.get("/member").status_code == 200
    with closing(real_connect(store.path)) as source, closing(real_connect(tmp_path / "backup.sqlite3")) as backup:
        source.backup(backup)
        dump = "\n".join(backup.iterdump())
    diagnostics = dump + "\n".join(traces) + caplog.text
    for secret in ("private-access", "private-refresh", "rotated-private-access", "rotated-private-refresh", saved_keyring):
        assert secret not in diagnostics
        for path in tmp_path.glob("*.sqlite3*"):
            assert secret.encode() not in path.read_bytes()
    assert store.get(sid, app.config)["access_token"] == "rotated-private-access"


def test_rotation_retains_old_reads_and_reencrypts_without_changing_sessions(oauth, monkeypatch):
    app, client, original, sid, _, _ = oauth
    old_key = base64.b64decode(json.loads(os.environ["DISCORD_OAUTH_KEYRING"])["keys"]["test"])
    before = original.get(sid, app.config)
    monkeypatch.setenv("DISCORD_OAUTH_KEYRING", keyring(active="new", test=old_key, new=b"n" * 32))
    rotated = DiscordOAuthStore(original.store)
    assert rotated.get(sid, app.config) == before  # Old envelope decrypts with retained key.
    assert rotated.reencrypt() == 1
    assert json.loads(rows(rotated)[0][2])["kid"] == "new"
    monkeypatch.setenv("DISCORD_OAUTH_KEYRING", keyring(active="new", new=b"n" * 32))
    app.extensions["discord_oauth"] = DiscordOAuthStore(original.store)
    assert client.get("/member").status_code == 200
    assert app.extensions["discord_oauth"].get(sid, app.config) == before


def test_rotation_refuses_active_refresh_and_rolls_back_every_row(oauth, monkeypatch):
    app, _, store, sid, _, _ = oauth
    lease = store.acquire_refresh(sid, "private-access")
    before = rows(store)
    with pytest.raises(CredentialStorageError):
        store.reencrypt()
    assert rows(store) == before
    assert store.finish_refresh(sid, lease)
    store.create({"id": "999", "username": "Other"}, app.config)
    before = rows(store)
    cipher = store.require_cipher()
    real_encrypt = cipher.encrypt
    count = 0

    def fail_second(*a):
        nonlocal count
        count += 1
        if count == 2:
            raise CredentialStorageError()
        return real_encrypt(*a)

    monkeypatch.setattr(cipher, "encrypt", fail_second)
    with pytest.raises(CredentialStorageError):
        store.reencrypt()
    assert rows(store) == before  # No partial rotation; all updates roll back.


def test_legacy_plaintext_is_refused_without_migration_or_deletion(oauth):
    app, client, store, _, _, _ = oauth
    with store.store._transaction() as connection:
        connection.execute("UPDATE discord_oauth SET payload = ?", (json.dumps({"access_token": "do-not-migrate", "refresh_token": "do-not-migrate"}),))
    before = rows(store)
    broken = DiscordOAuthStore(store.store)
    app.extensions["discord_oauth"] = broken
    assert client.get("/member").status_code == 503
    new_sid = broken.create({"id": "999"}, app.config)
    assert broken.get(new_sid, app.config)["user"]["id"] == "999"
    assert set(before) <= set(rows(store))
    assert len(rows(store)) == len(before) + 1


def test_missing_key_keeps_anonymous_scanning_available_but_blocks_oauth(oauth, monkeypatch):
    app, _, store, _, _, calls = oauth
    monkeypatch.delenv("DISCORD_OAUTH_KEYRING")
    app.extensions["discord_oauth"] = DiscordOAuthStore(store.store)
    anonymous = app.test_client()
    assert anonymous.get("/").status_code == 200
    assert anonymous.get("/support/authorize").status_code == 503
    assert not calls


def test_empty_production_database_upgrades_without_changing_existing_data(tmp_path):
    scan_store = ScanStore(tmp_path)
    with scan_store._transaction() as connection:
        connection.execute("INSERT INTO fingerprints VALUES ('existing', 'unchanged')")
    store = DiscordOAuthStore(scan_store)
    config = {"DISCORD_CLIENT_ID": "client", "DISCORD_GUILD_ID": "guild"}
    sid = store.create({"id": "123", "username": "Member"}, config, {"access_token": "private-access", "refresh_token": "private-refresh", "expires_at": 9999999999})
    restarted = DiscordOAuthStore(scan_store)
    assert restarted.get(sid, config)["user"]["id"] == "123"
    with closing(sqlite3.connect(store.path)) as connection:
        assert connection.execute("SELECT * FROM fingerprints").fetchall() == [("existing", "unchanged")]
    assert "private-access" not in rows(store)[0][2]


def test_offline_rotation_command_and_missing_key_failure_preserve_data(oauth):
    _, _, store, _, _, _ = oauth
    launcher = ["py", "-3.13", "-S"] if os.name == "nt" else [sys.executable]
    command = [*launcher, "-m", "logscan_web.discord_oauth", "reencrypt", "--scan-store", str(store.store.root)]
    result = subprocess.run(command, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0 and "Re-encrypted 1 OAuth grant" in result.stdout
    assert "private-" not in result.stdout + result.stderr
    before = rows(store)
    environment = os.environ.copy()
    environment.pop("DISCORD_OAUTH_KEYRING", None)
    environment.pop("DISCORD_OAUTH_KEYRING_FILE", None)
    denied = subprocess.run(command, env=environment, capture_output=True, text=True, timeout=30)
    assert denied.returncode == 1
    assert "private-" not in denied.stdout + denied.stderr and "Traceback" not in denied.stderr
    assert rows(store) == before
