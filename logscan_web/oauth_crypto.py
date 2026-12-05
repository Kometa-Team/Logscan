"""Versioned AES-256-GCM envelopes; deployment keys never enter the database."""

from __future__ import annotations

import base64
import json
import os
import re
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def _unique_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError
        value[key] = item
    return value


class CredentialStorageError(Exception):
    """Storage/key failure, deliberately distinct from revoked OAuth consent."""

    def __init__(self):
        super().__init__("Discord credential storage is unavailable. Contact the operator.")


class CredentialCipher:
    VERSION = 1
    ALGORITHM = "AES-256-GCM"

    def __init__(self, keyring: str):
        # Raise outside the exception handler: do not retain a parser exception
        # whose diagnostic context could contain deployment key material.
        try:
            value = json.loads(keyring, object_pairs_hook=_unique_object)
            if set(value) != {"active", "keys"} or not isinstance(value["keys"], dict) or not 1 <= len(value["keys"]) <= 8:
                raise ValueError
            keys = {}
            for kid, encoded in value["keys"].items():
                if not re.fullmatch(r"[A-Za-z0-9_-]{1,48}", kid):
                    raise ValueError
                key = base64.b64decode(encoded, validate=True)
                if len(key) != 32:
                    raise ValueError
                keys[kid] = AESGCM(key)
            if not isinstance(value["active"], str) or value["active"] not in keys:
                raise ValueError
            self.active = value["active"]
            self._keys = keys
            return
        except (ValueError, TypeError, KeyError, RecursionError):
            pass
        raise CredentialStorageError()

    @classmethod
    def from_environment(cls, scan_root: Path):
        try:
            raw = os.environ.get("DISCORD_OAUTH_KEYRING", "")
            filename = os.environ.get("DISCORD_OAUTH_KEYRING_FILE", "")
            if bool(raw) == bool(filename):
                raise ValueError
            if filename:
                path = Path(filename).resolve()
                if path.is_relative_to(scan_root.resolve()):
                    raise ValueError  # Never put keys inside the scan/database backup tree.
                with path.open(encoding="utf-8") as source:
                    raw = source.read(16385)
            if len(raw) > 16384:
                raise ValueError
            return cls(raw)
        except (OSError, ValueError, TypeError, CredentialStorageError):
            pass
        raise CredentialStorageError()

    @classmethod
    def _aad(cls, reference, expires, kid):
        return json.dumps(
            {"purpose": "logscan.discord-oauth.grant", "version": cls.VERSION, "alg": cls.ALGORITHM, "kid": kid, "reference": reference, "expires": expires},
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode()

    def encrypt(self, reference: str, expires: float, payload: dict) -> str:
        try:
            nonce = os.urandom(12)
            ciphertext = self._keys[self.active].encrypt(nonce, json.dumps(payload, separators=(",", ":"), allow_nan=False).encode(), self._aad(reference, expires, self.active))
            return json.dumps(
                {
                    "version": self.VERSION,
                    "alg": self.ALGORITHM,
                    "kid": self.active,
                    "nonce": base64.b64encode(nonce).decode("ascii"),
                    "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
                }
            )
        except (OSError, ValueError, TypeError, KeyError):
            pass
        raise CredentialStorageError()

    def decrypt(self, reference: str, expires: float, envelope: str) -> dict:
        try:
            if len(envelope) > 65536:
                raise ValueError
            value = json.loads(envelope, object_pairs_hook=_unique_object)
            if (
                set(value) != {"version", "alg", "kid", "nonce", "ciphertext"}
                or type(value["version"]) is not int
                or value["version"] != self.VERSION
                or value["alg"] != self.ALGORITHM
            ):
                raise ValueError
            nonce = base64.b64decode(value["nonce"], validate=True)
            ciphertext = base64.b64decode(value["ciphertext"], validate=True)
            if len(nonce) != 12 or len(ciphertext) < 16:
                raise ValueError
            plaintext = self._keys[value["kid"]].decrypt(nonce, ciphertext, self._aad(reference, expires, value["kid"]))
            payload = json.loads(plaintext)
            if not isinstance(payload, dict) or not {"user", "client", "guild"} <= payload.keys():
                raise ValueError
            return payload
        except (InvalidTag, ValueError, TypeError, KeyError, RecursionError):
            pass
        # Unknown versions/keys, legacy plaintext and modified records never
        # become an empty grant or a request to delete/recreate a valid session.
        raise CredentialStorageError()
