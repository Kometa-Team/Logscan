# Discord OAuth credential security

People and support authorization remain bot-free. Logscan requests only `identify`
and `guilds.members.read`, checks current membership and roles server-side, and
refreshes OAuth tokens. This document covers the encryption deployment boundary;
it does not authorize deployment or change the worker protocol.

## Storage and threat model

PyCA `cryptography` supplies AES-256-GCM. The complete grant payload, including
both tokens and its identity, is encrypted before any SQLite statement receives
it. Each write uses a new cryptographically random 12-byte nonce and a full
16-byte authentication tag. The versioned envelope stores only algorithm, version,
key ID, nonce and ciphertext. Associated data authenticates the grant's hashed
session reference, account expiry, purpose, algorithm, version and key ID. Moving
ciphertext between records, modifying identity or expiry, or changing an envelope
invalidates authentication. The browser keeps only an opaque session reference.

The keyring is loaded once per application process from **exactly one** of:

- `DISCORD_OAUTH_KEYRING_FILE`: preferred, a private file mounted outside the scan
  volume. The application rejects a file inside `SCAN_STORE`.
- `DISCORD_OAUTH_KEYRING`: alternative JSON supplied by a deployment secret
  manager. Environment access and Docker inspection can expose it to privileged
  administrators, so prefer the mounted secret.

The keyring format is:

```json
{"active":"oauth-2026-12","keys":{"oauth-2026-12":"<base64 of 32 random bytes>"}}
```

Key IDs are nonsecret identifiers. Up to eight explicit keys allow staged
rotation. No key is derived from the Discord client secret or session signing
secret. No key is generated at application startup. Do not put key material into
Compose YAML, Docker build arguments, SQLite, source control or database backups.
`LOGSCAN_SECRET_KEY` still signs cookies and remains a separate stable secret.

Missing or malformed keyring configuration denies protected access with HTTP 503.
Unknown keys, invalid tags and unsupported envelopes deny access for the affected
session with HTTP 503. They do **not** revoke consent,
delete the stored grant, clear the cookie, request replacement credentials or
fall back to plaintext. Restore the correct keyring and restart to recover the
same sessions. Anonymous scanning and anonymous People requests remain available
when no grant is involved. Explicit logout still invalidates the local session.
Startup authenticates each retained record independently before removing legitimately
expired sessions. Unreadable records are preserved, and a count is logged without
session references or secret material. Other sessions and new sign-ins remain
available with a valid keyring. Offline key rotation still requires every record
to authenticate and rolls back on failure.

This protects OAuth credentials when someone obtains a database or data-volume
backup **without the encryption key**. Other People and scan metadata is not
encrypted by this change. It does not protect a compromised application, root
account, Docker daemon, secret manager, process memory or host that can access
both keys and ciphertext. Database write access can cause denial of service or
replay an older valid snapshot of the same record; encryption is not a trusted
database history. Live Discord membership/role checks and refresh fencing remain
necessary. Host disk encryption and restrictive backup access remain useful.

Never enable production debug tracebacks, SQL parameter dumps, HTTP body logging,
core dumps or diagnostics that capture process locals/environment. These can
capture plaintext in memory or deployment secrets independently of SQLite.
Application errors use fixed messages and never print keyring contents, OAuth
responses or credentials. Online SQLite backups and journals receive ciphertext,
not plaintext tokens. Never back up process memory as a database backup.

## Verified production paths and Compose preparation

The owner verified these paths with `docker inspect` on `kometatest`:

| Item | Actual production value |
| --- | --- |
| Active Compose file | `/opt/logscan/compose.yml` |
| Running container | `logscan-logscan-1` |
| Persistent host directory | `/opt/logscan/data` |
| Container mount destination | `/data` |

The running Compose contents have not been retrieved or modified by this PR.
`compose.saltbox.yml` is a repository example, not the active production file.
It demonstrates a Logscan-only Docker secret mounted at
`/run/secrets/discord_oauth_keyring`. Apply the equivalent entries to the actual
Compose configuration during an authorized deployment; preserve its other settings.

`SCAN_STORE` defaults to `/data/scans` in code. Confirm the actual running setting
before backing up or rotating; do not confuse `/data` with the scan directory:

```bash
docker exec logscan-logscan-1 python -c 'import os; print(os.environ.get("SCAN_STORE", "/data/scans"))'
docker exec logscan-logscan-1 id -u
docker exec logscan-logscan-1 id -g
```

These print paths/IDs, not secrets. The repository image uses UID/GID 10001;
verify the image being deployed uses those IDs before applying file permissions.

## Generate and configure the key once

On the Linux deployment host, generate the key directly into a new private file
outside `/opt/logscan/data` and its backups. Do not print it or paste it into chat.
The following uses standard Python and fails rather than overwriting an existing
key. Substitute the verified container UID/GID if different from 10001:

```bash
sudo install -d -m 0700 /etc/logscan
sudo python3 - <<'PY'
import base64, json, os, secrets
path = "/etc/logscan/discord-oauth-keyring.json"
value = {"active": "oauth-2026-12", "keys": {"oauth-2026-12": base64.b64encode(secrets.token_bytes(32)).decode("ascii")}}
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
with os.fdopen(fd, "w") as output:
    json.dump(value, output)
    output.flush()
    os.fsync(output.fileno())
os.chown(path, 10001, 10001)
PY
```

For Windows local development, use `py -3.13` with the same `secrets.token_bytes(32)`
generation and exclusive file creation, storing the file outside the checkout/data
directory and restricting its Windows ACL to the application/operator. Unix mode
bits alone do not secure Windows files. Never use the test fixture key in deployment.

For Compose, put **only the host filename** in deployment configuration:

```dotenv
DISCORD_OAUTH_KEYRING_FILE=/etc/logscan/discord-oauth-keyring.json
```

Add these entries to the existing Logscan service and top-level secret map:

```yaml
services:
  logscan:
    environment:
      DISCORD_OAUTH_KEYRING_FILE: /run/secrets/discord_oauth_keyring
    secrets:
      - discord_oauth_keyring
secrets:
  discord_oauth_keyring:
    file: "${DISCORD_OAUTH_KEYRING_FILE:?Set the private host keyring path}"
```

Local Compose file-backed secrets use the host file's ownership/mode; do not rely
on `uid`, `gid` or `mode` remapping for a file-backed secret. Ensure the application
can read the mounted file. Validate configuration with `docker compose ... config
--quiet`; do not print the complete environment or secret contents. This PR does
not change production files or require deployment of the example Compose stack.

Never attach this secret to the remote worker or mount the Logscan data volume
there. Workers must receive no OAuth grant, cookie signing key, encryption key or
GitHub publication credential. PR #130 and worker changes remain independent.

## Upgrade and verification

The owner confirms production has no persisted OAuth grants from the plaintext
PR #133 candidate. The additive table can therefore be created empty and all new
grants are encrypted from the first write. People ownership/history is untouched.
There is **no plaintext migration path**. If an unexpected old plaintext grant
or a record that cannot be decrypted exists, the affected session is denied access.
Investigate the affected record; do not silently delete or convert it.
Encrypting a later row would not erase old plaintext from free pages or old backups.

Before upgrading, back up the existing data volume separately from the new key.
After an explicitly authorized upgrade:

1. Verify the non-root process can read the secret file without printing it, and
   that no key file is under the `/data` mount or in its backup set.
2. Confirm anonymous scans and People requests still work. Reauthorize an existing
   Discord session, retaining CSRF and personal-upload/People state.
3. With no bot token, test Contributor claim and Maintainer Check/Exclude/Flag;
   ensure removed roles, guild departure, revoked consent and outages deny access.
4. In staging, exercise token expiry and refresh. Restart with the same key and
   cookie signing secret and confirm authentication persists.
5. In an isolated staging copy, try a wrong/missing key and ciphertext tampering:
   expect 503 without row/cookie deletion. Restore the original and recover.
6. Inspect a controlled database copy, backup and application logs for known
   staging token values; do not print production credentials to verify this.

Never roll back to the plaintext-writing PR #133 candidate. Retain the encrypted
database and keyring if rolling back the application to the pre-OAuth release.
Older code cannot read these grants and users must sign in again. Prior People
authorization requires the bot, so keep it unavailable unless deliberately
restoring the previous configuration. Do not restore an old database over newer
People ownership/history. Do not remove the key as a way to log users out.

## Key backup, recovery and rotation

Keep an independently protected, encrypted backup of each keyring in the team's
secret manager/offline recovery process, separate from database backups and their
access controls. Do not bundle it in a `/opt/logscan/data` archive or container
diagnostic bundle. A database backup alone cannot recover encrypted grants.
Losing every copy of a required key makes those grants unrecoverable; it must not
cause automatic key generation or deletion. Restore the required key and restart.
If recovery is impossible, stop for an explicit incident/recovery decision.

For rotation, first prepare a new private keyring file with a new random 32-byte
key/new ID **and all still-required old keys**. Never replace an old key's bytes
under the same ID. Back up the keyring through the separate secret process.

1. Stop all Logscan application processes/containers so no refresh is in flight;
   use the actual production Compose project/file. Preserve database and keys.
2. Select the new ID as `active` while retaining old decryption keys. Restarted
   processes read old envelopes but encrypt new or refreshed grants with the new
   key. Keyring changes require a process restart; do not mix worker configurations.
3. To rotate retained grants immediately while the application remains stopped,
   run the new image as a single offline maintenance container with the same data
   and secret mounts. Using the actual Compose configuration:

   ```bash
   docker compose -f /opt/logscan/compose.yml run --rm --no-deps logscan \
     python -m logscan_web.discord_oauth reencrypt
   ```

   Confirm `SCAN_STORE` is supplied correctly by that service; otherwise pass the
   verified container scan path with `--scan-store`. This command does not import
   Flask, start scanners, contact Discord, publish or print secrets. It updates
   all envelopes in one transaction with fresh nonces and preserves session
   references, identities, expiry and fencing state. Active refresh leases,
   wrong keys or any corrupt row abort it. A failed rotation rolls back all its
   writes. Expired records are authenticated before normal expiry cleanup.
4. Check envelope key-ID counts with a bounded offline SQL query that returns
   only IDs and counts, never payloads:

   ```sql
   SELECT json_extract(payload, '$.kid'), COUNT(*) FROM discord_oauth GROUP BY 1;
   ```

5. Once no live record needs the old key, start all application processes with
   the same keyring. Remove old keys from the **live** keyring only after a
   verified rotation, retaining protected recovery copies for old database
   backups until their retention expires. Restore an old database only with
   its required keyring. Never restart a plaintext-writing image for rotation.

Key rotation does not revoke OAuth consent or undo exposure of tokens in a
previous compromise. Such an incident also requires appropriate Discord-side
revocation and explicit session recovery decisions.

## Cryptographic evolution

Envelope version, purpose and algorithm are explicit and authenticated. Future
algorithms require a reviewed implementation/version; unknown versions fail
closed. AES-256-GCM is the at-rest primitive here. There is no application key
exchange or signature operation needing ML-KEM or ML-DSA in this change. Future
post-quantum transport/key-management work can retain the versioned data boundary
without exposing grants to workers or inventing a new approval system.
