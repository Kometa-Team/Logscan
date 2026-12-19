# Logscan host management CLI

The host CLI manages the existing `/opt/logscan` Compose deployment and can also
manage the People publisher on the same host. The AI worker has its own
`people-worker` CLI. The commands below require the
appropriate host administrator privileges. They are not deployment steps run by
the repository or CI.

## Install or upgrade the CLI

First make a verified backup using the currently installed management CLI, and
review the repository change. After the checked-out `main` contains this script,
install it with:

```bash
sudo bash /opt/logscan/scripts/logscan install
```

Installation syntax-checks the checked-out script, stages it in the target
directory, atomically replaces `/usr/local/bin/logscan`, and verifies the installed
bytes. If replacement or its verification fails, it attempts to restore the
previous CLI. It does not touch `/opt/logscan/.env`, either Compose file, or the
persistent data directory. A failed rollback reports the saved previous-copy path.
The host needs Bash, `flock`, GNU core utilities and permission to write the target
directory. Install only from a checkout that has been reviewed.

## Check storage and configuration

Use `sudo logscan status` to see the number of backup directories, actual
backup storage usage, and free space on the backup filesystem. The status
includes the ten-backup automatic retention policy and the configured
Poster Studio availability, secure cookie and Discord support role settings
from `/opt/logscan/.env` (or their defaults). Edit the deployment's `.env`
to change those settings and recreate the service to apply them. The command
reports configured values without displaying credentials.

Backup and update also print the storage summary after retention runs. Run
`sudo logscan cleanup` to apply retention immediately without restarting services.

## Back up and update

```bash
sudo logscan backup
sudo logscan update
```

Both commands use the same host lock without waiting. Backup checks available space,
stops the `logscan` Compose service, and archives `/opt/logscan/data`, `.env`,
`compose.yml`, the installed CLI, and `compose.yml.pre-oauth` if present. It
checks the archived SQLite database inventory, SQLite integrity and the archive
SHA-256, restarts the service, and checks the application's local HTTP capabilities
endpoint inside the container. If stopping, archiving or verification fails, it
attempts to restart the service. Failure to restart is reported for manual action.

The 256 MiB safety margin, apparent-size estimate and per-entry allowance are
conservative estimates, not a guarantee against concurrent disk consumption.
The CLI stops the Logscan Compose service only; operators must stop any other
writers to the data directory before relying on a consistent snapshot. Symlinks,
hard links and special files in the archive are rejected. Verification extracts
data to a private temporary directory on the backup filesystem; an interrupted
process may leave a private `.verify-*` directory there for operator review.

After a verified backup and healthy restart, update runs `git pull --ff-only`,
rebuilds and starts the `logscan` service, verifies HTTP health again, then
installs the newly checked-out CLI. It does not remove orphan containers. If Git,
build, health, or CLI installation fails, the command reports failure; it does
not automatically reset Git, restore data, or roll back the application image.
The prior CLI is retained or restored if its installation fails. Inspect the
service and the saved backup before deciding how to recover.

The health check requires Docker's health status to be healthy or absent and a
successful response from `/api/capabilities` inside the service container. A
running container or absent Docker health check alone is not sufficient. This
checks the local application endpoint, not public DNS, the reverse proxy, OAuth,
or every application feature.

## Manage the People publisher

For the existing `/opt/people-publisher` Defaults-Image-Creation checkout,
the CLI uses `.env`, `create_people_posters/publisher/compose.yml`, and the
`publisher` Compose project. Opt in by creating the pin file below as the
host administrator. Use the full DIC commit SHA reviewed for compatibility with
the Logscan version being deployed. This example pins the current DIC checkout.

```bash
publisher_revision=$(sudo git -C /opt/people-publisher rev-parse --verify HEAD) &&
  printf '%s\n' "$publisher_revision" | sudo tee /opt/people-publisher/logscan-publisher-revision >/dev/null
```

Backup adds the publisher Compose file, environment file and revision pin to
the private archive. It records the checked-out source commit and the actual
container image ID and state in `publisher-state.txt`. Logscan stores
publication state and receipts in its own data directory. Protect the separately mounted publisher token files or arrange to issue replacement tokens. The backup
excludes token mounts and Docker image layers.

Update fetches DIC `main` and builds the pinned commit after confirming it is
reachable from that branch. It runs an offline image smoke test before pausing
a running publisher. After Logscan passes its HTTP health check, the CLI
applies the new image and checks Docker state if the publisher was running.
An existing stopped publisher stays stopped, and an absent publisher
container stays absent. These checks leave GitHub token validation to the
operator and do not perform a test publication.

If staging fails, the previous container keeps its existing state. If update
fails after pausing a running publisher, check Logscan health and revision
compatibility before starting the publisher manually. Check the saved backup
and image ID when recovering the previous deployment. The CLI does not revert
either checkout or restore a database as part of recovery.

## Verify and retain backups

Backups are private directories under `/opt/logscan-backups`. Each successful
backup includes `logscan.tar`, `logscan.tar.sha256` and `manifest.txt`. To
recheck the checksum, archive member safety and all archived SQLite databases:

```bash
sudo logscan verify /opt/logscan-backups/auto-YYYYMMDDTHHMMSSZ
```

The directory must be an immediate child of `/opt/logscan-backups`. Verification
does not modify the live data or compare the historical database inventory with
the current one. The checksum detects accidental changes; a checksum stored next
to an archive is not proof of authenticity. Protect both from unauthorized
modification and do not restore untrusted archives.

The CLI retains at most ten directories in the backup root, including manual,
legacy and incomplete backups. It prefers the newest checksum-verified backups
and fills any remaining slots with the newest unverified copies. Backup and
update reserve a slot before creating an archive, and failed backup attempts
are cleaned up. Status reports the total, automatic and other directory counts.
Run `sudo logscan cleanup` to apply the limit without restarting services.
Keep archives that require longer retention outside the CLI backup root.

**The separately mounted Discord OAuth keyring is not included in the archive.**
Back it up and protect it separately as described in
[OAuth credential security](../OAUTH_CREDENTIALS.md). Other external secrets or
bind mounts are likewise outside this backup. Losing the keyring can make saved
OAuth credentials unusable after restoration.

## Restore data after an incident

Select a trusted backup and run `logscan verify` first. Stop all writers and
arrange a maintenance window. The following example preserves the current data
directory instead of deleting it; replace the backup path before running it:

```bash
backup=/opt/logscan-backups/auto-YYYYMMDDTHHMMSSZ
if sudo logscan verify "$backup" && cd /opt/logscan &&
   sudo docker compose --env-file /opt/logscan/.env -f /opt/logscan/compose.yml stop logscan; then
  previous="/opt/logscan/data.before-restore-$(date -u +%Y%m%dT%H%M%SZ)"
  if test ! -e "$previous" && test ! -L "$previous" && sudo mv -T -- /opt/logscan/data "$previous"; then
    if sudo tar -C / -xpf "$backup/logscan.tar" -- opt/logscan/data; then
      sudo docker compose --env-file /opt/logscan/.env -f /opt/logscan/compose.yml start logscan
    else
      echo "Extraction failed; keep the service stopped and inspect both data copies."
    fi
  else
    echo "Data preservation failed; no extraction was attempted."
  fi
else
  echo "Verification or service stop failed; no data was moved."
fi
```

Do not continue to extraction if the move fails. Check the container logs and
the application endpoint before returning the service to use. The existing
`.env` and Compose files are deliberately left in place; restore configuration
or the separately backed-up keyring only after reviewing their compatibility and
permissions. Keep the preserved data directory until recovery is verified.
If extraction or startup fails, keep the service stopped and investigate; do not
delete either data copy. Restoring an old database may discard changes made after
that backup, including People jobs and audit records.
