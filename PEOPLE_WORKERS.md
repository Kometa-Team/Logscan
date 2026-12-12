# People processing protocol

<!-- cspell:words RGBA preimage preimages Unraid kometatest -->

This is the Logscan control plane. It never loads AI models, executes worker
commands or publishes images. Human ownership comes from Discord; a machine lease
cannot claim People work or approve an artifact. The source contract remains
`source-only-1000x1500-v1`: RGB JPEG and RGBA PNG at 1000 by 1500, for
`People-Images-1500` and `People-Images-transparent-1500` respectively.

## Deployment and dependencies

This increment builds on current main, including encrypted bot-free OAuth (#133)
and independent ownership verification (#136). It can run without an
AI worker; processing stays queued until an eligible worker connects. It is not
an end-to-end processing deployment by itself. The review UI follows separately.
Do not deploy any increment without separate authorization.

Install the updated requirements (Pillow 13.0.0). There are no new environment
variables: existing Discord OAuth, encryption keyring, guild/role settings, session secret and
`SCAN_STORE` remain required. Tables, indexes and triggers are added to the existing
`dedup.sqlite3` once at startup. No external database or migration command is needed.
Existing records, requesters and claims are retained. Job status reads are read-only.

Artifacts live under `SCAN_STORE/people-artifacts`, on the same durable local volume
as SQLite. The directory must support regular files, exclusive hard links and
atomic filesystem operations. Symlink/reparse substitutions fail closed. Do not
place this volume on an unqualified network filesystem or share it with workers.
Files are content-addressed, fsynced and never overwritten. The initial storage
budget is 2 GiB including interrupted writes; reaching it stops admission/upload
until an operator reviews retention. There is no automatic destructive cleanup.
No AI weights or model caches belong on the small Logscan host.

## Operator commands

Run inside the existing Logscan environment on the control-plane host. Use
`py -3.13 -m flask` in Windows PowerShell, or the isolated environment's
`python -m flask` on Linux, followed by:

```text
--app logscan_web.app people_jobs register-worker --name worker-label --high-memory --candidate-recovery
--app logscan_web.app people_jobs worker-status WORKER_ID --disabled
--app logscan_web.app people_jobs rotate-worker WORKER_ID
--app logscan_web.app people_jobs worker-status WORKER_ID --enabled
--app logscan_web.app people_jobs worker-head-chop-override WORKER_ID --enabled
--app logscan_web.app people_jobs queue-status --paused
--app logscan_web.app people_jobs queue-status --running
```

Registration and rotation emit a random credential once. Store it as a private
worker secret; do not include it in screenshots, logs, shell history or Git.
Only its SHA-256 is stored in SQLite. Disabling a worker revokes its secret and
fences its live attempt immediately. Rotation preserves worker identity and enabled
status; enabling alone never revives a revoked secret. Capabilities are assigned by
the trusted operator, never by polling requests. Register `high-memory` only after
qualifying the worker's bounded memory allocation. Initial jobs require CPU,
high-memory and People source processing capabilities.

The head-chop exception capability is opt-in and must only be enabled after the
matching worker implementation is installed and qualified. It lets a Maintainer
authorize one previously evaluated, verified TMDb photo from a quality-review
result, whether the outcome is `exhausted` or `requires_review`. The recorded
candidate must have failed head-chop while passing both color and alpha checks.
`requires_review` does not establish that all alternatives were discovered.
The picker identifies saved evaluated photographs and offers their exact saved
bytes when their TMDb provenance can still be verified. A current TMDb photo at
the same path may contain different bytes; it cannot inherit the earlier QA
decision. If saved provenance or the source blob is unavailable, choose a
different current TMDb photo and run quality checks again.
The exact result revision and source hash are recorded; color and alpha checks
remain mandatory. The resulting head-chop failure remains visible and does not
approve or publish the output. Unsupported workers cannot lease these jobs. An
exception at the head of the queue waits for a capable worker; cancel it to unblock
the queue if necessary. The command also accepts `--disabled` when the worker has
no active lease.

This version migrates the input uniqueness index so an authorized exception can
retain its earlier result while reprocessing the same source. Before rollback to
an older Logscan version, stop admissions and workers and restore a consistent
database and artifact backup taken before any exception jobs were admitted; older
versions do not understand exception jobs. Restoring a backup loses changes made
after it, so review the operational impact before doing so.

### Planned Logscan-first rollout on kometatest

These commands are for an operator after review and merge, not automatic deployment.
Replace `MERGE_SHA` with the reviewed follow-up PR's actual merge commit; a squash
merge has a different SHA from its PR head. Confirm the configured Compose service
is `logscan` and the configured scan store is local persistent storage. Keep the
queue paused throughout the server update and worker replacement.

```bash
set -euo pipefail
cd /opt/logscan
compose=(docker compose --env-file /opt/logscan/.env -f /opt/logscan/compose.yml)
test "$(git branch --show-current)" = main
test "$(git rev-parse --abbrev-ref --symbolic-full-name '@{upstream}')" = origin/main
test -z "$(git status --porcelain)"
git fetch origin main
git merge-base --is-ancestor MERGE_SHA origin/main
"${compose[@]}" exec -T logscan python -m flask --app logscan_web.app people_jobs queue-status --paused
```

Wait for the active attempt to finish. The following check must print `0` and
exit successfully before stopping the container; if it does not, investigate
the active or stale lease rather than revoking it or consuming another attempt.

```bash
"${compose[@]}" exec -T logscan python -c 'import os,sqlite3,pathlib,sys; p=pathlib.Path(os.environ.get("SCAN_STORE","/data/scans"),"dedup.sqlite3").resolve(); c=sqlite3.connect(p.as_uri()+"?mode=ro",uri=True); n=c.execute("SELECT count(*) FROM people_jobs WHERE status=\x27leased\x27").fetchone()[0]; print("leased jobs:",n); sys.exit(n != 0)'
```

Create a restricted backup outside the checkout and tag the current image before
the update. The service is stopped while the complete scan store (including the
SQLite database, WAL if present, and artifacts) is copied. The backup contains
private data and the copied `.env` contains secrets; protect and retain it as such.
The scan-store path below is read from the running container, not guessed from a
host path. Ensure the backup destination has enough space.

```bash
umask 077
backup_dir="/opt/logscan-backups/headchop-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$backup_dir/scans"
container_id=$("${compose[@]}" ps -q logscan)
test -n "$container_id"
scan_dir=$("${compose[@]}" exec -T logscan python -c 'import os; p=os.environ.get("SCAN_STORE","/data/scans"); assert p.startswith("/") and p != "/"; print(p)' | tr -d '\r')
old_image=$(docker inspect --format '{{.Image}}' "$container_id")
old_tag=$(docker inspect --format '{{.Config.Image}}' "$container_id")
case "$old_tag" in ''|sha256:*) echo 'Configured image tag unavailable; stop and investigate.' >&2; exit 1;; esac
rollback_tag="logscan-headchop-rollback:$(date -u +%Y%m%d%H%M%S)"
git rev-parse HEAD > "$backup_dir/git-sha"
printf '%s\n' "$old_image" > "$backup_dir/image-id"
printf '%s\n' "$old_tag" > "$backup_dir/image-tag"
printf '%s\n' "$rollback_tag" > "$backup_dir/rollback-tag"
docker image tag "$old_image" "$rollback_tag"
cp -a /opt/logscan/.env /opt/logscan/compose.yml "$backup_dir/"
"${compose[@]}" stop logscan
docker cp -a "$container_id:$scan_dir/." "$backup_dir/scans/"
logscan update
```

The normal updater pulls and rebuilds independently of the worker. Verify that
the running checkout contains the reviewed merge and the migrated database is
healthy; do not resume the queue if either check fails.

```bash
git merge-base --is-ancestor MERGE_SHA HEAD
"${compose[@]}" exec -T logscan python -c 'import os,sqlite3,pathlib; p=pathlib.Path(os.environ.get("SCAN_STORE","/data/scans"),"dedup.sqlite3").resolve(); c=sqlite3.connect(p.as_uri()+"?mode=ro",uri=True); assert c.execute("PRAGMA integrity_check").fetchone()[0] == "ok"; assert "override_of" in {r[1] for r in c.execute("PRAGMA table_info(people_jobs)")}; assert c.execute("SELECT 1 FROM sqlite_master WHERE type=\x27index\x27 AND name=\x27people_job_override_input\x27").fetchone(); assert c.execute("SELECT paused FROM people_queue_control WHERE id=1").fetchone()[0] == 1; print("integrity, migration and paused queue: OK")'
```

Only then switch the existing Unraid worker to the independently built and
qualified image containing `fc8b4406f5a24930560c344d0e386c45755eceb8` using
that deployment's own instructions. The current production worker deployment
path and Compose service are not established by this repository; do not use the
staging qualification Compose file as a production substitute. Confirm the
worker identity and installed image, then explicitly grant that worker the new
capability and resume the queue (replace `WORKER_ID` with the verified ID):

```bash
"${compose[@]}" exec -T logscan python -m flask --app logscan_web.app people_jobs worker-head-chop-override WORKER_ID --enabled
"${compose[@]}" exec -T logscan python -m flask --app logscan_web.app people_jobs queue-status --running
```

If the server update fails, keep the queue paused. Preserve the stopped or failed
container, the tagged previous image and the backup; investigate before retrying.
If the migrated database is readable and **no** exception job was admitted, an
operator can restore the previous image while retaining the paused database:

```bash
"${compose[@]}" exec -T logscan python -c 'import os,sqlite3,pathlib,sys; p=pathlib.Path(os.environ.get("SCAN_STORE","/data/scans"),"dedup.sqlite3").resolve(); c=sqlite3.connect(p.as_uri()+"?mode=ro",uri=True); n=c.execute("SELECT count(*) FROM people_jobs WHERE override_of IS NOT NULL").fetchone()[0]; print("exception jobs:",n); sys.exit(n != 0)'
old_tag=$(cat "$backup_dir/image-tag")
rollback_tag=$(cat "$backup_dir/rollback-tag")
docker image tag "$rollback_tag" "$old_tag"
"${compose[@]}" up -d --no-deps --no-build --pull never logscan
```

This restores the image, not the Git checkout: do not run `logscan update` again
until the checkout and intended version are reconciled. Verify the old service
and queue state before resuming. If the check cannot run or reports any exception
job, stop and use the coordinated restore process below.

After any exception job has been admitted, rolling back only the image is unsafe:
the older server does not understand the new job/index semantics. A consistent
database and artifact restore requires stopping the service and worker, restoring
the pre-update snapshot, and accepting the loss of all post-backup data. Plan and
authorize that recovery explicitly; do not overwrite production data blindly.

## Admission and transport

A claimant or Maintainer reviews and submits through the People processing
console using a photograph imported by Logscan from TMDb. Local photograph
uploads and the former direct multipart `POST /api/people/tmdb-ID/jobs` admission
are no longer accepted. If TMDb has no suitable photograph, add one on TMDb and
wait until it is available before reviewing again. The server re-verifies
membership, TMDb identity, ownership and both canonical inventories. Unknown
inventory is rejected. One active input per person, 100 queued/leased jobs
globally and 1,000 new inputs per owner in a rolling 24-hour window bound admission. Owner or Maintainer
can explicitly cancel an active job; cancellation fences outstanding uploads.
Existing jobs, immutable manifests, historical alternatives and results remain
available. Worker-discovered TMDb candidates must pass the fenced source
verification endpoint described below; arbitrary URLs and unverified
substitutions remain forbidden.

Selecting and staging a verified TMDb photograph does not require GitHub
inventory to be available. Both canonical repositories are independently checked
when reviewing and again when submitting. If verification is unavailable or
incomplete, retry the artwork check; staged photographs remain available until
their existing expiry. Unknown never authorizes processing or replacement.
Unsuccessful inventory lookups can be cached for five minutes; retries respect
the existing GitHub backoff rather than forcing new requests during a cooldown.

The People console can also list verified TMDb profiles for the exact claimed
person and stage an explicitly selected profile. The server checks that its
TMDb path belongs to that person, downloads the image itself and presents the
saved bytes for review. An explicit selection defaults to automatic recovery;
the reviewer can instead choose strict source. New jobs from these stages
include optional `source_provenance` (TMDb ID and path) in the hashed manifest;
the existing input SHA-256 remains the identity of the bytes delivered to the
worker. Older jobs have no such provenance and are not changed. No arbitrary
URL is accepted, and the reviewer-selected source still must pass required QA.

A current claimant or Maintainer can reject the exact completed result revision.
This records who rejected it while preserving the result and its evidence; it does
not approve, publish, cancel a job or submit a replacement. Choose a different
verified TMDb photograph, review it and submit it as a new job. The same source
bytes cannot currently be resubmitted with a different policy because the input
identity is immutable and unique per person. Existing queue limits and worker
quality checks continue to apply.

Owner/Maintainer status: `GET /api/people/tmdb-ID/jobs`. The immutable manifest binds
the exact TMDb ID, source hash, source contract, measured model hashes, canonical
repositories and inventory snapshot. This snapshot is not publication preimage
authority: README inventories cannot prove a TMDb-to-Git-blob mapping. Future
publication still requires verified exact preimages and a separate reviewed PR.

Workers use their own bearer credential and outbound HTTPS only:

| Endpoint under `/api/people-worker` | Purpose |
|---|---|
| `POST /lease` with `{}` | Atomically lease eligible work, or return a bounded polling delay |
| `GET /jobs/JOB/input` | Read that attempt's authenticated source bytes |
| `GET /jobs/JOB/inputs/INDEX` | Read a numbered source from its immutable recovery list |
| `GET /jobs/JOB/candidates` | Read submitted and append-only verified candidate identities |
| `POST /jobs/JOB/candidates` | Verify an exact-person TMDb profile path and physical-byte hash |
| `POST /jobs/JOB/heartbeat` | Renew within the finite attempt deadline |
| `POST /jobs/JOB/failure` | Record a bounded failure outcome |
| `POST /jobs/JOB/result` | Upload both image files and JSON processing evidence |

All attempt operations require `X-People-Lease`. A lease response includes worker
ID, unique token, attempt number, expiry, immutable manifest and its hash. The
server independently re-verifies the submitting human's guild membership through
their encrypted OAuth grant before leasing. Only a server-side hashed grant
reference is bound to the job; neither that reference nor OAuth credentials reach
workers. Ordinary browser logout ends the web session immediately, including a
copied old cookie, but retains a queued dispatch's encrypted grant under a fresh
server-only reference. This move, associated-data re-encryption and browser-reference
deletion commit atomically; no old cookie can regain access after rollback.
If a refresh is in flight, logout or reauthorization returns a retryable 503
without acknowledging completion. Retry after refresh finishes; rotated tokens
are not discarded or copied while a refresh lease is live.
It does not mean "cancel the work I already dispatched." Reauthorization also
does not erase that durable dispatch. Access-token refresh remains fenced and
never resurrects the ended browser session. The grant's existing absolute 30-day
lifetime still applies; a five-day queue delay does not itself invalidate it.
Expired grants, revoked consent, missing keys and Discord errors fail closed.
Re-submitting the same exact input after reauthorization can refresh
the binding without changing the immutable job. No Discord bot is required.
A departed owner's queued
job can be cancelled by a verified Maintainer, without changing its owner.

Temporary Discord failures hold work in `queued`, consume no attempt and return a
retryable held response (`lease: null`, a safe `held` reason and polling delay).
This is HTTP 200 for an authenticated worker, not a bad worker credential. An
invalid or revoked worker credential still returns 401/403. A valid worker must
not exit merely because a human dispatch needs recovery. Membership removal or dispatching Maintainer role removal
denies a new lease; restoring service alone never overrides a denial. Cancel a job
to revoke its processing authority and fence a running attempt. Revoking Discord
consent also blocks subsequent leases. A lease already issued may finish within
its bounded deadline: browser logout, a later role change or a temporary outage
does not silently reinterpret a valid processing attempt as human approval.
Cancellation and worker revocation fence it immediately. Every new submission,
cancellation and recovery requires fresh web authorization and CSRF. Approval and
publication remain separate operations. Do not retain these grants in plaintext
or give them to a worker; the existing encrypted keyring and backup rules apply.

Only **one globally active heavyweight job** is admitted, regardless of worker
count. Leases last 300 seconds, renew for at most 1800 seconds per attempt, and are
fenced after expiration, cancellation, revocation or rotation. No more than three
attempts run per job. Interrupted/time-out attempts can retry; deterministic OOM,
invalid output and failure outcomes stop in `dead` state. Dead inputs are retained
for inspection, not automatically requeued. A new source can be prepared after
terminal failure. This is at-least-once processing with fenced, idempotent results.

After investigating an infrastructure failure, a Maintainer can use **Retry
processing** to explicitly
create one linked recovery job for an original job whose final error is
`lease_expired`, `timeout`, `interrupted` or `oom`. Resolve the underlying worker
or memory problem first. The original job, its attempts,
events and candidate provenance remain intact. The new job has a fresh bounded
three-attempt budget and uses the same immutable input and processing policy;
its history links back to the original. A lease expiration alone does not prove
an infrastructure cause. Investigate before confirming this action. Recovery is
not available for quality results, invalid-output failures or an
already recovered job. Claims, current inventory, queue and daily limits are
rechecked. No QA, approval or publication step is bypassed.

Result uploads bind job/attempt, TMDb ID, full manifest hash, primary and selected
recovery input hashes, contract, expected model hashes
and exact output hashes. Logscan independently decodes the uploaded files, verifies
dimensions/formats and the production meaningful-alpha thresholds, and computes
its own hashes. A changed completed result is rejected. Model/source evidence is
still **untrusted worker testimony**, not remote attestation or human approval.
Processed never means approved or published. No publication credential is provided
to a worker. Responses are private and non-cacheable.

## Photograph selection and recovery contract

New jobs use **manifest version 2**, while the two pixel outputs retain
`source-only-1000x1500-v1`. `processing_mode` is an optional authenticated admission
field: `automatic_recovery` is the server default; `strict_source` forbids
substitution, discovery and preselected alternates. The server fixes the limits
and QA policy in the manifest. A duplicate source cannot change its policy.
An old manifest is never rewritten or silently granted new recovery authority.

One execution may evaluate the submitted photograph and **up to twelve** distinct
alternatives (including any preselected images). These are photograph candidates,
not the three infrastructure attempts. Candidate rejection neither requeues the
job nor increments its execution counter. The existing 30-minute execution ceiling
still applies. If insufficient time remains, report `requires_review` with all
evaluated evidence rather than misreporting catalogue exhaustion or choosing bad
artwork. Timeouts/crashes remain fenced execution failures.

Discovery, ranking, normalization, DDColor, BiRefNet, edge/head checks, face/crop
diagnostics and recovery all remain in the **Defaults-Image-Creation worker**.
Discovery must use `/person/{manifest.tmdb_id}/images`, not the legacy name-search
fallback in `recover_edge_chops.tmdb_candidates`. Never infer identity from a name.
The worker's separately configured TMDb credential is not a Discord, session or
publication credential, and must not enter model subprocesses or evidence.

For a discovered photograph, the worker posts only `{"path":"/profile.jpg",
"sha256":"..."}` to its leased job's candidate endpoint. Logscan does **not**
discover, rank or process candidates: it independently verifies that the proposed
path belongs to that exact TMDb person and that a bounded fixed-CDN fetch has the
claimed physical hash. This verification/staging fetch prevents an untrusted
worker from labeling unrelated uploaded bytes as a TMDb photograph. Fixed hosts,
strict paths, no redirects/proxies, response bounds and deadlines apply. A single
verification slot and at most 26 upstream checks per job bound failures as well
as successful candidates. Unavailable verification cannot authorize a source.

Verified bytes and provenance are appended once, with their TMDb ID, path, hash
and verification time. The original manifest/hash is unchanged. Enumerating
`candidates` returns their durable order; `inputs/INDEX` serves only those exact
bytes. Repeated verification is idempotent, changed bytes for a recorded path are
rejected, and cancellation/expiry/revocation fences both verification and its
commit. Human-supplied photographs remain labeled `submitted` or
`submitted_alternate`, not falsely described as independently verified TMDb bytes.

Every result requires `processing_outcome` (`succeeded`, `exhausted` or
`requires_review`) and ordered `candidate_evaluations`. Each evaluation has
`source_sha256`, `decision` (`accepted`/`rejected`), a bounded `reason`, and `qa`
states for `head_chop`, `color`, `alpha`, `face_crop` (`passed`, `failed`,
`unavailable`). Required head-chop checks run **after background removal** and on
the final output, using existing processing code; color and alpha must also pass.
The existing face/crop diagnostic remains report-only: findings and unavailable
detectors must be disclosed, never invented as a pass. The manifest explicitly
distinguishes required checks from this diagnostic. No algorithm runs in Logscan.

On success, the final evaluated candidate must be accepted and its hash must
equal `selected_input_sha256`. Earlier evaluations must be rejected. Both output
files and their exact hashes are required. If no candidate is acceptable, send
evidence **without output files**, with null selected source and empty output
hashes. Every registered candidate must be reported; `exhausted` refers to the
bounded available candidate set, not proof that TMDb has no other photographs.
Both unsuccessful outcomes enter durable **Requires review**, not infrastructure
failure or success. They consume no further execution attempt and cannot be
retried as an infrastructure error or overwritten with a defective output.

Result revision hashes cover source provenance, evaluation evidence and output
identities. `approval_binding` explicitly names the manifest, submitted source,
selected source and output hashes. An independent Maintainer approval binds those
identities to the exact completed revision; it grants no publication permission.
Worker QA remains untrusted testimony; provenance verification does not attest
that an AI model or quality check actually ran.

### Independent rollout gate

Existing workers cannot implement this contract merely by changing a label.
New jobs require operator-enrolled `people-candidate-recovery-v2` capability
(`--candidate-recovery`). Older workers cannot lease these jobs. Existing v1
queued inputs remain preserved and cannot be leased as v2; inspect/cancel them
under normal authorization rather than editing their manifests or histories.
An exact source with a different historical policy is intentionally rejected;
state migration/re-admission needs explicit operator review, not receipt rewriting.

The separate worker still needs: v2 lease validation; exact-ID bounded TMDb
discovery and registration; lazy candidate processing using the existing helpers;
ordered per-candidate QA evidence; strict-source enforcement; no last-defective-
candidate fallback; a no-output quality-result upload; and cancellation/heartbeat
coverage throughout discovery and processing. Its current three-input adapter is
**not compatible**. Keep that deployment independent and do not enroll it as v2.
Real CPU/model, memory/deadline, network/TLS and Unraid recovery qualification remain
required before claiming end-to-end readiness. No live processing or publication
is authorized by these server changes.

## Production verification and rollback

Before any separately authorized deployment, pause mutations and back up SQLite,
`people.json` and the entire artifact directory together. Resolve #129's pending
JSON projection before rollback. Verify local-volume durability/permissions,
Pillow availability, disk budget, real Discord membership checks and TLS/proxy
upload limits. Register disposable test workers with separate secrets. Verify one
lease across concurrent pollers, expiry fencing, disable/rotation, source hashes,
invalid upload denial, restart persistence and queue pause. Never use production
artwork or real publication operations for this test. Container and AI-worker
qualification are separate gates; a fake worker proves neither.

For rollback, pause the queue, disable/revoke workers and stop mutations. Preserve
all jobs, artifacts and histories. Revert to #129 only after no worker can upload;
that version ignores the new job tables but preserves them. Do not delete or
rewrite state to make an older release appear compatible. Restore an older backup
only with explicit authorization for the associated data loss. Partial artifact
writes remain unreferenced, and failed database commits are never acknowledged.
Exact source re-upload can restore a missing same-hash input, never overwrite
tampered bytes. Retention of orphan files requires later operator review.
