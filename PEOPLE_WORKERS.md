# People processing protocol

<!-- cspell:words RGBA preimage preimages -->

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
--app logscan_web.app people_jobs register-worker --name worker-label --high-memory
--app logscan_web.app people_jobs worker-status WORKER_ID --disabled
--app logscan_web.app people_jobs rotate-worker WORKER_ID
--app logscan_web.app people_jobs worker-status WORKER_ID --enabled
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

## Admission and transport

The owner sends a bounded JPEG/PNG `source` multipart file, with optional distinct
`alternate1` and `alternate2` recovery images, to
`POST /api/people/tmdb-ID/jobs`, with their signed Discord session and
`X-CSRF-Token`. The server re-verifies membership, TMDb identity, ownership and both
canonical inventories. Unknown inventory is rejected; historical style absence
does not authorize a new canonical input. No source URL, owner ID, target path,
shell command or processing configuration is accepted from the client. Filenames
are ignored. A duplicate input returns its original job without adding an attempt.
Recovery images are bound to the same immutable manifest; workers may not fetch
arbitrary alternate URLs or substitute an unlisted source. The primary input's
recovery list cannot be edited after admission. One active input per person,
100 queued/leased jobs globally and 20 new inputs per
owner per day bound admission. Owner or Maintainer can explicitly cancel an active
job; cancellation fences outstanding uploads. Cancellation never reassigns ownership.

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
attempts run per input. Interrupted/time-out attempts can retry; deterministic OOM,
invalid output and failure outcomes stop in `dead` state. Dead inputs are retained
for inspection, not automatically requeued. A new source can be prepared after
terminal failure. This is at-least-once processing with fenced, idempotent results.

Result uploads bind job/attempt, TMDb ID, full manifest hash, primary and selected
recovery input hashes, contract, expected model hashes
and exact output hashes. Logscan independently decodes the uploaded files, verifies
dimensions/formats and the production meaningful-alpha thresholds, and computes
its own hashes. A changed completed result is rejected. Model/source evidence is
still **untrusted worker testimony**, not remote attestation or human approval.
Processed never means approved or published. No publication credential is provided
to a worker. Responses are private and non-cacheable.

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
