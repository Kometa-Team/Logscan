# People Processing Console

<!-- cspell:words retarget Unraid -->

## Review and integration plan

The existing `/people` page is the distributed processing entry point. This does
not duplicate the independent local poster studio in Defaults-Image-Creation #83.

1. Logscan #130 is merged into `main` at
   `d49a40c3926a879aae46e8f4ae1314275844892a`. Its tree exactly matches the qualified
   queue head `cf214010c294af5d5bcd96e78b507c6a0a9ec371`: fenced leases, immutable
   inputs/results, authenticated worker polling, private artifact storage and
   encrypted bot-free OAuth authority. Browser logout and dispatch revocation
   have separate lifetimes.
2. Review this console increment against current `main`: Maintainer inventory and
   filtering, private staged sources, reviewed bulk admission, individual owner
   preparation, cancellation, retry and renewed dispatch authority. It uses the
   same job store and worker protocol, without another queue or processor.
3. PR #137 now targets `main`. The integration merge preserves the full console
   implementation and records the merged queue ancestry; its diff contains only
   the console increment. No automatic merge or deployment. Keep the
   Defaults-Image-Creation remote worker on its separate branch/PR.

This PR was initially stacked on `codex/people-worker-queue`, with explicitly
dispatched exact-head CI evidence. Its current `main` base now triggers the
ordinary PR workflow. Require those attached checks at the final head before
merging; historical manual runs do not replace them. No workflow, event policy
or repository setting needs to change.

The separate worker retains the `source-only-1000x1500-v1` pixel outputs; new jobs
require manifest version 2 and the candidate-recovery capability described in
`PEOPLE_WORKERS.md`. Existing three-input workers are not compatible. Outbound
HTTPS endpoints remain the transport; no inbound connection to Unraid is required. Logscan
does not contain DDColor/BiRefNet, model weights or a rendering studio. Workers
receive no Discord credentials, browser secrets or GitHub publication credentials.

## Operator workflow

After current guild/role verification, Maintainers can open **Processing Console**
on `/people`. Search matches request names, TMDb IDs and claimant display names.
Claim, queue status and recorded-profile filters apply before pagination. There
are 25 rows per page. Recorded profile/inventory data never proves present-day
asset absence; Unknown stays Unknown until independently checked at review.

**Review existing artwork** checks both current canonical inventories. A
Maintainer may explicitly select replacement of a complete pair; the review and
admission recheck the same inventory, and processing does not alter either
repository. If only one artifact exists, processing is blocked: the current
worker always generates a pair and cannot yet generate only the missing output.
Historical repository images are not Logscan approvals.

Verified Contributors can open **Manage claims** to search and select requests
across pages. Maintainers use the same selection controls in the console. Claim
and unclaim actions report each result; unclaim affects only the current user's
work. A Maintainer may separately confirm release of another user's exact claim.
An active queued or leased job blocks release and is never cancelled by it.
Ownership changes and their replay keys are recorded in SQLite, while existing
job records and the append-only ownership history remain intact.

Select individual requests, the current page or every filtered result across
pages (at most 100; narrow the filter above that limit). Selection survives page
changes. Changing filters clears selection. Admission requests contain at most
20 people; a larger reviewed selection is submitted in sequential bounded
batches. There is still only one globally active heavyweight worker job, a
100-active-job queue limit and the existing per-owner daily admission limit.

For each claimed request, optionally stage a JPEG/PNG upload of at most 20 MiB.
Otherwise review imports the profile returned by the server's verified TMDb
lookup. The client supplies only a TMDb ID or private stage reference, never a
fetch URL, path, owner, role or publication target. Imports use a fixed HTTPS
TMDb CDN host and strict profile paths, no redirects/proxies, bounded reads and
deadlines. Images are decoded with bounded dimensions, formats and concurrent
validation slots. Files are private, content-addressed and hash-verified.

**Review selected requests** shows exact sources, hashes, claimants and the two
canonical inventory states. It does not enqueue anything or approve artwork.
Reviews are server-held, actor-bound and expire after ten minutes. Sources expire
after one day. Expiration removes eligibility, not underlying evidence or files;
there is no new destructive cleanup. Admission rechecks current authorization,
TMDb identity/name, both canonical inventories, claim ownership, source hash and
existing jobs. A changed claim or inventory requires another review.

The photograph policy is explicitly reviewed with the source: **Automatic
recovery** is the default and permits the worker to evaluate up to twelve
alternatives after the original fails required QA. **Strict source** forbids
replacement. Changing the policy invalidates the current review. Dispatch copies
only the server-held reviewed policy, not a client override. TMDb identity is the
person, not a promise that the initial photograph will be selected.

**Review processing evidence** shows the submitted photograph/hash, final selected
photograph/hash, an explicit substitution explanation, every evaluated candidate
with exact-person provenance and acceptance/rejection reasons, QA findings, final
Original JPEG/Transparent PNG previews, immutable result revision and the exact
source/output hash binding required for any later approval. Sources and outputs
are private, job-scoped and hash-verified. No arbitrary URL is rendered or fetched.
Head-chop findings refer to checks after background removal; face/crop remains the
existing report-only diagnostic. An unavailable detector is disclosed as such.
Model/QA testimony is untrusted evidence for the Maintainer, not attestation.

If all evaluated candidates fail, **Requires review** preserves evidence without
a selected defective photograph or output pair. This is separate from **Failed**
infrastructure attempts. There is no infrastructure retry button for a finalized
quality result; inspect it and stage a different source for fresh review instead.
Candidate rejection does not consume another of the three worker attempts.
Completed means processed, not automatically approved or published. A verified
Maintainer may approve the exact revision and source/output hash binding after
review. Approval is durable, and the read-only publication-ready projection
rechecks the stored artifacts. Publication is not implemented.

The console requires the updated #130 contract. Logscan can roll out with no AI
worker connected, but cannot be declared end-to-end ready until the separate
Defaults-Image-Creation adapter implements v2, stops its last-defective-candidate
fallback, discovers by immutable TMDb ID, and is qualified with real models and
Unraid cancellation/recovery over HTTPS. Neither server PR deploys that worker.
There are at most 120 unexpired staged sources and 30 unexpired reviews per
submitter, alongside the existing 2 GiB shared artifact-storage budget.

Maintainer dispatch preserves the actual Contributor claim. Immutable job owner
and original submitter records remain separate; renewals/retries append audit
events. Public APIs disclose neither Discord IDs nor OAuth references. A private
source thumbnail requires the live encrypted account session and that exact
stage's submitter; it grants no queue authority and avoids a Discord request for
every thumbnail. All queue mutations verify membership/roles freshly, with CSRF.

Contributors use **Prepare artwork** on their own claimed card. The same source
and review safeguards apply, with no Maintainer inventory or bulk access to
other owners' requests. Anonymous requests and existing claim operations are
unchanged. Neither Maintainers nor workers steal a claim through processing.

## Failure, lifecycle and recovery policy

| Situation | Result |
|---|---|
| Browser logout after dispatch | Invalidate the old browser reference; atomically retain the encrypted grant under a new server-only reference. Queued work can continue after fresh membership verification. |
| Logout during refresh | Retryable 503; no successful logout acknowledgment until the fenced refresh finishes and the account transition commits. |
| Access token expires | Logscan refreshes server-side using the existing fenced refresh lease; workers receive no tokens. |
| Grant cannot refresh, consent revoked, absolute 30-day expiry | Hold in Queued with no new processing attempt. Freshly verified owner or Maintainer must renew dispatch authority or cancel. |
| Membership or required dispatch role removed | Hold; sign-in alone cannot override current Discord denial. A new authorized Maintainer can renew the exact unchanged input. |
| Temporary Discord/key/storage failure | No lease. Safe held reason where available; no new attempt consumed. Restore service/configuration, then poll again. |
| Worker arrives several days later | No browser needs to be open. Check the retained grant and current roles before leasing; expired authorization stays held. |
| Already issued lease | May complete within its finite deadline. Browser logout or a later membership change is not retroactive artifact approval. Cancel or revoke the worker to fence it immediately. |
| Another Maintainer recovers a held job | Renew the exact input's dispatch authority with fresh OAuth and CSRF; preserve the owner and original dispatcher, append an audit event. |

Human authority failures return HTTP 200 with `lease: null`, a safe `held` reason
and `retry_after`; worker credential failures remain 401/403. This distinction
prevents a valid worker's bounded HTTP-failure supervisor from exiting just
because a human dispatch needs recovery. The preserved worker polls every roughly
15 seconds; respecting the optional longer server delay is a separate worker
improvement, not a prerequisite for transport compatibility. A held head job can
block FIFO progress; a Maintainer must renew or cancel it, rather than silently
skipping authorization. Console status stays Queued and shows its held reason.

Bulk commits are per person, not all-or-nothing. Each person's job and result
record commit together. A failure is reported without undoing other successes.
The browser keeps one idempotency key per reviewed batch; after an interrupted
submit, retry that same review/key. Concurrent retries cannot create duplicate
jobs or replace outcomes. Completed batch replay survives review expiry. For an
incomplete expired review, inspect existing jobs/results and review only remaining
work. `GET /api/people/processing/batches/BATCH` retrieves durable partial outcomes
for the original submitter or a verified Maintainer.

Queued/Processing jobs can be cancelled by the owner or a Maintainer, fencing
late results. Failed/Cancelled jobs have an explicit **Retry exact input** action:
verify the source hashes and current claim/inventory, preserve attempt history,
then authorize a new attempt. A deterministic OOM needs a suitably sized worker,
not repeated automatic retries. Manual retries share the original three-attempt
budget; it cannot be reset. After exhaustion, inspect the failure and prepare a
different source. This preserves compatibility with the existing worker's bounded
attempt contract. Completed output cannot be retried or overwritten.
The history view shows recent immutable events without account IDs.

**Completed means processed, not automatically approved or published.** A
Maintainer can approve the exact revision and source/output hashes after review.
The worker cannot initiate approval, and approval does not publish. The
authenticated read-only publication-ready projection exposes exact output URLs
and hashes for a later handoff, without exposing storage paths or writing to GitHub.

## Deployment, verification and rollback

This PR requires #130. It adds SQLite tables/triggers at startup, preserving
existing People records, claims, receipts and artifacts. There is no external
database, migration command, dependency or new environment variable. Existing
encrypted OAuth keyring, guild/role configuration and stable session secret are
required. It can run without workers, but that is not an end-to-end deployment.
Existing #130 jobs obtain original-dispatcher records from immutable admission
events at startup, before any renewal can occur; unavailable old display names
use a neutral label, never a substituted new dispatcher's identity.

Production paths supplied by the owner are `/opt/logscan/compose.yml` and
`/opt/logscan/data` mounted at `/data`. Verify the configured `SCAN_STORE` before
backup; do not mistake the host directory for the application's nested scan
directory. Keep the OAuth keyring outside that volume and its backups. No
production configuration or data is changed by this PR.

Before a separately approved deployment: pause the queue and mutations; back up
SQLite, People JSON and artifacts together; verify local-volume durability,
permissions and disk headroom. Use isolated disposable requests and fake workers
to check Maintainer/Contributor visibility, source limits, partial bulk outcomes,
fresh authorization failures, logout/refresh behavior, one active lease,
cancellation fencing and second-Maintainer recovery. Confirm no account IDs or
tokens appear in responses/logs. Real OAuth consent/refresh and an actual Unraid
worker over deployment TLS remain production verification gates. No such live
test, AI processing, deployment, approval or publication was performed here.

For rollback: pause and revoke workers first, stop mutations, preserve all queue
tables, audit rows, encrypted grants and artifacts. Rolling back this UI to #130
leaves additive tables intact. Rolling back the queue to pre-#130 removes its web
capabilities but must keep state/backups for recovery. Logged-out browser
references were physically deleted and cannot resurrect under the old reader.
Keep encryption keys available; do not restore stale databases or delete records
to force an older release to accept state. Backup restoration requires explicit
authorization for any data loss. No cleanup runs automatically.
