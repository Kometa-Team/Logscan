# People publication control plane

A verified Maintainer uses **Publish selected** or **Publish all eligible** to preview the automatically calculated repository plans. The preview shows planned PRs, file counts, approved bytes, paths and exclusions. Confirmation authorizes each exact approved revision and persists both sets of repository batches. If approvals, eligibility, or limits change, request a new preview. Approval and publication authorization remain separate. Existing artwork replacement requires a separate authorization contract.

## Batch limits

Logscan plans JPEG and PNG batches independently. The planner sorts by descending approved artifact bytes, then by canonical path and job ID, and puts each file in the first batch with room. The defaults are 100 files and 1,500,000,000 approved bytes per repository PR. Set `PEOPLE_PUBLICATION_BATCH_FILES` and `PEOPLE_PUBLICATION_BATCH_BYTES` on Logscan to lower those caps, with optional `PEOPLE_PUBLICATION_ORIGINAL_BATCH_*` and `PEOPLE_PUBLICATION_TRANSPARENT_BATCH_*` overrides. Maintainers can preview and confirm up to 2,000 people in one action.

The historical orchestrator's `update_people_repos.py` defaulted to a 1 GiB push ceiling and reserved the greater of 64 MiB or five percent. The later native Git publisher targeted 1,500,000,000 source bytes and checked the measured Git pack against 1,850,000,000 bytes. GitHub's single-push limit is 2 GiB. DIC writes individual Git blobs, then one tree, commit, ref and draft PR per sealed batch. The source-byte limit bounds the approved contents and the 100-file cap permits a complete PR files response. [GitHub push limit](https://docs.github.com/en/enterprise-cloud@latest/get-started/using-git/troubleshooting-the-2-gb-push-limit)

## Publisher protocol

Provision a distinct, randomly generated secret of at least 32 characters through `PEOPLE_PUBLISHER_TOKEN_FILE`. Keep the secret with Logscan and the independent publisher. Requests use `Authorization: Bearer <token>`. `POST /api/people-publisher/batches/lease` returns a repository batch with a fenced lease or a null batch when the queue is empty. Subsequent requests carry `X-Publication-Lease`. The older per-publication API supports existing singleton records.

Use `/api/people-publisher/batches/<id>` as the base path.

- `POST /heartbeat` renews the lease. `GET /artifacts/<publication>/<kind>` revalidates the person's approved binding and serves the approved output bytes.
- `POST /split` records per-person conflicts or lowers the file or byte cap. Logscan preserves the original scope and persists child batches before GitHub writes. The preview shows conflicts known to Logscan. The publisher reports live destination conflicts in batch and per-person status views.
- `POST /seal` binds each member's immutable Git blob identity after comparing it with the approved artifact. `POST /write-check` revalidates the fence and current approvals immediately before GitHub writes.
- `POST /results` records the shared GitHub observation and per-person receipts. A merged receipt binds the PR, merge commit, canonical path, exact default-branch commit and approved SHA-256. Before an individual completes, the publisher verifies both repositories' current bytes. Closed PRs require an explicit Maintainer retry. The original PR and audit history remain available when a person retries their target.

The standalone publisher is in [DIC PR #90](https://github.com/Kometa-Team/Defaults-Image-Creation/pull/90). Its GitHub credential is scoped to the two artwork repositories. GitHub maintainers review and merge the drafts.

## Publication needs attention

The Processing Console keeps completed processing, Maintainer review, approval, and readiness visible when GitHub publication needs attention. **Show publication status** lists each repository target's receipt state, current batch, and reported failure code. One target can have a verified merge while the other needs attention. A batch marked **Replanned** retains its original scope while eligible members move to child batches.

`publication_member_unavailable` comes from the [publisher's preflight check](https://github.com/Kometa-Team/Defaults-Image-Creation/blob/3b4f97fcc55897ac6672b27781d4edca865920a5/create_people_posters/publisher_batches.py#L194-L243). Logscan marks a member blocked when the same person's paired repository target has a recorded assignment error, or when the approved result binding fails validation. In an unsealed batch the publisher can exclude that member and replan the rest. A sealed batch with an unavailable member reports `sealed_batch_preflight_failed` for the batch.

For Adam Young (TMDb 2223768), the reported code is consistent with a failure on his paired JPEG or PNG target. The code alone cannot confirm that cause, and the production batch records were unavailable for this investigation. Check both assigned targets and the earlier failure events for a paired-target error or evidence of an approval integrity problem. A different person's assignment error does not directly set Adam's blocked flag.

After resolving the cause, a verified Maintainer can explicitly confirm **Retry publication**. This reuses the saved publication authorization and approved revision, and can resume a shared repository batch. Retries retain existing receipts. A closed PR or a target excluded from an unsealed batch can require a replacement batch for that target.

## Operational safety

Back up the SQLite database and artifacts consistently before deploying any schema change. New tables and triggers are additive. Preserve publication events, scope, and receipt data during rollback. Use synthetic approvals to qualify the reviewed pair before enabling publication.
