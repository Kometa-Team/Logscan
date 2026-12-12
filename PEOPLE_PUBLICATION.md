# People publication control plane

This control plane is inactive until a separately deployed publisher is configured. Approval does not create a publication request. A currently verified Maintainer must explicitly authorize each exact approved revision; selecting multiple requests sends batches of at most 20, with a result per item. Existing approvals are not modified. Replacement publication is rejected until an explicit replacement-publication authorization is implemented.

## Publisher credential

Provision a distinct, randomly generated secret of at least 32 characters, readable only by the Logscan service, in a secret file. Set `PEOPLE_PUBLISHER_TOKEN_FILE` to that file's path in the Logscan container. Never place this credential in the browser or on the AI worker. Rotate it by replacing the file; all previous credentials immediately stop working. No publisher is deployed or enabled by this change.

## Protocol

The service authenticates with `Authorization: Bearer <token>` and sends `POST /api/people-publisher/lease`. The response contains one publication and a short-lived lease; if the queue is empty, it returns null. Use `X-Publication-Lease` on the following requests. The token fences stale attempts. `POST /api/people-publisher/<id>/heartbeat` renews a live lease. `GET /api/people-publisher/<id>/artifacts/original` and `/transparent` return only the approved, integrity-checked bytes. The publisher must independently verify SHA-256, source binding, both repositories' canonical names and collisions, and absence of existing content before creating any PR. Unknown inventory is never missing.

`POST /api/people-publisher/<id>/receipts` accepts a `targets` map keyed by `original` and/or `transparent`. Each receipt has `repository`, `path`, numeric `pr`, `state`, `merge_commit`, `merged_at`, `default_branch`, `default_commit` and `sha256`. The first receipt must have state `pr_open` and null merge/branch/hash fields. A subsequent `merged_verified` receipt must retain the same repository, path and PR, identify the merge commit and UTC merge time, and attest that the current `main` commit contains the exact approved SHA-256. Opening PRs alone is not publication. The publisher is trusted to obtain and verify GitHub's PR and default-branch observations; this API cannot independently verify GitHub. Both target receipts must be merged and verified before Logscan marks Published. Receipts release the lease, and waiting/partial requests can be leased again for reconciliation. A failed request may be reported with `POST /api/people-publisher/<id>/failure` and a bounded, non-secret `code`; a Maintainer can explicitly retry. After a lease expires, a new lease may resume the same immutable publication, preserving receipts and fencing its predecessor.

The publisher must use a GitHub credential scoped to the two image repositories, create PRs rather than changing default branches, never force-push or merge PRs, and treat collisions, unknown inventory, closed PRs and unexpected branch content as failures. It must find existing PRs and preserve successful work after interruptions. This control-plane PR does not supply that publisher.

## Operational safety

Back up the SQLite database and artifacts consistently before deploying any schema change. New tables and triggers are additive; existing jobs, approvals, claims, and artifacts are retained. Keep publication event and receipt data during rollback. Review and qualify the independent publisher and full mocked and synthetic integration before enabling its credential or submitting real publications. Never use production approvals for synthetic testing.
