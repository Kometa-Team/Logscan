# People identity, avatars and membership diagnostics

This follow-up to PR #133 restores the real Discord avatar through
`GET /support/avatar` and makes People membership failures visible. It is
independently deployable on current Logscan main; it does not depend on the
Phase 1B queue or worker changes in PR #130.

## Why a signed-in account can lack Claim work

Previously, optional People membership checks caught authorization errors and
silently omitted `ownership_visible` and `can_claim`. Signing in proves account
identity, not current guild membership. `actions_enabled` controls Maintainer
Check/Exclude/Flag actions only: a verified Contributor can claim work while
that flag is false.

### Poster polling and disappearing claim controls

The reported transition is reproduced with TMDb 4705772 in an isolated fixture:
an authorized repository-progress response includes `can_claim`; an injected
network timeout on the completion response omits all ownership fields while
the durable owner remains null. The renderer then rebuilds the card without
the claim control. An HTTP 429 or an active refresh lease produces the same
authorization transition. This demonstrates the failure mechanism; it does
**not** establish that the production incident was rate limiting. There is no
completion-specific rule revoking Contributor eligibility. Poster refresh and
guild verification were unnecessarily coupled by one Discord call per poll.

Only `GET /api/people?background=1` now reuses a successful membership preview
for at most 60 seconds per application process (bounded to 128 sessions).
Every request still authenticates/decrypts the live grant. The preview is bound
to the opaque session, access-token fingerprint, OAuth application, guild and
configured role set, and stops before token refresh is due. A missing grant,
refresh in progress, decryption failure, changed identity/configuration, or
expiry prevents reuse. `authorization.verification` distinguishes `current`
from `recent` verification. Other reads, sign-in and every mutation retain fresh
checks. A fresh check invalidates the old preview before contacting Discord;
no client parameter can enable this display cache for a mutation. Membership
or role removal can remain visible for up to 60 seconds on read-only polling,
but never authorizes a claim or maintenance action.

When verification temporarily fails, the browser retains only clearly marked
last-verified ownership details for the same displayed TMDb item. Claim and
maintenance controls are paused, and no absent ownership field is interpreted
as an ownership change. Successful re-verification replaces those details with
current data; anonymous, reauthorization-required and membership-denied states
clear them. This preview is in page memory only and never supplies mutation
authority. Guild/refresh HTTP failures log only their stage and numeric status
(for example `People guild membership failed: Discord HTTP 429`), allowing
operators to distinguish observed rate limiting from other causes without
logging credentials, user IDs or upstream response bodies.

The existing OAuth flow already requests exactly `identify guilds.members.read`.
Legacy identity-only sessions must repeat consent; login state, CSRF tokens and
People data survive this transition. Each protected mutation checks current
guild membership and roles through Discord. Access-token refresh remains
encrypted, atomic and fenced; revoked grants require reauthorization. Cached
login roles never authorize claims or Maintainer operations.

People list/search responses and authorization errors now include a minimal
`authorization` object. It contains no Discord IDs, credentials, role IDs,
upstream response bodies or encryption configuration:

| State | Meaning and next action |
| --- | --- |
| `anonymous` | Public browsing and anonymous requests remain available. |
| `verified` | Verified guild member; Contributor is true. Polls identify recent versus current verification. Maintainer reflects configured roles, independently of claim eligibility; mutations always check current roles. |
| `reauthorization_required` | Missing/expired grant, old identity-only session, revoked credentials or missing consent. Use **Verify Discord membership**, complete consent and retry. |
| `membership_denied` | Discord reports no current Kometa guild membership, or membership screening is incomplete. Join/complete screening before retrying. |
| `service_unavailable` | Discord timeout, rate limit, refresh in progress, storage I/O failure or malformed upstream data. Retry later; mutations remain denied. |
| `configuration_unavailable` | Administrator must check the configured guild and OAuth application secret. |
| `credential_storage_unavailable` | The server cannot authenticate/decrypt stored grants. Restore the correct keyring/access; do not delete grants, rotate keys blindly or ask users to replace valid sessions. |

These are diagnostic results, never client-supplied authority. Failures produce
fixed reason codes in server logs without exception details. No production
connection was used to inspect the affected account: the exact live cause is
not established until the operator checks this safe diagnostic state. A missing
bot token is irrelevant to this OAuth authorization path.

## Avatar security and caching

The header retains its existing layout and uses the same-origin
`/support/avatar` URL. The endpoint accepts no parameters or account selector,
requires a live opaque session grant, and rejects cross-site image requests.
Anonymous requests receive a generic PNG with HTTP 401. Authenticated failures
receive the generic PNG without exposing failure details.

On a cache miss, the server retrieves `/users/@me` with the encrypted grant's
access token and checks its identity against that grant. Only a numeric account
ID and a strictly validated Discord avatar hash can form the fixed
`https://cdn.discordapp.com/avatars/.../*.png?size=128` URL. Neither value is
sent to the browser. CDN requests carry no OAuth credentials, ignore environment
HTTP proxies, reject redirects, and accept only HTTP 200 PNG responses from the
exact requested URL. Socket timeout is three seconds; streaming is bounded by
a five-second read deadline (a blocking read can consume its socket timeout),
256 KiB, and 512 pixels per dimension. Only single-frame PNGs decode; Pillow
re-encodes pixels to at most 128 pixels per dimension without metadata.
Animated avatars use a static PNG; image processing quality elsewhere is unchanged.

Responses use `private, no-store`, `Vary: Cookie`, `nosniff`, and a restrictive
content security policy. A bounded per-process cache holds only sanitized pixels
for 60 seconds, with at most 128 session entries and four concurrent fetches.
Every hit checks the current grant and every response rechecks refresh/logout
fencing. This identity-image cache never supplies guild or role authorization.
Logout revokes access to cached pixels. Existing sessions need no schema change
or new consent solely to obtain an avatar.

## Deployment verification and rollback

No database migration, new OAuth scope, environment variable or encryption key
is introduced. The application adds the pinned Pillow dependency; rebuild the
normal application image. Keep the existing keyring separate from the persistent
`/opt/logscan/data` directory and backups as documented in
[OAUTH_CREDENTIALS.md](OAUTH_CREDENTIALS.md). The operator-confirmed production
Compose file is `/opt/logscan/compose.yml`, container `logscan-logscan-1`, with
the host data directory mounted at `/data`. No deployment is performed by this PR.

After an operator-approved deployment:

1. Check anonymous People browsing/request behavior and absence of ownership
   fields. Opening `/support/avatar` anonymously must return a generic PNG/401.
2. Sign in, check the avatar in desktop/mobile headers, and inspect the People
   response's `authorization.state` only. Do not copy cookies, tokens, complete
   account payloads, database contents or key files into logs or issue reports.
3. If reauthorization is required, follow the visible link and accept the
   existing membership scope. Verify a requested, unclaimed item offers Claim
   work to a Contributor even when `actions_enabled` is false. A Maintainer
   retains Check/Exclude/Flag. Claims still require CSRF and fresh membership.
4. If credential storage is unavailable, check secret-file readability and
   whether the configured keyring matches the deployment's saved grants. Never
   print the secret or replace it with a newly generated key to troubleshoot.
5. A failed membership lookup must show an explanation and deny mutations.
   Confirm no Discord IDs or CDN URLs appear in HTML, public JSON or avatar
   response headers. Sign out and confirm the avatar is no longer accessible.

Rollback means restoring the previous application image while retaining the
same database, volume, OAuth application and keyring. No data rollback is needed:
this PR changes no persisted schema or grant format. Stop rollout if avatars
can select another account, credentials/IDs leak, or authorization accepts stale
roles. Live Discord consent, production key-file access and real mobile rendering
remain operator verification steps; mocked regression tests cannot qualify them.
