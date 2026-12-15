# Kometa Log Scanner

A Flask website that stores and scans Kometa and ImageMaid log files, presents
recommendations, creates opaque shareable result URLs, and maintains a unified
People Poster processing queue. Each scan result has a separate deletion token.

Log type is detected from content, including mixed Kometa/ImageMaid archives.
ImageMaid results include versions, modes, runtime, errors, and reported cleanup
counts and recovered space. Analytics groups default to closed accordions, and
the main page shows cumulative ImageMaid cleanup totals.

Identical extracted log contents reuse an existing, unexpired scan across web
and Discord uploads. Each uploader receives a new private management token and
can see their own signed-in upload. Removing an upload retains a shared scan
for its other uploaders; support can remove the entire scan. Expired or fully
deleted logs may be uploaded again. Reused scans do not increase aggregate
processed-log or cleanup totals. Anonymous aggregate totals survive retention
cleanup; log content and identities do not.

Kometa configuration schemas are checked hourly for the release channels used
by retained logs. A schema content change automatically revalidates all retained
Kometa logs on that channel and updates their saved schema findings and counts.
Validation during an upload or a result-page visit also wakes this background
check when it discovers a change. Unchanged schemas do not trigger another sweep;
failed validations are retried. If GitHub is unavailable, the cached schema remains
usable. Schema checks preserve source logs, share links, retention deadlines,
upload receipts, and aggregate statistics.

Schema validation version **8** forces retained Kometa logs to be revalidated on
startup, including results created before the recent upstream schema changes.
The upgrade checks GitHub even when the local schema cache is less than an hour
old. Deploy and restart the web service to apply this backfill.

Quickstart checks `/api/capabilities` before uploading ImageMaid logs. Update the
web service before enabling the updated Quickstart and Discord integration.

## Requirements

- Python 3.13
- Large archive members are extracted to disk and scanned with bounded memory; allow enough disk space for the 1 GiB extracted limit
- Supported archives: .zip, .7z, .tar, .tar.gz, .tgz, .gz, .tar.bz2, .tbz2, .bz2, .tar.xz, .txz, .xz, .tar.zst, and .zst
- Windows, Linux, or macOS

## Windows installation

Open PowerShell in the cloned `Logscan` directory:

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
Copy-Item .env.example .env
python -m logscan_web.app
```

This starts Flask's development server. Open <http://127.0.0.1:5000>.
Stop it with `Ctrl+C`.

To test with the same Windows WSGI server used for production-like deployments:

```powershell
waitress-serve --listen=127.0.0.1:5010 --threads=1 logscan_web.app:app
```

Then open <http://127.0.0.1:5010>. Using port `5010` avoids conflicts when
another local service already owns port `5000`.

If PowerShell blocks virtual-environment activation, run this once in the
current PowerShell window:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
```

## Linux or macOS installation

```bash
python3.13 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
cp .env.example .env
python -m logscan_web.app
```

Open <http://127.0.0.1:5000> and stop the development server with `Ctrl+C`.

## Environment configuration

The application loads `.env` from the current working directory for local
development. Real process environment variables take precedence.

- `LOGSCAN_API_KEY` authenticates automated log uploads. Generate a long random value.
- `DISCORD_CLIENT_ID` and `DISCORD_CLIENT_SECRET` identify a Discord application used for account sign-in.
- People and support authorization use Discord OAuth; no bot installation or `DISCORD_BOT_TOKEN` is required. Unrelated bot uploads and webhooks retain their existing configuration.
- `DISCORD_OAUTH_KEYRING_FILE` supplies the separate AES-256-GCM deployment keyring. See [OAuth credential security](OAUTH_CREDENTIALS.md) for generation, Compose secrets, backup and rotation. There is no generated startup key or plaintext fallback.
- `DISCORD_REDIRECT_URI` must exactly match the application's OAuth redirect; production uses `https://logscan.kometa.team/support/callback`.
- `DISCORD_GUILD_ID` is the Kometa Discord server ID.
- `DISCORD_SUPPORT_ROLE_IDS` is a comma-separated allowlist of support or administrator role IDs. Holding any listed role grants access.
- `LOGSCAN_SECRET_KEY` signs browser sessions. Generate a separate long random value and keep it stable across restarts.
- `LOGSCAN_SECURE_COOKIES=true` restricts support sessions to HTTPS in production.
- `LOGSCAN_POSTER_STUDIO_ENABLED=1` enables the identity endpoint for a same-origin Poster Studio deployment. It uses Logscan's current Discord session and the People Maintainer role check. Keep secure cookies enabled when using it.
- `TMDB_API_KEY` enables TMDb identity resolution, profile images, and trending people.
- `DISCORD_PEOPLE_WEBHOOK_URL` optionally announces newly discovered missing people.
- `SCAN_STORE` selects persistent storage. For local testing, `./data/scans` keeps data inside the checkout; the repository container example sets `/data/scans`. Verify the actual deployment value.

The unified People page is available at <http://127.0.0.1:5000/people> when
using Flask, or the equivalent path on the selected Waitress port.


The protected support inventory is available at `/support/logs`. In the Discord
Developer Portal, register the configured callback under OAuth2 Redirects.
Enable Discord Developer Mode to copy the server and role IDs. Sign-in requests
only `identify` and `guilds.members.read`. These scopes were already requested;
Logscan now retains the grant server-side so it can use Discord's
[`GET /users/@me/guilds/{guild.id}/member`](https://docs.discord.com/developers/resources/user#get-current-user-guild-member)
for fresh membership and roles on every People or support-authorized request.
Repeated checks share a lookup only within that HTTP request. There is no cached
role fallback when Discord is unavailable. Access tokens refresh before expiry;
an unexpected 401 permits one refresh and retry. Revoked grants, insufficient
scopes, mismatched identities and invalid refresh responses require sign-in again.
Rate limits, network failures and Discord outages deny mutations with a retryable
error. Community membership screening must be complete.

OAuth access and refresh tokens and immutable user IDs stay in a private
`discord_oauth` table in the existing `SCAN_STORE/dedup.sqlite3`. Cookies carry
only an opaque, random session reference; the database stores its hash. Grants
expire after 30 days and survive application restarts. Logout invalidates the
browser session immediately; an encrypted grant bound to queued processing may
remain server-side until expiry so logout does not cancel previously dispatched
work. See [the processing lifecycle](PEOPLE_WORKERS.md#admission-and-transport).
Concurrent refreshes are fenced across server processes; a stale
refresh cannot recreate a logged-out session. Logout does not revoke the entire
Discord application grant. Discord avatars use an authenticated same-origin proxy
so their CDN URLs and account IDs stay server-side. Authorization and durable requester attribution still
use the original immutable IDs internally.

OAuth grants are encrypted at rest using AES-256-GCM through PyCA cryptography,
with a separate 256-bit deployment key and a fresh 96-bit random nonce for each
write. Associated data binds each encrypted grant to its record, purpose and
expiry. Key IDs support rotation. Missing keys, wrong keys or tampering produce
a storage error; Logscan preserves the grant and never falls back to plaintext.
Restrict volume and backup access and keep encryption keys outside both. This
protects credentials in a stolen database, not a compromised running server.
Keep `LOGSCAN_SECRET_KEY` stable and enable secure cookies over HTTPS. Follow
[OAuth credential security](OAUTH_CREDENTIALS.md) before upgrading or rotating keys.

### OAuth deployment, existing sessions and rollback

This change is independently deployable; it does not require the worker queue
PR. Startup creates one additive table automatically; no People records, claims,
history or attribution are rewritten. Back up the complete scan volume before
upgrading. Existing signed-in sessions have no retained tokens: their identity is
moved server-side and they see **Verify Discord membership**. Reauthorization
preserves their CSRF token and other session state; failed or cancelled consent
leaves the existing session intact. Claims and authenticated requests remain
blocked until consent succeeds. Anonymous submission is unchanged.

Use the existing Client ID/Secret, guild, roles and exact registered callback;
configure the required separate encryption keyring. No bot invite is necessary. After deployment, with
the bot token unset, verify member login and Claim work, missing CSRF rejection,
reauthorization from an old session, and
anonymous requests. Confirm role removal and leaving the guild deny the next
protected operation, and a Discord outage cannot grant access. Exercise expiry
and refresh in staging without logging token responses or copying production
credentials. Public API payloads, HTML, browser cookies and application logs must contain
no OAuth tokens or immutable account IDs. Actual Discord consent/refresh needs
operator verification; automated tests use isolated API fixtures.
The separately authenticated bot-upload API keeps its existing private requester
attribution response for integration compatibility; public scan pages omit IDs.

Rollback the application image and keep the additive database table and complete
People data intact. Older code cannot consume opaque OAuth sessions, so users
must sign in again. Never roll back to a plaintext-writing PR #133 candidate.
Keep the encryption keyring for recovery. Earlier releases require the bot for People operations:
keep those operations unavailable during rollback unless the prior required
configuration is deliberately restored. Do not restore an older database over
new ownership history. To invalidate all retained OAuth sessions, stop all app
processes and delete only `discord_oauth` rows, then restart; users reauthorize.
Deleting local grants is not Discord-side consent revocation.

## Production

Do not use Flask's development server for a public deployment.

Linux production command:

```bash
gunicorn --workers 1 --threads 4 --timeout 900 --bind 0.0.0.0:8000 logscan_web.app:app
```

Windows production command:

```powershell
waitress-serve --listen=0.0.0.0:8000 --threads=4 logscan_web.app:app
```

One process is intentional because scan job status is held in memory.
Four threads keep status polling responsive while the single background scan
worker serializes memory-intensive scans. Put a reverse proxy and rate limiting
in front of a public instance.

## Docker

```bash
docker build -t kometa-logscan-web .
docker run --rm -p 8000:8000 \
  -e LOGSCAN_API_KEY=replace-me \
  -e TMDB_API_KEY=your-tmdb-api-key \
  -v logscan-data:/data \
  kometa-logscan-web
```

Open <http://127.0.0.1:8000>.

## Updating a Docker deployment

For the `/opt/logscan` host deployment, see the [management CLI guide](docs/logscan-management-cli.md) for verified backups, application health checks, installation and recovery.

From the directory containing the repository and Compose file, pull the
latest application version and recreate the container with a newly built
image:

```bash
cd /opt/logscan
git pull
docker compose up -d --build --remove-orphans
docker compose logs -f
```

The persistent `/opt/logscan/data` directory is not recreated or removed by
this process. Press `Ctrl+C` to stop following logs; it does not stop the
container.

## Saltbox deployment

The included `compose.saltbox.yml` follows Saltbox's Traefik template and
publishes the app at `https://logscan.kometa.team`.

```bash
sudo mkdir -p /opt/logscan/data
sudo chown -R 10001:10001 /opt/logscan/data
cd /opt/logscan
cp .env.example .env
openssl rand -hex 32
# Put that value in .env, then:
docker compose -f compose.saltbox.yml up -d --build
```

Create an A/AAAA record for `logscan.kometa.team` pointing to the Saltbox
server (or use Saltbox DDNS/wildcard DNS). The compose file expects the
external `saltbox` Docker network and Saltbox's standard Traefik middlewares.
If the domain is not managed through the Cloudflare account configured in
Saltbox, change `cfdns` to the certificate resolver used by your installation.

Logs and result JSON are stored below `/opt/logscan/data`, so all persistent
application data remains inside `/opt/logscan` on the host. Scans are
automatically deleted 48 hours after upload. The service checks immediately at
startup and hourly thereafter.

## People queue

The `/people` page combines missing People Posters found in uploaded logs with
IMDb StarMeter and TMDb trending people. Each person carries `missing`, `trending`,
or both source tags and is de-duplicated by TMDb person ID, with a normalized-name
fallback for unresolved identities. A confirmed missing image in either canonical
source repository keeps the person actionable. The
missing obligation completes only when both canonical source images are verified present;
independent trending sources remain available. Filters and exports use the same union.
Set `TMDB_API_KEY` so the service can resolve people and load profile images.

Search by a person's name or exact numeric TMDb ID, including people outside
the current queue. Name searches offer up to 20 TMDb identities before selection.
Search results reuse the People card: the TMDb image is visible, and Original
and Transparent are collapsed with previews, original-image links, and explicit
missing or unavailable states. Select **Request poster** when at least one canonical source
is verified missing and usable TMDb profile artwork is verified. If TMDb has no
suitable image, the card links to Google Image Search and the person's TMDb
profile-image page so a visitor can find and submit a portrait before requesting
a poster. Failed verification also prevents a new request. **Add my request**
records another submission for an existing canonical TMDb item. Every accepted
submission has its own durable event, even from the same account or anonymously.
The first requester's attribution and all existing discovery history are retained.

Requests join the existing `people.json` records and preserve discovery history.
Anonymous requests show **Manually Added**; authenticated requests also show
**Manually Added by** the Discord display name. Discord IDs come from the signed
OAuth session. Request timestamps and durable requester IDs remain after all
source images become available. Requests never trigger rendering or publication.

Verified members of `DISCORD_GUILD_ID` are People Contributors and can claim
unclaimed work. A direct authenticated submission automatically claims an unclaimed
item; duplicate requests never replace its owner. Anonymous requests, log discoveries
(including signed-in uploaders) and automated discoveries remain unclaimed.
See [People membership diagnostics and private avatars](PEOPLE_AUTH_DIAGNOSTICS.md)
for missing claim controls, reauthorization, deployment checks and rollback.
Cards show ownership only to currently verified guild members: eligible unclaimed
records show **Unclaimed** and offer **Claim work**, the owner sees **Your claim**, and other
members see **Claimed by** the display name. Anonymous visitors and failed or
unavailable membership checks see no ownership section or claim controls.
Claims use immutable Discord user
IDs, not display names. There is no release or reassignment endpoint in this increment;
even Maintainers cannot overwrite another claim. Ownership is not artwork approval.
Public API responses expose requester display names and a submission count;
owner display names and claim eligibility require current guild verification.
Responses never expose Discord IDs, ownership histories, per-request timestamps or submission events.
The original IDs and event details remain server-side for authorization and audit.

People mutations require a fresh OAuth guild-member lookup, a retained scoped
grant and a session CSRF token; a bot token is neither used nor required.
Configure the real guild and existing Masters/Support IDs in
`DISCORD_SUPPORT_ROLE_IDS`; no roles are assigned by Logscan. Those configured roles
retain People maintenance controls. Missing OAuth authorization, expired sessions,
departed/pending members, malformed responses and failed Discord requests deny the
operation. Cached support access and browser fields cannot authorize People changes.
Support privileges use the same current OAuth roles; legacy cached roles cannot
authorize operations. Personal upload identity remains available while an old
session reauthorizes. Public browsing
and anonymous direct submission do not require Discord membership.

For processing, select **TMDb Ready** alone and use the existing download button.
The same `tmdbid|name` export includes qualifying trending, uploaded-log, and manual
requests once each. Readiness requires verified TMDb artwork and at least one
verified missing canonical source. Unknown inventories do not establish absence or
completion. Once refreshed inventories verify both source images, the person leaves
this processing export automatically; historical request information is retained.

Processing exports also require a name supported by all poster label fonts.
English TMDb names remain eligible when an old native-script alias is unsupported;
unsupported names remain visible on the People page for review. Character coverage
comes from the poster fonts recorded in `logscan_web/poster_label_glyphs.json`;
refresh that data when the renderer's fonts change.

No additional service is required. Existing records remain readable and are not
retroactively claimed. Claims, append-only ownership history and submission events
are initialized at PeopleStore startup in the existing `dedup.sqlite3`. Ordinary
ownership and backlog reads use read-only connections without schema writes or
`BEGIN IMMEDIATE`. SQLite `BEGIN IMMEDIATE` and a
unique TMDb claim key serialize claims across processes. Claims survive backlog
deletion and rediscovery. Existing JSON attribution is retained rather than fabricated
into retrospective submission events. Submission metadata, the event and any
auto-claim commit in one SQLite transaction. A `people_json_pending` row holds
the committed JSON projection until its atomic, fsynced replacement succeeds.
Failed database commits change neither JSON nor ownership. Failed JSON writes
return an error, retaining the committed projection for replay at startup or the
next backlog access before further metadata changes. Retrying an unacknowledged
submission may record another event; it cannot steal ownership or lose the first.
Claims and requests return success only after durable commits and projection.
Back up **both** `people.json` and `dedup.sqlite3`
together while the service is stopped. To roll back, stop mutations first and preserve
the database: older code cannot enforce ownership and must not accept new ownership
operations. Before downgrading, let the current version finish any pending JSON
projection and verify `people_json_pending` is empty; if storage recovery fails,
keep writes disabled and repair storage before reverting. Do not delete the new
tables or histories during rollback. A pre-upgrade backup restoration is a separate,
explicit data-loss decision, never an automatic application rollback.

A throttle table is created automatically in the existing
`dedup.sqlite3`: searches allow 30 per minute; requests allow 10 per ten minutes
per anonymous address or 30 per authenticated Discord identity. Only hashed
throttle identities are stored, and expired entries are removed. The request route
requires the page's session CSRF token. Keep the existing `LOGSCAN_SECRET_KEY`
stable and shared across web workers so sessions and request tokens remain valid.

For website uploads, set `DISCORD_PEOPLE_WEBHOOK_URL` to a webhook created in
the destination Discord channel. A non-embedding notice is posted only when a
actionable person is first added to the queue, preventing repeat notifications for the
same person. The notification links back to the filtered People queue and the
source scan when available.

Source and requester tags filter the unified queue. Export keeps one
`tmdbid|name` row per person. Manual completion and exclusions retain their
existing effect, including the temporary check on trending people.

The authoritative registry is `logscan_web/people_images.py`. It includes
`People-Images-1500` (primary, `main`, JPEG) and
`People-Images-transparent-1500` (transparent, `main`, PNG) as the only required
source pair. It also retains historical `People-Images-bw`, `People-Images-diiivoy`,
`People-Images-diiivoycolor`, `People-Images-rainier`, `People-Images-signature`,
on `master`. These five styles do not determine source completeness. Old
`People-Images` and `People-Images-transparent` log URLs remain recognized,
but cannot satisfy the new source pair. Legacy root image URLs remain recognized.
No person-specific applicability exclusions are
currently declared. Compact card details show only Original and Transparent;
historical style metadata remains available in the compatible backend payload.

The service downloads the seven full repository READMEs concurrently and
checks the declared image count and every image URL. These public indexes are the
primary source for all people lookups. They are cached for one hour in memory and
on disk under `.people-readme-cache` in the scan store, including across restarts.
Expired indexes use conditional requests so unchanged files need not be downloaded
again. A valid index resolves both listed and unlisted names locally for saved,
searched, submitted, and trending people. Missing entries show **Not listed** and
can qualify for the processing queue; they do not trigger file-tree requests or
guessed image URL probes. The result identifies the README as its source, since
an index can lag behind a poster publication until its README workflow finishes.

GitHub file inventories and directory-tree recovery are reserved for unavailable,
expired, or invalid READMEs. Verified images from successful directories remain
usable, but partial listings cannot confirm absence. Standard raw image URLs are
probed only for unresolved submitted people when no usable index exists, never
the entire trending list. Failed checks remain unavailable rather than claiming
an image is missing. Results retain the index hash or Git revision and check time.
Complete file checks are cached for one hour. Failed verification retries on the
next relevant refresh after five minutes without downloading fresh READMEs again.

GitHub file inventories and their conditional-request headers are cached on disk
under the scan store, so restarts reuse fresh responses. Unchanged inventories
use conditional requests; immutable directory snapshots are reused by Git SHA.
Rate-limit responses pause inventory API requests across all seven styles until
GitHub's reset or retry time, with increasing delays when no retry time is given.
The pause survives restarts. Raw README and image checks can still find existing
posters during the pause. Configure `GITHUB_TOKEN` in the server environment and
recreate the container to use authenticated requests with a higher API allowance.

The People page displays saved people immediately while one shared background
refresh checks trending sources, repositories, profiles, and poster images.
It reports the current stage, completed checks, elapsed time, and GitHub retry
time instead of waiting behind a single loading message. Fallback image probes
have an eight-second budget per refresh; checks that cannot finish stay unknown.
Progress polling keeps existing cards in place, preserves saved results on
errors, and provides a retry button after a timeout.

The page warns when GitHub rejects a configured token and, when GitHub reports
the expiration date, when it has expired or will expire within seven days.
A rejected token without a known expiration is described as expired, revoked,
or invalid. Support users see renewal instructions. Only authentication status
and expiration metadata are cached or returned; the token itself stays private.

Existing images become available even when GitHub's API is rate limited and the
README is outdated. Failed URL checks stay unknown; they never prove an image is
missing. Successful URL checks are cached for one hour and failures for five minutes.
An optional `GITHUB_TOKEN` increases API limits and is passed through by the Saltbox
Compose file; raw image checks and the index fallback do not require it. Unknown
statuses explain the failed checks.

People advice retains both earlier outcomes: posters already available (check
the failed update) and missing posters needing creation (review the People
queue). Inconclusive repository checks produce separate pending-verification
advice. Legacy `tmdb_person` poster updates and `No Poster Found` warnings remain
supported alongside `url_poster` failures. Advice links open the People queue
with its Missing Kometa and requester filters preserved, including relative
links stored by historical reanalysis; this display fix needs no new reanalysis.

People recommendations link to each person's physical log lines. Trusted TMDb
image URLs reported in the same collection are retained for previews, with a
source label when the current profile lookup is unavailable. A failed TMDb
request is not classified as a missing image. Ambiguous searches remain
unresolved unless the log's profile image uniquely matches one exact-name
candidate. Reanalysis upgrades an existing name record without duplicating the
person, notification, or upload provenance.

API-key findings identify the affected service and configuration field, link to
that service's documentation, and show its icon. The bundled service icons are
copied from Quickstart's `static/images/service-icons` directory; Logscan serves
its own copies. Different services have separate findings and occurrence counts.
Unidentified services retain generic advice without guessing a service or icon.

Configuration default warnings are separated by section, setting, and logged
default. Each finding names the exact configuration field and preserves its
source and summary line references. Service settings use their bundled icons;
global settings use the Kometa icon. Related missing-service errors identify
the affected builder and required connection. Guidance links to the relevant
configuration documentation and explains optional defaults without treating
them as required credentials.

Analysis version **14** automatically reprocesses logs still retained on the
server at startup, including newly recognized `url_poster` failures. Deploy the
updated application and restart it (or rebuild the Docker container using the
steps above), preserving the existing data volume. Watch for the retained-scan
reprocessing message. Existing `people.json` records gain optional style,
verification, and upload provenance fields as they are updated; no reset or
separate migration command is needed. Reprocessing preserves scan IDs, receipt
tokens, upload attribution, and historical analytics, and sends no backfill
notifications. Logs that have already expired cannot be recovered. Explicit
manual completions are retained so reanalysis cannot recreate those obligations.

## Reverse proxy notes

The application accepts uploads and extracted archive contents up to 1 GiB. Large archive members are streamed to temporary disk storage while scanning. Browser and authenticated Discord uploads return `202 Accepted` after intake and continue as background jobs, so long scans and queue waits are not tied to the proxy read timeout. Your reverse proxy must accept the compressed upload plus multipart overhead.

For Nginx, include this in the applicable `server` or `location` block:

```nginx
client_max_body_size 1025M;
proxy_read_timeout 900s;
proxy_send_timeout 900s;
proxy_pass http://127.0.0.1:8000;
```

If Cloudflare proxies the hostname, its plan-specific request-body limit still applies to the compressed upload. Use a higher-limit plan or DNS-only routing when uploads must exceed that limit.

## Scan results

Plex version security assessments and their shared source workflow are described
in [Plex security advisory assessments](docs/plex-security.md).

Scan results retain the findings count and separately show **Log occurrences**:
the number of critical, error, warning, info, debug, and trace log entries.
Repeated entries count separately, while one entry may produce more than one
finding. These counts are calculated from the full log, including large logs,
rather than from the
displayed evidence lines.
Critical, error, and warning counts share their colors with findings and log
viewer highlights; info, debug, and trace have distinct colors.
The support console displays the same six levels in a separate **Log counts**
column beside **Findings**, sortable by total tagged entries. Counts unavailable
before backfill are shown as unavailable rather than zero.

Entry-backed findings additionally report `occurrence_count`: the number of
distinct log lines satisfying that detector's complete predicate. Multiple
keywords on the same line count once. Word boundaries, case-insensitive matches,
and same-line requirements are applied before counting. `all_of` remains a
log-wide prerequisite; qualifying lines are counted only after it is satisfied.
Detectors can overlap, so their occurrences are never summed into total errors
or findings counts. Contextual advice without a matching-entry count reports
`occurrence_count: null`.

Normal and streaming scans count the entire log. Evidence retains the first
10,000 matching lines while counting continues; `evidence_truncated` is true
when further evidence was omitted. Results show the count beside each applicable
finding and explain truncation, such as "10,005 occurrences; showing the first
10,000 matching entries." Older records without these fields remain viewable.

Large-file text rules match arbitrary mixed case, just like the normal scanner,
without lowercasing or decoding the entire log into memory.

Validation-only Kometa runs are complete when `validator.py` logs a terminal
`Result:`. The result (including `PASSED`, `FAILED`, or `SKIPPED`) and validation
level are displayed separately. A completed validation command can have a
failed outcome; a report without a terminal result remains incomplete. No
normal runtime footer is required, and no runtime is fabricated.

Analysis version 6 reprocesses retained scans through the existing startup
backfill, preserving scan IDs, source logs, deletion tokens and upload attribution.
It adds per-detector counts and truncation flags to stored results, preserves
existing schema metadata, and leaves raw log-level counts and findings totals
separate. Quickstart's scanner and analytics are unchanged.

## Development Checks

Install the application dependencies and development tools from the repository
root (Python 3.13):

```powershell
py -3.13 -m pip install -r requirements.txt -r requirements-dev.txt
npm ci
py -3.13 -m pre_commit install
```

Run the same checks used by CI:

```powershell
py -3.13 -m pre_commit run --all-files
py -3.13 -m pytest
npm test
```

On Linux or macOS, replace `py -3.13` with `python` from an activated Python 3.13
virtual environment. The JavaScript tools require Node.js 22.18 or newer.

Pre-commit checks YAML and JSON syntax, merge conflicts, filename case conflicts,
whitespace, and requirements ordering, then runs Ruff and Black. Ruff uses the
initial Quickstart rule set (`E4`, `E7`, `E9`, `F`); Black and Ruff share a
180-character line length. ESLint checks browser scripts and Node tests, and
CSpell checks Markdown prose, excluding code blocks and inline code. Project
names are listed in `cspell.json`; add legitimate technical terms there instead
of ignoring misspelled prose. Hooks can fix files; review their changes before
committing. Run either Python check separately with:

```powershell
py -3.13 -m ruff check .
py -3.13 -m black --check .
npm run lint:js
npm run spellcheck
```

CI runs these file checks and both regression suites on pull requests and pushes
to `main`. Dependabot checks Python dependencies, JavaScript development tools,
and GitHub Actions daily.

## Included files

- `logscan_web/app.py` — Flask routes and upload handling
- `logscan_web/storage.py` — filesystem persistence and deletion tokens
- `logscan_web/scanner.py` — input validation and result normalization
- `logscan_web/models.py` and `logscan_web/rules/` — structured scan data and modular recommendation rules
- `logscan_web/templates/` — HTML interface
- `logscan_web/static/` — styles and browser behavior
- `tests/` — scanner and API regression tests
- `requirements.txt` — complete Python dependencies
- `Dockerfile` — container deployment
- `compose.saltbox.yml` — Saltbox/Traefik deployment
