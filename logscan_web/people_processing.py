"""Human processing inventory, staged sources and reviewed bounded admission.

This is queue coordination only. Worker output is never human approval.
"""

import io
import json
import re
import time
import uuid
from http.client import HTTPException
from threading import Lock
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, Request, build_opener

from flask import abort, current_app, jsonify, request, send_file, session
from PIL import Image, ImageOps

from .discord_avatar import NoRedirect
from .people_images import person_from_image_url, tmdb_image_path
from .people_jobs import IMAGE_SLOTS, MAX_ATTEMPTS, MAX_DAILY_PEOPLE_JOBS, MAX_IMAGE_BYTES, PROCESSING_MODES, JobError, digest, encoded, validate_image
from .people_sources import require_claim_photo, verified_tmdb_profile_details, verified_tmdb_profiles
from .support import discord_session_user

MAX_BATCH = 20
MAX_SELECTION = 100
REVIEW_SECONDS = 600
STAGE_SECONDS = 86400
MAX_ACTIVE_STAGES_PER_ACTOR = 1000
STATES = {"queued": "Queued", "leased": "Processing", "processed": "Completed", "requires_review": "Requires review", "dead": "Failed", "cancelled": "Cancelled"}
WORKFLOW_FILTERS = {"Requires QA intervention", "Awaiting review", "Approved / Ready to publish", "Failed / Needs attention", "Action required"}
urlopen = build_opener(ProxyHandler({}), NoRedirect()).open


def import_tmdb_profile(person):
    """Only a profile resolved by the server's verified TMDb person lookup."""
    path = tmdb_image_path("https://image.tmdb.org/t/p/original" + str(person.get("profile_path") or ""))
    if not path:
        raise JobError("No verified TMDb profile is available. Add a photograph on TMDb and try again after it appears.", 409)
    url = "https://image.tmdb.org/t/p/original" + path
    deadline = time.monotonic() + 15
    try:
        with urlopen(Request(url, headers={"Accept": "image/jpeg", "User-Agent": "Kometa-Logscan/1.0"}), timeout=5) as response:
            if response.status != 200 or response.geturl() != url or response.headers.get_content_type() != "image/jpeg":
                raise JobError("TMDb returned an unsupported image response.", 422)
            length = response.headers.get("Content-Length")
            if length is not None and (not length.isascii() or not length.isdecimal() or not 0 < int(length) <= MAX_IMAGE_BYTES):
                raise JobError("TMDb image exceeds the staging limit.", 413)
            data = bytearray()
            while len(data) <= MAX_IMAGE_BYTES:
                if time.monotonic() > deadline:
                    raise JobError("TMDb image download timed out.", 503)
                block = response.read1(min(65536, MAX_IMAGE_BYTES + 1 - len(data)))
                if not block:
                    break
                data.extend(block)
            if length is not None and len(data) != int(length):
                raise JobError("TMDb image length did not match.", 422)
        if validate_image(data)["format"] != "JPEG":
            raise JobError("TMDb did not return a JPEG profile.", 422)
        return bytes(data)
    except HTTPError as error:
        if error.code == 429:
            raise JobError("TMDb is rate limiting image downloads. Wait before selecting a photo again.", 429) from None
        raise JobError("TMDb image download is unavailable. No source was staged.", 503) from None
    except (OSError, URLError, ValueError):
        raise JobError("TMDb image download is unavailable. No source was staged.", 503) from None


def source_colour_hint(data):
    """Cheap advisory check of verified source bytes; worker QA remains decisive."""
    if not IMAGE_SLOTS.acquire(blocking=False):
        return "unknown"
    try:
        with Image.open(io.BytesIO(data), formats=["JPEG", "PNG"]) as image:
            image = ImageOps.exif_transpose(image)
            image.thumbnail((128, 192))
            saturation = image.convert("RGB").convert("HSV").getchannel("S").histogram()
        total = sum(saturation)
        if not total:
            return "unknown"
        # Match the worker's 95th-percentile saturation threshold approximately;
        # this bounded thumbnail deliberately provides guidance, not a QA result.
        return "low_saturation" if sum(saturation[:36]) / total >= 0.95 else "colour_detected"
    except (OSError, ValueError, Image.DecompressionBombError):
        return "unknown"
    finally:
        IMAGE_SLOTS.release()


def tmdb_origin(path):
    return "tmdb:" + path if isinstance(path, str) and tmdb_image_path("https://image.tmdb.org/t/p/original" + path) == path else "tmdb"


class InventoryUnavailable(JobError):
    """Canonical artwork could not be independently verified."""


def canonical_inventory(availability, *, allow_replacement=False):
    value = {key: {field: availability.get(key, {}).get(field) for field in ("repository", "status", "revision")} for key in ("primary", "transparent")}
    if any(item["status"] not in {"present", "missing"} for item in value.values()):
        raise InventoryUnavailable(
            "GitHub artwork verification is temporarily unavailable or incomplete. Any selected photo stays staged until it expires. Retry artwork verification; if it still fails, wait a few minutes."
        )
    present = sum(item["status"] == "present" for item in value.values())
    if present == 2 and not allow_replacement:
        raise JobError("Both canonical outputs already exist. Ask a Maintainer to review the artwork and explicitly authorize replacement.")
    if present == 1:
        raise JobError("One canonical output already exists. Missing-output-only processing is not supported by the current worker; no existing artwork will be regenerated.")
    return value


def register_processing_routes(blueprint, store, verify_person, inventory, human, upload):
    # Display-only cache. Staging and admission continue to independently verify
    # the current person and source; cached entries never authorize a source.
    gallery_cache = {}
    gallery_lock = Lock()
    # Startup only. Read endpoints never perform schema writes.
    with store.transaction() as db:
        for sql in (
            "CREATE TABLE IF NOT EXISTS people_source_stages (id TEXT PRIMARY KEY, actor TEXT NOT NULL, tmdb_id INTEGER NOT NULL, sha TEXT NOT NULL, origin TEXT NOT NULL, expires REAL NOT NULL)",
            "CREATE TABLE IF NOT EXISTS people_result_rejections (job TEXT PRIMARY KEY, revision TEXT NOT NULL, actor TEXT NOT NULL, occurred REAL NOT NULL)",
            "CREATE TABLE IF NOT EXISTS people_result_approvals (job TEXT PRIMARY KEY, tmdb_id INTEGER NOT NULL, revision TEXT NOT NULL, binding TEXT NOT NULL, actor TEXT NOT NULL, name TEXT NOT NULL, occurred REAL NOT NULL)",
            "CREATE TABLE IF NOT EXISTS people_processing_reviews (id TEXT PRIMARY KEY, actor TEXT NOT NULL, expires REAL NOT NULL, payload TEXT NOT NULL)",
            "CREATE TABLE IF NOT EXISTS people_processing_batches (id TEXT PRIMARY KEY, actor TEXT NOT NULL, review TEXT NOT NULL, created REAL NOT NULL)",
            "CREATE TABLE IF NOT EXISTS people_processing_batch_items (batch TEXT NOT NULL, tmdb_id INTEGER NOT NULL, outcome TEXT NOT NULL, PRIMARY KEY(batch,tmdb_id))",
        ):
            db.execute(sql)
        for operation in ("UPDATE", "DELETE"):
            db.execute(
                f"CREATE TRIGGER IF NOT EXISTS people_result_approvals_no_{operation.lower()} BEFORE {operation} ON people_result_approvals BEGIN SELECT RAISE(ABORT, 'People approvals are immutable'); END"
            )

    def maintainer(*, mutate=False, cache_only=False):
        member = human(mutate=mutate, **({"cache_only": True} if cache_only else {}))
        if not member["maintainer"]:
            abort(403)
        return member

    def payload(keys):
        value = request.get_json(silent=True)
        if not isinstance(value, dict) or set(value) != set(keys):
            raise JobError("Provide only the documented processing fields.", 400)
        return value

    def person_owner(person_id, member, db=None):
        if db is None:
            with store.transaction(read=True) as connection:
                return person_owner(person_id, member, connection)
        owner = db.execute("SELECT discord_id,name FROM people_claims WHERE tmdb_id=?", (person_id,)).fetchone()
        if not owner or (owner[0] != member["id"] and not member["maintainer"]):
            raise JobError("This request needs a current claim and its owner or a Maintainer.", 403)
        record = next((item for item in store.people._read() if item.get("tmdb_id") == person_id), None)
        if record is None:
            raise JobError("The canonical request is absent.")
        return {"id": owner[0], "name": owner[1]}

    def verified_person(person_id):
        person, status = verify_person(person_id)
        if not person or person.get("id") != person_id:
            raise JobError("TMDb identity could not be independently verified.", status if status >= 400 else 409)
        return person

    def verified(person_id, *, allow_replacement=False):
        person = verified_person(person_id)
        try:
            availability = inventory(person).get("style_availability") or {}
        except (OSError, HTTPException) as error:
            raise InventoryUnavailable(
                "GitHub artwork verification is temporarily unavailable. Any selected photo stays staged until it expires. Retry artwork verification; if it still fails, wait a few minutes."
            ) from error
        return person, availability, canonical_inventory(availability, allow_replacement=allow_replacement)

    def verified_job_inventory(row):
        previous = json.loads(row["manifest"]).get("inventory", {})
        replacement = all(previous.get(kind, {}).get("status") == "present" for kind in ("primary", "transparent"))
        person, availability, current = verified(row["tmdb_id"], allow_replacement=replacement)
        if replacement and canonical_inventory(previous, allow_replacement=True) != current:
            raise JobError("Canonical artwork changed since replacement was authorized. Review it again.")
        return person, availability, replacement

    def stage(person_id, member, data, origin):
        info = validate_image(data)
        stage_id = uuid.uuid4().hex
        with store.transaction() as db:
            person_owner(person_id, member, db)
            now = time.time()
            existing = db.execute(
                "SELECT id,expires FROM people_source_stages WHERE actor=? AND tmdb_id=? AND sha=? AND origin=? AND expires>? ORDER BY expires DESC LIMIT 1",
                (member["id"], person_id, info["sha256"], origin, now),
            ).fetchone()
            if existing:
                store.blob(info["sha256"])
                return existing[0], existing[1]
            if db.execute("SELECT COUNT(*) FROM people_source_stages WHERE actor=? AND expires>?", (member["id"], now)).fetchone()[0] >= MAX_ACTIVE_STAGES_PER_ACTOR:
                raise JobError("The photo staging limit was reached. Try again after older staged photos expire.", 429)
            store.save_blob(data)
            expires = now + STAGE_SECONDS
            db.execute("INSERT INTO people_source_stages VALUES (?,?,?,?,?,?)", (stage_id, member["id"], person_id, info["sha256"], origin, expires))
            store.event(db, None, "source_staged", member["id"])
        return stage_id, expires

    def stage_record(stage_id, person_id, member):
        with store.transaction(read=True) as db:
            row = db.execute("SELECT * FROM people_source_stages WHERE id=? AND actor=? AND tmdb_id=? AND expires>?", (stage_id, member["id"], person_id, time.time())).fetchone()
        if not row:
            raise JobError("The staged image is unavailable, expired or belongs to another submitter.")
        store.blob(row["sha"])
        source = dict(row)
        if source["origin"].startswith("tmdb:"):
            source["tmdb_path"] = source["origin"][5:]
            source["origin"] = "tmdb"
        return source

    def require_tmdb_source(person_id, person, source):
        if source["origin"] != "tmdb":
            raise JobError("A current TMDb photograph is required. Add a photo on TMDb first.", 409)
        path = source.get("tmdb_path")
        if path and path != person.get("profile_path"):
            if path not in verified_tmdb_profiles(person_id):
                raise JobError("The selected photograph is no longer available for this person on TMDb.", 409)
        elif not person.get("profile_path"):
            raise JobError("A current TMDb photograph is required. Add a photo on TMDb first.", 409)

    def job_summary(row, owner_name=None):
        manifest = json.loads(row["manifest"])
        result = json.loads(row["result"]) if row["result"] else None
        evaluated = {item["source_sha256"]: item for item in (result or {}).get("evidence", {}).get("candidate_evaluations", [])}
        saved_sources = []
        for source in (result or {}).get("sources", []):
            item = evaluated.get(source.get("sha256"))
            if not item:
                continue
            origin = source.get("provenance") or {}
            path = origin.get("path") if origin.get("kind") == "tmdb" and origin.get("tmdb_id") == row["tmdb_id"] else None
            saved_sources.append(
                {
                    "sha256": source["sha256"],
                    "path": path,
                    "reason": item.get("reason"),
                    "exception_eligible": item.get("decision") == "rejected"
                    and item.get("reason") == "head_chop"
                    and item.get("qa", {}).get("head_chop") == "failed"
                    and item.get("qa", {}).get("color") == item.get("qa", {}).get("alpha") == "passed",
                }
            )
        return {
            "id": row["id"],
            "status": STATES[row["status"]],
            "attempts": row["attempts"],
            "error": row["error"],
            "can_recover_infrastructure": row["status"] == "dead"
            and 0 < row["attempts"] <= MAX_ATTEMPTS
            and row["error"] in {"lease_expired", "timeout", "interrupted", "oom"}
            and row["result"] is None
            and row["recovery_of"] is None,
            "recovery_of": row["recovery_of"],
            "created": row["created"],
            "input_sha256": row["input_sha"],
            "owner_name": owner_name or row["owner_name"],
            "submitted_by": row["submitter_name"],
            "name": manifest["name"],
            "tmdb_id": row["tmdb_id"],
            "result_revision": result["revision"] if result else None,
            "processing_mode": manifest.get("processing_policy", {}).get("mode", "legacy"),
            "processing_outcome": result.get("outcome") if result else None,
            "evaluated_sources": saved_sources,
            "head_chop_candidates": [
                item["source_sha256"]
                for item in (result or {}).get("evidence", {}).get("candidate_evaluations", [])
                if item.get("decision") == "rejected"
                and item.get("reason") == "head_chop"
                and item.get("qa", {}).get("head_chop") == "failed"
                and item.get("qa", {}).get("color") == item.get("qa", {}).get("alpha") == "passed"
            ],
            "head_chop_override": bool(manifest.get("processing_policy", {}).get("head_chop_override")),
            "source_changed": result.get("source_changed", False) if result else False,
            "replacement": all(manifest.get("inventory", {}).get(kind, {}).get("status") == "present" for kind in ("primary", "transparent")),
            "approved": bool(row["approved"]) and not bool(row["rejected"]),
            "publication_status": row["publication_status"],
            "published": row["publication_status"] == "published",
            "rejected": bool(row["rejected"]),
        }

    def ensure_replacement_allowed(db, person_id):
        row = db.execute(
            "SELECT j.status FROM people_jobs j LEFT JOIN people_result_rejections r ON r.job=j.id "
            "WHERE j.tmdb_id=? AND (j.status IN ('queued','leased') OR (j.status='processed' AND r.job IS NULL)) LIMIT 1",
            (person_id,),
        ).fetchone()
        if row:
            raise JobError("An active job or a completed result awaiting rejection already exists.")

    @blueprint.post("/api/people/ownership/batch")
    def change_ownership():
        member = human(mutate=True)
        value = request.get_json(silent=True)
        if not isinstance(value, dict) or set(value) not in ({"ids", "action", "idempotency_key"}, {"ids", "action", "idempotency_key", "expected_claimed_at"}):
            raise JobError("Provide the documented ownership fields.", 400)
        ids, action, key = value["ids"], value["action"], value["idempotency_key"]
        if not isinstance(ids, list) or not 1 <= len(ids) <= MAX_SELECTION or any(type(i) is not int or not 0 < i < 2**31 for i in ids) or len(set(ids)) != len(ids):
            raise JobError("Select between 1 and 100 distinct requests.", 400)
        if not isinstance(action, str) or action not in {"claim", "unclaim", "maintainer_unclaim"} or not isinstance(key, str) or not re.fullmatch(r"[a-f0-9]{32}", key):
            raise JobError("Invalid ownership action or request key.", 400)
        expected = value.get("expected_claimed_at")
        if action == "maintainer_unclaim":
            if not member.get("maintainer"):
                abort(403)
            if len(ids) != 1 or not isinstance(expected, str) or not expected or len(expected) > 64:
                raise JobError("Review one exact claim before releasing it.", 400)
        elif "expected_claimed_at" in value:
            raise JobError("Unexpected claim binding.", 400)
        claim_errors = {}
        if action == "claim":
            for index, person_id in enumerate(ids):
                try:
                    require_claim_photo(person_id, verify_person)
                except JobError as error:
                    claim_errors[person_id] = {"status": error.status, "error": str(error)}
                    if error.status == 429 or error.status >= 500:
                        for remaining_id in ids[index + 1 :]:
                            claim_errors[remaining_id] = {"status": error.status, "error": "TMDb photo verification is unavailable. Try claiming again later."}
                        break
        try:
            results = store.people.change_ownership(ids, member, action, key, expected=expected, claim_errors=claim_errors)
        except ValueError as error:
            raise JobError(str(error), 409) from None
        names = {person.get("tmdb_id"): person.get("name") for person in store.people.list()}
        return jsonify(people=[{**item, "name": names.get(item["tmdb_id"])} for item in results])

    @blueprint.get("/api/people/ownership/inventory")
    def ownership_inventory():
        member = human()
        allowed = {"q", "claim", "page", "select_all"}
        if set(request.args) - allowed or any(len(request.args.getlist(key)) != 1 for key in request.args):
            raise JobError("Unsupported ownership filter.", 400)
        query, claim = request.args.get("q", "").strip().casefold(), request.args.get("claim", "all")
        try:
            page = int(request.args.get("page", "1"))
            if len(query) > 100 or claim not in {"all", "claimed", "unclaimed"} or not 1 <= page <= 100000 or request.args.get("select_all", "0") not in {"0", "1"}:
                raise ValueError()
        except ValueError:
            raise JobError("Invalid ownership filter.", 400) from None
        with store.transaction(read=True) as db:
            claims = {row["tmdb_id"]: row for row in db.execute("SELECT tmdb_id,discord_id,name FROM people_claims")}
        candidates, seen = [], set()
        for person in store.people.list():
            person_id = person.get("tmdb_id")
            if type(person_id) is not int or not 0 < person_id < 2**31 or person_id in seen:
                continue
            seen.add(person_id)
            owner = claims.get(person_id)
            name = person.get("name") or f"TMDb {person_id}"
            if query not in f"{name} {person_id} {owner['name'] if owner else ''}".casefold():
                continue
            if (claim == "claimed" and not owner) or (claim == "unclaimed" and owner):
                continue
            candidates.append({"tmdb_id": person_id, "name": name, "claimant": owner["name"] if owner else None, "is_owner": bool(owner and owner["discord_id"] == member["id"])})
        candidates.sort(key=lambda item: (item["name"].casefold(), item["tmdb_id"]))
        if request.args.get("select_all") == "1":
            if len(candidates) > MAX_SELECTION:
                raise JobError(f"Narrow the filter to at most {MAX_SELECTION} requests before selecting all.", 413)
            return jsonify(ids=[item["tmdb_id"] for item in candidates], total=len(candidates))
        return jsonify(people=candidates[(page - 1) * 25 : page * 25], total=len(candidates), page=page, total_pages=max(1, (len(candidates) + 24) // 25))

    @blueprint.get("/api/people/processing")
    def processing_inventory():
        member = maintainer(cache_only=request.args.get("counts_only") == "1")
        allowed = {"q", "status", "claim", "source", "page", "select_all", "counts_only"}
        if set(request.args) - allowed or any(len(request.args.getlist(key)) != 1 for key in request.args):
            raise JobError("Unsupported processing filter.", 400)
        query = request.args.get("q", "").strip().casefold()
        state = request.args.get("status", "all")
        claim = request.args.get("claim", "all")
        source = request.args.get("source", "all")
        if (
            len(query) > 100
            or state not in {"all", "Ready to process", "Not queued", *STATES.values(), *WORKFLOW_FILTERS}
            or claim not in {"all", "claimed", "unclaimed"}
            or source not in {"all", "profile", "no_profile"}
        ):
            raise JobError("Invalid processing filter.", 400)
        try:
            page = int(request.args.get("page", "1"))
            if not 1 <= page <= 100000 or request.args.get("select_all", "0") not in {"0", "1"} or request.args.get("counts_only", "0") not in {"0", "1"}:
                raise ValueError()
        except ValueError:
            raise JobError("Invalid processing page.", 400) from None
        with store.transaction(read=True) as db:
            claims = {row["tmdb_id"]: row for row in db.execute("SELECT tmdb_id,discord_id,name,claimed_at FROM people_claims")}
            rows = db.execute(
                "SELECT j.*,s.name AS submitter_name,s.owner_name, EXISTS(SELECT 1 FROM people_result_rejections r WHERE r.job=j.id) AS rejected, EXISTS(SELECT 1 FROM people_result_approvals a WHERE a.job=j.id) AS approved, (SELECT status FROM people_publications p WHERE p.job=j.id) AS publication_status FROM people_jobs j LEFT JOIN people_job_submitters s ON s.job=j.id ORDER BY j.created DESC,j.rowid DESC"
            ).fetchall()
            paused = bool(db.execute("SELECT paused FROM people_queue_control WHERE id=1").fetchone()[0])
        latest = {}
        for row in rows:
            latest.setdefault(row["tmdb_id"], job_summary(row))
        # A persisted approval alone is insufficient if its source or output
        # bytes have disappeared or changed since the human decision.
        with store.transaction(read=True) as db:
            for job in latest.values():
                if job["approved"]:
                    try:
                        _row, result = verified_approval_result(db, job["id"], verify_images=False)
                        approval = db.execute("SELECT revision,binding FROM people_result_approvals WHERE job=?", (job["id"],)).fetchone()
                        if not approval or approval["revision"] != result["revision"] or approval["binding"] != encoded(result["approval_binding"]):
                            raise JobError("The saved approval does not bind this result.")
                    except (JobError, KeyError, ValueError, TypeError):
                        job["approved"] = False
                        job["approval_integrity_failed"] = True
        candidates = []
        counts = {key: 0 for key in ("all", "Unclaimed", "Ready to process", *STATES.values(), "Not queued", *WORKFLOW_FILTERS)}
        seen = set()
        for person in store.people.list():
            person_id = person.get("tmdb_id")
            if type(person_id) is not int or person_id <= 0 or person_id in seen:
                continue
            seen.add(person_id)
            claim_row = claims.get(person_id)
            owner = claim_row["name"] if claim_row else None
            job = latest.get(person_id)
            has_profile = bool(person.get("tmdb_profile_path"))
            status = job["status"] if job else "Not queued"
            name = person.get("name") or f"TMDb {person_id}"
            if query not in f"{name} {person_id} {owner or ''}".casefold():
                continue
            if (source == "profile" and not has_profile) or (source == "no_profile" and has_profile):
                continue
            cached_styles = person.get("style_availability") if isinstance(person.get("style_availability"), dict) else {}
            cached_statuses = [cached_styles[kind].get("status") if isinstance(cached_styles.get(kind), dict) else None for kind in ("primary", "transparent")]
            cached_existing = person.get("people_image_status") == "complete" or cached_statuses == ["present", "present"]
            cached_partial = cached_statuses in (["present", "missing"], ["missing", "present"])
            ready = bool(owner and (job is None or job.get("rejected")) and not cached_existing and not cached_partial)
            if job and job.get("approval_integrity_failed"):
                workflow = "Failed / Needs attention"
            elif job and not job.get("rejected"):
                workflow = {
                    "Queued": "Queued",
                    "Processing": "Processing",
                    "Requires review": "Requires QA intervention",
                    "Completed": (
                        {
                            "queued": "Publishing",
                            "publishing": "Publishing",
                            "awaiting_merge": "PRs awaiting merge",
                            "partially_merged": "Partially merged",
                            "published": "Published",
                            "needs_attention": "Failed / Needs attention",
                        }.get(job.get("publication_status"), "Approved / Ready to publish")
                        if job.get("approved")
                        else "Awaiting review"
                    ),
                    "Failed": "Failed / Needs attention",
                    "Cancelled": "Failed / Needs attention",
                }[status]
            else:
                workflow = (
                    "Review existing artwork"
                    if cached_existing
                    else "Failed / Needs attention" if cached_partial else "Unclaimed" if not owner else "Ready to process" if ready else "Claimed"
                )
            action_required = workflow in {"Requires QA intervention", "Awaiting review", "Failed / Needs attention"}
            counts["all"] += 1
            counts[status] += 1
            if not owner:
                counts["Unclaimed"] += 1
            if ready:
                counts["Ready to process"] += 1
            if workflow in WORKFLOW_FILTERS:
                counts[workflow] += 1
            if action_required:
                counts["Action required"] += 1
            if (claim == "claimed" and not owner) or (claim == "unclaimed" and owner):
                continue
            if (
                (state == "Ready to process" and not ready)
                or (state in WORKFLOW_FILTERS and not (action_required if state == "Action required" else workflow == state))
                or (state not in {"all", "Ready to process", *WORKFLOW_FILTERS} and status != state)
            ):
                continue
            candidates.append(
                {
                    "tmdb_id": person_id,
                    "name": name,
                    "claimant": owner,
                    "is_owner": bool(claim_row and claim_row["discord_id"] == member["id"]),
                    "claim_version": claim_row["claimed_at"] if claim_row else None,
                    "workflow": workflow,
                    "artwork_classification": "existing_cached" if cached_existing else "partial_cached" if cached_partial else "inventory_unverified",
                    "source_readiness": (
                        "TMDb profile recorded; recheck required" if has_profile else "No profile photo recorded here; check the TMDb photograph picker for available photos"
                    ),
                    "job": job,
                }
            )
        candidates.sort(key=lambda item: (item["name"].casefold(), item["tmdb_id"]))
        from .people_publication_batch import MAX_SELECTION as PUBLICATION_SELECTION_LIMIT

        selection_limit = PUBLICATION_SELECTION_LIMIT if request.args.get("status") == "Approved / Ready to publish" else MAX_SELECTION
        if request.args.get("select_all") == "1":
            if len(candidates) > selection_limit:
                raise JobError(f"Narrow the filter to at most {selection_limit} requests before selecting all.", 413)
            return jsonify(ids=[item["tmdb_id"] for item in candidates], total=len(candidates))
        selected = candidates[(page - 1) * 25 : page * 25]
        # Saved inventory is not proof of current absence. Only review/admission
        # performs the independent current checks, including cache age handling.
        for person in selected:
            person["canonical_inventory"] = {key: "unknown" for key in ("primary", "transparent")}
        return jsonify(
            people=selected,
            total=len(candidates),
            counts=counts,
            page=page,
            total_pages=max(1, (len(candidates) + 24) // 25),
            batch_limit=MAX_BATCH,
            selection_limit=selection_limit,
            paused=paused,
        )

    @blueprint.get("/api/people/tmdb-<int:person_id>/processing/artwork")
    def existing_artwork(person_id):
        member = human()
        if not any(item.get("tmdb_id") == person_id for item in store.people.list()):
            abort(404)
        with store.transaction(read=True) as db:
            claimed = db.execute("SELECT 1 FROM people_claims WHERE tmdb_id=?", (person_id,)).fetchone() is not None
        person, status = verify_person(person_id)
        if not person or person.get("id") != person_id:
            raise JobError("TMDb identity could not be independently verified.", status if status >= 400 else 409)
        try:
            availability = inventory(person).get("style_availability") or {}
        except (OSError, HTTPException):
            availability = {}
        styles = {}
        for kind in ("primary", "transparent"):
            item = availability.get(kind, {})
            url = item.get("image_url")
            parsed = person_from_image_url(url) if isinstance(url, str) else None
            styles[kind] = {"status": item.get("status", "unknown"), "image_url": url if parsed and parsed[0].key == kind else None}
        statuses = [styles[kind]["status"] for kind in ("primary", "transparent")]
        classification = (
            "existing"
            if statuses == ["present", "present"]
            else "missing" if statuses == ["missing", "missing"] else "partial" if set(statuses) == {"present", "missing"} else "unknown"
        )
        return jsonify(
            tmdb_id=person_id,
            name=person["name"],
            classification=classification,
            styles=styles,
            can_replace=bool(member.get("maintainer") and claimed and classification == "existing"),
        )

    @blueprint.get("/api/people/tmdb-<int:person_id>/processing/photos")
    def processing_photos(person_id):
        member = human()
        person_owner(person_id, member)
        person, status = verify_person(person_id)
        if not person or person.get("id") != person_id:
            raise JobError("TMDb identity could not be independently verified.", status if status >= 400 else 409)
        with gallery_lock:
            now = time.monotonic()
            cached = gallery_cache.get(person_id)
        if cached and cached[0] > now:
            profiles = cached[1]
        else:
            profiles = verified_tmdb_profile_details(person_id)
            with gallery_lock:
                if len(gallery_cache) >= 256:
                    gallery_cache.pop(next(iter(gallery_cache)))
                gallery_cache[person_id] = (time.monotonic() + 60, profiles)
        return jsonify(tmdb_id=person_id, name=person["name"], profiles=[{**profile, "preview_url": "https://image.tmdb.org/t/p/w185" + profile["path"]} for profile in profiles])

    @blueprint.post("/api/people/tmdb-<int:person_id>/processing/source")
    def stage_source(person_id):
        member = human(mutate=True)
        person_owner(person_id, member)
        person = verified_person(person_id)
        value = request.get_json(silent=True) if request.is_json else None
        if not isinstance(value, dict) or set(value) not in ({"source"}, {"source", "path"}) or value.get("source") != "tmdb":
            raise JobError("Only photographs imported from TMDb are accepted. Add a photo on TMDb first.", 400)
        path = value.get("path", person.get("profile_path"))
        if "path" in value and (
            not isinstance(path, str) or len(path) > 128 or tmdb_image_path("https://image.tmdb.org/t/p/original" + path) != path or path not in verified_tmdb_profiles(person_id)
        ):
            raise JobError("This profile is not verified for this TMDb person.", 409)
        data, origin = import_tmdb_profile({**person, "profile_path": path}), tmdb_origin(path)
        stage_id, expires = stage(person_id, member, data, origin)
        return jsonify(stage_id=stage_id, sha256=digest(data), expires_in=max(0, int(expires - time.time())), colour_hint=source_colour_hint(data)), 201

    @blueprint.get("/api/people/processing/sources/<stage_id>")
    def staged_preview(stage_id):
        # A private preview of one's own upload grants no processing authority.
        # Check the live encrypted account session, avoiding one Discord request
        # per review thumbnail. Queue actions check their own authorization.
        user = discord_session_user()
        if not user:
            abort(401)
        member = {"id": user["id"]}
        with store.transaction(read=True) as db:
            row = db.execute("SELECT tmdb_id FROM people_source_stages WHERE id=? AND actor=?", (stage_id, member["id"])).fetchone()
        if not row:
            abort(404)
        info = stage_record(stage_id, row[0], member)
        data = store.blob(info["sha"])
        image = validate_image(data)
        return send_file(io.BytesIO(data), mimetype="image/jpeg" if image["format"] == "JPEG" else "image/png", max_age=0)

    @blueprint.post("/api/people/processing/review")
    def review_processing():
        member = human(mutate=True)
        value = request.get_json(silent=True)
        if not isinstance(value, dict) or not {"ids", "stages"} <= set(value) <= {"ids", "stages", "processing_mode", "source_modes", "replacement_ids"}:
            raise JobError("Provide selected people, staged sources and an optional processing mode.", 400)
        mode = value.get("processing_mode", "automatic_recovery")
        if not isinstance(mode, str) or mode not in PROCESSING_MODES:
            raise JobError("Choose automatic_recovery or strict_source.", 400)
        ids, stages = value["ids"], value["stages"]
        if not isinstance(ids, list) or not 1 <= len(ids) <= MAX_BATCH or any(type(key) is not int or not 0 < key < 2**31 for key in ids) or len(set(ids)) != len(ids):
            raise JobError(f"Review between 1 and {MAX_BATCH} distinct TMDb IDs.", 400)
        replacements = value.get("replacement_ids", [])
        if not isinstance(replacements, list) or any(type(item) is not int or item not in ids for item in replacements) or len(set(replacements)) != len(replacements):
            raise JobError("Provide replacement identities only for the selected people.", 400)
        if replacements and not member.get("maintainer"):
            abort(403)
        if (
            not isinstance(stages, dict)
            or set(stages) - {str(key) for key in ids}
            or any(not isinstance(item, str) or not re.fullmatch(r"[a-f0-9]{32}", item) for item in stages.values())
        ):
            raise JobError("Provide only staged image references for the selected people.", 400)
        source_modes = value.get("source_modes", {})
        if (
            not isinstance(source_modes, dict)
            or set(source_modes) - set(stages)
            or any(item not in PROCESSING_MODES for item in source_modes.values() if isinstance(item, str))
            or any(not isinstance(item, str) for item in source_modes.values())
        ):
            raise JobError("Choose a valid recovery policy for each selected source.", 400)
        with store.transaction(read=True) as db:
            if db.execute("SELECT COUNT(*) FROM people_processing_reviews WHERE actor=? AND expires>?", (member["id"], time.time())).fetchone()[0] >= 30:
                raise JobError("The review limit was reached. Reuse the current review or wait for expiry.", 429)
        items, public = [], []
        saved_names = {item.get("tmdb_id"): item.get("name") for item in store.people.list()}
        for person_id in ids:
            try:
                owner = person_owner(person_id, member)
                person, availability, identity = verified(person_id, allow_replacement=person_id in replacements)
                if person_id in replacements and not all(value["status"] == "present" for value in identity.values()):
                    raise JobError("Replacement requires two existing canonical outputs. Review the current inventory again.")
                with store.transaction(read=True) as db:
                    ensure_replacement_allowed(db, person_id)
                stage_id = stages.get(str(person_id))
                if not stage_id:
                    stage_id, _expires = stage(person_id, member, import_tmdb_profile(person), tmdb_origin(person.get("profile_path")))
                source = stage_record(stage_id, person_id, member)
                require_tmdb_source(person_id, person, source)
                with store.transaction(read=True) as db:
                    quality_result = db.execute(
                        "SELECT status FROM people_jobs WHERE tmdb_id=? AND input_sha=? AND status IN ('requires_review','processed') ORDER BY created DESC LIMIT 1",
                        (person_id, source["sha"]),
                    ).fetchone()
                if quality_result:
                    if quality_result["status"] == "requires_review":
                        raise JobError("This photograph was already processed and needs review. Choose a different verified TMDb photograph or review the existing result.")
                    raise JobError("This photograph already has a completed result. Choose a different verified TMDb photograph before submitting again.")
                item = {
                    "tmdb_id": person_id,
                    "name": person["name"],
                    "owner": owner["id"],
                    "owner_name": owner["name"],
                    "inventory": identity,
                    "stage_id": stage_id,
                    "sha": source["sha"],
                    "processing_mode": source_modes.get(str(person_id), mode),
                    "tmdb_path": source.get("tmdb_path"),
                    "replacement": person_id in replacements,
                }
                items.append(item)
                public.append(
                    {
                        "tmdb_id": person_id,
                        "name": person["name"],
                        "claimant": owner["name"],
                        "eligible": True,
                        "sha256": source["sha"],
                        "stage_id": stage_id,
                        "origin": source["origin"],
                        "inventory": identity,
                        "processing_mode": item["processing_mode"],
                        "tmdb_path": source.get("tmdb_path"),
                        "replacement": item["replacement"],
                        "colour_hint": source_colour_hint(store.blob(source["sha"])),
                    }
                )
            except JobError as error:
                failure = {"tmdb_id": person_id, "name": saved_names.get(person_id) or f"TMDb {person_id}", "eligible": False, "error": str(error), "status": error.status}
                if isinstance(error, InventoryUnavailable):
                    failure["retry_artwork_verification"] = True
                public.append(failure)
        review_id = uuid.uuid4().hex
        with store.transaction() as db:
            db.execute("INSERT INTO people_processing_reviews VALUES (?,?,?,?)", (review_id, member["id"], time.time() + REVIEW_SECONDS, encoded(items)))
            store.event(db, None, "processing_reviewed", member["id"])
        return jsonify(review_id=review_id, people=public, expires_in=REVIEW_SECONDS, approved=False, published=False)

    @blueprint.post("/api/people/processing/submit")
    def submit_processing():
        member = human(mutate=True)
        value = payload({"review_id", "idempotency_key"})
        if any(not isinstance(item, str) or not re.fullmatch(r"[a-f0-9-]{32,36}", item) for item in value.values()):
            raise JobError("Provide valid review and batch identities.", 400)
        batch = value["idempotency_key"]
        with store.transaction() as db:
            previous = db.execute("SELECT actor,review FROM people_processing_batches WHERE id=?", (batch,)).fetchone()
            if previous and (previous[0], previous[1]) != (member["id"], value["review_id"]):
                raise JobError("This idempotency key is already bound to another submission.")
            review = db.execute("SELECT * FROM people_processing_reviews WHERE id=? AND actor=?", (value["review_id"], member["id"])).fetchone()
            if not review:
                raise JobError("This review belongs to another submitter or is unavailable.")
            recorded = db.execute("SELECT outcome FROM people_processing_batch_items WHERE batch=? ORDER BY tmdb_id", (batch,)).fetchall()
            if previous and len(recorded) == len(json.loads(review["payload"])):
                results = {json.loads(row[0])["tmdb_id"]: json.loads(row[0]) for row in recorded}
                return jsonify(batch_id=batch, people=[results[item["tmdb_id"]] for item in json.loads(review["payload"])], approved=False, published=False)
            if review["expires"] <= time.time():
                raise JobError("This review expired or belongs to another submitter. Review again.")
            if not previous:
                db.execute("INSERT INTO people_processing_batches VALUES (?,?,?,?)", (batch, member["id"], value["review_id"], time.time()))
        reference = current_app.extensions["discord_oauth"].reference(session.get("discord_oauth"))
        if not reference:
            raise JobError("A current OAuth authorization is required.", 401)
        outcomes = []
        for item in json.loads(review["payload"]):
            person_id = item["tmdb_id"]
            with store.transaction(read=True) as db:
                done = db.execute("SELECT outcome FROM people_processing_batch_items WHERE batch=? AND tmdb_id=?", (batch, person_id)).fetchone()
            if done:
                outcomes.append(json.loads(done[0]))
                continue
            try:
                person_owner(person_id, member)
                person, availability, identity = verified(person_id, allow_replacement=item.get("replacement", False))
                if person["name"] != item["name"] or identity != item["inventory"]:
                    raise JobError("Identity or canonical inventory changed after review. Review again.")
                source = stage_record(item["stage_id"], person_id, member)
                require_tmdb_source(person_id, person, source)
                if source["sha"] != item["sha"] or source.get("tmdb_path") != item.get("tmdb_path"):
                    raise JobError("The reviewed source identity changed.")
                data = store.blob(source["sha"])
                # Each person's job and outcome commit together. Other people
                # can succeed independently; interruption resumes the same key.
                with store.transaction() as db:
                    done = db.execute("SELECT outcome FROM people_processing_batch_items WHERE batch=? AND tmdb_id=?", (batch, person_id)).fetchone()
                    if done:
                        outcomes.append(json.loads(done[0]))
                        continue
                    person_owner(person_id, member, db)
                    ensure_replacement_allowed(db, person_id)
                    if db.execute("SELECT 1 FROM people_jobs WHERE tmdb_id=? AND input_sha=? AND status IN ('processed','requires_review')", (person_id, source["sha"])).fetchone():
                        raise JobError("This photograph already has a completed result. Choose a different verified TMDb photograph.")
                    job, created = store.admit(
                        person,
                        member,
                        data,
                        availability,
                        grant_reference=reference,
                        expected_owner=item["owner"],
                        connection=db,
                        processing_mode=item.get("processing_mode", "automatic_recovery"),
                        source_tmdb_path=item.get("tmdb_path"),
                        allow_replacement=item.get("replacement", False),
                    )
                    state = db.execute("SELECT status FROM people_jobs WHERE id=?", (job,)).fetchone()[0]
                    outcome = {"tmdb_id": person_id, "job_id": job, "created": created, "status": STATES[state]}
                    db.execute("INSERT INTO people_processing_batch_items VALUES (?,?,?)", (batch, person_id, encoded(outcome)))
                    store.event(db, job, "reviewed_batch_admitted", member["id"])
            except JobError as error:
                outcome = {"tmdb_id": person_id, "error": str(error), "status": error.status}
                if isinstance(error, InventoryUnavailable):
                    outcome["retry_artwork_verification"] = True
                with store.transaction() as db:
                    db.execute("INSERT OR IGNORE INTO people_processing_batch_items VALUES (?,?,?)", (batch, person_id, encoded(outcome)))
                    outcome = json.loads(db.execute("SELECT outcome FROM people_processing_batch_items WHERE batch=? AND tmdb_id=?", (batch, person_id)).fetchone()[0])
            outcomes.append(outcome)
        return jsonify(batch_id=batch, people=outcomes, approved=False, published=False)

    @blueprint.get("/api/people/processing/batches/<batch>")
    def processing_batch(batch):
        member = human()
        with store.transaction(read=True) as db:
            row = db.execute("SELECT actor,created,review FROM people_processing_batches WHERE id=?", (batch,)).fetchone()
            if not row:
                abort(404)
            if row["actor"] != member["id"] and not member["maintainer"]:
                abort(403)
            results = [json.loads(item[0]) for item in db.execute("SELECT outcome FROM people_processing_batch_items WHERE batch=? ORDER BY tmdb_id", (batch,))]
            expected = db.execute("SELECT payload FROM people_processing_reviews WHERE id=?", (row["review"],)).fetchone()
        return jsonify(batch_id=batch, people=results, complete=bool(expected and len(results) == len(json.loads(expected[0]))), approved=False, published=False)

    @blueprint.post("/api/people/jobs/<job>/retry")
    def retry_processing(job):
        member = human(mutate=True)
        value = payload({"input_sha256"})
        with store.transaction(read=True) as db:
            row = db.execute("SELECT tmdb_id,manifest FROM people_jobs WHERE id=?", (job,)).fetchone()
        if not row:
            abort(404)
        person_id = row[0]
        owner = person_owner(person_id, member)
        verified_job_inventory(row)
        reference = current_app.extensions["discord_oauth"].reference(session.get("discord_oauth"))
        with store.transaction() as db:
            row = db.execute("SELECT * FROM people_jobs WHERE id=?", (job,)).fetchone()
            current_owner = person_owner(person_id, member, db)
            if (
                row["owner"] != owner["id"]
                or row["owner"] != current_owner["id"]
                or row["input_sha"] != value["input_sha256"]
                or row["status"] not in {"dead", "cancelled"}
                or row["result"]
            ):
                raise JobError("Only the exact failed or cancelled input can be retried by its current authority.")
            if row["attempts"] >= MAX_ATTEMPTS:
                raise JobError("This input exhausted its three-attempt budget. Inspect the failure and prepare a different source; attempt history cannot be reset.")
            if db.execute("SELECT 1 FROM people_jobs WHERE tmdb_id=? AND status IN ('queued','leased')", (person_id,)).fetchone():
                raise JobError("Another input is already active.")
            if db.execute("SELECT COUNT(*) FROM people_jobs WHERE status IN ('queued','leased')").fetchone()[0] >= 100:
                raise JobError("The bounded processing queue is full.", 429)
            for source in [json.loads(row["manifest"])["input"], *json.loads(row["manifest"]).get("alternates", [])]:
                store.blob(source["sha256"])
            db.execute("UPDATE people_jobs SET status='queued',token=NULL,expires=NULL,error=NULL WHERE id=?", (job,))
            store.authorize(db, job, member, reference)
            store.event(db, job, "human_retry", member["id"])
        return jsonify(job_id=job, status="Queued")

    @blueprint.post("/api/people/jobs/<job>/recover-infrastructure-failure")
    def recover_infrastructure_failure(job):
        """Create one new bounded attempt series; never reset the historical job."""
        member = maintainer(mutate=True)
        value = payload({"input_sha256", "confirmation"})
        if value["confirmation"] != "infrastructure_failure":
            raise JobError("Explicitly confirm that this failure was investigated as infrastructure-related.", 400)
        with store.transaction(read=True) as db:
            row = db.execute("SELECT * FROM people_jobs WHERE id=?", (job,)).fetchone()
        if not row:
            abort(404)
        person_id = row["tmdb_id"]
        owner = person_owner(person_id, member)
        verified_job_inventory(row)
        reference = current_app.extensions["discord_oauth"].reference(session.get("discord_oauth"))
        with store.transaction() as db:
            row = db.execute("SELECT * FROM people_jobs WHERE id=?", (job,)).fetchone()
            current_owner = person_owner(person_id, member, db)
            if (
                row["owner"] != owner["id"]
                or row["owner"] != current_owner["id"]
                or row["input_sha"] != value["input_sha256"]
                or row["status"] != "dead"
                or row["result"] is not None
                or not 0 < row["attempts"] <= MAX_ATTEMPTS
                or row["error"] not in {"lease_expired", "timeout", "interrupted", "oom"}
                or row["recovery_of"] is not None
            ):
                raise JobError("Only a technical-failed original job without a result can be recovered.")
            existing = db.execute("SELECT id FROM people_jobs WHERE recovery_of=?", (job,)).fetchone()
            if existing:
                return jsonify(job_id=existing[0], recovered_from=job, status="Already created")
            latest = db.execute("SELECT id FROM people_jobs WHERE tmdb_id=? ORDER BY created DESC,rowid DESC LIMIT 1", (person_id,)).fetchone()
            if not latest or latest[0] != job:
                raise JobError("A newer job exists. Review that job instead.")
            if db.execute("SELECT 1 FROM people_jobs WHERE tmdb_id=? AND status IN ('queued','leased')", (person_id,)).fetchone():
                raise JobError("Another input is already active.")
            if db.execute("SELECT COUNT(*) FROM people_jobs WHERE status IN ('queued','leased')").fetchone()[0] >= 100:
                raise JobError("The bounded processing queue is full.", 429)
            if db.execute("SELECT COUNT(*) FROM people_jobs WHERE owner=? AND created>?", (row["owner"], time.time() - 86400)).fetchone()[0] >= MAX_DAILY_PEOPLE_JOBS:
                raise JobError("The daily artwork preparation limit has been reached.", 429)
            for source in store.candidates(db, row):
                store.blob(source["sha256"])
            manifest = json.loads(row["manifest"])
            recovered = uuid.uuid4().hex
            manifest["job_id"] = recovered
            db.execute(
                "INSERT INTO people_jobs(id,tmdb_id,owner,manifest,input_sha,created,status,recovery_of,override_of) VALUES (?,?,?,?,?,?,'queued',?,?)",
                (recovered, person_id, row["owner"], encoded(manifest), row["input_sha"], time.time(), job, job if row["override_of"] is not None else None),
            )
            db.execute("INSERT INTO people_job_candidates(job,ordinal,sha,source) SELECT ?,ordinal,sha,source FROM people_job_candidates WHERE job=?", (recovered, job))
            store.event(db, job, "infrastructure_recovery_requested", member["id"])
            store.event(db, recovered, "infrastructure_recovery_authorized", member["id"])
            store.authorize(db, recovered, member, reference)
        return jsonify(job_id=recovered, recovered_from=job, status="Queued")

    @blueprint.post("/api/people/jobs/<job>/stage-evaluated-source")
    def stage_evaluated_source(job):
        member = human(mutate=True)
        value = payload({"revision", "sha256"})
        if (
            not isinstance(value["revision"], str)
            or not re.fullmatch(r"[a-f0-9]{64}", value["revision"])
            or not isinstance(value["sha256"], str)
            or not re.fullmatch(r"[a-f0-9]{64}", value["sha256"])
        ):
            raise JobError("Provide the exact result revision and photograph identity.", 400)
        with store.transaction(read=True) as db:
            row = db.execute("SELECT * FROM people_jobs WHERE id=?", (job,)).fetchone()
            if not row:
                abort(404)
            person_owner(row["tmdb_id"], member, db)
            latest = db.execute("SELECT id FROM people_jobs WHERE tmdb_id=? ORDER BY created DESC,rowid DESC LIMIT 1", (row["tmdb_id"],)).fetchone()
            if not latest or latest[0] != job or row["status"] != "requires_review" or not row["result"]:
                raise JobError("Review the latest quality result before selecting a saved photograph.")
            result = json.loads(row["result"])
            if result.get("revision") != value["revision"]:
                raise JobError("The quality result changed. Review it again.")
            if not any(item.get("source_sha256") == value["sha256"] for item in result.get("evidence", {}).get("candidate_evaluations", [])):
                raise JobError("This photograph was not evaluated in this result.")
            source = next((item for item in result.get("sources", []) if item.get("sha256") == value["sha256"]), None)
            origin = (source or {}).get("provenance") or {}
            if origin.get("kind") != "tmdb" or origin.get("tmdb_id") != row["tmdb_id"] or not origin.get("path"):
                raise JobError("The saved photo lacks verified TMDb provenance. Choose another current TMDb photo for processing.")
        person = verified_person(row["tmdb_id"])
        require_tmdb_source(row["tmdb_id"], person, {"origin": "tmdb", "tmdb_path": origin["path"]})
        data = store.blob(value["sha256"])
        stage_id, expires = stage(row["tmdb_id"], member, data, tmdb_origin(origin["path"]))
        return jsonify(stage_id=stage_id, sha256=value["sha256"], expires_in=max(0, int(expires - time.time())), colour_hint=source_colour_hint(data)), 201

    @blueprint.post("/api/people/jobs/<job>/head-chop-override")
    def head_chop_override(job):
        member = maintainer(mutate=True)
        value = payload({"revision", "stage_id", "confirmation"})
        if value["confirmation"] != "head_chop_exception":
            raise JobError("Explicitly confirm the head-chop exception.", 400)
        if not isinstance(value["revision"], str) or not re.fullmatch(r"[a-f0-9]{64}", value["revision"]):
            raise JobError("Provide the exact prior result revision.", 400)
        if not isinstance(value["stage_id"], str) or not re.fullmatch(r"[a-f0-9]{32}", value["stage_id"]):
            raise JobError("Select a verified TMDb photograph first.", 400)
        with store.transaction(read=True) as db:
            row = db.execute("SELECT tmdb_id,manifest FROM people_jobs WHERE id=?", (job,)).fetchone()
        if not row:
            abort(404)
        person_id = row[0]
        owner = person_owner(person_id, member)
        person, availability, replacement = verified_job_inventory(row)
        source = stage_record(value["stage_id"], person_id, member)
        require_tmdb_source(person_id, person, source)
        data = store.blob(source["sha"])
        reference = current_app.extensions["discord_oauth"].reference(session.get("discord_oauth"))
        with store.transaction() as db:
            person_owner(person_id, member, db)
            new_job, created = store.admit(
                person,
                member,
                data,
                availability,
                grant_reference=reference,
                expected_owner=owner["id"],
                connection=db,
                processing_mode="strict_source",
                source_tmdb_path=source.get("tmdb_path"),
                override_of=job,
                override_revision=value["revision"],
                allow_replacement=replacement,
            )
        return jsonify(job_id=new_job, status="Queued", created=created, approved=False, published=False)

    @blueprint.post("/api/people/jobs/<job>/reauthorize")
    def reauthorize_processing(job):
        member = human(mutate=True)
        value = payload({"input_sha256"})
        with store.transaction(read=True) as db:
            row = db.execute("SELECT tmdb_id,manifest FROM people_jobs WHERE id=?", (job,)).fetchone()
        if not row:
            abort(404)
        person_id = row[0]
        person_owner(person_id, member)
        verified_job_inventory(row)
        reference = current_app.extensions["discord_oauth"].reference(session.get("discord_oauth"))
        with store.transaction() as db:
            owner = person_owner(person_id, member, db)
            row = db.execute("SELECT * FROM people_jobs WHERE id=?", (job,)).fetchone()
            if row["status"] != "queued" or row["owner"] != owner["id"] or row["input_sha"] != value["input_sha256"]:
                raise JobError("Only the exact queued input with its unchanged claim can receive renewed dispatch authority.")
            manifest = json.loads(row["manifest"])
            for source in [manifest["input"], *manifest.get("alternates", [])]:
                store.blob(source["sha256"])
            store.authorize(db, job, member, reference)
            store.event(db, job, "dispatch_authority_renewed", member["id"])
        return jsonify(job_id=job, status="Queued", owner_preserved=True, original_dispatcher_preserved=True)

    @blueprint.post("/api/people/jobs/<job>/reject")
    def reject_processing_result(job):
        member = human(mutate=True)
        value = payload({"revision"})
        if not isinstance(value["revision"], str) or not re.fullmatch(r"[a-f0-9]{64}", value["revision"]):
            raise JobError("Provide the exact result revision.", 400)
        with store.transaction() as db:
            row = db.execute("SELECT * FROM people_jobs WHERE id=?", (job,)).fetchone()
            if not row:
                abort(404)
            person_owner(row["tmdb_id"], member, db)
            if row["status"] != "processed" or not row["result"] or json.loads(row["result"])["revision"] != value["revision"]:
                raise JobError("Only the exact completed result revision can be rejected.")
            latest = db.execute("SELECT id FROM people_jobs WHERE tmdb_id=? ORDER BY created DESC,rowid DESC LIMIT 1", (row["tmdb_id"],)).fetchone()
            if not latest or latest[0] != job:
                raise JobError("A newer job exists. Review the latest result instead.")
            if db.execute("SELECT 1 FROM people_publications WHERE job=?", (job,)).fetchone():
                raise JobError("This result has a publication request. Resolve publication before changing the approved result.")
            prior = db.execute("SELECT revision FROM people_result_rejections WHERE job=?", (job,)).fetchone()
            if prior and prior[0] != value["revision"]:
                raise JobError("This rejection is bound to a different result revision.")
            if not prior:
                db.execute("INSERT INTO people_result_rejections VALUES (?,?,?,?)", (job, value["revision"], member["id"], time.time()))
                store.event(db, job, "result_rejected", member["id"])
        return jsonify(rejected=True, revision=value["revision"], approved=False, published=False)

    def verified_approval_result(db, job, *, verify_images=True, verify_blobs=True):
        row = db.execute("SELECT * FROM people_jobs WHERE id=?", (job,)).fetchone()
        if not row:
            abort(404)
        latest = db.execute("SELECT id FROM people_jobs WHERE tmdb_id=? ORDER BY created DESC,rowid DESC LIMIT 1", (row["tmdb_id"],)).fetchone()
        if row["status"] != "processed" or not row["result"] or not latest or latest[0] != job:
            raise JobError("Only the latest completed result can be approved.")
        if db.execute("SELECT 1 FROM people_result_rejections WHERE job=?", (job,)).fetchone():
            raise JobError("This result was rejected; review its replacement.")
        result = json.loads(row["result"])
        evidence, outputs, sources = result["evidence"], result["outputs"], store.candidates(db, row)
        expected = {
            "manifest_sha256": digest(row["manifest"].encode()),
            "original_source_sha256": row["input_sha"],
            "selected_source_sha256": evidence.get("selected_input_sha256"),
            "output_sha256": {kind: outputs[kind]["sha256"] for kind in ("original", "transparent")},
        }
        revision = digest(encoded({"job": job, "outputs": outputs, "evidence": evidence, "sources": sources}).encode())
        if (
            result.get("outcome") != "succeeded"
            or result.get("approval_binding") != expected
            or evidence.get("manifest_sha256") != expected["manifest_sha256"]
            or evidence.get("input_sha256") != row["input_sha"]
            or evidence.get("output_sha256") != expected["output_sha256"]
            or result.get("revision") != revision
            or result.get("sources") != sources
            or expected["selected_source_sha256"] not in {item["sha256"] for item in sources}
        ):
            raise JobError("The result or its source binding failed integrity verification.")
        if verify_blobs:
            for sha in {row["input_sha"], expected["selected_source_sha256"]}:
                store.blob(sha)
            for kind in ("original", "transparent"):
                data = store.blob(outputs[kind]["sha256"])
                if verify_images and validate_image(data, kind) != outputs[kind]:
                    raise JobError("An output artifact failed integrity verification.")
        return row, result

    from .people_publication import register_publication_routes

    register_publication_routes(blueprint, store, human, maintainer, verified_approval_result)

    @blueprint.post("/api/people/jobs/<job>/approve")
    def approve_processing_result(job):
        member = maintainer(mutate=True)
        value = payload({"revision", "approval_binding"})
        with store.transaction() as db:
            row, result = verified_approval_result(db, job)
            person_owner(row["tmdb_id"], member, db)
            if value["revision"] != result["revision"] or value["approval_binding"] != result["approval_binding"]:
                raise JobError("Review the exact current revision and artifact binding before approval.")
            previous = db.execute("SELECT revision,binding FROM people_result_approvals WHERE job=?", (job,)).fetchone()
            binding = encoded(result["approval_binding"])
            if previous and (previous[0], previous[1]) != (result["revision"], binding):
                raise JobError("This job already has a different approval.")
            if not previous:
                db.execute(
                    "INSERT INTO people_result_approvals VALUES (?,?,?,?,?,?,?)", (job, row["tmdb_id"], result["revision"], binding, member["id"], member["name"], time.time())
                )
                store.event(db, job, "result_approved", member["id"])
        return jsonify(approved=True, revision=result["revision"], published=False)

    @blueprint.get("/api/people/jobs/<job>/publication-ready")
    def publication_ready(job):
        maintainer()
        with store.transaction(read=True) as db:
            row, result = verified_approval_result(db, job)
            approval = db.execute("SELECT revision,binding,name,occurred FROM people_result_approvals WHERE job=?", (job,)).fetchone()
            if not approval or approval["revision"] != result["revision"] or approval["binding"] != encoded(result["approval_binding"]):
                raise JobError("This exact result has not been approved.")
            manifest = json.loads(row["manifest"])
            return jsonify(
                job_id=job,
                tmdb_id=row["tmdb_id"],
                name=manifest["name"],
                contract=manifest["contract"],
                replacement=all(manifest.get("inventory", {}).get(kind, {}).get("status") == "present" for kind in ("primary", "transparent")),
                revision=result["revision"],
                approval_binding=result["approval_binding"],
                approved_by=approval["name"],
                approved_at=approval["occurred"],
                outputs={
                    kind: {**result["outputs"][kind], "url": f"/api/people/jobs/{job}/outputs/{kind}", "repository": manifest["targets"][kind]}
                    for kind in ("original", "transparent")
                },
                published=False,
            )

    @blueprint.get("/api/people/jobs/<job>/outputs/<kind>")
    def processing_output(job, kind):
        member = human()
        with store.transaction(read=True) as db:
            row = db.execute("SELECT owner,result FROM people_jobs WHERE id=?", (job,)).fetchone()
        if not row or kind not in {"original", "transparent"}:
            abort(404)
        if not member["maintainer"] and member["id"] != row["owner"]:
            abort(403)
        if not row["result"] or kind not in json.loads(row["result"])["outputs"]:
            raise JobError("This job has no completed output.")
        sha = json.loads(row["result"])["outputs"][kind]["sha256"]
        data = store.blob(sha)
        validate_image(data, kind)
        return send_file(io.BytesIO(data), mimetype="image/jpeg" if kind == "original" else "image/png", max_age=0)

    def reviewable_job(job):
        member = human()
        with store.transaction(read=True) as db:
            row = db.execute("SELECT * FROM people_jobs WHERE id=?", (job,)).fetchone()
            if not row:
                abort(404)
            if row["owner"] != member["id"] and not member["maintainer"]:
                abort(403)
            sources = store.candidates(db, row)
        return row, sources

    @blueprint.get("/api/people/jobs/<job>/review")
    def processing_result_review(job):
        row, sources = reviewable_job(job)
        manifest = json.loads(row["manifest"])
        result = json.loads(row["result"]) if row["result"] else None
        with store.transaction(read=True) as db:
            approval = db.execute(
                "SELECT name,occurred FROM people_result_approvals WHERE job=? AND NOT EXISTS (SELECT 1 FROM people_result_rejections WHERE job=?)", (job, job)
            ).fetchone()
            approval_recorded = bool(approval)
            if approval:
                try:
                    _row, approved_result = verified_approval_result(db, job, verify_images=False)
                    binding = db.execute("SELECT revision,binding FROM people_result_approvals WHERE job=?", (job,)).fetchone()
                    if not binding or binding["revision"] != approved_result["revision"] or binding["binding"] != encoded(approved_result["approval_binding"]):
                        raise JobError("The saved approval does not bind this result.")
                except (JobError, KeyError, ValueError, TypeError):
                    approval = None
        # Deliberate projection: never return account IDs, OAuth references or
        # arbitrary worker-added evidence fields to the review interface.
        return jsonify(
            job_id=job,
            tmdb_id=row["tmdb_id"],
            processing_policy=manifest.get("processing_policy"),
            replacement=all(manifest.get("inventory", {}).get(kind, {}).get("status") == "present" for kind in ("primary", "transparent")),
            original_source=sources[0],
            sources=result.get("sources", sources) if result else sources,
            selected_source_sha256=result["evidence"].get("selected_input_sha256") if result else None,
            source_changed=result.get("source_changed", False) if result else False,
            candidate_evaluations=result["evidence"].get("candidate_evaluations", []) if result else [],
            outcome=result.get("outcome") if result else None,
            outputs=result["outputs"] if result else {},
            revision=result["revision"] if result else None,
            approval_binding=result.get("approval_binding") if result else None,
            approved=bool(approval),
            approval_recorded=approval_recorded,
            approval={"name": approval["name"], "occurred": approval["occurred"]} if approval else None,
            published=False,
        )

    @blueprint.get("/api/people/jobs/<job>/sources/<sha>")
    def processing_source_preview(job, sha):
        _row, sources = reviewable_job(job)
        if not any(source["sha256"] == sha for source in sources):
            abort(404)
        data = store.blob(sha)
        info = validate_image(data)
        return send_file(io.BytesIO(data), mimetype="image/jpeg" if info["format"] == "JPEG" else "image/png", max_age=0)

    @blueprint.get("/api/people/jobs/<job>/history")
    def processing_history(job):
        member = human()
        with store.transaction(read=True) as db:
            row = db.execute("SELECT j.owner,s.actor,s.name,s.owner_name FROM people_jobs j LEFT JOIN people_job_submitters s ON s.job=j.id WHERE j.id=?", (job,)).fetchone()
            if not row:
                abort(404)
            if row["owner"] != member["id"] and not member["maintainer"]:
                abort(403)
            names = {worker["id"]: worker["name"] for worker in db.execute("SELECT id,name FROM people_workers")}
            for actor in db.execute("SELECT actor,name FROM people_job_authorizations WHERE job=?", (job,)):
                names[actor["actor"]] = actor["name"]
            for actor in db.execute("SELECT actor,name FROM people_result_approvals WHERE job=?", (job,)):
                names[actor["actor"]] = actor["name"]
            names[row["owner"]] = row["owner_name"] or "Claimant"
            names[row["actor"]] = row["name"] or "Original dispatcher"
            events = [
                {"occurred": event["occurred"], "event": event["event"], "actor": names.get(event["actor"], "Verified operator")}
                for event in db.execute("SELECT occurred,event,actor FROM people_job_events WHERE job=? ORDER BY id DESC LIMIT 100", (job,))
            ]
        return jsonify(events=events)

    @blueprint.get("/api/people/tmdb-<int:person_id>/processing")
    def individual_processing(person_id):
        member = human()
        owner = person_owner(person_id, member)
        with store.transaction(read=True) as db:
            rows = db.execute(
                "SELECT j.*,s.name AS submitter_name,s.owner_name, EXISTS(SELECT 1 FROM people_result_rejections r WHERE r.job=j.id) AS rejected, EXISTS(SELECT 1 FROM people_result_approvals a WHERE a.job=j.id) AS approved, (SELECT status FROM people_publications p WHERE p.job=j.id) AS publication_status FROM people_jobs j LEFT JOIN people_job_submitters s ON s.job=j.id WHERE j.tmdb_id=? ORDER BY j.created DESC,j.rowid DESC LIMIT 50",
                (person_id,),
            ).fetchall()
        return jsonify(tmdb_id=person_id, claimant=owner["name"], jobs=[job_summary(row, owner["name"]) for row in rows])

    def card_statuses(ids):
        """Project only lifecycle state; use the same approval integrity checks as the console."""
        if not ids:
            return {}
        placeholders = ",".join("?" for _ in ids)
        with store.transaction(read=True) as db:
            rows = db.execute(
                f"SELECT j.*, EXISTS(SELECT 1 FROM people_result_rejections r WHERE r.job=j.id) AS rejected, "
                f"EXISTS(SELECT 1 FROM people_result_approvals a WHERE a.job=j.id) AS approved "
                f"FROM people_jobs j WHERE j.tmdb_id IN ({placeholders}) AND j.rowid=(SELECT latest.rowid FROM people_jobs latest "
                "WHERE latest.tmdb_id=j.tmdb_id ORDER BY latest.created DESC,latest.rowid DESC LIMIT 1)",
                ids,
            ).fetchall()
            statuses = {}
            for row in rows:
                status = row["status"]
                if row["rejected"]:
                    status = "rejected"
                elif status == "processed" and row["approved"]:
                    try:
                        _, result = verified_approval_result(db, row["id"], verify_images=False)
                        approval = db.execute("SELECT revision,binding FROM people_result_approvals WHERE job=?", (row["id"],)).fetchone()
                        if approval["revision"] != result["revision"] or approval["binding"] != encoded(result["approval_binding"]):
                            raise JobError("Saved approval binding failed verification.")
                        status = "approved"
                    except (JobError, KeyError, ValueError, TypeError):
                        status = "approval_integrity_failed"
                statuses[row["tmdb_id"]] = status
            return statuses

    blueprint.card_statuses = card_statuses
