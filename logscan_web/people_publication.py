"""Durable, fenced publication control plane for approved People artwork."""

import hashlib
import hmac
import io
import json
import os
import re
import secrets
import time
import uuid
import unicodedata

from flask import abort, jsonify, request, send_file

from .people_jobs import JobError, encoded

KINDS = ("original", "transparent")
REPOS = {"original": "Kometa-Team/People-Images-1500", "transparent": "Kometa-Team/People-Images-transparent-1500"}
HEX = re.compile(r"[0-9a-f]{64}\Z")
GIT = re.compile(r"[0-9a-f]{40}\Z")
LEASE_SECONDS = 300
MAX_BATCH = 20


def register_publication_routes(blueprint, store, human, maintainer, verified_result):
    with store.transaction() as db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS people_publications (id TEXT PRIMARY KEY, job TEXT UNIQUE NOT NULL, tmdb_id INTEGER NOT NULL, revision TEXT NOT NULL, binding TEXT NOT NULL, actor TEXT NOT NULL, created REAL NOT NULL, status TEXT NOT NULL, lease_hash TEXT, lease_until REAL, attempts INTEGER NOT NULL DEFAULT 0, error TEXT)"
        )
        db.execute(
            "CREATE TABLE IF NOT EXISTS people_publication_targets (publication TEXT NOT NULL, kind TEXT NOT NULL, repository TEXT NOT NULL, sha256 TEXT NOT NULL, state TEXT NOT NULL, receipt TEXT, PRIMARY KEY(publication,kind))"
        )
        db.execute(
            "CREATE TABLE IF NOT EXISTS people_publication_events (id INTEGER PRIMARY KEY, publication TEXT NOT NULL, occurred REAL NOT NULL, event TEXT NOT NULL, actor TEXT NOT NULL, detail TEXT NOT NULL)"
        )
        for op in ("UPDATE", "DELETE"):
            db.execute(
                f"CREATE TRIGGER IF NOT EXISTS people_publication_events_no_{op.lower()} BEFORE {op} ON people_publication_events BEGIN SELECT RAISE(ABORT, 'Publication events are immutable'); END"
            )
        db.execute(
            "CREATE TRIGGER IF NOT EXISTS people_publication_binding_immutable BEFORE UPDATE OF job,tmdb_id,revision,binding,actor,created ON people_publications BEGIN SELECT RAISE(ABORT, 'Publication authorization is immutable'); END"
        )
        db.execute(
            "CREATE TRIGGER IF NOT EXISTS people_publication_target_immutable BEFORE UPDATE OF publication,kind,repository,sha256 ON people_publication_targets BEGIN SELECT RAISE(ABORT, 'Publication target is immutable'); END"
        )

        for table in ("people_publications", "people_publication_targets"):
            db.execute(f"CREATE TRIGGER IF NOT EXISTS {table}_no_delete BEFORE DELETE ON {table} BEGIN SELECT RAISE(ABORT, 'Publication history is immutable'); END")

    def event(db, pub, name, actor, detail=None):
        db.execute("INSERT INTO people_publication_events VALUES (NULL,?,?,?,?,?)", (pub, time.time(), name, actor, encoded(detail or {})))

    def published_image_receipts(ids):
        """Read the artwork identities from the latest completed publication per person."""
        if not ids:
            return {}
        with store.transaction(read=True) as db:
            rows = db.execute(
                "SELECT p.tmdb_id,t.kind,t.receipt FROM people_publications p "
                "JOIN people_publication_targets t ON t.publication=p.id "
                "WHERE p.tmdb_id IN (SELECT value FROM json_each(?)) AND t.state='merged_verified' "
                "AND p.id=(SELECT id FROM people_publications WHERE tmdb_id=p.tmdb_id AND status='published' "
                "ORDER BY created DESC,rowid DESC LIMIT 1)",
                (json.dumps(sorted(ids)),),
            ).fetchall()
        receipts = {}
        for row in rows:
            receipts.setdefault(row["tmdb_id"], {})[row["kind"]] = json.loads(row["receipt"])
        return receipts

    blueprint.published_image_receipts = published_image_receipts

    def publisher():
        # Separate from AI worker tokens. An absent file disables the API.
        path = os.environ.get("PEOPLE_PUBLISHER_TOKEN_FILE", "")
        try:
            with open(path, encoding="utf-8") as f:
                expected = f.read(513).strip()
        except (OSError, ValueError):
            raise JobError("Publisher authentication is unavailable.", 503) from None
        supplied = request.headers.get("Authorization", "")
        if len(expected) < 32 or len(expected) > 512 or not hmac.compare_digest(supplied.encode("utf-8"), ("Bearer " + expected).encode("utf-8")):
            raise JobError("Invalid publisher credential.", 401)

    def checked(db, job, *, metadata_only=False, verify_images=True):
        if not db.execute("SELECT 1 FROM people_jobs WHERE id=?", (job,)).fetchone():
            raise JobError("The processing job no longer exists.", 404)
        if metadata_only:
            row, result = verified_result(db, job, verify_blobs=False)
        elif not verify_images:
            row, result = verified_result(db, job, verify_images=False)
        else:
            row, result = verified_result(db, job)
        approval = db.execute("SELECT revision,binding FROM people_result_approvals WHERE job=?", (job,)).fetchone()
        if not approval or approval["revision"] != result["revision"] or approval["binding"] != encoded(result["approval_binding"]):
            raise JobError("The exact artwork revision is not approved.")
        return row, result

    def fenced(db, pub):
        row = db.execute("SELECT * FROM people_publications WHERE id=?", (pub,)).fetchone()
        token = request.headers.get("X-Publication-Lease", "")
        if (
            not row
            or row["status"] != "publishing"
            or not row["lease_until"]
            or row["lease_until"] <= time.time()
            or not row["lease_hash"]
            or not hmac.compare_digest(row["lease_hash"], hashlib.sha256(token.encode()).hexdigest())
        ):
            raise JobError("Publication lease is invalid or expired.", 409)
        job, result = checked(db, row["job"])
        if row["revision"] != result["revision"] or row["binding"] != encoded(result["approval_binding"]):
            raise JobError("Publication authorization no longer matches the approved result.")
        return row, job, result

    def projection(db, row):
        targets = {}
        for target in db.execute("SELECT * FROM people_publication_targets WHERE publication=? ORDER BY kind", (row["id"],)):
            targets[target["kind"]] = {
                "repository": target["repository"],
                "sha256": target["sha256"],
                "state": target["state"],
                "receipt": json.loads(target["receipt"]) if target["receipt"] else None,
            }
        return {"id": row["id"], "job_id": row["job"], "tmdb_id": row["tmdb_id"], "revision": row["revision"], "status": row["status"], "error": row["error"], "targets": targets}

    def status_projection(db, row):
        status = projection(db, row)
        status["error"] = public_error_code(status["error"])
        for kind, batch in assigned_batch_states(db, row["id"]).items():
            status["targets"][kind]["batch"] = batch
        return status

    def save_publication(db, row, result, actor):
        pub = uuid.uuid4().hex
        db.execute(
            "INSERT INTO people_publications(id,job,tmdb_id,revision,binding,actor,created,status) VALUES (?,?,?,?,?,?,?,?)",
            (pub, row["id"], row["tmdb_id"], result["revision"], encoded(result["approval_binding"]), actor, time.time(), "queued"),
        )
        for kind in KINDS:
            db.execute("INSERT INTO people_publication_targets VALUES (?,?,?,?,?,NULL)", (pub, kind, REPOS[kind], result["outputs"][kind]["sha256"], "pending"))
        event(db, pub, "authorized", actor)
        return projection(db, db.execute("SELECT * FROM people_publications WHERE id=?", (pub,)).fetchone())

    @blueprint.post("/api/people/publications")
    def authorize_publications():
        member = maintainer(mutate=True)
        value = request.get_json(silent=True)
        if (
            not isinstance(value, dict)
            or set(value) != {"jobs", "confirmation"}
            or value["confirmation"] != "publish"
            or not isinstance(value["jobs"], list)
            or not 1 <= len(value["jobs"]) <= MAX_BATCH
        ):
            raise JobError("Confirm publication of 1 to 20 approved results.", 400)
        if any(
            not isinstance(item, dict)
            or set(item) != {"job_id", "revision"}
            or not isinstance(item["job_id"], str)
            or not isinstance(item["revision"], str)
            or not HEX.fullmatch(item["revision"])
            for item in value["jobs"]
        ):
            raise JobError("Provide each job and its exact reviewed revision.", 400)
        if len({item["job_id"] for item in value["jobs"]}) != len(value["jobs"]):
            raise JobError("Duplicate jobs in publication request.", 400)
        outcomes = []
        for item in value["jobs"]:
            try:
                with store.transaction() as db:
                    row, result = checked(db, item["job_id"])
                    if result["revision"] != item["revision"]:
                        raise JobError("The result changed; review the current approval.")
                    manifest = json.loads(row["manifest"])
                    # Never infer replacement permission from an approval to process.
                    if any(manifest.get("inventory", {}).get(kind, {}).get("status") != "missing" for kind in ("primary", "transparent")):
                        raise JobError("Replacement publication requires explicit replacement authorization and is not supported yet.")
                    existing = db.execute("SELECT * FROM people_publications WHERE job=?", (row["id"],)).fetchone()
                    if existing:
                        outcomes.append(projection(db, existing))
                        continue
                    outcomes.append(save_publication(db, row, result, member["id"]))
            except JobError as error:
                outcomes.append({"job_id": item["job_id"], "error": str(error)})
        return jsonify(publications=outcomes)

    @blueprint.get("/api/people/jobs/<job>/publication")
    def publication_status(job):
        human()
        with store.transaction(read=True) as db:
            row = db.execute("SELECT * FROM people_publications WHERE job=?", (job,)).fetchone()
            return jsonify(publication=status_projection(db, row) if row else None)

    @blueprint.post("/api/people/publications/<pub>/retry")
    def retry_publication(pub):
        member = maintainer(mutate=True)
        body = request.get_json(silent=True)
        if body != {"confirmation": "retry"}:
            raise JobError("Confirm the publication retry.", 400)
        with store.transaction() as db:
            row = db.execute("SELECT * FROM people_publications WHERE id=?", (pub,)).fetchone()
            if not row:
                abort(404)
            checked(db, row["job"])
            if row["status"] == "needs_attention":
                db.execute("UPDATE people_publications SET status='queued',error=NULL,lease_hash=NULL,lease_until=NULL WHERE id=?", (pub,))
                retry_batches(db, row)
                event(db, pub, "retry_requested", member["id"])
            elif row["status"] not in ("queued", "publishing"):
                raise JobError("This publication does not need retrying.")
            return jsonify(publication=status_projection(db, db.execute("SELECT * FROM people_publications WHERE id=?", (pub,)).fetchone()))

    @blueprint.post("/api/people-publisher/lease")
    def lease_publication():
        publisher()
        with store.transaction() as db:
            now = time.time()
            row = db.execute(
                "SELECT * FROM people_publications p WHERE (status IN ('queued','awaiting_merge','partially_merged') OR (status='publishing' AND lease_until<=?)) AND NOT EXISTS (SELECT 1 FROM people_publication_assignments w WHERE w.publication=p.id) AND NOT EXISTS (SELECT 1 FROM people_publication_targets t WHERE t.publication=p.id AND json_extract(t.receipt,'$.batch_id') IS NOT NULL) ORDER BY CASE WHEN status='queued' THEN 0 ELSE 1 END, COALESCE(lease_until,0), created LIMIT 1",
                (now,),
            ).fetchone()
            if not row:
                return jsonify(publication=None)
            try:
                job, result = checked(db, row["job"])
                if row["revision"] != result["revision"] or row["binding"] != encoded(result["approval_binding"]):
                    raise JobError("The saved publication binding is stale.")
            except JobError as error:
                if error.status in {429, 503}:
                    raise
                db.execute("UPDATE people_publications SET status='needs_attention',error='approval_integrity_failed',lease_hash=NULL,lease_until=NULL WHERE id=?", (row["id"],))
                event(db, row["id"], "approval_integrity_failed", "publisher")
                return jsonify(publication=None, attention="approval_integrity_failed")
            token = secrets.token_urlsafe(32)
            db.execute(
                "UPDATE people_publications SET status='publishing',lease_hash=?,lease_until=?,attempts=attempts+1 WHERE id=?",
                (hashlib.sha256(token.encode()).hexdigest(), now + LEASE_SECONDS, row["id"]),
            )
            event(db, row["id"], "leased", "publisher")
            publication = projection(db, db.execute("SELECT * FROM people_publications WHERE id=?", (row["id"],)).fetchone())
            publication.update(name=json.loads(job["manifest"])["name"], binding=result["approval_binding"], lease=token, expires=now + LEASE_SECONDS)
            return jsonify(publication=publication)

    @blueprint.post("/api/people-publisher/<pub>/heartbeat")
    def publication_heartbeat(pub):
        publisher()
        with store.transaction() as db:
            fenced(db, pub)
            expiry = time.time() + LEASE_SECONDS
            db.execute("UPDATE people_publications SET lease_until=? WHERE id=?", (expiry, pub))
        return jsonify(expires=expiry)

    @blueprint.get("/api/people-publisher/<pub>/artifacts/<kind>")
    def publication_artifact(pub, kind):
        publisher()
        if kind not in KINDS:
            abort(404)
        with store.transaction(read=True) as db:
            _, _, result = fenced(db, pub)
            data = store.blob(result["outputs"][kind]["sha256"])
        return send_file(io.BytesIO(data), mimetype="image/jpeg" if kind == "original" else "image/png", max_age=0)

    @blueprint.post("/api/people-publisher/<pub>/failure")
    def publication_failure(pub):
        publisher()
        value = request.get_json(silent=True)
        if not isinstance(value, dict) or set(value) != {"code"} or not isinstance(value["code"], str) or not re.fullmatch(r"[a-z0-9_]{1,64}", value["code"]):
            raise JobError("Provide a bounded failure code.", 400)
        with store.transaction() as db:
            fenced(db, pub)
            db.execute("UPDATE people_publications SET status='needs_attention',error=?,lease_hash=NULL,lease_until=NULL WHERE id=?", (value["code"], pub))
            event(db, pub, "failed", "publisher", value)
        return jsonify(recorded=True)

    def record_receipts(db, row, result, value, batch_id=None, *, block_completion=False):
        pub = row["id"]
        if not isinstance(value, dict) or set(value) != {"targets"} or not isinstance(value["targets"], dict) or not value["targets"] or not set(value["targets"]) <= set(KINDS):
            raise JobError("Provide per-repository publication receipts.", 400)
        manifest_name = unicodedata.normalize("NFC", json.loads(db.execute("SELECT manifest FROM people_jobs WHERE id=?", (row["job"],)).fetchone()[0])["name"])
        safe_name = re.sub(r'[\\/:*?"<>|]+', "_", manifest_name)
        if not safe_name or safe_name in {".", ".."} or any(ord(c) < 32 for c in safe_name):
            raise JobError("The approved person name cannot safely identify a canonical path.")
        for kind, receipt in value["targets"].items():
            if not isinstance(receipt, dict) or set(receipt) != {
                "repository",
                "path",
                "pr",
                "state",
                "merge_commit",
                "merged_at",
                "default_branch",
                "default_commit",
                "sha256",
            } | ({"batch_id"} if "batch_id" in receipt else set()):
                raise JobError("Invalid publication receipt.", 400)
            pr, path = receipt["pr"], receipt["path"]
            if (
                receipt["repository"] != REPOS[kind]
                or type(pr) is not int
                or pr < 1
                or receipt["state"] not in ("pr_open", "pr_closed", "merged_verified")
                or not isinstance(path, str)
                or not 1 <= len(path) <= 512
                or any(ord(c) < 32 for c in path)
                or "\\" in path
                or any(x in {"", ".", ".."} for x in path.split("/"))
                or not path.endswith(".jpg" if kind == "original" else ".png")
            ):
                raise JobError("Receipt does not identify the authorized destination.", 400)
            target = db.execute("SELECT * FROM people_publication_targets WHERE publication=? AND kind=?", (pub, kind)).fetchone()
            previous = json.loads(target["receipt"]) if target["receipt"] else None
            prior_batch = previous.get("batch_id") if previous else None
            received_batch = receipt.get("batch_id")
            if "batch_id" in receipt and (batch_id is None or not isinstance(received_batch, str)):
                raise JobError("Invalid publication batch identity.", 400)
            if batch_id is not None:
                expected_batch = prior_batch if previous and previous["pr"] == pr else batch_id
                if received_batch != expected_batch:
                    raise JobError("Receipt belongs to a different publication batch.")
                if received_batch:
                    planned = db.execute(
                        "SELECT m.path FROM people_publication_batch_members m JOIN people_publication_batches b ON b.id=m.batch "
                        "WHERE m.batch=? AND m.publication=? AND b.kind=? AND b.sealed=1",
                        (received_batch, pub, kind),
                    ).fetchone()
                    if not planned or planned["path"] != path:
                        raise JobError("The receipt is outside the sealed publication scope.")
            if previous and (previous["repository"], previous["path"]) != (receipt["repository"], path):
                raise JobError("The publication already has a different repository or path.")
            # A closed receipt can be leased again only after a Maintainer retries.
            if previous and previous["pr"] != pr and previous["state"] != "pr_closed":
                raise JobError("The publication already has an active or merged PR.")
            if target["state"] == "merged_verified" and receipt != previous:
                raise JobError("A verified merged receipt is immutable.")
            expected_path = f"{safe_name[:1].upper()}/Images/{safe_name}{'.jpg' if kind == 'original' else '.png'}"
            if path != expected_path:
                raise JobError("Receipt path does not match the approved person name.")
            # The publisher may have lost the first receipt after GitHub created the PR.
            # Accept the current verified observation without inventing an earlier open state.
            if receipt["state"] == "merged_verified":
                if (
                    not isinstance(receipt["default_commit"], str)
                    or not GIT.fullmatch(receipt["default_commit"])
                    or receipt["sha256"] != result["outputs"][kind]["sha256"]
                    or not isinstance(receipt["merge_commit"], str)
                    or not GIT.fullmatch(receipt["merge_commit"])
                    or not isinstance(receipt["merged_at"], str)
                    or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", receipt["merged_at"])
                    or receipt["default_branch"] != "main"
                ):
                    raise JobError("A merged PR and the exact approved default-branch artifact must be verified.")
            elif any(receipt[field] is not None for field in ("merge_commit", "merged_at", "default_branch", "default_commit", "sha256")):
                raise JobError("An open PR cannot claim default-branch verification.")
            if previous != receipt:
                db.execute("UPDATE people_publication_targets SET state=?,receipt=? WHERE publication=? AND kind=?", (receipt["state"], encoded(receipt), pub, kind))
                event(db, pub, "receipt_recorded", "publisher", {"kind": kind, "receipt": receipt})
        states = [item[0] for item in db.execute("SELECT state FROM people_publication_targets WHERE publication=?", (pub,))]
        status = (
            "needs_attention"
            if "pr_closed" in states or block_completion
            else (
                "published"
                if states.count("merged_verified") == 2
                else "partially_merged" if "merged_verified" in states else "awaiting_merge" if states.count("pr_open") == 2 else "queued"
            )
        )
        db.execute(
            "UPDATE people_publications SET status=?,lease_hash=NULL,lease_until=?,error=? WHERE id=?",
            (status, time.time() if status in {"awaiting_merge", "partially_merged"} else None, "pull_request_closed" if status == "needs_attention" else None, pub),
        )
        event(db, pub, "reconciled", "publisher", {"status": status})
        return projection(db, db.execute("SELECT * FROM people_publications WHERE id=?", (pub,)).fetchone())

    @blueprint.post("/api/people-publisher/<pub>/receipts")
    def publication_receipts(pub):
        publisher()
        with store.transaction() as db:
            row, _, result = fenced(db, pub)
            if db.execute("SELECT 1 FROM people_publication_assignments WHERE publication=?", (pub,)).fetchone():
                raise JobError("Record this publication through its batch.")
            return jsonify(publication=record_receipts(db, row, result, request.get_json(silent=True)))

    from .people_publication_batch import assigned_batch_states, public_error_code, register_batch_routes

    retry_batches = register_batch_routes(blueprint, store, human, maintainer, publisher, checked, projection, save_publication, record_receipts, event)
