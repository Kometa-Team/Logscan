"""Plan and lease immutable, independently sized People repository batches."""

import hashlib
import hmac
import json
import os
import re
import secrets
import time
import unicodedata
import uuid

from flask import abort, jsonify, request

from .people_jobs import MAX_IMAGE_BYTES, JobError, encoded
from .people_publication import HEX, KINDS, LEASE_SECONDS, REPOS

MAX_FILES = 100  # One complete GitHub PR files response.
MAX_BYTES = 1_500_000_000  # Historical source-byte target, applied per repository.
MAX_SELECTION = 2000
FAILURE = re.compile(r"[a-z0-9_]{1,64}\Z")


def public_error_code(code):
    if code is None:
        return None
    return code if isinstance(code, str) and FAILURE.fullmatch(code) else "publication_failed"


def batch_state(row):
    if row["status"] == "queued" and (row["lease_until"] or 0) > time.time():
        return "publishing"
    return row["status"]


def assigned_batch_states(db, pub):
    rows = db.execute(
        "SELECT b.id,b.kind,b.status,b.lease_until,b.pr,a.error FROM people_publication_assignments a " "JOIN people_publication_batches b ON b.id=a.batch WHERE a.publication=?",
        (pub,),
    )
    return {row["kind"]: {"id": row["id"], "status": batch_state(row), "pr": row["pr"], "error": public_error_code(row["error"])} for row in rows}


def batch_limits(kind):
    try:
        prefix = "PEOPLE_PUBLICATION_" + kind.upper() + "_BATCH_"
        files = int(os.environ.get(prefix + "FILES", os.environ.get("PEOPLE_PUBLICATION_BATCH_FILES", MAX_FILES)))
        size = int(os.environ.get(prefix + "BYTES", os.environ.get("PEOPLE_PUBLICATION_BATCH_BYTES", MAX_BYTES)))
    except ValueError:
        raise JobError("Invalid publication batch limits.", 503) from None
    if not 1 <= files <= MAX_FILES or not 1 <= size <= MAX_BYTES:
        raise JobError("Invalid publication batch limits.", 503)
    return files, size


def canonical_path(name, kind):
    safe = re.sub(r'[\\/:*?"<>|]+', "_", unicodedata.normalize("NFC", name))
    if not safe.strip() or safe.startswith(".") or any(unicodedata.category(c) in {"Cc", "Cs"} for c in safe) or len(safe.encode()) > 251:
        raise JobError("The approved name has no safe destination path.")
    suffix = ".jpg" if kind == "original" else ".png"
    return f"{safe[0].upper()}/Images/{safe}{suffix}"


def collision_key(path):
    name = path.rsplit("/", 1)[1].rsplit(".", 1)[0]
    flat = unicodedata.normalize("NFKD", name).casefold()
    return " ".join("".join(ch for ch in flat if not unicodedata.combining(ch)).split())


def partition(members, files, size):
    """Deterministic first-fit decreasing, independently for each repository."""
    groups, used = [], []
    for row in sorted(members, key=lambda item: (-item["bytes"], item["path"], item.get("job_id", item.get("publication")))):
        if not 1 <= row["bytes"] <= size:
            raise JobError("An artifact exceeds the configured publication batch size.")
        slot = next((i for i, group in enumerate(groups) if len(group) < files and used[i] + row["bytes"] <= size), None)
        if slot is None:
            groups.append([row])
            used.append(row["bytes"])
        else:
            groups[slot].append(row)
            used[slot] += row["bytes"]
    return groups


def selected_jobs(db, selection):
    if isinstance(selection, dict) and set(selection) == {"all"} and selection["all"] is True:
        return [
            {"job_id": row["job"], "revision": row["revision"]}
            for row in db.execute(
                "SELECT a.job,a.revision FROM people_result_approvals a JOIN people_jobs j ON j.id=a.job "
                "WHERE NOT EXISTS (SELECT 1 FROM people_publications p WHERE p.job=a.job) "
                "AND j.id=(SELECT id FROM people_jobs k WHERE k.tmdb_id=j.tmdb_id ORDER BY created DESC,rowid DESC LIMIT 1) "
                "AND j.status='processed' AND NOT EXISTS (SELECT 1 FROM people_result_rejections r WHERE r.job=j.id) "
                "ORDER BY a.job LIMIT ?",
                (MAX_SELECTION + 1,),
            )
        ]
    if isinstance(selection, dict) and set(selection) == {"person_ids"}:
        ids = selection["person_ids"]
        if not isinstance(ids, list) or not 1 <= len(ids) <= MAX_SELECTION or any(type(person) is not int or person < 1 for person in ids) or len(set(ids)) != len(ids):
            raise JobError("Provide a bounded selection of distinct people.", 400)
        chosen = []
        for person in ids:
            result = db.execute(
                "SELECT j.id,a.revision FROM people_jobs j LEFT JOIN people_result_approvals a ON a.job=j.id " "WHERE j.tmdb_id=? ORDER BY j.created DESC,j.rowid DESC LIMIT 1",
                (person,),
            ).fetchone()
            chosen.append({"job_id": result["id"] if result else f"TMDb {person}", "revision": result["revision"] if result else None})
        return chosen
    if not isinstance(selection, dict) or set(selection) != {"jobs"} or not isinstance(selection["jobs"], list):
        raise JobError("Provide selected results or choose all eligible results.", 400)
    jobs = selection["jobs"]
    for item in jobs:
        if (
            not isinstance(item, dict)
            or set(item) != {"job_id", "revision"}
            or not isinstance(item["job_id"], str)
            or not isinstance(item["revision"], str)
            or not HEX.fullmatch(item["revision"])
        ):
            raise JobError("Provide each job and its exact reviewed revision.", 400)
    if len({item["job_id"] for item in jobs}) != len(jobs):
        raise JobError("Duplicate jobs in publication request.", 400)
    return jobs


def register_batch_routes(blueprint, store, human, maintainer, publisher, checked, projection, save_publication, record_receipts, event):
    with store.transaction() as db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS people_publication_batches (id TEXT PRIMARY KEY,kind TEXT NOT NULL,created REAL NOT NULL,"
            "status TEXT NOT NULL DEFAULT 'queued',sealed INTEGER NOT NULL DEFAULT 0,lease_hash TEXT,lease_until REAL,observed REAL NOT NULL DEFAULT 0,pr INTEGER)"
        )
        db.execute(
            "CREATE TABLE IF NOT EXISTS people_publication_batch_members (batch TEXT NOT NULL,publication TEXT NOT NULL,kind TEXT NOT NULL,"
            "path TEXT NOT NULL,bytes INTEGER NOT NULL,sha256 TEXT NOT NULL,blob TEXT,PRIMARY KEY(batch,publication))"
        )
        db.execute(
            "CREATE TABLE IF NOT EXISTS people_publication_assignments (publication TEXT NOT NULL,kind TEXT NOT NULL,batch TEXT NOT NULL,"
            "error TEXT,PRIMARY KEY(publication,kind))"
        )
        db.execute(
            "CREATE TABLE IF NOT EXISTS people_publication_confirmations (fingerprint TEXT NOT NULL,actor TEXT NOT NULL,response TEXT NOT NULL,PRIMARY KEY(fingerprint,actor))"
        )
        db.execute(
            "CREATE TRIGGER IF NOT EXISTS people_batch_member_binding BEFORE UPDATE OF batch,publication,kind,path,bytes,sha256 ON people_publication_batch_members "
            "BEGIN SELECT RAISE(ABORT, 'Batch member binding is immutable'); END"
        )
        db.execute(
            "CREATE TRIGGER IF NOT EXISTS people_batch_blob_binding BEFORE UPDATE OF blob ON people_publication_batch_members WHEN OLD.blob IS NOT NULL "
            "BEGIN SELECT RAISE(ABORT, 'Batch member Git blob is immutable'); END"
        )
        db.execute(
            "CREATE TRIGGER IF NOT EXISTS people_batch_late_member BEFORE INSERT ON people_publication_batch_members "
            "WHEN (SELECT sealed FROM people_publication_batches WHERE id=NEW.batch)=1 BEGIN SELECT RAISE(ABORT, 'Batch membership is sealed'); END"
        )
        db.execute(
            "CREATE TRIGGER IF NOT EXISTS people_batch_binding BEFORE UPDATE OF id,kind,created ON people_publication_batches "
            "BEGIN SELECT RAISE(ABORT, 'Batch identity is immutable'); END"
        )
        db.execute(
            "CREATE TRIGGER IF NOT EXISTS people_batch_unseal BEFORE UPDATE OF sealed ON people_publication_batches WHEN OLD.sealed=1 AND NEW.sealed<>1 "
            "BEGIN SELECT RAISE(ABORT, 'Batch membership cannot be unsealed'); END"
        )
        for table in ("people_publication_batches", "people_publication_batch_members", "people_publication_confirmations"):
            db.execute(f"CREATE TRIGGER IF NOT EXISTS {table}_no_delete BEFORE DELETE ON {table} " "BEGIN SELECT RAISE(ABORT, 'Batch history is immutable'); END")

    def checked_row(db, row, *, metadata=False, verify_images=True):
        job, result = checked(db, row["job"], metadata_only=metadata, verify_images=verify_images)
        if row["revision"] != result["revision"] or row["binding"] != encoded(result["approval_binding"]):
            raise JobError("Publication authorization no longer matches the approved result.")
        return job, result

    def member_for(job, result, kind):
        manifest = json.loads(job["manifest"])
        out = result["outputs"][kind]
        if type(out.get("bytes")) is not int or not 1 <= out["bytes"] <= MAX_IMAGE_BYTES:
            raise JobError("The approved artifact size is unavailable.")
        return {"job_id": job["id"], "path": canonical_path(manifest["name"], kind), "bytes": out["bytes"], "sha256": out["sha256"]}

    def plan(db, selection):
        jobs = selected_jobs(db, selection)
        if len(jobs) > MAX_SELECTION:
            raise JobError(f"Select at most {MAX_SELECTION} approved results per confirmation.", 400)
        limits = {kind: batch_limits(kind) for kind in KINDS}
        candidates, excluded = {}, {}
        for item in sorted(jobs, key=lambda value: value["job_id"]):
            jid = item["job_id"]
            try:
                job, result = checked(db, jid, metadata_only=True)
                if result["revision"] != item["revision"]:
                    raise JobError("The approved revision changed.")
                manifest = json.loads(job["manifest"])
                if any(manifest.get("inventory", {}).get(kind, {}).get("status") != "missing" for kind in ("primary", "transparent")):
                    raise JobError("Replacement or unverified inventory.")
                if db.execute("SELECT 1 FROM people_publications WHERE job=?", (jid,)).fetchone():
                    raise JobError("Already authorized for publication.")
                members = {kind: member_for(job, result, kind) for kind in KINDS}
                if any(member["bytes"] > limits[kind][1] for kind, member in members.items()):
                    raise JobError("An approved artifact exceeds the configured byte limit.")
                candidates[jid] = (job, result, members)
            except JobError as error:
                if error.status in (429, 503):
                    raise
                excluded[jid] = str(error)

        for kind in KINDS:
            reserved = {
                collision_key(row[0])
                for row in db.execute(
                    "SELECT m.path FROM people_publication_assignments a JOIN people_publication_batches b ON b.id=a.batch "
                    "JOIN people_publication_batch_members m ON m.batch=a.batch AND m.publication=a.publication "
                    "WHERE a.kind=? AND b.status IN ('queued','watching')",
                    (kind,),
                )
            }
            names = {}
            for jid, (_, _, members) in candidates.items():
                names.setdefault(collision_key(members[kind]["path"]), []).append(jid)
            for key, ids in names.items():
                if len(ids) > 1 or key in reserved:
                    for jid in ids:
                        excluded[jid] = "Canonical filename conflicts with another publication."
        candidates = {jid: row for jid, row in candidates.items() if jid not in excluded}
        groups = {kind: partition([row[2][kind] for row in candidates.values()], *limits[kind]) for kind in KINDS}
        exclusions = []
        for jid, reason in excluded.items():
            job = db.execute("SELECT manifest FROM people_jobs WHERE id=?", (jid,)).fetchone()
            exclusions.append({"job_id": jid, "reason": reason, "name": json.loads(job["manifest"])["name"] if job else jid})
        preview = {
            "eligible": len(candidates),
            "exclusions": exclusions,
            "limits": {kind: {"files": values[0], "bytes": values[1]} for kind, values in limits.items()},
            "repositories": {
                kind: {
                    "repository": REPOS[kind],
                    "batches": [{"files": len(items), "bytes": sum(item["bytes"] for item in items), "paths": [item["path"] for item in items]} for items in group],
                }
                for kind, group in groups.items()
            },
            "pr_count": sum(map(len, groups.values())),
        }
        fingerprint = hashlib.sha256(
            encoded({"preview": preview, "groups": groups, "revisions": {jid: row[1]["revision"] for jid, row in candidates.items()}}).encode()
        ).hexdigest()
        return {**preview, "fingerprint": fingerprint}, candidates, groups

    def create_batch(db, kind, members):
        batch = uuid.uuid4().hex
        db.execute("INSERT INTO people_publication_batches(id,kind,created) VALUES (?,?,?)", (batch, kind, time.time()))
        for item in members:
            pub = item["publication"]
            db.execute(
                "INSERT INTO people_publication_batch_members(batch,publication,kind,path,bytes,sha256) VALUES (?,?,?,?,?,?)",
                (batch, pub, kind, item["path"], item["bytes"], item["sha256"]),
            )
            db.execute(
                "INSERT INTO people_publication_assignments(publication,kind,batch) VALUES (?,?,?) ON CONFLICT(publication,kind) DO UPDATE SET batch=excluded.batch,error=NULL",
                (pub, kind, batch),
            )
            event(db, pub, "batched", "publisher", {"batch": batch, "kind": kind})
        return batch

    @blueprint.post("/api/people/publications/plan")
    def preview_publications():
        maintainer(mutate=True)
        with store.transaction(read=True) as db:
            preview, _, _ = plan(db, request.get_json(silent=True))
        return jsonify(preview)

    @blueprint.post("/api/people/publications/confirm")
    def confirm_publications():
        actor = maintainer(mutate=True)["id"]
        value = request.get_json(silent=True)
        if not isinstance(value, dict) or set(value) != {"selection", "fingerprint"} or not isinstance(value["fingerprint"], str) or not HEX.fullmatch(value["fingerprint"]):
            raise JobError("Confirm the exact publication preview.", 400)
        with store.transaction() as db:
            prior = db.execute("SELECT response FROM people_publication_confirmations WHERE fingerprint=? AND actor=?", (value["fingerprint"], actor)).fetchone()
            if prior:
                return jsonify(json.loads(prior[0]))
            preview, candidates, groups = plan(db, value["selection"])
            if preview["fingerprint"] != value["fingerprint"]:
                raise JobError("The publication plan changed. Review a new preview.")
            publications = {jid: save_publication(db, job, result, actor) for jid, (job, result, _) in candidates.items()}
            batches = {}
            for kind, partitions in groups.items():
                batches[kind] = [create_batch(db, kind, [{**item, "publication": publications[item["job_id"]]["id"]} for item in items]) for items in partitions]
            response = {"batches": batches, "pr_count": preview["pr_count"], "authorized": len(publications), "exclusions": preview["exclusions"]}
            db.execute("INSERT INTO people_publication_confirmations VALUES (?,?,?)", (value["fingerprint"], actor, encoded(response)))
            return jsonify(response)

    def members(db, batch, *, active=False):
        query = "SELECT m.* FROM people_publication_batch_members m"
        if active:
            query += " JOIN people_publication_assignments a ON a.batch=m.batch AND a.publication=m.publication AND a.kind=m.kind"
        return db.execute(query + " WHERE m.batch=? ORDER BY m.path,m.publication", (batch,)).fetchall()

    def batch_projection(db, row):
        targets = db.execute(
            "SELECT CASE WHEN json_extract(t.receipt,'$.batch_id')=m.batch THEN t.state END AS state,a.error,m.path "
            "FROM people_publication_batch_members m JOIN people_publication_targets t ON t.publication=m.publication AND t.kind=m.kind "
            "LEFT JOIN people_publication_assignments a ON a.publication=m.publication AND a.kind=m.kind AND a.batch=m.batch WHERE m.batch=?",
            (row["id"],),
        ).fetchall()
        return {
            "id": row["id"],
            "kind": row["kind"],
            "repository": REPOS[row["kind"]],
            "status": batch_state(row),
            "pr": row["pr"],
            "people": len(targets),
            "verified": sum(t["state"] == "merged_verified" for t in targets),
            "issues": [{"path": t["path"], "code": public_error_code(t["error"]) or "pull_request_closed"} for t in targets if t["error"] or t["state"] == "pr_closed"],
        }

    @blueprint.get("/api/people/publications/batches")
    def batch_status():
        maintainer()
        view = request.args.get("view")
        with store.transaction(read=True) as db:
            if view is None:
                rows = db.execute("SELECT * FROM people_publication_batches ORDER BY created DESC,rowid DESC LIMIT 100").fetchall()
                return jsonify(batches=[batch_projection(db, row) for row in rows])

            if view == "active":
                condition = "status NOT IN ('done','split')"
            elif view == "history":
                condition = "status IN ('done','split')"
            else:
                abort(400, description="Unknown publication batch view.")

            per_page = 10
            total = db.execute(f"SELECT COUNT(*) FROM people_publication_batches WHERE {condition}").fetchone()[0]
            total_pages = max(1, (total + per_page - 1) // per_page)
            page = max(1, min(request.args.get("page", 1, type=int), total_pages))
            rows = db.execute(
                f"SELECT * FROM people_publication_batches WHERE {condition} ORDER BY created DESC,rowid DESC LIMIT ? OFFSET ?",
                (per_page, (page - 1) * per_page),
            ).fetchall()
            return jsonify(
                batches=[{**batch_projection(db, row), "created": row["created"]} for row in rows],
                page=page,
                total_pages=total_pages,
                total=total,
            )

    def publication(db, pub):
        return db.execute("SELECT * FROM people_publications WHERE id=?", (pub,)).fetchone()

    def attention(db, pub, code, batch, kind, *, propagated=False):
        db.execute("UPDATE people_publications SET status='needs_attention',error=? WHERE id=? AND status<>'published'", (code, pub))
        detail = {"code": code, "batch_id": batch, "kind": kind}
        if propagated:
            detail["paired_target"] = True
        event(db, pub, "failed", "publisher", detail)

    def retry_batches(db, row):
        pub = row["id"]
        for kind in KINDS:
            assigned = db.execute(
                "SELECT b.* FROM people_publication_assignments a JOIN people_publication_batches b ON b.id=a.batch " "WHERE a.kind=? AND a.publication=?", (kind, pub)
            ).fetchone()
            if not assigned:
                continue
            target = db.execute("SELECT state,receipt FROM people_publication_targets WHERE publication=? AND kind=?", (pub, kind)).fetchone()
            receipt = json.loads(target["receipt"]) if target["receipt"] else {}
            # A closed receipt stays in place while its replacement batch is pending.
            closed_assignment = target["state"] == "pr_closed" and receipt.get("batch_id") == assigned["id"]
            if closed_assignment or (target["state"] in {"pending", "pr_closed"} and assigned["status"] == "split"):
                job, result = checked_row(db, row)
                create_batch(db, kind, [{**member_for(job, result, kind), "publication": pub}])
            elif assigned["status"] == "attention" or (
                assigned["status"] == "done"
                and db.execute("SELECT count(*) FROM people_publication_targets WHERE publication=? AND state='merged_verified'", (pub,)).fetchone()[0] == 2
            ):
                db.execute("UPDATE people_publication_assignments SET error=NULL WHERE publication=? AND kind=?", (pub, kind))
                db.execute("UPDATE people_publication_batches SET status='queued',observed=0 WHERE id=?", (assigned["id"],))

    base = "/api/people-publisher/batches"

    def owned_batch(db, batch):
        row = db.execute("SELECT * FROM people_publication_batches WHERE id=?", (batch,)).fetchone()
        token = request.headers.get("X-Publication-Lease", "")
        if (
            not row
            or row["status"] not in ("queued", "watching")
            or not row["lease_hash"]
            or not row["lease_until"]
            or row["lease_until"] <= time.time()
            or not hmac.compare_digest(row["lease_hash"], hashlib.sha256(token.encode()).hexdigest())
        ):
            raise JobError("Publication batch lease is invalid or expired.", 409)
        return row

    def batch_payload(db, row, token, expiry):
        files, size = batch_limits(row["kind"])
        payload = {
            **batch_projection(db, row),
            "sealed": bool(row["sealed"]),
            "lease": token,
            "expires": expiry,
            "members": [],
            "related": {},
            "limits": {"files": files, "bytes": size},
        }
        for item in members(db, row["id"], active=True):
            pub = publication(db, item["publication"])
            projected = projection(db, pub)
            try:
                job, result = checked_row(db, pub, metadata=True)
                projected.update(name=json.loads(job["manifest"])["name"], binding=result["approval_binding"], sizes={kind: result["outputs"][kind]["bytes"] for kind in KINDS})
                flags = db.execute("SELECT error FROM people_publication_assignments WHERE publication=? AND kind<>? AND error IS NOT NULL", (pub["id"], row["kind"])).fetchall()
                blocked = bool(flags)
            except JobError as error:
                if error.status in (429, 503):
                    raise
                blocked = True
                projected["invalid"] = True
            payload["members"].append({**dict(item), "person": projected, "blocked": blocked})
            for target in projected["targets"].values():
                previous = target["receipt"]
                if previous and previous.get("batch_id") and previous["batch_id"] not in payload["related"]:
                    old = previous["batch_id"]
                    payload["related"][old] = {member["path"]: member["blob"] for member in members(db, old)}
        return payload

    @blueprint.post(base + "/lease")
    def lease_batch():
        publisher()
        with store.transaction() as db:
            now = time.time()
            row = db.execute(
                "SELECT * FROM people_publication_batches WHERE status IN ('queued','watching') AND COALESCE(lease_until,0)<=? " "ORDER BY observed,created,rowid LIMIT 1", (now,)
            ).fetchone()
            if not row:
                return jsonify(batch=None)
            token = secrets.token_urlsafe(32)
            expiry = now + LEASE_SECONDS
            db.execute(
                "UPDATE people_publication_batches SET lease_hash=?,lease_until=?,observed=? WHERE id=?",
                (hashlib.sha256(token.encode()).hexdigest(), expiry, now, row["id"]),
            )
            return jsonify(batch=batch_payload(db, row, token, expiry))

    @blueprint.post(base + "/<batch>/heartbeat")
    def heartbeat_batch(batch):
        publisher()
        with store.transaction() as db:
            owned_batch(db, batch)
            expiry = time.time() + LEASE_SECONDS
            db.execute("UPDATE people_publication_batches SET lease_until=? WHERE id=?", (expiry, batch))
        return jsonify(expires=expiry)

    @blueprint.post(base + "/<batch>/write-check")
    def validate_batch_write(batch):
        publisher()
        value = request.get_json(silent=True)
        if not isinstance(value, dict) or set(value) != {"visible"} or type(value["visible"]) is not bool:
            raise JobError("Identify whether this write exposes the batch on GitHub.", 400)
        with store.transaction(read=True) as db:
            row = owned_batch(db, batch)
            if not row["sealed"] or row["pr"] is not None:
                raise JobError("Only a sealed batch without a recorded PR can create GitHub objects.")
            for item in members(db, batch, active=True):
                pub = item["publication"]
                checked_row(db, publication(db, pub), metadata=not value["visible"], verify_images=False)
                if (
                    value["visible"]
                    and db.execute("SELECT 1 FROM people_publication_assignments WHERE publication=? AND kind<>? AND error IS NOT NULL", (pub, row["kind"])).fetchone()
                ):
                    raise JobError("A paired target needs attention before creating a new GitHub ref or PR.")
        return jsonify(allowed=True)

    @blueprint.get(base + "/<batch>/artifacts/<pub>/<kind>")
    def get_batch_artifact(batch, pub, kind):
        publisher()
        if kind not in KINDS:
            abort(404)
        with store.transaction(read=True) as db:
            owned_batch(db, batch)
            if not any(item["publication"] == pub for item in members(db, batch, active=True)):
                abort(404)
            _, result = checked_row(db, publication(db, pub), metadata=True)
            data = store.blob(result["outputs"][kind]["sha256"])
            return data, 200, {"Content-Type": "image/jpeg" if kind == "original" else "image/png", "Cache-Control": "no-store"}

    @blueprint.post(base + "/<batch>/split")
    def split_batch(batch):
        publisher()
        value = request.get_json(silent=True)
        if (
            not isinstance(value, dict)
            or set(value) != {"files", "bytes", "exclude"}
            or type(value["files"]) is not int
            or not 1 <= value["files"] <= MAX_FILES
            or type(value["bytes"]) is not int
            or not 1 <= value["bytes"] <= MAX_BYTES
            or not isinstance(value["exclude"], dict)
            or any(not isinstance(code, str) or not FAILURE.fullmatch(code) for code in value["exclude"].values())
        ):
            raise JobError("Invalid publication batch split.", 400)
        with store.transaction() as db:
            row = owned_batch(db, batch)
            if row["sealed"]:
                raise JobError("A sealed GitHub scope cannot be split.")
            max_files, max_bytes = batch_limits(row["kind"])
            items = [dict(item) for item in members(db, batch, active=True)]
            excluded = value["exclude"]
            if not set(excluded) <= {item["publication"] for item in items}:
                raise JobError("The split references an unrelated publication.", 400)
            groups = partition([item for item in items if item["publication"] not in excluded], min(value["files"], max_files), min(value["bytes"], max_bytes))
            if len(groups) == 1 and not excluded:
                raise JobError("The current batch already fits the requested limits.")
            db.execute("UPDATE people_publication_batches SET status='split',lease_hash=NULL,lease_until=NULL WHERE id=?", (batch,))
            for pub, code in excluded.items():
                db.execute("UPDATE people_publication_assignments SET error=? WHERE publication=? AND kind=?", (code, pub, row["kind"]))
                attention(db, pub, code, batch, row["kind"])
            return jsonify(batches=[create_batch(db, row["kind"], group) for group in groups])

    @blueprint.post(base + "/<batch>/seal")
    def seal_batch(batch):
        publisher()
        value = request.get_json(silent=True)
        if not isinstance(value, dict) or set(value) != {"blobs"} or not isinstance(value["blobs"], dict):
            raise JobError("Provide the approved Git blob identities.", 400)
        with store.transaction() as db:
            row = owned_batch(db, batch)
            items = members(db, batch, active=True)
            if set(value["blobs"]) != {item["publication"] for item in items}:
                raise JobError("The Git scope differs from the planned membership.")
            files, size = batch_limits(row["kind"])
            if len(items) > files or sum(item["bytes"] for item in items) > size:
                raise JobError("The Git scope exceeds the configured batch limits.")
            for item in items:
                pub = item["publication"]
                _, result = checked_row(db, publication(db, pub), metadata=True)
                out = result["outputs"][row["kind"]]
                if out["sha256"] != item["sha256"] or out["bytes"] != item["bytes"]:
                    raise JobError("The approved target changed.")
                data = store.blob(item["sha256"])
                blob = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
                if len(data) != item["bytes"] or value["blobs"][pub] != blob or (item["blob"] is not None and item["blob"] != blob):
                    raise JobError("Git blob differs from approved output.")
                if item["blob"] is None:
                    db.execute("UPDATE people_publication_batch_members SET blob=? WHERE batch=? AND publication=?", (blob, batch, pub))
            db.execute("UPDATE people_publication_batches SET sealed=1 WHERE id=?", (batch,))
        return jsonify(sealed=True)

    @blueprint.post(base + "/<batch>/results")
    def batch_results(batch):
        publisher()
        value = request.get_json(silent=True)
        if not isinstance(value, dict):
            raise JobError("Provide verified publication batch results.", 400)
        with store.transaction() as db:
            row = owned_batch(db, batch)
            items = members(db, batch, active=True)
            kind = row["kind"]
            if set(value) == {"code"} and isinstance(value["code"], str) and FAILURE.fullmatch(value["code"]):
                for item in items:
                    pub = item["publication"]
                    db.execute("UPDATE people_publication_assignments SET error=? WHERE publication=? AND kind=?", (value["code"], pub, kind))
                    attention(db, pub, value["code"], batch, kind)
                db.execute("UPDATE people_publication_batches SET status='attention',lease_hash=NULL,lease_until=NULL WHERE id=?", (batch,))
                return jsonify(recorded=True)
            if (
                not row["sealed"]
                or set(value) != {"receipts", "partners", "issues"}
                or any(not isinstance(value[field], dict) for field in ("receipts", "partners", "issues"))
                or not value["receipts"]
                or (set(value["receipts"]) | set(value["issues"])) != {item["publication"] for item in items}
                or not set(value["partners"]) <= set(value["receipts"])
                or any(not isinstance(code, str) or not FAILURE.fullmatch(code) for code in value["issues"].values())
            ):
                raise JobError("A sealed batch requires one receipt per member.", 400)
            shared = None
            for item in items:
                pub = item["publication"]
                if pub not in value["receipts"]:
                    code = value["issues"][pub]
                    db.execute("UPDATE people_publication_assignments SET error=? WHERE publication=? AND kind=?", (code, pub, kind))
                    attention(db, pub, code, batch, kind)
                    continue
                receipt = value["receipts"][pub]
                if not isinstance(receipt, dict) or receipt.get("batch_id") != batch:
                    raise JobError("Receipt must belong to this sealed batch.")
                observation = tuple(receipt.get(field) for field in ("pr", "state", "merge_commit", "merged_at", "default_branch", "default_commit"))
                if shared is not None and shared != observation:
                    raise JobError("Batch members must share one GitHub observation.")
                shared = observation
                person = publication(db, pub)
                _, result = checked_row(db, person)
                other = "transparent" if kind == "original" else "original"
                paired = db.execute("SELECT state,receipt FROM people_publication_targets WHERE publication=? AND kind=?", (pub, other)).fetchone()
                issue = value["issues"].get(pub)
                db.execute("UPDATE people_publication_assignments SET error=? WHERE publication=? AND kind=?", (issue, pub, kind))
                if receipt.get("state") == "merged_verified" and paired["state"] == "merged_verified" and not issue and person["status"] != "published":
                    if value["partners"].get(pub) != json.loads(paired["receipt"])["pr"]:
                        raise JobError("Verify the paired merge before completing publication.")
                    db.execute("UPDATE people_publication_assignments SET error=NULL WHERE publication=? AND kind=?", (pub, other))
                blocked = db.execute("SELECT error FROM people_publication_assignments WHERE publication=? AND error IS NOT NULL ORDER BY kind LIMIT 1", (pub,)).fetchone()
                reason = issue or (blocked["error"] if blocked else None)
                record_receipts(db, person, result, {"targets": {kind: receipt}}, batch_id=batch, block_completion=bool(reason) and person["status"] != "published")
                if reason:
                    attention(db, pub, reason, batch, kind, propagated=not issue)
            pr, state, *_ = shared
            missing = len(value["receipts"]) != len(items)
            if missing and state != "merged_verified":
                raise JobError("Only a merged batch can record per-member verification failures.")
            status = {"pr_open": "watching", "pr_closed": "closed", "merged_verified": "attention" if missing else "done"}[state]
            db.execute(
                "UPDATE people_publication_batches SET status=?,pr=?,lease_hash=NULL,lease_until=NULL,observed=? WHERE id=?",
                (status, pr, time.time(), batch),
            )
            return jsonify(recorded=True)

    return retry_batches
