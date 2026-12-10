"""Durable People protocol. No rendering, arbitrary URLs or publication."""

import hashlib
import hmac
import io
import json
import os
import re
import secrets
import sqlite3
import stat
import time
import uuid
import warnings
from contextlib import contextmanager, nullcontext
from pathlib import Path
from threading import BoundedSemaphore

import click
from flask import Blueprint, abort, jsonify, request, send_file, session
from PIL import Image, UnidentifiedImageError

from .people_images import tmdb_image_path
from .storage import PeopleStore
from .support import PeopleAuthorizationError, people_cached_member, people_job_member, people_session_member

CONTRACT = "source-only-1000x1500-v1"
RECOVERY_CAPABILITY = "people-candidate-recovery-v2"
OVERRIDE_CAPABILITY = "people-headchop-review-v1"
CAPABILITIES = {"people-source-only", "cpu", "high-memory", RECOVERY_CAPABILITY, OVERRIDE_CAPABILITY}
MAX_CANDIDATES = 13  # Original photograph plus the existing recovery limit of 12.
PROCESSING_MODES = {"automatic_recovery", "strict_source"}
QA_CHECKS = {"head_chop", "face_crop", "color", "alpha"}
REQUIRED_QA = {"head_chop", "color", "alpha"}  # Existing face_crop.py is report-only.
SOURCE_VERIFICATION_SLOT = BoundedSemaphore(1)
MAX_IMAGE_BYTES = 20 * 1024 * 1024
LEASE_SECONDS = 300
MAX_ATTEMPT_SECONDS = 1800
MAX_ATTEMPTS = 3
MAX_DAILY_PEOPLE_JOBS = 1000
HEX = re.compile(r"[0-9a-f]{64}\Z")
IMAGE_SLOTS = BoundedSemaphore(2)
# Unchanged weights measured in Phase 0. Expectations are not proof that an
# untrusted worker executed a model; independently validated images need review.
MODELS = {"ddcolor": "d81711971ec59200da26d5e8a1afae8dd3778d495ea8ad7a7dadc769f403f7e7", "birefnet-portrait": "1ba1c8ff5a7bbfadc8d8d13fb11d7be793f91f23d9d466549e37a854f6668f99"}


class JobError(Exception):
    def __init__(self, message, status=409):
        super().__init__(message)
        self.status = status


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def validate_image(data, output=None):
    if not IMAGE_SLOTS.acquire(blocking=False):
        raise JobError("Image validation is busy. Retry this bounded request later.", 429)
    try:
        return _validate_image(data, output)
    finally:
        IMAGE_SLOTS.release()


def _validate_image(data, output=None):
    if not data or len(data) > MAX_IMAGE_BYTES:
        raise JobError("Image exceeds the bounded artifact size.", 413)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(io.BytesIO(data), formats=["JPEG", "PNG"]) as image:
                if image.width * image.height > 36_000_000 or max(image.size) > 12000 or getattr(image, "n_frames", 1) != 1:
                    raise ValueError("Unsupported image dimensions")
                image.verify()
            with Image.open(io.BytesIO(data), formats=["JPEG", "PNG"]) as image:
                image.load()
                if image.format not in {"JPEG", "PNG"}:
                    raise ValueError("Unsupported image format")
                if output:
                    expected = ("JPEG", "RGB") if output == "original" else ("PNG", "RGBA")
                    if (image.format, image.mode) != expected or image.size != (1000, 1500):
                        raise ValueError("Output violates the source-only contract")
                    if output == "transparent":
                        # Same meaningful-alpha thresholds as LocalRemover,
                        # checked independently of worker assertions.
                        low, high = image.getchannel("A").getextrema()
                        histogram = image.getchannel("A").histogram()
                        pixels = image.width * image.height
                        if sum(histogram[9:]) / pixels < 0.005 or sum(histogram[:247]) / pixels < 0.0001 or low == high:
                            raise ValueError("Output requires usable transparency and foreground")
                return {"sha256": digest(data), "bytes": len(data), "format": image.format, "mode": image.mode, "dimensions": list(image.size)}
    except (OSError, ValueError, UnidentifiedImageError, Image.DecompressionBombError, Image.DecompressionBombWarning):
        raise JobError("Invalid image or source-only output contract.", 422) from None


class PeopleJobStore:
    def __init__(self, root):
        self.people = PeopleStore(root)
        self.root = Path(root) / "people-artifacts"
        self.root.mkdir(mode=0o700, exist_ok=True)
        self.reject_links(self.root)
        with self.transaction() as db:
            self.schema(db)

    @contextmanager
    def transaction(self, *, read=False):
        connection = self.people._ownership_read if read else self.people.transactions._transaction
        with connection() as db:
            db.row_factory = sqlite3.Row
            yield db

    @staticmethod
    def reject_links(path):
        for part in (path, *path.parents):
            if part.is_symlink() or (part.exists() and getattr(part.lstat(), "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)):
                raise JobError("Artifact storage cannot contain links.", 503)

    def blob(self, sha):
        if not isinstance(sha, str) or not HEX.fullmatch(sha):
            raise JobError("Invalid artifact identity.", 400)
        path = self.root / sha
        self.reject_links(path)
        if not path.is_file():
            raise JobError("Artifact is unavailable.", 409)
        with path.open("rb") as handle:
            data = handle.read(MAX_IMAGE_BYTES + 1)
        if len(data) > MAX_IMAGE_BYTES or digest(data) != sha:
            raise JobError("Artifact integrity verification failed.", 409)
        return data

    def save_blob(self, data):
        sha = digest(data)
        path = self.root / sha
        self.reject_links(path)
        if path.exists():
            if self.blob(sha) != data:
                raise JobError("Artifact collision.")
            return sha
        if sum(item.stat().st_size for item in self.root.iterdir() if item.is_file()) + len(data) > 2 * 1024**3:
            raise JobError("Artifact storage budget reached; operator review is required.", 507)
        # Link a completely fsynced temporary file exclusively. An interrupted
        # write can leave an orphan temporary, never a referenced partial blob.
        temporary = self.root / f".{uuid.uuid4().hex}.tmp"
        try:
            descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            try:
                os.link(temporary, path)
            except FileExistsError:
                if self.blob(sha) != data:
                    raise JobError("Artifact collision.") from None
            if os.name != "nt":
                directory = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
        finally:
            temporary.unlink(missing_ok=True)
        return sha

    @staticmethod
    def schema(db):
        db.row_factory = sqlite3.Row
        for sql in (
            "CREATE TABLE IF NOT EXISTS people_workers (id TEXT PRIMARY KEY, name TEXT NOT NULL, token_hash TEXT NOT NULL, enabled INTEGER NOT NULL, capabilities TEXT NOT NULL)",
            "CREATE TABLE IF NOT EXISTS people_jobs (id TEXT PRIMARY KEY, tmdb_id INTEGER NOT NULL, owner TEXT NOT NULL, manifest TEXT NOT NULL, input_sha TEXT NOT NULL, created REAL NOT NULL, status TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, worker TEXT, token TEXT, expires REAL, heartbeat REAL, started REAL, result TEXT, error TEXT)",
            "CREATE UNIQUE INDEX IF NOT EXISTS people_job_active ON people_jobs(tmdb_id) WHERE status IN ('queued', 'leased')",
            "CREATE TABLE IF NOT EXISTS people_job_events (id INTEGER PRIMARY KEY, job TEXT, occurred REAL NOT NULL, event TEXT NOT NULL, actor TEXT NOT NULL)",
            "CREATE TABLE IF NOT EXISTS people_job_authorizations (job TEXT PRIMARY KEY, actor TEXT NOT NULL, name TEXT NOT NULL, grant_reference TEXT NOT NULL)",
            "CREATE TABLE IF NOT EXISTS people_job_submitters (job TEXT PRIMARY KEY, actor TEXT NOT NULL, name TEXT NOT NULL, owner_name TEXT NOT NULL)",
            "CREATE INDEX IF NOT EXISTS people_job_events_job ON people_job_events(job,id)",
            "CREATE TABLE IF NOT EXISTS people_job_candidates (job TEXT NOT NULL, ordinal INTEGER NOT NULL, sha TEXT NOT NULL, source TEXT NOT NULL, PRIMARY KEY(job,sha), UNIQUE(job,ordinal))",
            "CREATE TABLE IF NOT EXISTS people_queue_control (id INTEGER PRIMARY KEY CHECK(id=1), paused INTEGER NOT NULL)",
            "INSERT OR IGNORE INTO people_queue_control VALUES (1, 0)",
            "CREATE TRIGGER IF NOT EXISTS people_job_manifest_immutable BEFORE UPDATE OF manifest,input_sha,tmdb_id,owner ON people_jobs BEGIN SELECT RAISE(ABORT, 'Immutable job input'); END",
            "CREATE TRIGGER IF NOT EXISTS people_job_result_immutable BEFORE UPDATE OF result ON people_jobs WHEN OLD.result IS NOT NULL BEGIN SELECT RAISE(ABORT, 'Immutable job result'); END",
        ):
            db.execute(sql)
        columns = {row[1] for row in db.execute("PRAGMA table_info(people_jobs)")}
        if "override_of" not in columns:
            db.execute("ALTER TABLE people_jobs ADD COLUMN override_of TEXT")
        if "recovery_of" not in columns:
            db.execute("ALTER TABLE people_jobs ADD COLUMN recovery_of TEXT")
        index = db.execute("SELECT sql FROM sqlite_master WHERE type='index' AND name='people_job_input'").fetchone()
        if index and "WHERE override_of IS NULL AND recovery_of IS NULL" not in (index[0] or ""):
            db.execute("DROP INDEX people_job_input")
        db.execute("CREATE UNIQUE INDEX IF NOT EXISTS people_job_input ON people_jobs(tmdb_id,input_sha) WHERE override_of IS NULL AND recovery_of IS NULL")
        db.execute("CREATE UNIQUE INDEX IF NOT EXISTS people_job_override_input ON people_jobs(override_of,input_sha) WHERE override_of IS NOT NULL")
        db.execute("CREATE UNIQUE INDEX IF NOT EXISTS people_job_recovery_parent ON people_jobs(recovery_of) WHERE recovery_of IS NOT NULL")
        db.execute(
            "CREATE TRIGGER IF NOT EXISTS people_job_recovery_immutable BEFORE UPDATE OF recovery_of ON people_jobs BEGIN SELECT RAISE(ABORT, 'Immutable recovery binding'); END"
        )
        db.execute(
            "CREATE TRIGGER IF NOT EXISTS people_job_override_immutable BEFORE UPDATE OF override_of ON people_jobs BEGIN SELECT RAISE(ABORT, 'Immutable override binding'); END"
        )
        # Existing #130 jobs already have immutable admitted events. A later
        # renewal must never be mistaken for their original dispatcher.
        db.execute(
            "INSERT OR IGNORE INTO people_job_submitters SELECT j.id,"
            "COALESCE((SELECT e.actor FROM people_job_events e WHERE e.job=j.id AND e.event='admitted' ORDER BY e.id LIMIT 1),j.owner),"
            "CASE WHEN a.actor=COALESCE((SELECT e.actor FROM people_job_events e WHERE e.job=j.id AND e.event='admitted' ORDER BY e.id LIMIT 1),j.owner) "
            "THEN a.name ELSE 'Original dispatcher' END,COALESCE(c.name,'Claimant') "
            "FROM people_jobs j LEFT JOIN people_job_authorizations a ON a.job=j.id LEFT JOIN people_claims c ON c.tmdb_id=j.tmdb_id"
        )
        for action in ("UPDATE", "DELETE"):
            db.execute(
                f"CREATE TRIGGER IF NOT EXISTS people_job_events_no_{action.lower()} BEFORE {action} ON people_job_events BEGIN SELECT RAISE(ABORT, 'Immutable job event'); END"
            )
            db.execute(
                f"CREATE TRIGGER IF NOT EXISTS people_job_submitters_no_{action.lower()} BEFORE {action} ON people_job_submitters BEGIN SELECT RAISE(ABORT, 'Immutable job submitter'); END"
            )
            db.execute(
                f"CREATE TRIGGER IF NOT EXISTS people_job_candidates_no_{action.lower()} BEFORE {action} ON people_job_candidates BEGIN SELECT RAISE(ABORT, 'Immutable candidate provenance'); END"
            )

    @staticmethod
    def event(db, job, event, actor):
        db.execute("INSERT INTO people_job_events VALUES (NULL, ?, ?, ?, ?)", (job, time.time(), event, actor))

    def register(self, name, capabilities):
        if not isinstance(name, str) or not 0 < len(name) <= 80 or any(ord(char) < 32 for char in name):
            raise JobError("Provide a worker label.", 400)
        if not {"people-source-only", "cpu"} <= set(capabilities) <= CAPABILITIES:
            raise JobError("Unsupported worker capability declaration.", 400)
        worker_id, secret = uuid.uuid4().hex, secrets.token_urlsafe(32)
        token = f"{worker_id}.{secret}"
        with self.transaction() as db:
            db.execute("INSERT INTO people_workers VALUES (?, ?, ?, 1, ?)", (worker_id, name, digest(token.encode()), encoded(sorted(set(capabilities)))))
            self.event(db, None, "worker_registered", worker_id)
        return worker_id, token

    def worker(self, db, credential):
        if not isinstance(credential, str) or len(credential) > 160:
            raise JobError("Invalid worker credential.", 401)
        row = db.execute("SELECT * FROM people_workers WHERE id=?", (credential.split(".", 1)[0],)).fetchone()
        if row is None or not hmac.compare_digest(row["token_hash"], digest(credential.encode())):
            raise JobError("Invalid worker credential.", 401)
        if not row["enabled"]:
            raise JobError("Worker is disabled.", 403)
        if not {"people-source-only", "cpu"} <= set(json.loads(row["capabilities"])):
            raise JobError("Worker is not eligible.", 403)
        return row

    def control(self, *, worker_id=None, enabled=None, paused=None):
        with self.transaction() as db:
            if worker_id:
                if not db.execute("UPDATE people_workers SET enabled=? WHERE id=?", (int(enabled), worker_id)).rowcount:
                    raise JobError("Unknown worker.", 404)
                self.event(db, None, "worker_enabled" if enabled else "worker_revoked", worker_id)
                if not enabled:
                    db.execute("UPDATE people_workers SET token_hash=? WHERE id=?", (digest(secrets.token_bytes(32)), worker_id))
                    # Revoke the live attempt immediately, not at heartbeat expiry.
                    db.execute(
                        "UPDATE people_jobs SET status=CASE WHEN attempts>=? THEN 'dead' ELSE 'queued' END, token=NULL, expires=NULL, error='worker_revoked' WHERE worker=? AND status='leased'",
                        (MAX_ATTEMPTS, worker_id),
                    )
            if paused is not None:
                db.execute("UPDATE people_queue_control SET paused=? WHERE id=1", (int(paused),))
                self.event(db, None, "queue_paused" if paused else "queue_resumed", "operator")

    def rotate(self, worker_id):
        token = f"{worker_id}.{secrets.token_urlsafe(32)}"
        with self.transaction() as db:
            if not db.execute("UPDATE people_workers SET token_hash=? WHERE id=?", (digest(token.encode()), worker_id)).rowcount:
                raise JobError("Unknown worker.", 404)
            db.execute(
                "UPDATE people_jobs SET status=CASE WHEN attempts>=? THEN 'dead' ELSE 'queued' END,token=NULL,expires=NULL,error='credential_rotated' WHERE worker=? AND status='leased'",
                (MAX_ATTEMPTS, worker_id),
            )
            self.event(db, None, "credential_rotated", worker_id)
        return token

    def admit(
        self,
        person,
        member,
        data,
        availability,
        alternates=(),
        *,
        grant_reference=None,
        expected_owner=None,
        connection=None,
        processing_mode="automatic_recovery",
        source_tmdb_path=None,
        override_of=None,
        override_revision=None,
        allow_replacement=False,
    ):
        if not isinstance(processing_mode, str) or processing_mode not in PROCESSING_MODES or (processing_mode == "strict_source" and alternates):
            raise JobError("Choose automatic_recovery or strict_source; strict source forbids alternates.", 400)
        if source_tmdb_path is not None and (
            not isinstance(source_tmdb_path, str) or len(source_tmdb_path) > 128 or tmdb_image_path("https://image.tmdb.org/t/p/original" + source_tmdb_path) != source_tmdb_path
        ):
            raise JobError("Invalid TMDb source provenance.", 400)
        image = validate_image(data)
        if len(alternates) > 2:
            raise JobError("At most two owner-selected recovery sources are allowed.", 400)
        alternate_images = [validate_image(value) for value in alternates]
        if len({image["sha256"], *(value["sha256"] for value in alternate_images)}) != 1 + len(alternate_images):
            raise JobError("Recovery sources must contain different exact bytes.", 400)
        if any(availability.get(key, {}).get("status") not in {"present", "missing"} for key in ("primary", "transparent")):
            raise JobError("Verify both canonical inventories before preparing artwork.")
        present = sum(availability[key]["status"] == "present" for key in ("primary", "transparent"))
        if allow_replacement and (not member.get("maintainer") or present != 2):
            raise JobError("Explicit replacement requires a Maintainer and two existing canonical outputs.", 403)
        if present == 2 and not allow_replacement:
            raise JobError("Both canonical outputs already exist. Review existing artwork before authorizing replacement.")
        if present == 1:
            raise JobError("Missing-output-only processing is not supported by the current worker. Existing artwork was not changed.")
        sha = digest(data)
        with self.transaction() if connection is None else nullcontext(connection) as db:
            owner = db.execute("SELECT discord_id FROM people_claims WHERE tmdb_id=?", (person["id"],)).fetchone()
            if owner is None or (owner[0] != member["id"] and not member.get("maintainer")):
                raise JobError("A current claim and its owner or a Maintainer are required.", 403)
            if expected_owner is not None and owner[0] != expected_owner:
                raise JobError("The claim changed after review. Review this person again.")
            if not any(item.get("tmdb_id") == person["id"] for item in self.people._read()):
                raise JobError("The canonical People item is unavailable.")
            if override_of is not None:
                if not member.get("maintainer") or processing_mode != "strict_source" or not source_tmdb_path or not grant_reference:
                    raise JobError("A Maintainer and an exact verified TMDb source are required for this exception.", 403)
                prior_row = db.execute("SELECT * FROM people_jobs WHERE id=? AND tmdb_id=?", (override_of, person["id"])).fetchone()
                if not prior_row or prior_row["owner"] != owner[0] or prior_row["status"] != "requires_review" or not prior_row["result"]:
                    raise JobError("The earlier result is unavailable or its claim changed.")
                prior_result = json.loads(prior_row["result"])
                if (
                    prior_result.get("revision") != override_revision
                    or prior_result.get("outcome") != "exhausted"
                    or json.loads(prior_row["manifest"]).get("processing_policy", {}).get("mode") != "automatic_recovery"
                ):
                    raise JobError("Only an exact exhausted automatic-recovery result can receive this exception.")
                evaluations = prior_result.get("evidence", {}).get("candidate_evaluations", [])
                if not any(
                    e.get("source_sha256") == sha
                    and e.get("decision") == "rejected"
                    and e.get("reason") == "head_chop"
                    and e.get("qa", {}).get("head_chop") == "failed"
                    and e.get("qa", {}).get("color") == e.get("qa", {}).get("alpha") == "passed"
                    for e in evaluations
                ):
                    raise JobError("The selected photo must have failed only the head-chop check in this result.")
                existing = db.execute("SELECT id FROM people_jobs WHERE override_of=? AND input_sha=?", (override_of, sha)).fetchone()
                if existing:
                    return existing[0], False
                latest = db.execute("SELECT id FROM people_jobs WHERE tmdb_id=? ORDER BY created DESC,rowid DESC LIMIT 1", (person["id"],)).fetchone()
                if not latest or latest[0] != override_of:
                    raise JobError("A newer result exists. Review the latest result instead.")
            previous = (
                None
                if override_of
                else db.execute(
                    "SELECT id,manifest,owner,status FROM people_jobs WHERE tmdb_id=? AND input_sha=? AND override_of IS NULL AND recovery_of IS NULL", (person["id"], sha)
                ).fetchone()
            )
            if previous:
                if previous["owner"] != owner[0]:
                    raise JobError("This input belongs to a different historical claim.")
                if previous["status"] in {"dead", "cancelled"}:
                    raise JobError("Use an explicit authorized retry for this failed or cancelled input.")
                prior = json.loads(previous["manifest"])
                if prior.get("alternates", []) != alternate_images or prior.get("processing_policy", {}).get("mode") != processing_mode:
                    raise JobError("An existing input's immutable recovery sources or policy cannot be changed.")
                if source_tmdb_path and prior.get("source_provenance") != {"kind": "tmdb", "tmdb_id": person["id"], "path": source_tmdb_path}:
                    raise JobError("An existing input has different recorded source provenance.")
                self.save_blob(data)  # Safe same-hash recovery of a missing blob.
                for alternate in alternates:
                    self.save_blob(alternate)
                if grant_reference:
                    self.authorize(db, previous[0], member, grant_reference)
                return previous[0], False
            if db.execute("SELECT COUNT(*) FROM people_jobs WHERE status IN ('queued','leased')").fetchone()[0] >= 100:
                raise JobError("The bounded processing queue is full.", 429)
            if db.execute("SELECT COUNT(*) FROM people_jobs WHERE owner=? AND created>?", (owner[0], time.time() - 86400)).fetchone()[0] >= MAX_DAILY_PEOPLE_JOBS:
                raise JobError(
                    f"Daily artwork preparation limit reached ({MAX_DAILY_PEOPLE_JOBS:,} jobs per owner in a rolling 24 hours). Try again when earlier jobs age out.", 429
                )
            if db.execute("SELECT 1 FROM people_jobs WHERE tmdb_id=? AND status IN ('queued','leased')", (person["id"],)).fetchone():
                raise JobError("This person already has an active input. Finish or cancel it first.")
            job = uuid.uuid4().hex
            manifest = {
                "version": 2,
                "job_id": job,
                "tmdb_id": person["id"],
                "name": person["name"],
                "contract": CONTRACT,
                "models": MODELS,
                "input": image,
                "alternates": alternate_images,
                "processing_policy": {
                    "mode": processing_mode,
                    "max_candidates": 1 if processing_mode == "strict_source" else MAX_CANDIDATES,
                    "discovery": "tmdb_person_profiles",
                    "qa_checks": sorted(QA_CHECKS),
                    "required_qa": sorted(REQUIRED_QA),
                },
                "targets": {"original": "Kometa-Team/People-Images-1500", "transparent": "Kometa-Team/People-Images-transparent-1500"},
                "inventory": {key: availability[key] for key in ("primary", "transparent")},
                "required_capabilities": ["cpu", "high-memory", "people-source-only", RECOVERY_CAPABILITY],
            }
            if source_tmdb_path:
                manifest["source_provenance"] = {"kind": "tmdb", "tmdb_id": person["id"], "path": source_tmdb_path}
            if override_of:
                manifest["processing_policy"]["head_chop_override"] = {"revision": override_revision, "source_sha256": sha}
                manifest["required_capabilities"].append(OVERRIDE_CAPABILITY)
            self.save_blob(data)
            for alternate in alternates:
                self.save_blob(alternate)
            db.execute(
                "INSERT INTO people_jobs(id,tmdb_id,owner,manifest,input_sha,created,status,override_of) VALUES (?,?,?,?,?,?,'queued',?)",
                (job, person["id"], owner[0], encoded(manifest), sha, time.time(), override_of),
            )
            self.event(db, job, "admitted", member["id"])
            if allow_replacement:
                self.event(db, job, "existing_artwork_replacement_authorized", member["id"])
            if override_of:
                self.event(db, job, "head_chop_exception_authorized", member["id"])
            if grant_reference:
                self.authorize(db, job, member, grant_reference)
            return job, True

    def authorize(self, db, job, member, reference):
        if not isinstance(reference, str) or not HEX.fullmatch(reference):
            raise JobError("A live OAuth authorization is required.", 401)
        db.execute("INSERT OR REPLACE INTO people_job_authorizations VALUES (?,?,?,?)", (job, member["id"], member.get("name", "Contributor"), reference))
        owner = db.execute("SELECT c.name FROM people_claims c JOIN people_jobs j ON j.tmdb_id=c.tmdb_id WHERE j.id=?", (job,)).fetchone()
        db.execute("INSERT OR IGNORE INTO people_job_submitters VALUES (?,?,?,?)", (job, member["id"], member.get("name", "Contributor"), owner[0] if owner else "Contributor"))
        self.event(db, job, "authorization_bound", member["id"])

    def next_authorization(self, credential):
        with self.transaction() as db:
            worker = self.worker(db, credential)
            self.expire_leases(db)
            if (
                db.execute("SELECT paused FROM people_queue_control WHERE id=1").fetchone()[0]
                or db.execute("SELECT 1 FROM people_jobs WHERE status='leased' AND expires>?", (time.time(),)).fetchone()
            ):
                return None
            row = db.execute(
                "SELECT j.id,j.owner,j.manifest,a.actor,a.grant_reference FROM people_jobs j LEFT JOIN people_job_authorizations a ON a.job=j.id "
                "WHERE j.status='queued' OR (j.status='leased' AND j.expires<=?) ORDER BY j.created LIMIT 1",
                (time.time(),),
            ).fetchone()
            if not row or not set(json.loads(row["manifest"]).get("required_capabilities", [])) <= set(json.loads(worker["capabilities"])):
                return None
            return {key: row[key] for key in ("id", "owner", "actor", "grant_reference")}

    def hold_authorization(self, authorization, reason):
        # A dispatch problem is not a worker-credential failure. Record only a
        # fixed safe code, and never overwrite a concurrent renewed binding.
        with self.transaction() as db:
            row = db.execute(
                "SELECT a.actor,a.grant_reference,j.status,j.error FROM people_job_authorizations a JOIN people_jobs j ON j.id=a.job WHERE j.id=?", (authorization["id"],)
            ).fetchone()
            code = "dispatch_held_" + reason
            if row and row["status"] == "queued" and (row["actor"], row["grant_reference"]) == (authorization["actor"], authorization["grant_reference"]) and row["error"] != code:
                db.execute("UPDATE people_jobs SET error=? WHERE id=?", (code, authorization["id"]))
                self.event(db, authorization["id"], code, authorization["actor"])

    def next_owner(self, credential):
        # Discord I/O is performed by the caller without holding a write lock.
        with self.transaction(read=True) as db:
            self.worker(db, credential)
            row = db.execute("SELECT owner FROM people_jobs WHERE status='queued' OR (status='leased' AND expires<=?) ORDER BY created LIMIT 1", (time.time(),)).fetchone()
            return row[0] if row else None

    def lease(self, credential, verified_owner, *, authorized_job=None, authorization=None):
        with self.transaction() as db:
            worker = self.worker(db, credential)
            now = time.time()
            self.expire_leases(db)
            if db.execute("SELECT paused FROM people_queue_control WHERE id=1").fetchone()[0] or db.execute("SELECT 1 FROM people_jobs WHERE status='leased'").fetchone():
                return None
            row = db.execute("SELECT * FROM people_jobs WHERE status='queued' ORDER BY created LIMIT 1").fetchone()
            if row is None or row["owner"] != verified_owner or (authorized_job is not None and row["id"] != authorized_job):
                return None
            if authorization is not None:
                current = db.execute("SELECT actor,grant_reference FROM people_job_authorizations WHERE job=?", (row["id"],)).fetchone()
                if current is None or (current["actor"], current["grant_reference"]) != authorization:
                    raise JobError("Processing authorization changed while it was being verified.")
            if json.loads(row["manifest"]).get("version") != 2:
                return None  # Never reinterpret an immutable legacy input as a v2 authorization.
            if not set(json.loads(row["manifest"])["required_capabilities"]) <= set(json.loads(worker["capabilities"])):
                return None
            owner = db.execute("SELECT discord_id FROM people_claims WHERE tmdb_id=?", (row["tmdb_id"],)).fetchone()
            if owner is None or owner[0] != verified_owner or not any(item.get("tmdb_id") == row["tmdb_id"] for item in self.people._read()):
                raise JobError("Human ownership is no longer valid.", 403)
            token = secrets.token_urlsafe(32)
            db.execute(
                "UPDATE people_jobs SET status='leased',attempts=attempts+1,worker=?,token=?,expires=?,heartbeat=?,started=?,error=NULL WHERE id=? AND status='queued'",
                (worker["id"], digest(token.encode()), now + LEASE_SECONDS, now, now, row["id"]),
            )
            self.event(db, row["id"], "leased", worker["id"])
            return {
                "manifest": json.loads(row["manifest"]),
                "manifest_sha256": digest(row["manifest"].encode()),
                "worker_id": worker["id"],
                "attempt": row["attempts"] + 1,
                "lease_token": token,
                "expires_at": now + LEASE_SECONDS,
            }

    def expire_leases(self, db):
        now = time.time()
        expired = db.execute("SELECT id,worker FROM people_jobs WHERE status='leased' AND expires<=?", (now,)).fetchall()
        for row in expired:
            self.event(db, row["id"], "lease_expired", row["worker"])
        db.execute(
            "UPDATE people_jobs SET status=CASE WHEN attempts>=? THEN 'dead' ELSE 'queued' END,token=NULL,expires=NULL,error='lease_expired' WHERE status='leased' AND expires<=?",
            (MAX_ATTEMPTS, now),
        )

    def leased(self, db, job, credential, token, *, completed=False):
        worker = self.worker(db, credential)
        row = db.execute("SELECT * FROM people_jobs WHERE id=?", (job,)).fetchone()
        if row is None or row["worker"] != worker["id"] or not isinstance(token, str) or len(token) > 100 or not hmac.compare_digest(row["token"] or "", digest(token.encode())):
            raise JobError("The worker does not own this processing attempt.", 403)
        if completed and row["status"] in {"processed", "requires_review"}:
            return row
        if row["status"] != "leased" or row["expires"] <= time.time() or row["started"] + MAX_ATTEMPT_SECONDS <= time.time():
            raise JobError("This processing lease is stale.")
        return row

    def attempt(self, job, credential, token, *, action):
        with self.transaction() as db:
            row = self.leased(db, job, credential, token)
            if action == "heartbeat":
                expires = min(time.time() + LEASE_SECONDS, row["started"] + MAX_ATTEMPT_SECONDS)
                db.execute("UPDATE people_jobs SET heartbeat=?,expires=? WHERE id=?", (time.time(), expires, job))
                return expires
            elif action in {"interrupted", "timeout", "oom", "invalid_output", "failed"}:
                status = "queued" if action in {"interrupted", "timeout"} and row["attempts"] < MAX_ATTEMPTS else "dead"
                db.execute("UPDATE people_jobs SET status=?,token=NULL,expires=NULL,error=? WHERE id=?", (status, action, job))
            else:
                raise JobError("Unsupported attempt transition.", 400)
            self.event(db, job, action, row["worker"])

    def input(self, job, credential, token, index=0):
        with self.transaction(read=True) as db:
            row = self.leased(db, job, credential, token)
            inputs = self.candidates(db, row)
            if type(index) is not int or not 0 <= index < len(inputs):
                raise JobError("Unknown immutable source index.", 404)
            sha = inputs[index]["sha256"]
        return self.blob(sha)

    def candidates(self, db, row):
        manifest = json.loads(row["manifest"])
        initial = [manifest["input"], *manifest.get("alternates", [])]
        provenance = manifest.get("source_provenance")
        return [
            {**source, "provenance": provenance if index == 0 and provenance else {"kind": "submitted" if index == 0 else "submitted_alternate", "tmdb_id": row["tmdb_id"]}}
            for index, source in enumerate(initial)
        ] + [json.loads(item[0]) for item in db.execute("SELECT source FROM people_job_candidates WHERE job=? ORDER BY ordinal", (row["id"],))]

    def add_candidate(self, job, credential, token, path, sha, verify_source):
        if not isinstance(path, str) or len(path) > 128 or tmdb_image_path("https://image.tmdb.org/t/p/original" + path) != path:
            raise JobError("Only an exact TMDb profile path is accepted.", 400)
        if not isinstance(sha, str) or not HEX.fullmatch(sha):
            raise JobError("Provide an exact source hash.", 400)
        with self.transaction(read=True) as db:
            row = self.leased(db, job, credential, token)
            policy = json.loads(row["manifest"]).get("processing_policy", {})
            if policy.get("mode") != "automatic_recovery":
                raise JobError("This immutable job forbids source substitution.", 403)
            sources = self.candidates(db, row)
            previous = next((source for source in sources if source["provenance"].get("path") == path), None)
            if previous:
                if previous["sha256"] != sha:
                    raise JobError("The recorded TMDb source bytes changed.")
                return previous
            if len(sources) >= policy["max_candidates"]:
                raise JobError("The authorized photograph-candidate budget is exhausted.")
        # No SQLite write lock during upstream verification. The verifier checks
        # both exact-person membership and independently fetched physical bytes.
        if not SOURCE_VERIFICATION_SLOT.acquire(blocking=False):
            raise JobError("Source verification is busy; retry within the live lease.", 429)
        try:
            with self.transaction() as db:
                self.leased(db, job, credential, token)
                if db.execute("SELECT COUNT(*) FROM people_job_events WHERE job=? AND event='candidate_verification_requested'", (job,)).fetchone()[0] >= 2 * MAX_CANDIDATES:
                    raise JobError("Source verification request budget exhausted; operator review is required.", 429)
                self.event(db, job, "candidate_verification_requested", row["worker"])
            data = verify_source(row["tmdb_id"], path, sha)
        finally:
            SOURCE_VERIFICATION_SLOT.release()
        source = {**validate_image(data), "provenance": {"kind": "tmdb", "tmdb_id": row["tmdb_id"], "path": path, "verified_at": time.time()}}
        if source["sha256"] != sha:
            raise JobError("Verified source identity mismatch.")
        with self.transaction() as db:
            row = self.leased(db, job, credential, token)
            sources = self.candidates(db, row)
            same_path = next((item for item in sources if item["provenance"].get("path") == path), None)
            if same_path and same_path["sha256"] != sha:
                raise JobError("The recorded TMDb source bytes changed during verification.")
            previous = next((item for item in sources if item["sha256"] == sha), None)
            if previous:
                return previous
            if len(sources) >= policy["max_candidates"]:
                raise JobError("The authorized photograph-candidate budget is exhausted.")
            self.save_blob(data)
            db.execute("INSERT INTO people_job_candidates VALUES (?,?,?,?)", (job, len(sources), sha, encoded(source)))
            self.event(db, job, "tmdb_candidate_verified", row["worker"])
        return source

    def validate_evaluations(self, db, row, evidence):
        policy = json.loads(row["manifest"]).get("processing_policy")
        evaluations = evidence.get("candidate_evaluations")
        sources = self.candidates(db, row)
        if not policy or not isinstance(evaluations, list) or not 1 <= len(evaluations) <= len(sources):
            raise JobError("Bounded photograph QA evidence is required.")
        for index, item in enumerate(evaluations):
            if not isinstance(item, dict) or set(item) != {"source_sha256", "decision", "reason", "qa"}:
                raise JobError("Invalid photograph evaluation.")
            qa = item["qa"]
            override = policy.get("head_chop_override")
            overridden = (
                isinstance(override, dict)
                and set(override) == {"revision", "source_sha256"}
                and isinstance(override["revision"], str)
                and HEX.fullmatch(override["revision"])
                and override["source_sha256"] == row["input_sha"]
                and policy.get("mode") == "strict_source"
                and row["override_of"] is not None
                and item.get("source_sha256") == row["input_sha"]
                and item.get("reason") == "head_chop_override"
                and isinstance(qa, dict)
                and qa.get("head_chop") == "failed"
                and qa.get("color") == qa.get("alpha") == "passed"
            )
            if (
                item["source_sha256"] != sources[index]["sha256"]
                or not isinstance(qa, dict)
                or set(qa) != QA_CHECKS
                or any(not isinstance(value, str) or value not in {"passed", "failed", "unavailable"} for value in qa.values())
                or not isinstance(item["decision"], str)
                or item["decision"] not in {"accepted", "rejected"}
                or not isinstance(item["reason"], str)
                or item["reason"] not in {"qa_passed", "head_chop", "face_crop", "noncolor", "invalid_alpha", "qa_unavailable", "invalid_image", "head_chop_override"}
                or (item["reason"] == "qa_passed" and item["decision"] != "accepted")
                or (item["reason"] == "head_chop_override" and not overridden)
                or (item["decision"] == "accepted") != ((all(qa[key] == "passed" for key in REQUIRED_QA) and item["reason"] == "qa_passed") or bool(overridden))
                or (index < len(evaluations) - 1 and item["decision"] != "rejected")
            ):
                raise JobError("Photograph decisions do not match required QA checks or source order.")
        success = evidence.get("processing_outcome") == "succeeded"
        if not isinstance(evidence.get("processing_outcome"), str) or evidence["processing_outcome"] not in {"succeeded", "exhausted", "requires_review"}:
            raise JobError("An explicit processing outcome is required.")
        selected = evidence.get("selected_input_sha256")
        if success:
            if evaluations[-1]["decision"] != "accepted" or selected != evaluations[-1]["source_sha256"]:
                raise JobError("Processing success requires an accepted selected photograph.")
        elif selected is not None or any(item["decision"] != "rejected" for item in evaluations):
            raise JobError("Unsuccessful recovery cannot select a defective photograph.")
        if policy["mode"] == "strict_source" and len(evaluations) != 1:
            raise JobError("Strict source cannot evaluate substitute photographs.")
        if not success and len(evaluations) != len(sources):
            raise JobError("Recovery must report every registered candidate.")
        return success, sources

    def complete(self, job, credential, token, original, transparent, evidence):
        if not isinstance(evidence, dict) or len(encoded(evidence).encode()) > 65536:
            raise JobError("Bounded processing evidence is required.", 400)
        # Evidence is untrusted worker testimony. It never grants human approval.
        with self.transaction(read=True) as db:
            row = self.leased(db, job, credential, token, completed=True)
            success, sources = self.validate_evaluations(db, row, evidence)
            if success:
                outputs = {"original": validate_image(original, "original"), "transparent": validate_image(transparent, "transparent")}
            else:
                if original is not None or transparent is not None:
                    raise JobError("Failed quality checks cannot upload a successful output pair.")
                outputs = {}
            if (
                evidence.get("job_id") != job
                or evidence.get("attempt") != row["attempts"]
                or evidence.get("tmdb_id") != row["tmdb_id"]
                or evidence.get("input_sha256") != row["input_sha"]
                or evidence.get("contract") != CONTRACT
                or evidence.get("manifest_sha256") != digest(row["manifest"].encode())
                or evidence.get("models") != MODELS
                or evidence.get("output_sha256") != {key: value["sha256"] for key, value in outputs.items()}
            ):
                raise JobError("Processing evidence does not match this immutable attempt.")
            result = {
                "revision": digest(encoded({"job": job, "outputs": outputs, "evidence": evidence, "sources": sources}).encode()),
                "outputs": outputs,
                "evidence": evidence,
                "worker_id": row["worker"],
                "attempt": row["attempts"],
                "outcome": evidence["processing_outcome"],
                "sources": sources,
                "source_changed": success and evidence["selected_input_sha256"] != row["input_sha"],
                "approval_binding": {
                    "manifest_sha256": evidence["manifest_sha256"],
                    "original_source_sha256": row["input_sha"],
                    "selected_source_sha256": evidence.get("selected_input_sha256"),
                    "output_sha256": evidence["output_sha256"],
                },
            }
            if row["status"] in {"processed", "requires_review"}:
                if encoded(result) != row["result"]:
                    raise JobError("A completed revision cannot be replaced.")
                return json.loads(row["result"])
        # Fence again after decoding and storage, before admitting the revision.
        with self.transaction() as db:
            row = self.leased(db, job, credential, token, completed=True)
            if self.candidates(db, row) != sources:
                raise JobError("Candidate provenance changed during result intake; retry the complete evidence.")
            if row["status"] in {"processed", "requires_review"} and row["result"] != encoded(result):
                raise JobError("A completed revision cannot be replaced.")
            for data in (original, transparent):
                if data is not None:
                    self.save_blob(data)
            if row["result"] is None:
                db.execute("UPDATE people_jobs SET status=?,result=? WHERE id=?", ("processed" if success else "requires_review", encoded(result), job))
                self.event(db, job, "processed_not_approved" if success else "quality_requires_review", row["worker"])
        return result

    def status(self, person_id):
        with self.transaction(read=True) as db:
            rows = db.execute("SELECT * FROM people_jobs WHERE tmdb_id=? ORDER BY created DESC LIMIT 50", (person_id,)).fetchall()
            return [
                {
                    key: (json.loads(row[key]) if row[key] and key in {"manifest", "result"} else row[key])
                    for key in ("id", "status", "attempts", "created", "error", "manifest", "result")
                }
                for row in rows
            ]

    def cancel(self, job, member):
        with self.transaction() as db:
            row = db.execute("SELECT owner,status FROM people_jobs WHERE id=?", (job,)).fetchone()
            if row is None:
                raise JobError("Unknown processing job.", 404)
            if row["owner"] != member["id"] and not member.get("maintainer"):
                raise JobError("Only the human owner or a Maintainer can cancel this input.", 403)
            if row["status"] not in {"queued", "leased"}:
                raise JobError("Only an active input can be cancelled.")
            db.execute("UPDATE people_jobs SET status='cancelled',token=NULL,expires=NULL WHERE id=?", (job,))
            self.event(db, job, "cancelled", member["id"])


def create_people_jobs_blueprint(root, verify_person, inventory):
    store = PeopleJobStore(root)
    blueprint = Blueprint("people_jobs", __name__)

    @blueprint.errorhandler(JobError)
    def error_response(error):
        return jsonify(error=str(error)), error.status

    @blueprint.errorhandler(sqlite3.Error)
    @blueprint.errorhandler(OSError)
    def storage_error(error):
        return (
            jsonify(
                error="Processing storage is unavailable; this request was not acknowledged. Earlier batch items may have committed. Retry the same batch key or inspect its recorded results."
            ),
            503,
        )

    def human(*, mutate=False, recent=False, cache_only=False):
        if mutate:
            token = session.get("people_csrf", "")
            if not token or not hmac.compare_digest(request.headers.get("X-CSRF-Token", "").encode(), token.encode()):
                abort(403)
        return people_cached_member() if cache_only else people_session_member(claim_cache=recent)

    def credential():
        value = request.headers.get("Authorization", "")
        if not value.startswith("Bearer "):
            raise JobError("A worker credential is required.", 401)
        return value[7:]

    def lease_token():
        return request.headers.get("X-People-Lease", "")

    def upload(name):
        item = request.files.get(name)
        if item is None:
            raise JobError("Provide the required image artifact.", 400)
        data = item.stream.read(MAX_IMAGE_BYTES + 1)
        if not data or len(data) > MAX_IMAGE_BYTES:
            raise JobError("Image exceeds the bounded artifact size.", 413)
        return data

    @blueprint.before_request
    def bound_request():
        maximum = (3 if request.endpoint == "people_jobs.submit_job" else 2) * MAX_IMAGE_BYTES + 100000
        if request.is_json:
            maximum = 65536
        if request.endpoint == "people_jobs.register_candidate":
            maximum = 4096
        if request.content_length is not None and request.content_length > maximum:
            raise JobError("Processing upload exceeds the request limit.", 413)
        request.max_content_length = maximum

    @blueprint.after_request
    def private_responses(response):
        response.headers["Cache-Control"] = "private, no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @blueprint.post("/api/people/tmdb-<int:person_id>/jobs")
    def submit_job(person_id):
        member = human(mutate=True)
        owner = store.people.ownership([person_id]).get(person_id, {}).get("owner")
        if not owner or (owner["id"] != member["id"] and not member["maintainer"]):
            raise JobError("A current claim and its owner or a Maintainer are required.", 403)
        raise JobError("Direct photo uploads are unavailable. Review and submit a TMDb photograph through the People processing console.", 410)

    @blueprint.get("/api/people/tmdb-<int:person_id>/jobs")
    def jobs(person_id):
        member = human()
        owner = store.people.ownership([person_id]).get(person_id, {}).get("owner")
        if not member["maintainer"] and (not owner or owner["id"] != member["id"]):
            abort(403)
        return jsonify(jobs=store.status(person_id))

    @blueprint.post("/api/people/jobs/<job>/cancel")
    def cancel(job):
        member = human(mutate=True)
        if request.get_json(silent=True) != {}:
            raise JobError("Provide an empty cancellation request.", 400)
        store.cancel(job, member)
        return jsonify(cancelled=True)

    @blueprint.post("/api/people-worker/lease")
    def acquire():
        if request.get_json(silent=True) != {}:
            raise JobError("Worker capabilities are assigned by the operator.", 400)
        auth = credential()
        authorization = store.next_authorization(auth)
        if not authorization:
            return jsonify(lease=None, retry_after=15)

        def held(reason):
            store.hold_authorization(authorization, reason)
            return jsonify(lease=None, retry_after=60, held=reason)

        if not authorization["grant_reference"]:
            return held("reauthorization_required")
        try:
            member = people_job_member(authorization["grant_reference"])
        except PeopleAuthorizationError as error:
            return held(error.code)
        if member["id"] != authorization["actor"] or (member["id"] != authorization["owner"] and not member["maintainer"]):
            return held("dispatch_authority_denied")
        result = store.lease(auth, authorization["owner"], authorized_job=authorization["id"], authorization=(authorization["actor"], authorization["grant_reference"]))
        return jsonify(lease=result, retry_after=15)

    @blueprint.post("/api/people-worker/jobs/<job>/heartbeat")
    def heartbeat(job):
        expires = store.attempt(job, credential(), lease_token(), action="heartbeat")
        return jsonify(lease_seconds=max(0, expires - time.time()), expires_at=expires)

    @blueprint.get("/api/people-worker/jobs/<job>/input")
    def input_artifact(job):
        return send_file(io.BytesIO(store.input(job, credential(), lease_token())), mimetype="application/octet-stream", max_age=0)

    @blueprint.get("/api/people-worker/jobs/<job>/inputs/<int:index>")
    def recovery_input(job, index):
        return send_file(io.BytesIO(store.input(job, credential(), lease_token(), index)), mimetype="application/octet-stream", max_age=0)

    @blueprint.post("/api/people-worker/jobs/<job>/failure")
    def failure(job):
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict) or set(payload) != {"outcome"} or not isinstance(payload["outcome"], str):
            raise JobError("Provide a bounded failure outcome.", 400)
        store.attempt(job, credential(), lease_token(), action=payload["outcome"])
        return jsonify(recorded=True)

    @blueprint.post("/api/people-worker/jobs/<job>/result")
    def result(job):
        auth = credential()
        # Authenticate before reading/decoding untrusted upload contents.
        with store.transaction(read=True) as db:
            store.leased(db, job, auth, lease_token(), completed=True)
        if (
            set(request.files) not in ({"original", "transparent"}, set())
            or set(request.form) != {"evidence"}
            or len(request.form["evidence"]) > 65536
            or len(request.form.getlist("evidence")) != 1
            or any(len(request.files.getlist(key)) != 1 for key in request.files)
        ):
            raise JobError("Provide bounded QA evidence and a complete output pair only on success.", 400)
        try:
            evidence = json.loads(request.form["evidence"])
        except ValueError:
            raise JobError("Invalid processing evidence.", 400) from None
        revision = store.complete(job, auth, lease_token(), upload("original") if request.files else None, upload("transparent") if request.files else None, evidence)
        return jsonify(result=revision, approved=False, published=False)

    @blueprint.post("/api/people-worker/jobs/<job>/candidates")
    def register_candidate(job):
        from .people_sources import verified_tmdb_source

        auth = credential()
        with store.transaction(read=True) as db:
            store.leased(db, job, auth, lease_token())
        value = request.get_json(silent=True)
        if not isinstance(value, dict) or set(value) != {"path", "sha256"}:
            raise JobError("Provide only a TMDb profile path and its exact hash.", 400)
        source = store.add_candidate(job, auth, lease_token(), value["path"], value["sha256"], verified_tmdb_source)
        return jsonify(source=source)

    @blueprint.get("/api/people-worker/jobs/<job>/candidates")
    def candidate_sources(job):
        with store.transaction(read=True) as db:
            row = store.leased(db, job, credential(), lease_token())
            sources = store.candidates(db, row)
        return jsonify(sources=sources)

    @blueprint.cli.command("register-worker")
    @click.option("--name", required=True)
    @click.option("--high-memory", is_flag=True)
    @click.option("--candidate-recovery", is_flag=True, help="Only for workers qualified for the v2 QA/recovery protocol.")
    def register_worker(name, high_memory, candidate_recovery):
        """Operator only: emit a unique credential once; store its hash."""
        capabilities = ["people-source-only", "cpu"] + (["high-memory"] if high_memory else [])
        if candidate_recovery:
            capabilities.append(RECOVERY_CAPABILITY)
        worker, token = store.register(name, capabilities)
        click.echo(encoded({"worker_id": worker, "credential": token}))

    @blueprint.cli.command("worker-status")
    @click.argument("worker_id")
    @click.option("--enabled/--disabled", required=True)
    def worker_status(worker_id, enabled):
        """Disable revokes the credential and fences its live attempt."""
        store.control(worker_id=worker_id, enabled=enabled)

    @blueprint.cli.command("rotate-worker")
    @click.argument("worker_id")
    def rotate_worker(worker_id):
        """Replace the credential once, preserving worker identity and status."""
        click.echo(encoded({"worker_id": worker_id, "credential": store.rotate(worker_id)}))

    @blueprint.cli.command("worker-head-chop-override")
    @click.argument("worker_id")
    @click.option("--enabled/--disabled", required=True)
    def worker_head_chop_override(worker_id, enabled):
        """Grant this capability only after installing a qualified worker."""
        with store.transaction() as db:
            row = db.execute("SELECT capabilities FROM people_workers WHERE id=?", (worker_id,)).fetchone()
            if not row:
                raise click.ClickException("Unknown worker")
            capabilities = set(json.loads(row[0]))
            if enabled and not {"high-memory", RECOVERY_CAPABILITY} <= capabilities:
                raise click.ClickException("The worker must already support v2 recovery")
            if db.execute("SELECT 1 FROM people_jobs WHERE worker=? AND status='leased'", (worker_id,)).fetchone():
                raise click.ClickException("Wait for the worker's active lease to finish")
            capabilities.add(OVERRIDE_CAPABILITY) if enabled else capabilities.discard(OVERRIDE_CAPABILITY)
            db.execute("UPDATE people_workers SET capabilities=? WHERE id=?", (encoded(sorted(capabilities)), worker_id))
            store.event(db, None, "worker_head_chop_override_enabled" if enabled else "worker_head_chop_override_disabled", worker_id)

    @blueprint.cli.command("queue-status")
    @click.option("--paused/--running", required=True)
    def queue_status(paused):
        store.control(paused=paused)

    from .people_processing import register_processing_routes

    # Console actions may reuse a successful verification for up to five
    # minutes. Worker dispatch and other job routes still verify fresh.
    register_processing_routes(blueprint, store, verify_person, inventory, lambda **kwargs: human(recent=True, **kwargs), upload)
    return blueprint
