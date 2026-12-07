"""Explicit, operator-only staging fixture admission; never a web endpoint."""
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import uuid

from flask import current_app

from .people_jobs import encoded, job_manifest, validate_image

GUARD_PATH = Path("/run/secrets/logscan-people-qualification.json")
CLEAR_SHA256 = "f9156fcadb3e7440c711bf966b0a5150b328cb556096b7b262332f45f92813b2"
SYNTHETIC_ID = 2147483647
SYNTHETIC_OWNER = "00000000000000000000"
FORBIDDEN = ("GITHUB_TOKEN", "GH_TOKEN", "DISCORD_CLIENT_ID", "DISCORD_CLIENT_SECRET", "DISCORD_BOT_TOKEN",
             "DISCORD_OAUTH_KEYRING_FILE", "DISCORD_PEOPLE_WEBHOOK_URL")


class QualificationError(ValueError):
    pass


def guard(root):
    """Require independent deployment opt-in, a sealed guard, and a bound store."""
    instance = os.environ.get("LOGSCAN_QUALIFICATION_INSTANCE", "")
    if (os.environ.get("LOGSCAN_DEPLOYMENT_ROLE") != "isolated-staging"
            or os.environ.get("LOGSCAN_PEOPLE_QUALIFICATION") != "enabled"
            or not re.fullmatch(r"[0-9a-f]{32}", instance)
            or any(os.environ.get(key) or current_app.config.get(key) for key in FORBIDDEN)):
        raise QualificationError("Staging qualification isolation is not enabled")
    root = Path(root).absolute()
    if GUARD_PATH == root or root in GUARD_PATH.parents:
        raise QualificationError("Qualification guard must be outside the data store")
    for part in (root, *root.parents, GUARD_PATH, *GUARD_PATH.parents):
        if part.is_symlink():
            raise QualificationError("Qualification paths cannot contain symlinks")
    for child in ("dedup.sqlite3", "dedup.sqlite3-wal", "dedup.sqlite3-shm", "people.json", "people-artifacts"):
        if (root / child).is_symlink():
            raise QualificationError("Qualification storage cannot contain links")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(GUARD_PATH, flags)
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_size > 2048 or info.st_mode & 0o077
                    or info.st_uid != os.geteuid() or not (os.statvfs(GUARD_PATH).f_flag & os.ST_RDONLY)):
                raise QualificationError("Qualification guard must be a private read-only mount")
            data = json.load(handle)
        store_info = root.stat()
        if not stat.S_ISDIR(store_info.st_mode):
            raise QualificationError("Qualification store is not a directory")
    except (OSError, ValueError) as error:
        raise QualificationError("Staging qualification guard is unavailable or invalid") from error
    if (not isinstance(data, dict) or set(data) != {"version", "instance", "worker", "operator_sha256", "store_device", "store_inode"}
            or data["version"] != 1 or data["instance"] != instance
            or not isinstance(data["worker"], str) or not re.fullmatch(r"[0-9a-f]{32}", data["worker"])
            or not isinstance(data["operator_sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", data["operator_sha256"])
            or type(data["store_device"]) is not int or type(data["store_inode"]) is not int
            or (data["store_device"], data["store_inode"]) != (store_info.st_dev, store_info.st_ino)):
        raise QualificationError("Qualification guard does not match this staging store")
    return data


def admit_fixture(store, fixture, secret):
    """Consume one guard instance and admit exactly one pinned synthetic input."""
    config = guard(store.people.transactions.root)
    if not isinstance(secret, str) or not re.fullmatch(r"[0-9a-f]{64}", secret):
        raise QualificationError("Operator authorization failed")
    if not hmac.compare_digest(hashlib.sha256(secret.encode("ascii")).hexdigest(), config["operator_sha256"]):
        raise QualificationError("Operator authorization failed")
    fixture = Path(fixture).absolute()
    for part in (fixture, *fixture.parents):
        if part.is_symlink():
            raise QualificationError("Fixture paths cannot contain symlinks")
    try:
        fd = os.open(fixture, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise QualificationError("Fixture must be a regular file")
            data = handle.read(20 * 1024 * 1024 + 1)
    except OSError as error:
        raise QualificationError("Fixture is unavailable") from error
    if hashlib.sha256(data).hexdigest() != CLEAR_SHA256:
        raise QualificationError("Only the pinned synthetic clear fixture is permitted")
    image = validate_image(data)
    job = uuid.uuid4().hex
    availability = {"primary": {"status": "missing", "repository": "People-Images-1500"},
                    "transparent": {"status": "missing", "repository": "People-Images-transparent-1500"}}
    manifest = job_manifest(job, {"id": SYNTHETIC_ID, "name": "Synthetic staging fixture"}, image, [], "strict_source", availability)
    manifest["qualification"] = "synthetic_non_publishable_v1"
    with store.transaction() as db:
        if guard(store.people.transactions.root) != config:
            raise QualificationError("Qualification guard changed")
        workers = db.execute("SELECT id,capabilities FROM people_workers WHERE enabled=1").fetchall()
        if (len(workers) != 1 or workers[0]["id"] != config["worker"]
                or not set(manifest["required_capabilities"]) <= set(json.loads(workers[0]["capabilities"]))):
            raise QualificationError("Staging must contain exactly the designated enabled v2 worker")
        if (db.execute("SELECT 1 FROM people_jobs LIMIT 1").fetchone()
                or db.execute("SELECT 1 FROM people_claims LIMIT 1").fetchone()
                or db.execute("SELECT 1 FROM fingerprints LIMIT 1").fetchone()
                or store.people._read()):
            raise QualificationError("Qualification requires an empty isolated People and scan store")
        if db.execute("SELECT 1 FROM people_staging_qualification WHERE instance=?", (config["instance"],)).fetchone():
            raise QualificationError("This qualification authorization was already used")
        store.save_blob(data)
        db.execute("INSERT INTO people_jobs(id,tmdb_id,owner,manifest,input_sha,created,status) VALUES (?,?,?,?,?,strftime('%s','now'),'queued')",
                   (job, SYNTHETIC_ID, SYNTHETIC_OWNER, encoded(manifest), CLEAR_SHA256))
        db.execute("INSERT INTO people_staging_qualification VALUES (?,?,?,?)", (job, config["instance"], config["worker"], CLEAR_SHA256))
        actor = "qualification-" + config["operator_sha256"][:16]
        db.execute("INSERT INTO people_job_submitters VALUES (?,?,?,?)", (job, actor, "Staging operator", "Synthetic fixture"))
        store.event(db, job, "staging_qualification_admitted", actor)
    return job
