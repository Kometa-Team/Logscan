"""Operator-only staging admission and unchanged public authorization."""
import hashlib
import io
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest
from flask import Flask
from PIL import Image, ImageDraw

from logscan_web import people_qualification as qualification
from logscan_web.people_jobs import PeopleJobStore, QA_CHECKS, RECOVERY_CAPABILITY, create_people_jobs_blueprint, digest


def clear_fixture():
    image = Image.new("RGB", (1000, 1500), (214, 225, 233))
    draw = ImageDraw.Draw(image)
    draw.ellipse((250, 200, 750, 800), fill=(165, 103, 72))
    draw.ellipse((300, 170, 700, 380), fill=(40, 28, 24))
    draw.rectangle((180, 750, 820, 1499), fill=(24, 75, 125))
    draw.ellipse((390, 440, 430, 475), fill=(15, 15, 15))
    draw.ellipse((570, 440, 610, 475), fill=(15, 15, 15))
    data = io.BytesIO()
    image.save(data, format="JPEG")
    return data.getvalue()


@pytest.fixture
def staging(tmp_path, monkeypatch):
    root = tmp_path / "store"
    app = Flask(__name__)
    app.config.update(TESTING=True, SECRET_KEY="staging-test")
    app.register_blueprint(create_people_jobs_blueprint(root, lambda _: (None, 404), lambda _: {}))
    store = PeopleJobStore(root)
    worker, token = store.register("disposable-staging", ["cpu", "high-memory", "people-source-only", RECOVERY_CAPABILITY])
    secret, instance = "a" * 64, "b" * 32
    info = root.stat()
    config = {"version": 1, "instance": instance, "worker": worker,
              "operator_sha256": hashlib.sha256(secret.encode()).hexdigest(), "store_device": info.st_dev, "store_inode": info.st_ino}
    marker = tmp_path / "guard.json"
    marker.write_text(json.dumps(config))
    marker.chmod(0o600)
    fixture = tmp_path / "clear.jpg"
    fixture.write_bytes(clear_fixture())
    assert digest(fixture.read_bytes()) == qualification.CLEAR_SHA256
    monkeypatch.setattr(qualification, "GUARD_PATH", marker)
    real_statvfs = os.statvfs
    monkeypatch.setattr(qualification.os, "statvfs", lambda path: (
        SimpleNamespace(f_flag=real_statvfs(path).f_flag | os.ST_RDONLY) if Path(path) == marker else real_statvfs(path)))
    monkeypatch.setenv("LOGSCAN_DEPLOYMENT_ROLE", "isolated-staging")
    monkeypatch.setenv("LOGSCAN_PEOPLE_QUALIFICATION", "enabled")
    monkeypatch.setenv("LOGSCAN_QUALIFICATION_INSTANCE", instance)
    for key in qualification.FORBIDDEN:
        monkeypatch.delenv(key, raising=False)
    return SimpleNamespace(app=app, store=store, worker=worker, token=token, secret=secret, marker=marker, fixture=fixture, config=config, root=root)


def run_admit(staging, secret=None, fixture=None):
    return staging.app.test_cli_runner().invoke(args=["people_jobs", "admit-staging-fixture", "--fixture", str(fixture or staging.fixture)],
                                                input=(secret or staging.secret) + "\n")


def output_image(transparent=False):
    image = Image.new("RGBA" if transparent else "RGB", (1000, 1500), "blue")
    if transparent:
        image.paste((0, 0, 0, 0), (0, 0, 100, 1500))
    data = io.BytesIO()
    image.save(data, format="PNG" if transparent else "JPEG")
    return data.getvalue()


def test_full_staging_lease_heartbeat_and_validated_result(staging):
    admitted = run_admit(staging)
    assert admitted.exit_code == 0, admitted.output
    assert staging.secret not in admitted.output
    job = json.loads(admitted.output)["job_id"]
    client = staging.app.test_client()
    headers = {"Authorization": "Bearer " + staging.token}
    response = client.post("/api/people-worker/lease", json={}, headers=headers)
    lease = response.json["lease"]
    assert lease["manifest"]["job_id"] == job
    assert lease["manifest"]["processing_policy"]["mode"] == "strict_source"
    assert lease["manifest"]["alternates"] == []
    assert lease["manifest"]["qualification"] == "synthetic_non_publishable_v1"
    with staging.store.transaction(read=True) as db:
        event = db.execute("SELECT event,actor FROM people_job_events WHERE job=? ORDER BY id", (job,)).fetchone()
        assert event["event"] == "staging_qualification_admitted" and event["actor"].startswith("qualification-")
        assert db.execute("SELECT COUNT(*) FROM people_claims").fetchone()[0] == 0
    fenced = {**headers, "X-People-Lease": lease["lease_token"]}
    assert client.post(f"/api/people-worker/jobs/{job}/heartbeat", json={}, headers=fenced).status_code == 200
    assert client.get(f"/api/people-worker/jobs/{job}/inputs/0", headers=fenced).data == staging.fixture.read_bytes()
    original, transparent = output_image(), output_image(True)
    evidence = {"job_id": job, "attempt": 1, "tmdb_id": qualification.SYNTHETIC_ID,
                "input_sha256": qualification.CLEAR_SHA256, "manifest_sha256": lease["manifest_sha256"],
                "selected_input_sha256": qualification.CLEAR_SHA256, "contract": lease["manifest"]["contract"],
                "models": lease["manifest"]["models"], "output_sha256": {"original": digest(original), "transparent": digest(transparent)},
                "processing_outcome": "succeeded", "candidate_evaluations": [{"source_sha256": qualification.CLEAR_SHA256,
                "decision": "accepted", "reason": "qa_passed", "qa": {key: "passed" for key in QA_CHECKS}}]}
    response = client.post(f"/api/people-worker/jobs/{job}/result", headers=fenced,
                           data={"original": (io.BytesIO(original), "original.jpg"), "transparent": (io.BytesIO(transparent), "transparent.png"),
                                 "evidence": json.dumps(evidence)})
    assert response.status_code == 200, response.json
    assert response.json["result"]["qualification"] and response.json["result"]["non_publishable"]
    assert "approval_binding" not in response.json["result"]
    assert not response.json["approved"] and not response.json["published"]
    assert run_admit(staging).exit_code != 0


@pytest.mark.parametrize("condition", ["disabled", "role", "instance", "oauth", "github", "bad_secret", "bad_fixture", "writable_guard", "other_store", "missing_guard", "nonempty", "nonempty_scans", "other_worker"])
def test_isolation_authorization_and_fixture_fail_closed(staging, monkeypatch, condition, tmp_path):
    secret = staging.secret
    fixture = staging.fixture
    if condition == "disabled":
        monkeypatch.delenv("LOGSCAN_PEOPLE_QUALIFICATION")
    elif condition == "role":
        monkeypatch.setenv("LOGSCAN_DEPLOYMENT_ROLE", "production")
    elif condition == "instance":
        monkeypatch.setenv("LOGSCAN_QUALIFICATION_INSTANCE", "c" * 32)
    elif condition == "oauth":
        staging.app.config["DISCORD_CLIENT_ID"] = "production"
    elif condition == "github":
        staging.app.config["GITHUB_TOKEN"] = "production"
    elif condition == "bad_secret":
        secret = "f" * 64
    elif condition == "bad_fixture":
        fixture = tmp_path / "bad.jpg"
        fixture.write_bytes(b"not the synthetic fixture")
    elif condition == "writable_guard":
        monkeypatch.setattr(qualification.os, "statvfs", lambda path: SimpleNamespace(f_flag=0))
    elif condition == "missing_guard":
        staging.marker.unlink()
    elif condition == "nonempty":
        staging.store.people.upsert({"key": "tmdb-42", "tmdb_id": 42, "name": "Existing"})
    elif condition == "nonempty_scans":
        with staging.store.transaction() as db:
            db.execute("INSERT INTO fingerprints VALUES (?,?)", ("digest", "scan"))
    elif condition == "other_worker":
        staging.store.register("other", ["cpu", "high-memory", "people-source-only", RECOVERY_CAPABILITY])
    else:
        info = json.loads(staging.marker.read_text())
        info["store_inode"] += 1
        staging.marker.write_text(json.dumps(info))
    result = run_admit(staging, secret, fixture)
    assert result.exit_code != 0
    assert secret not in result.output
    with staging.store.transaction(read=True) as db:
        assert db.execute("SELECT COUNT(*) FROM people_jobs").fetchone()[0] == 0


def test_public_endpoint_still_requires_discord(staging):
    response = staging.app.test_client().post(f"/api/people/tmdb-{qualification.SYNTHETIC_ID}/jobs", data={"source": (io.BytesIO(clear_fixture()), "clear.jpg")})
    assert response.status_code in {401, 403}


def test_other_worker_and_disabled_gate_cannot_lease_or_heartbeat(staging, monkeypatch):
    assert run_admit(staging).exit_code == 0
    _, other_token = staging.store.register("other", ["cpu", "high-memory", "people-source-only", RECOVERY_CAPABILITY])
    client = staging.app.test_client()
    assert client.post("/api/people-worker/lease", json={}, headers={"Authorization": "Bearer " + other_token}).json["lease"] is None
    headers = {"Authorization": "Bearer " + staging.token}
    lease = client.post("/api/people-worker/lease", json={}, headers=headers).json["lease"]
    assert lease is not None
    monkeypatch.delenv("LOGSCAN_PEOPLE_QUALIFICATION")
    job = lease["manifest"]["job_id"]
    response = client.post(f"/api/people-worker/jobs/{job}/heartbeat", json={}, headers={**headers, "X-People-Lease": lease["lease_token"]})
    assert response.status_code == 403


def test_invalid_staging_evidence_is_rejected(staging):
    assert run_admit(staging).exit_code == 0
    client = staging.app.test_client()
    headers = {"Authorization": "Bearer " + staging.token}
    lease = client.post("/api/people-worker/lease", json={}, headers=headers).json["lease"]
    job = lease["manifest"]["job_id"]
    response = client.post(f"/api/people-worker/jobs/{job}/result", headers={**headers, "X-People-Lease": lease["lease_token"]},
                           data={"evidence": json.dumps({"processing_outcome": "succeeded"})})
    assert response.status_code in {400, 409, 422}
    with staging.store.transaction(read=True) as db:
        assert db.execute("SELECT result FROM people_jobs WHERE id=?", (job,)).fetchone()[0] is None


@pytest.mark.parametrize("rejected", [False, True])
def test_real_v2_worker_against_staging_routes(staging, tmp_path, monkeypatch, rejected):
    source = os.environ.get("LOGSCAN_QUAL_WORKER_SOURCE")
    if not source:
        pytest.skip("Set LOGSCAN_QUAL_WORKER_SOURCE to the pinned worker checkout")
    monkeypatch.syspath_prepend(source)
    from create_people_posters import remote_worker

    result = run_admit(staging)
    assert result.exit_code == 0, result.output
    job = json.loads(result.output)["job_id"]
    http = staging.app.test_client()
    lease = http.post("/api/people-worker/lease", json={}, headers={"Authorization": "Bearer " + staging.token}).json["lease"]

    class Bridge:
        token = staging.token
        def request(self, method, path, *, lease=None, body=None, content_type="application/json", limit=65536):
            headers = {"Authorization": "Bearer " + self.token}
            if lease:
                headers["X-People-Lease"] = lease["lease_token"]
            response = http.open(path, method=method, headers=headers, data=body, content_type=content_type)
            assert response.status_code == 200, response.data
            assert len(response.data) <= limit
            return response.data
        def json(self, path, value, *, lease=None):
            return json.loads(self.request("POST", path, lease=lease, body=remote_worker.canonical(value)))

    def simulated_pipeline(sources, work, cache, **kwargs):
        if rejected:
            from create_people_posters.remote_worker_pipeline import CandidateRejected
            raise CandidateRejected("head_chop", {"head_chop": "failed", "color": "passed", "alpha": "passed", "face_crop": "unavailable"})
        work.mkdir(parents=True)
        (work / "original.jpg").write_bytes(output_image())
        (work / "transparent.png").write_bytes(output_image(True))
        return {"face_check_available": False, "face_issues": []}

    remote_worker.process_lease(Bridge(), lease, tmp_path / "scratch", tmp_path / "cache", pipeline=simulated_pipeline)
    with staging.store.transaction(read=True) as db:
        row = db.execute("SELECT status,result FROM people_jobs WHERE id=?", (job,)).fetchone()
        assert row["status"] == ("requires_review" if rejected else "processed")
        recorded = json.loads(row["result"])
        assert recorded["non_publishable"] is True
        if rejected:
            assert recorded["outputs"] == {} and recorded["outcome"] == "exhausted"
