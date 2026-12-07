"""Candidate recovery is separate from fenced infrastructure attempts."""

import io
import json
import sqlite3
from email.message import Message
from urllib.error import HTTPError

import pytest

from logscan_web import people_sources
from logscan_web.people_jobs import MAX_CANDIDATES, QA_CHECKS, JobError, encoded
from test_people_jobs import FakeWorker, admit, digest, human, image_bytes, seed_job, service as queue_service


@pytest.fixture
def service(tmp_path, monkeypatch):
    return queue_service.__wrapped__(tmp_path, monkeypatch)


def evaluation(sha, *, accepted=False):
    return {
        "source_sha256": sha,
        "decision": "accepted" if accepted else "rejected",
        "reason": "qa_passed" if accepted else "head_chop",
        "qa": {key: "failed" if key == "head_chop" and not accepted else "passed" for key in QA_CHECKS},
    }


def proposal(worker, path, sha):
    return worker.client.post(f"/api/people-worker/jobs/{worker.job}/candidates", json={"path": path, "sha256": sha}, headers=worker.attempt_headers)


def test_four_rejected_photographs_and_success_use_only_one_execution_attempt(service, monkeypatch):
    app, store, _ = service
    admit(service)
    worker = FakeWorker(app, store)
    lease = worker.lease()
    manifest_before = encoded(lease["manifest"])
    data = {f"/candidate{index}.jpg": image_bytes(color=(index * 30, 40, 60)) for index in range(1, 5)}
    monkeypatch.setattr(people_sources, "verified_tmdb_source", lambda person_id, path, sha: data[path])
    hashes = [lease["manifest"]["input"]["sha256"]]
    for path, content in data.items():
        response = proposal(worker, path, digest(content))
        assert response.status_code == 200
        assert response.json["source"]["provenance"]["tmdb_id"] == 777
        hashes.append(digest(content))
    assert store.status(777)[0]["attempts"] == 1
    assert encoded(store.status(777)[0]["manifest"]) == manifest_before
    evidence = [evaluation(sha, accepted=index == len(hashes) - 1) for index, sha in enumerate(hashes)]
    response = worker.result(selected_input_sha256=hashes[-1], candidate_evaluations=evidence)
    assert response.status_code == 200
    result = response.json["result"]
    assert result["source_changed"] and len(result["sources"]) == 5
    assert result["approval_binding"]["selected_source_sha256"] == hashes[-1]
    assert result["approval_binding"]["original_source_sha256"] == hashes[0]
    assert result["approval_binding"]["output_sha256"] == result["evidence"]["output_sha256"]
    assert not response.json["approved"] and not response.json["published"]
    with store.transaction() as db, pytest.raises(sqlite3.IntegrityError, match="Immutable"):
        db.execute("UPDATE people_job_candidates SET sha='changed' WHERE job=?", (worker.job,))


def test_strict_source_rejects_discovery_and_returns_durable_quality_review(service):
    app, store, _ = service
    client, headers = human(app)
    response = seed_job(service, client, mode="strict_source")
    assert response.status_code == 201
    worker = FakeWorker(app, store)
    lease = worker.lease()
    assert lease["manifest"]["processing_policy"]["max_candidates"] == 1
    assert proposal(worker, "/another.jpg", "0" * 64).status_code == 403
    manifest = lease["manifest"]
    evidence = {
        "job_id": worker.job,
        "attempt": 1,
        "tmdb_id": 777,
        "input_sha256": manifest["input"]["sha256"],
        "manifest_sha256": lease["manifest_sha256"],
        "contract": manifest["contract"],
        "models": manifest["models"],
        "selected_input_sha256": None,
        "output_sha256": {},
        "processing_outcome": "requires_review",
        "candidate_evaluations": [evaluation(manifest["input"]["sha256"])],
    }

    def finish():
        return worker.client.post(f"/api/people-worker/jobs/{worker.job}/result", data={"evidence": json.dumps(evidence)}, headers=worker.attempt_headers)

    result = finish()
    assert result.status_code == 200 and finish().json == result.json
    saved = store.status(777)[0]
    assert saved["status"] == "requires_review" and saved["attempts"] == 1
    assert saved["result"]["outputs"] == {} and not saved["result"]["source_changed"]
    assert worker.result().status_code == 409


@pytest.mark.parametrize(
    "override",
    [
        {"candidate_evaluations": []},
        {"candidate_evaluations": [evaluation("0" * 64, accepted=True)]},
        {"candidate_evaluations": [evaluation(digest(image_bytes()))]},
        {"processing_outcome": "exhausted"},
        {"processing_outcome": {}},
    ],
)
def test_success_cannot_conceal_failed_missing_or_wrong_source_qa(service, override):
    app, store, _ = service
    admit(service)
    worker = FakeWorker(app, store)
    worker.lease()
    assert worker.result(**override).status_code == 409
    assert store.status(777)[0]["result"] is None


def test_required_qa_unavailable_never_counts_as_passing(service):
    app, store, _ = service
    admit(service)
    worker = FakeWorker(app, store)
    lease = worker.lease()
    item = evaluation(lease["manifest"]["input"]["sha256"], accepted=True)
    item["qa"]["head_chop"] = "unavailable"
    assert worker.result(candidate_evaluations=[item]).status_code == 409
    item["qa"]["head_chop"] = "passed"
    item["qa"]["face_crop"] = "unavailable"  # Existing face diagnostic is report-only, never a fabricated pass.
    assert worker.result(candidate_evaluations=[item]).status_code == 200


def test_registration_is_fenced_bounded_idempotent_and_rejects_hash_changes(service, monkeypatch):
    app, store, _ = service
    admit(service)
    worker = FakeWorker(app, store)
    worker.lease()
    data = image_bytes(color="red")
    monkeypatch.setattr(people_sources, "verified_tmdb_source", lambda *args: data)
    first = proposal(worker, "/source.jpg", digest(data))
    assert first.status_code == 200 and proposal(worker, "/source.jpg", digest(data)).json == first.json
    assert proposal(worker, "/source.jpg", "0" * 64).status_code == 409
    for index in range(2, MAX_CANDIDATES):
        content = image_bytes(color=(index * 10, 0, 0))
        monkeypatch.setattr(people_sources, "verified_tmdb_source", lambda *args, value=content: value)
        assert proposal(worker, f"/p{index}.jpg", digest(content)).status_code == 200
    assert proposal(worker, "/overflow.jpg", "0" * 64).status_code == 409
    client, headers = human(app)
    assert client.post(f"/api/people/jobs/{worker.job}/cancel", json={}, headers=headers).status_code == 200
    assert proposal(worker, "/stale.jpg", digest(data)).status_code == 403


def test_cancel_during_source_verification_cannot_commit_candidate(service, monkeypatch):
    app, store, _ = service
    admit(service)
    worker = FakeWorker(app, store)
    worker.lease()

    def verify(*args):
        store.cancel(worker.job, {"id": "111"})
        return image_bytes(color="red")

    monkeypatch.setattr(people_sources, "verified_tmdb_source", verify)
    assert proposal(worker, "/p.jpg", digest(image_bytes(color="red"))).status_code == 403
    with store.transaction(read=True) as db:
        assert db.execute("SELECT COUNT(*) FROM people_job_candidates").fetchone()[0] == 0


def test_failed_verifications_are_bounded_without_consuming_execution_attempts(service, monkeypatch):
    app, store, _ = service
    admit(service)
    worker = FakeWorker(app, store)
    worker.lease()

    def unavailable(*args):
        raise JobError("Temporary verification outage.", 503)

    monkeypatch.setattr(people_sources, "verified_tmdb_source", unavailable)
    for _ in range(2 * MAX_CANDIDATES):
        assert proposal(worker, "/p.jpg", "0" * 64).status_code == 503
    assert proposal(worker, "/p.jpg", "0" * 64).status_code == 429
    assert store.status(777)[0]["attempts"] == 1
    with store.transaction(read=True) as db:
        assert db.execute("SELECT COUNT(*) FROM people_job_candidates").fetchone()[0] == 0


def test_legacy_worker_cannot_lease_v2_and_cannot_enable_its_own_capability(service):
    app, store, _ = service
    admit(service)
    _, token = store.register("legacy", ["people-source-only", "cpu", "high-memory"])
    headers = {"Authorization": f"Bearer {token}"}
    client = app.test_client()
    assert client.post("/api/people-worker/lease", json={}, headers=headers).json["lease"] is None
    assert client.post("/api/people-worker/lease", json={"capabilities": ["people-candidate-recovery-v2"]}, headers=headers).status_code == 400
    assert store.status(777)[0]["attempts"] == 0


class Response(io.BytesIO):
    def __init__(self, data, url, content_type):
        super().__init__(data)
        self.url, self.status = url, 200
        self.headers = Message()
        self.headers["Content-Type"] = content_type
        self.headers["Content-Length"] = str(len(data))

    def geturl(self):
        return self.url


def test_profile_listing_returns_only_distinct_safe_paths_for_exact_person(service, monkeypatch):
    app, _, _ = service
    app.config["TMDB_API_KEY"] = "secret-never-log"
    metadata = {
        "id": 777,
        "profiles": [
            {"file_path": "/good.jpg", "width": 1200, "height": 1800},
            {"file_path": "/good.jpg"},
            {"file_path": "/unknown.jpg", "width": True, "height": -2},
            {"file_path": "//evil.test/x.jpg"},
            {"file_path": "/../bad.jpg"},
            {},
        ],
    }
    monkeypatch.setattr(people_sources, "urlopen", lambda request, timeout: Response(json.dumps(metadata).encode(), request.full_url, "application/json"))
    with app.app_context():
        assert people_sources.verified_tmdb_profiles(777) == ["/good.jpg", "/unknown.jpg"]
        assert people_sources.verified_tmdb_profile_details(777) == [
            {"path": "/good.jpg", "width": 1200, "height": 1800},
            {"path": "/unknown.jpg", "width": None, "height": None},
        ]
        metadata["id"] = 778
        with pytest.raises(JobError):
            people_sources.verified_tmdb_profiles(777)


@pytest.mark.parametrize("path", ["http://127.0.0.1/private", "/../private.jpg", "//evil.test/p.jpg", "/p.jpg?token=x", "/p.jpg#x", "/p%2f.jpg"])
def test_source_verifier_rejects_arbitrary_urls_and_path_substitution(service, path):
    app, _, _ = service
    with app.app_context(), pytest.raises(JobError):
        people_sources.verified_tmdb_source(777, path, "0" * 64)


@pytest.mark.parametrize("fault", [None, "wrong_person", "wrong_path", "wrong_hash", "redirect", "oversize", "upstream_error"])
def test_source_verification_checks_person_membership_physical_bytes_and_safe_failures(service, monkeypatch, fault):
    app, _, _ = service
    app.config["TMDB_API_KEY"] = "secret-never-log"
    data = image_bytes(color="red")
    calls = []

    def opener(request, timeout):
        calls.append(request.full_url)
        if fault == "upstream_error":
            raise HTTPError(request.full_url, 503, "secret-never-log", {}, None)
        if request.full_url.startswith("https://api.themoviedb.org/3/person/777/images?"):
            metadata = {"id": 778 if fault == "wrong_person" else 777, "profiles": [{"file_path": "/other.jpg" if fault == "wrong_path" else "/p.jpg"}]}
            return Response(json.dumps(metadata).encode(), request.full_url, "application/json")
        assert request.full_url == "https://image.tmdb.org/t/p/original/p.jpg"
        response = Response(data, "https://evil.test/image" if fault == "redirect" else request.full_url, "image/jpeg")
        if fault == "oversize":
            response.headers.replace_header("Content-Length", str(30 * 1024 * 1024))
        return response

    monkeypatch.setattr(people_sources, "urlopen", opener)
    with app.app_context():
        if fault is None:
            assert people_sources.verified_tmdb_source(777, "/p.jpg", digest(data)) == data
        else:
            with pytest.raises(JobError) as caught:
                people_sources.verified_tmdb_source(777, "/p.jpg", "0" * 64 if fault == "wrong_hash" else digest(data))
            assert "secret-never-log" not in str(caught.value)
    if fault in {"wrong_person", "wrong_path"}:
        assert len(calls) == 1
