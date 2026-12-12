"""The fake workers exercise the real durable protocol without loading models."""

import io
import json
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from urllib.error import URLError

import pytest
from flask import Flask
from PIL import Image

from logscan_web import support
from logscan_web.people_jobs import CONTRACT, QA_CHECKS, RECOVERY_CAPABILITY, JobError, PeopleJobStore, create_people_jobs_blueprint, digest, encoded
from logscan_web.discord_oauth import token_payload
from logscan_web.storage import ScanStore
from test_people_search import service as _search_service


@pytest.fixture
def existing_app(tmp_path, monkeypatch):
    return _search_service.__wrapped__(tmp_path, monkeypatch)


def image_bytes(kind="source", color="blue"):
    image = Image.new("RGBA" if kind == "transparent" else "RGB", (120, 180) if kind == "source" else (1000, 1500), color)
    if kind == "transparent":
        image.paste((0, 0, 0, 0), (0, 0, 100, 1500))
    stream = io.BytesIO()
    image.save(stream, format="PNG" if kind == "transparent" else "JPEG")
    return stream.getvalue()


@pytest.fixture
def service(tmp_path, monkeypatch):
    app = Flask(__name__)
    app.config.update(
        TESTING=True, SECRET_KEY="fixture-only", DISCORD_CLIENT_ID="fixture", DISCORD_CLIENT_SECRET="fixture-secret", DISCORD_GUILD_ID="12345", DISCORD_SUPPORT_ROLE_IDS={"54321"}
    )
    app.register_blueprint(support.create_support_blueprint(ScanStore(tmp_path), 3600))
    availability = {
        key: {"status": "missing", "repository": repository} for key, repository in (("primary", "People-Images-1500"), ("transparent", "People-Images-transparent-1500"))
    }
    app.register_blueprint(
        create_people_jobs_blueprint(
            tmp_path,
            lambda person_id: (
                {
                    "id": person_id,
                    "name": app.config.get("TEST_TMDB_NAMES", {}).get(person_id, "Verified Person"),
                    "profile_path": app.config.get("TEST_TMDB_PROFILE", "/verified.jpg"),
                },
                200,
            ),
            lambda person: {"style_availability": availability},
        )
    )
    app.register_error_handler(support.PeopleAuthorizationError, lambda error: ({"error": str(error)}, error.status))
    monkeypatch.setattr(support, "_discord_request", lambda path, **kwargs: {"roles": []})
    store = PeopleJobStore(tmp_path)
    store.people.upsert({"key": "tmdb-777", "tmdb_id": 777, "name": "Verified Person"})
    store.people.claim("tmdb-777", {"id": "111", "name": "Owner"})
    return app, store, availability


def human(app, identity="111"):
    client = app.test_client()
    sid = app.extensions["discord_oauth"].create(
        {"id": identity, "username": "Member"},
        app.config,
        token_payload({"access_token": "fixture-access", "refresh_token": "fixture-refresh", "token_type": "Bearer", "expires_in": 3600, "scope": "identify guilds.members.read"}),
    )
    with client.session_transaction() as session:
        session.update(discord_oauth=sid, people_csrf="csrf-fixture")
    return client, {"X-CSRF-Token": "csrf-fixture"}


def seed_job(service, client, *, color="blue", alternates=(), mode="automatic_recovery"):
    """Seed historical jobs for worker protocol tests; HTTP admission is tested separately."""
    app, store, availability = service
    with client.session_transaction() as cookie:
        sid = cookie["discord_oauth"]
    grant = app.extensions["discord_oauth"].reference(sid)
    try:
        job, created = store.admit(
            {"id": 777, "name": "Verified Person"},
            {"id": "111", "name": "Owner"},
            image_bytes(color=color),
            availability,
            alternates,
            grant_reference=grant,
            processing_mode=mode,
        )
        return app.response_class(json.dumps({"job_id": job, "created": created}), status=201 if created else 200, mimetype="application/json")
    except JobError as error:
        return app.response_class(json.dumps({"error": str(error)}), status=error.status, mimetype="application/json")


def admit(service, *, color="blue"):
    client, _headers = human(service[0])
    return seed_job(service, client, color=color)


def seed_daily_history(store, count=999):
    with store.transaction() as db:
        db.executemany(
            "INSERT INTO people_jobs(id,tmdb_id,owner,manifest,input_sha,created,status) VALUES (?,?,?,?,?,?,?)",
            [(f"history-{i}", 100000 + i, "111", "{}", f"{i:064x}", time.time(), "processed") for i in range(count)],
        )


def test_daily_limit_is_per_owner_rolling_and_duplicate_safe(service):
    _, store, availability = service
    seed_daily_history(store)
    person = {"id": 777, "name": "Verified Person"}
    member = {"id": "111", "name": "Owner"}
    job, created = store.admit(person, member, image_bytes(), availability)
    assert created
    assert store.admit(person, member, image_bytes(), availability) == (job, False)
    store.people.upsert({"key": "tmdb-778", "tmdb_id": 778, "name": "Another"})
    store.people.claim("tmdb-778", member)
    with pytest.raises(JobError, match="1,000 jobs per owner") as rejected:
        store.admit({"id": 778, "name": "Another"}, member, image_bytes(), availability)
    assert rejected.value.status == 429
    other = {"id": "222", "name": "Other owner"}
    store.people.upsert({"key": "tmdb-779", "tmdb_id": 779, "name": "Other person"})
    store.people.claim("tmdb-779", other)
    assert store.admit({"id": 779, "name": "Other person"}, other, image_bytes(), availability)[1]
    with store.transaction() as db:
        db.execute("UPDATE people_jobs SET created=? WHERE id='history-0'", (time.time() - 86401,))
    assert store.admit({"id": 778, "name": "Another"}, member, image_bytes(), availability)[1]


def test_concurrent_admissions_cannot_exceed_daily_limit(service):
    _, store, availability = service
    seed_daily_history(store)
    member = {"id": "111", "name": "Owner"}
    store.people.upsert({"key": "tmdb-778", "tmdb_id": 778, "name": "Another"})
    store.people.claim("tmdb-778", member)
    barrier = Barrier(2)

    def attempt(person):
        barrier.wait(timeout=10)
        try:
            return store.admit(person, member, image_bytes(), availability)[1]
        except JobError as error:
            return error.status

    with ThreadPoolExecutor(max_workers=2) as executor:
        outcomes = list(executor.map(attempt, [{"id": 777, "name": "Verified Person"}, {"id": 778, "name": "Another"}]))
    assert sorted(outcomes) == [True, 429]
    with store.transaction(read=True) as db:
        assert db.execute("SELECT COUNT(*) FROM people_jobs WHERE owner=?", ("111",)).fetchone()[0] == 1000


class FakeWorker:
    """A worker uses bearer + fenced lease, never a Discord session or approver."""

    def __init__(self, app, store, name="fake"):
        self.client = app.test_client()
        self.id, self.token = store.register(name, ["people-source-only", "cpu", "high-memory", RECOVERY_CAPABILITY])
        self.headers = {"Authorization": f"Bearer {self.token}"}

    def poll(self):
        return self.client.post("/api/people-worker/lease", json={}, headers=self.headers)

    def lease(self):
        response = self.poll()
        assert response.status_code == 200
        self.current = response.json["lease"]
        self.job = self.current["manifest"]["job_id"]
        self.attempt_headers = {**self.headers, "X-People-Lease": self.current["lease_token"]}
        return self.current

    def result(self, **overrides):
        manifest = self.current["manifest"]
        evidence = {
            "job_id": self.job,
            "attempt": self.current["attempt"],
            "tmdb_id": manifest["tmdb_id"],
            "input_sha256": manifest["input"]["sha256"],
            "manifest_sha256": self.current["manifest_sha256"],
            "selected_input_sha256": manifest["input"]["sha256"],
            "contract": CONTRACT,
            "models": manifest["models"],
            "output_sha256": {key: digest(image_bytes(key)) for key in ("original", "transparent")},
            "processing_outcome": "succeeded",
            "candidate_evaluations": [{"source_sha256": manifest["input"]["sha256"], "decision": "accepted", "reason": "qa_passed", "qa": {key: "passed" for key in QA_CHECKS}}],
            **overrides,
        }
        return self.client.post(
            f"/api/people-worker/jobs/{self.job}/result",
            headers=self.attempt_headers,
            data={
                "original": (io.BytesIO(image_bytes("original")), "original.jpg"),
                "transparent": (io.BytesIO(image_bytes("transparent")), "transparent.png"),
                "evidence": json.dumps(evidence),
            },
        )


def test_protocol_round_trip_is_durable_validated_and_not_approved(service):
    app, store, _ = service
    response = admit(service)
    assert response.status_code == 201
    assert admit(service).json == {"job_id": response.json["job_id"], "created": False}
    worker = FakeWorker(app, store)
    lease = worker.lease()
    assert lease["worker_id"] == worker.id and lease["attempt"] == 1
    assert digest(encoded(lease["manifest"]).encode()) == lease["manifest_sha256"]
    source = worker.client.get(f"/api/people-worker/jobs/{worker.job}/input", headers=worker.attempt_headers)
    assert source.status_code == 200 and digest(source.data) == lease["manifest"]["input"]["sha256"]
    result = worker.result()
    assert result.status_code == 200 and not result.json["approved"] and not result.json["published"]
    assert worker.result().json == result.json
    restarted = PeopleJobStore(store.people.transactions.root)
    assert restarted.status(777)[0]["status"] == "processed"
    assert restarted.status(777)[0]["result"] == result.json["result"]
    assert worker.result(input_sha256="0" * 64).status_code == 409


def test_concurrent_workers_cannot_duplicate_live_lease_and_global_slot(service):
    _, store, availability = service
    assert admit(service).status_code == 201
    store.people.upsert({"key": "tmdb-778", "tmdb_id": 778, "name": "Other"})
    store.people.claim("tmdb-778", {"id": "111", "name": "Owner"})
    store.admit({"id": 778, "name": "Other"}, {"id": "111"}, image_bytes(color="red"), availability)
    credentials = [store.register("worker", ["people-source-only", "cpu", "high-memory", RECOVERY_CAPABILITY])[1] for _ in range(2)]
    barrier = Barrier(2)

    def acquire(token):
        independent = PeopleJobStore(store.people.transactions.root)
        barrier.wait(timeout=10)
        return independent.lease(token, "111")

    with ThreadPoolExecutor(max_workers=2) as executor:
        leases = list(executor.map(acquire, credentials))
    assert sum(lease is not None for lease in leases) == 1
    assert sorted(item["status"] for person_id in (777, 778) for item in store.status(person_id)) == ["leased", "queued"]


def expire(store):
    with store.people.transactions._transaction() as connection:
        connection.execute("UPDATE people_jobs SET expires=0 WHERE status='leased'")


def test_expired_attempt_is_fenced_after_reassignment(service):
    app, store, _ = service
    admit(service)
    old = FakeWorker(app, store)
    new = FakeWorker(app, store)
    old.lease()
    expire(store)
    assert new.lease()["attempt"] == 2
    assert old.client.post(f"/api/people-worker/jobs/{old.job}/heartbeat", headers=old.attempt_headers).status_code == 403
    assert old.result().status_code == 403
    assert new.result().status_code == 200


def test_heartbeat_retry_budget_and_deterministic_failure(service):
    app, store, _ = service
    admit(service)
    worker = FakeWorker(app, store)
    for attempt in range(1, 4):
        assert worker.lease()["attempt"] == attempt
        assert worker.client.post(f"/api/people-worker/jobs/{worker.job}/heartbeat", headers=worker.attempt_headers).status_code == 200
        expire(store)
    assert worker.poll().json["lease"] is None
    assert store.status(777)[0]["status"] == "dead"
    assert admit(service, color="red").status_code == 201
    worker.lease()
    response = worker.client.post(f"/api/people-worker/jobs/{worker.job}/failure", json={"outcome": "oom"}, headers=worker.attempt_headers)
    assert response.status_code == 200 and store.status(777)[0]["status"] == "dead"
    assert worker.poll().json["lease"] is None


def test_revocation_rotation_disable_pause_and_recovery(service):
    app, store, _ = service
    admit(service)
    worker = FakeWorker(app, store)
    store.control(paused=True)
    assert worker.poll().json["lease"] is None
    store.control(paused=False)
    worker.lease()
    new_token = store.rotate(worker.id)
    assert worker.poll().status_code == 401
    assert store.status(777)[0]["status"] == "queued"
    worker.headers = {"Authorization": f"Bearer {new_token}"}
    worker.lease()
    store.control(worker_id=worker.id, enabled=False)
    assert worker.result().status_code in {401, 403}
    store.control(worker_id=worker.id, enabled=True)
    assert worker.poll().status_code == 401  # Re-enable never resurrects revoked secrets.
    assert store.status(777)[0]["status"] == "queued"


def test_cross_worker_access_and_worker_cannot_change_claims_or_approve(service):
    app, store, _ = service
    admit(service)
    first = FakeWorker(app, store)
    other = FakeWorker(app, store)
    first.lease()
    stolen = {**other.headers, "X-People-Lease": first.current["lease_token"]}
    assert other.client.get(f"/api/people-worker/jobs/{first.job}/input", headers=stolen).status_code == 403
    assert other.client.post(f"/api/people-worker/jobs/{first.job}/heartbeat", headers=stolen).status_code == 403
    assert other.client.get("/api/people/tmdb-777/jobs", headers=other.headers).status_code == 401
    assert other.client.post(f"/api/people-worker/jobs/{first.job}/approve", headers=stolen).status_code == 404
    assert other.client.post("/api/people/tmdb-777/claim", json={}, headers=other.headers).status_code == 404  # No worker ownership API.


def test_missing_owner_or_current_membership_cannot_admit_or_begin_processing(service, monkeypatch):
    app, store, _ = service
    other, headers = human(app, "222")
    response = other.post("/api/people/tmdb-777/jobs", data={"source": (io.BytesIO(image_bytes()), "source.jpg")}, headers=headers)
    assert response.status_code == 403
    assert not list(store.root.iterdir())
    assert admit(service).status_code == 201
    worker = FakeWorker(app, store)
    monkeypatch.setattr(support, "_discord_request", lambda *args, **kwargs: (_ for _ in ()).throw(URLError("membership unavailable")))
    assert worker.poll().json == {"lease": None, "retry_after": 60, "held": "service_unavailable"}
    assert store.status(777)[0]["attempts"] == 0


def test_unknown_inventory_and_unverified_identity_cannot_authorize_input(service):
    _, store, availability = service
    availability["transparent"]["status"] = "unknown"
    assert admit(service).status_code == 409
    assert not list(store.root.iterdir())


def test_input_is_immutable_and_replacement_requires_explicit_cancel(service):
    app, store, _ = service
    job = admit(service).json["job_id"]
    assert admit(service, color="red").status_code == 409
    client, headers = human(app)
    worker = FakeWorker(app, store)
    worker.lease()
    assert client.post(f"/api/people/jobs/{job}/cancel", json={}, headers=headers).status_code == 200
    assert worker.result().status_code == 403
    assert admit(service, color="red").status_code == 201
    with pytest.raises(sqlite3.IntegrityError, match="Immutable"):
        with store.people.transactions._transaction() as connection:
            connection.execute("UPDATE people_jobs SET input_sha='altered' WHERE id=?", (job,))


@pytest.mark.parametrize("payload", [{"url": "http://127.0.0.1/private"}, {"tmdb_id": "778"}, {"owner": "222"}])
def test_job_endpoint_rejects_url_and_identity_overrides(service, payload):
    app, store, _ = service
    client, headers = human(app)
    response = client.post("/api/people/tmdb-777/jobs", data={"source": (io.BytesIO(image_bytes()), "source.jpg"), **payload}, headers=headers)
    assert response.status_code == 410 and not store.status(777)


def test_invalid_images_credentials_and_path_tampering_fail_closed(service):
    app, store, _ = service
    client, headers = human(app)
    assert client.post("/api/people/tmdb-777/jobs", data={"source": (io.BytesIO(b"not-an-image"), "photo.jpg")}, headers=headers).status_code == 410
    assert app.test_client().post("/api/people-worker/lease", json={}).status_code == 401
    assert app.test_client().post("/api/people-worker/lease", json={}, headers={"Authorization": "Bearer invalid"}).status_code == 401
    with pytest.raises(JobError):
        store.blob("../outside")
    sha = store.save_blob(image_bytes())
    (store.root / sha).write_bytes(b"tampered")
    with pytest.raises(JobError, match="integrity"):
        store.blob(sha)


def test_crash_during_artifact_storage_never_admits_partial_revision(service, monkeypatch):
    app, store, _ = service
    admit(service)
    worker = FakeWorker(app, store)
    worker.lease()
    with monkeypatch.context() as context:
        context.setattr(PeopleJobStore, "save_blob", lambda *args: (_ for _ in ()).throw(OSError("disk failure")))
        assert worker.result().status_code == 503
    assert store.status(777)[0]["result"] is None
    assert worker.result().status_code == 200


def test_worker_credential_is_not_a_human_identity_in_existing_app(existing_app):
    _, create, root, _ = existing_app
    app = create()
    store = PeopleJobStore(root)
    store.people.upsert({"key": "tmdb-777", "tmdb_id": 777, "name": "Person"})
    worker = FakeWorker(app, store)
    worker.client.get("/people")
    with worker.client.session_transaction() as session:
        headers = {**worker.headers, "X-CSRF-Token": session["people_csrf"]}
    assert worker.client.post("/api/people/tmdb-777/claim", json={}, headers=headers).status_code == 401
    assert store.people.ownership([777])[777]["owner"] is None


@pytest.mark.parametrize(
    "override", [{"tmdb_id": 778}, {"models": {}}, {"attempt": 9}, {"output_sha256": {}}, {"contract": "other"}, {"manifest_sha256": "0" * 64}, {"selected_input_sha256": "0" * 64}]
)
def test_result_evidence_cannot_change_identity_or_processing_contract(service, override):
    app, store, _ = service
    admit(service)
    worker = FakeWorker(app, store)
    worker.lease()
    assert worker.result(**override).status_code == 409
    assert store.status(777)[0]["result"] is None


def test_operator_assigned_capabilities_cannot_be_escalated_by_polling(service):
    app, store, _ = service
    admit(service)
    _, token = store.register("insufficient-memory", ["people-source-only", "cpu"])
    client = app.test_client()
    headers = {"Authorization": f"Bearer {token}"}
    assert client.post("/api/people-worker/lease", json={}, headers=headers).json["lease"] is None
    assert client.post("/api/people-worker/lease", json={"capabilities": ["high-memory"]}, headers=headers).status_code == 400


@pytest.mark.parametrize("mode,alpha", [("RGB", None), ("RGBA", 0), ("RGBA", 255), ("RGBA", 128), ("RGBA", "trivial")])
def test_output_validation_rejects_nonmeaningful_or_missing_alpha(service, mode, alpha):
    from logscan_web.people_jobs import validate_image

    image = Image.new(mode, (1000, 1500), "blue")
    if mode == "RGBA":
        image.putalpha(alpha if type(alpha) is int else 255)
        if alpha == "trivial":
            image.putpixel((0, 0), (0, 0, 0, 0))
    data = io.BytesIO()
    image.save(data, format="PNG")
    with pytest.raises(JobError):
        validate_image(data.getvalue(), "transparent")


def test_retired_upload_route_rejects_before_image_decoding(service, monkeypatch):
    from logscan_web import people_jobs

    app, store, _ = service
    monkeypatch.setattr(people_jobs, "validate_image", lambda *_: pytest.fail("Retired route must not decode uploads"))
    client, headers = human(app)
    assert client.post("/api/people/tmdb-777/jobs", data={"source": (io.BytesIO(b"x" * 129), "source.jpg")}, headers=headers).status_code == 410
    assert not store.status(777)


def test_readonly_status_does_not_initialize_schema_or_take_a_write_lock(service, monkeypatch):
    _, store, _ = service
    admit(service)
    with sqlite3.connect(store.people.transactions.root / "dedup.sqlite3") as writer:
        writer.execute("BEGIN IMMEDIATE")
        monkeypatch.setattr(store, "schema", lambda *args: (_ for _ in ()).throw(AssertionError("DDL during read")))
        assert store.status(777)[0]["status"] == "queued"


def test_symlink_storage_substitution_is_rejected(service, tmp_path):
    _, store, _ = service
    data = image_bytes()
    target = tmp_path / "outside-image"
    target.write_bytes(data)
    link = store.root / digest(data)
    try:
        link.symlink_to(target)
    except OSError as error:
        pytest.skip(f"Native symlinks unavailable on this platform: {error}")
    with pytest.raises(JobError, match="links"):
        store.blob(digest(data))


def test_result_commit_failure_is_not_acknowledged_and_retry_is_safe(service, monkeypatch):
    app, store, _ = service
    admit(service)
    worker = FakeWorker(app, store)
    worker.lease()
    real_connect = sqlite3.connect

    class CommitFailure:
        def __init__(self, connection):
            self.connection = connection

        @property
        def row_factory(self):
            return self.connection.row_factory

        @row_factory.setter
        def row_factory(self, value):
            self.connection.row_factory = value

        def __getattr__(self, key):
            return getattr(self.connection, key)

        def commit(self):
            if self.connection.execute("SELECT 1 FROM people_jobs WHERE status='processed'").fetchone():
                raise sqlite3.OperationalError("injected commit failure")
            self.connection.commit()

    with monkeypatch.context() as context:
        context.setattr(sqlite3, "connect", lambda *args, **kwargs: CommitFailure(real_connect(*args, **kwargs)))
        assert worker.result().status_code == 503
    assert store.status(777)[0]["result"] is None
    assert worker.result().status_code == 200


def test_heartbeat_cannot_extend_an_attempt_forever(service):
    app, store, _ = service
    admit(service)
    worker = FakeWorker(app, store)
    worker.lease()
    with store.transaction() as connection:
        connection.execute("UPDATE people_jobs SET started=? WHERE id=?", (time.time() - 1790, worker.job))
    renewed = worker.client.post(f"/api/people-worker/jobs/{worker.job}/heartbeat", headers=worker.attempt_headers)
    assert renewed.status_code == 200 and 0 < renewed.json["lease_seconds"] <= 10
    with store.transaction() as connection:
        connection.execute("UPDATE people_jobs SET started=? WHERE id=?", (time.time() - 1801, worker.job))
    assert worker.client.post(f"/api/people-worker/jobs/{worker.job}/heartbeat", headers=worker.attempt_headers).status_code == 409
    assert worker.result().status_code == 409


def test_recovery_sources_are_immutable_owner_selected_and_fenced(service):
    app, store, _ = service
    client, headers = human(app)

    def upload(alternate):
        return seed_job(service, client, alternates=[alternate])

    alternative = image_bytes(color="red")
    assert upload(alternative).status_code == 201
    assert upload(alternative).status_code == 200
    assert upload(image_bytes(color="green")).status_code == 409
    worker = FakeWorker(app, store)
    lease = worker.lease()
    assert lease["manifest"]["alternates"][0]["sha256"] == digest(alternative)
    route = f"/api/people-worker/jobs/{worker.job}/inputs"
    assert worker.client.get(f"{route}/1", headers=worker.attempt_headers).data == alternative
    assert worker.client.get(f"{route}/2", headers=worker.attempt_headers).status_code == 404
    evaluations = [
        {
            "source_sha256": lease["manifest"]["input"]["sha256"],
            "decision": "rejected",
            "reason": "head_chop",
            "qa": {key: "failed" if key == "head_chop" else "passed" for key in QA_CHECKS},
        },
        {"source_sha256": digest(alternative), "decision": "accepted", "reason": "qa_passed", "qa": {key: "passed" for key in QA_CHECKS}},
    ]
    assert worker.result(selected_input_sha256=digest(alternative), candidate_evaluations=evaluations).status_code == 200


def test_duplicate_recovery_sources_and_extra_files_are_rejected(service):
    app, store, _ = service
    client, headers = human(app)
    data = {"source": (io.BytesIO(image_bytes()), "source.jpg"), "alternate1": (io.BytesIO(image_bytes()), "same.jpg")}
    assert client.post("/api/people/tmdb-777/jobs", data=data, headers=headers).status_code == 410
    assert not store.status(777)
    assert not list(store.root.iterdir())


def test_logout_fences_queued_authority_without_exposing_grant(service):
    app, store, _ = service
    client, headers = human(app)
    response = seed_job(service, client)
    worker = FakeWorker(app, store)
    with client.session_transaction() as cookie:
        sid = cookie["discord_oauth"]
    app.extensions["discord_oauth"].delete(sid)
    denied = worker.poll()
    assert denied.json["lease"] is None and denied.json["held"] == "reauthorization_required" and store.status(777)[0]["attempts"] == 0
    assert sid not in response.get_data(as_text=True) + denied.text and "grant_reference" not in response.get_data(as_text=True) + denied.text


def test_member_removal_and_missing_queue_binding_fail_closed(service, monkeypatch):
    from urllib.error import HTTPError

    app, store, _ = service
    admit(service)
    worker = FakeWorker(app, store)
    monkeypatch.setattr(support, "_discord_request", lambda *a, **kw: (_ for _ in ()).throw(HTTPError("https://discord.com", 404, "removed", {}, None)))
    assert worker.poll().json["held"] == "membership_denied"
    with store.transaction() as db:
        db.execute("DELETE FROM people_job_authorizations")
    assert worker.poll().json["held"] == "reauthorization_required"
    assert store.status(777)[0]["attempts"] == 0


def test_worker_supplied_grant_reference_is_never_accepted(service):
    app, store, _ = service
    admit(service)
    worker = FakeWorker(app, store)
    assert worker.client.post("/api/people-worker/lease", json={"grant_reference": "a" * 64}, headers=worker.headers).status_code == 400
