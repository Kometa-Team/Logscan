"""Focused human-console tests; fake workers, no models or publication."""

import io
import hashlib
import importlib.util
import json
import os
import shutil
import sqlite3
import subprocess
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from email.message import Message
from threading import Barrier, Event
from pathlib import Path
from urllib.error import HTTPError

import pytest
from PIL import Image
from werkzeug.serving import make_server

from logscan_web import people_processing, support
from logscan_web.discord_oauth import token_payload
from logscan_web.people_jobs import JobError, PeopleJobStore
from test_people_jobs import FakeWorker, image_bytes, seed_daily_history, service as queue_service
from test_people_candidates import evaluation


@pytest.fixture
def service(tmp_path, monkeypatch):
    return queue_service.__wrapped__(tmp_path, monkeypatch)


@pytest.fixture
def console(service, monkeypatch):
    app, store, availability = service
    state = {"roles": {"999": ["54321"]}, "removed": set()}

    def discord(path, *, data=None, headers=None):
        identity = headers["Authorization"].removeprefix("Bearer access-")
        if identity in state["removed"]:
            raise HTTPError("https://discord.com", 404, "unavailable", {}, None)
        return {"roles": state["roles"].get(identity, []), "user": {"id": identity, "username": "Maintainer" if identity == "999" else "Contributor"}}

    monkeypatch.setattr(support, "_discord_request", discord)
    monkeypatch.setattr(people_processing, "import_tmdb_profile", lambda person: image_bytes())
    return app, store, availability, state


def login(app, identity="999"):
    client = app.test_client()
    sid = app.extensions["discord_oauth"].create(
        {"id": identity, "username": "Member"},
        app.config,
        token_payload(
            {"token_type": "Bearer", "access_token": "access-" + identity, "refresh_token": "refresh-" + identity, "expires_in": 3600, "scope": "identify guilds.members.read"}
        ),
    )
    with client.session_transaction() as cookie:
        cookie.update(discord_oauth=sid, people_csrf="fixture-csrf")
    return client, {"X-CSRF-Token": "fixture-csrf"}


def add_person(store, person_id, owner="111"):
    store.people.upsert({"key": f"tmdb-{person_id}", "tmdb_id": person_id, "name": f"Person {person_id}", "tmdb_profile_path": "/verified.jpg"})
    if owner:
        store.people.claim(f"tmdb-{person_id}", {"id": owner, "name": "Claimant"})


def review(client, headers, ids=(777,), stages=None):
    return client.post("/api/people/processing/review", json={"ids": list(ids), "stages": stages or {}}, headers=headers)


def submit(client, headers, reviewed, key=None):
    return client.post("/api/people/processing/submit", json={"review_id": reviewed.json["review_id"], "idempotency_key": key or uuid.uuid4().hex}, headers=headers)


def test_maintainer_dispatch_preserves_owner_and_records_dispatcher(console):
    app, store, _, _ = console
    client, headers = login(app)
    reviewed = review(client, headers)
    assert reviewed.status_code == 200 and reviewed.json["people"][0]["eligible"]
    assert not store.status(777)  # Review never queues or grants approval.
    response = submit(client, headers, reviewed)
    assert response.status_code == 200 and response.json["people"][0]["status"] == "Queued"
    assert store.people.ownership([777])[777]["owner"]["id"] == "111"
    with store.transaction(read=True) as db:
        assert tuple(db.execute("SELECT owner,actor FROM people_jobs JOIN people_job_submitters ON people_jobs.id=job").fetchone()) == ("111", "999")
    inventory = client.get("/api/people/processing").json
    assert inventory["people"][0]["job"]["submitted_by"] == "Maintainer"
    assert inventory["people"][0]["job"]["owner_name"] == "Owner"
    assert "grant_reference" not in json.dumps(inventory) and '"999"' not in json.dumps(inventory) and '"111"' not in json.dumps(inventory)
    worker = FakeWorker(app, store)
    lease = worker.lease()
    assert "owner" not in lease["manifest"] and "access-" not in json.dumps(lease)
    assert worker.result().json["approved"] is False
    assert client.get("/api/people/processing").json["people"][0]["job"]["status"] == "Completed"


def completed_for_approval(console):
    app, store, _, _ = console
    client, headers = login(app)
    assert submit(client, headers, review(client, headers)).status_code == 200
    worker = FakeWorker(app, store)
    worker.lease()
    assert worker.result().status_code == 200
    result = client.get(f"/api/people/jobs/{worker.job}/review").json
    return client, headers, worker.job, result


def test_approval_is_durable_exact_and_publication_free(console):
    app, store, _, _ = console
    client, headers, job, result = completed_for_approval(console)
    assert app.blueprints["people_jobs"].card_statuses([777])[777] == "processed"
    body = {"revision": result["revision"], "approval_binding": result["approval_binding"]}
    path = f"/api/people/jobs/{job}/approve"
    contributor, contributor_headers = login(app, "111")
    assert contributor.post(path, json=body, headers=contributor_headers).status_code == 403
    assert client.post(path, json=body).status_code == 403
    assert client.post(path, json={**body, "revision": "0" * 64}, headers=headers).status_code == 409
    for field in ("manifest_sha256", "original_source_sha256", "selected_source_sha256", "output_sha256"):
        bad_binding = {**body["approval_binding"], field: {"original": "0" * 64, "transparent": "0" * 64} if field == "output_sha256" else "0" * 64}
        assert client.post(path, json={**body, "approval_binding": bad_binding}, headers=headers).status_code == 409
    approved = client.post(path, json=body, headers=headers)
    assert approved.json["approved"] and not approved.json["published"]
    assert app.blueprints["people_jobs"].card_statuses([777])[777] == "approved"
    assert client.post(path, json=body, headers=headers).json == approved.json
    projection = client.get(f"/api/people/jobs/{job}/publication-ready")
    assert projection.status_code == 200 and projection.json["approval_binding"] == body["approval_binding"]
    assert projection.json["outputs"]["original"]["repository"] == "Kometa-Team/People-Images-1500"
    assert projection.json["outputs"]["transparent"]["repository"] == "Kometa-Team/People-Images-transparent-1500"
    assert not projection.json["published"] and "people-artifacts" not in json.dumps(projection.json)
    assert contributor.get(f"/api/people/jobs/{job}/publication-ready").status_code == 403
    assert client.get(f"/api/people/jobs/{job}/review").json["approved"]
    inventory = client.get("/api/people/processing?status=Approved+%2F+Ready+to+publish").json
    assert inventory["total"] == 1 and inventory["counts"]["Approved / Ready to publish"] == 1
    with store.transaction(read=True) as db:
        assert db.execute("SELECT COUNT(*) FROM people_result_approvals").fetchone()[0] == 1
        assert db.execute("SELECT COUNT(*) FROM people_job_events WHERE event='result_approved'").fetchone()[0] == 1
    restarted = PeopleJobStore(store.people.transactions.root)
    with restarted.transaction(read=True) as db:
        assert db.execute("SELECT revision FROM people_result_approvals WHERE job=?", (job,)).fetchone()[0] == result["revision"]
    assert client.post(f"/api/people/jobs/{job}/reject", json={"revision": result["revision"]}, headers=headers).status_code == 200
    assert client.get(f"/api/people/jobs/{job}/publication-ready").status_code == 409
    assert not client.get(f"/api/people/jobs/{job}/review").json["approved"]


def test_approval_and_projection_reject_changed_or_missing_artifacts(console):
    app, store, _, _ = console
    client, headers, job, result = completed_for_approval(console)
    body = {"revision": result["revision"], "approval_binding": result["approval_binding"]}
    output = store.root / result["outputs"]["transparent"]["sha256"]
    saved = output.read_bytes()
    output.write_bytes(b"changed")
    assert client.post(f"/api/people/jobs/{job}/approve", json=body, headers=headers).status_code == 409
    output.write_bytes(saved)
    assert client.post(f"/api/people/jobs/{job}/approve", json=body, headers=headers).status_code == 200
    output.unlink()
    assert client.get(f"/api/people/jobs/{job}/publication-ready").status_code == 409
    assert app.blueprints["people_jobs"].card_statuses([777])[777] == "approval_integrity_failed"
    inventory = client.get("/api/people/processing?status=Approved+%2F+Ready+to+publish").json
    assert inventory["total"] == 0 and inventory["counts"]["Failed / Needs attention"] == 1


@pytest.mark.parametrize("attempts,error", [(1, "oom"), (3, "lease_expired")])
def test_maintainer_recovers_infrastructure_failure_without_resetting_history(console, attempts, error):
    app, store, _, _ = console
    client, headers = login(app)
    job = submit(client, headers, review(client, headers)).json["people"][0]["job_id"]
    with store.transaction() as db:
        sha = db.execute("SELECT input_sha FROM people_jobs WHERE id=?", (job,)).fetchone()[0]
        db.execute("UPDATE people_jobs SET status='dead',attempts=?,error=? WHERE id=?", (attempts, error, job))
        for _ in range(attempts):
            store.event(db, job, "leased", "worker")
            store.event(db, job, "lease_expired", "worker")
        history = [tuple(row) for row in db.execute("SELECT id,event,actor FROM people_job_events WHERE job=? ORDER BY id", (job,))]
    path = f"/api/people/jobs/{job}/recover-infrastructure-failure"
    body = {"input_sha256": sha, "confirmation": "infrastructure_failure"}
    contributor, contributor_headers = login(app, "111")
    assert contributor.post(path, json=body, headers=contributor_headers).status_code == 403
    assert client.post(path, json=body).status_code == 403
    assert client.post(path, json={**body, "confirmation": ""}, headers=headers).status_code == 400
    assert client.post(path, json={**body, "input_sha256": "0" * 64}, headers=headers).status_code == 409
    recovered = client.post(path, json=body, headers=headers)
    assert recovered.status_code == 200 and recovered.json["status"] == "Queued"
    new_job = recovered.json["job_id"]
    assert new_job != job
    assert client.post(path, json=body, headers=headers).json["job_id"] == new_job
    with store.transaction(read=True) as db:
        old = db.execute("SELECT * FROM people_jobs WHERE id=?", (job,)).fetchone()
        new = db.execute("SELECT * FROM people_jobs WHERE id=?", (new_job,)).fetchone()
        assert (old["status"], old["attempts"], old["error"]) == ("dead", attempts, error)
        assert (new["status"], new["attempts"], new["input_sha"], new["recovery_of"]) == ("queued", 0, sha, job)
        assert json.loads(new["manifest"])["job_id"] == new_job
        assert [tuple(row) for row in db.execute("SELECT id,event,actor FROM people_job_events WHERE job=? ORDER BY id", (job,))][: len(history)] == history
        assert db.execute("SELECT COUNT(*) FROM people_job_events WHERE job=? AND event='infrastructure_recovery_requested'", (job,)).fetchone()[0] == 1


def test_recovery_refuses_non_infrastructure_failure(console):
    app, store, _, _ = console
    client, headers = login(app)
    job = submit(client, headers, review(client, headers)).json["people"][0]["job_id"]
    with store.transaction() as db:
        sha = db.execute("SELECT input_sha FROM people_jobs WHERE id=?", (job,)).fetchone()[0]
        db.execute("UPDATE people_jobs SET status='dead',attempts=3,error='invalid_output' WHERE id=?", (job,))
    response = client.post(f"/api/people/jobs/{job}/recover-infrastructure-failure", json={"input_sha256": sha, "confirmation": "infrastructure_failure"}, headers=headers)
    assert response.status_code == 409


def test_concurrent_recovery_requests_create_only_one_new_job(console):
    app, store, _, _ = console
    client, headers = login(app)
    job = submit(client, headers, review(client, headers)).json["people"][0]["job_id"]
    with store.transaction() as db:
        sha = db.execute("SELECT input_sha FROM people_jobs WHERE id=?", (job,)).fetchone()[0]
        db.execute("UPDATE people_jobs SET status='dead',attempts=3,error='lease_expired' WHERE id=?", (job,))
    clients = [login(app), login(app)]
    gate = Barrier(2)

    def recover(pair):
        test_client, auth = pair
        gate.wait(timeout=10)
        return test_client.post(f"/api/people/jobs/{job}/recover-infrastructure-failure", json={"input_sha256": sha, "confirmation": "infrastructure_failure"}, headers=auth)

    with ThreadPoolExecutor(max_workers=2) as executor:
        responses = list(executor.map(recover, clients))
    assert [response.status_code for response in responses] == [200, 200]
    assert responses[0].json["job_id"] == responses[1].json["job_id"]
    with store.transaction(read=True) as db:
        assert db.execute("SELECT COUNT(*) FROM people_jobs WHERE recovery_of=?", (job,)).fetchone()[0] == 1
        assert db.execute("SELECT COUNT(*) FROM people_job_events WHERE job=? AND event='infrastructure_recovery_requested'", (job,)).fetchone()[0] == 1


def test_existing_artwork_requires_explicit_maintainer_replacement(console):
    app, store, availability, _ = console
    availability["primary"]["status"] = availability["transparent"]["status"] = "present"
    maintainer, headers = login(app)
    existing = maintainer.get("/api/people/tmdb-777/processing/artwork").json
    assert existing["classification"] == "existing" and existing["can_replace"]
    ordinary = review(maintainer, headers)
    assert not ordinary.json["people"][0]["eligible"] and ordinary.json["people"][0]["name"] == "Verified Person"
    assert not store.status(777)
    contributor, contributor_headers = login(app, "111")
    payload = {"ids": [777], "stages": {}, "replacement_ids": [777]}
    assert contributor.post("/api/people/processing/review", json=payload, headers=contributor_headers).status_code == 403
    reviewed = maintainer.post("/api/people/processing/review", json=payload, headers=headers)
    assert reviewed.json["people"][0]["eligible"] and reviewed.json["people"][0]["replacement"]
    queued = submit(maintainer, headers, reviewed)
    assert queued.json["people"][0]["status"] == "Queued"
    with store.transaction(read=True) as db:
        assert db.execute("SELECT COUNT(*) FROM people_job_events WHERE event='existing_artwork_replacement_authorized'").fetchone()[0] == 1
    worker = FakeWorker(app, store)
    lease = worker.lease()
    assert all(item["status"] == "present" for item in lease["manifest"]["inventory"].values())
    assert worker.result().status_code == 200
    result = maintainer.get(f"/api/people/jobs/{worker.job}/review").json
    assert result["replacement"] and not result["approved"]
    assert (
        maintainer.post(
            f"/api/people/jobs/{worker.job}/approve", json={"revision": result["revision"], "approval_binding": result["approval_binding"]}, headers=headers
        ).status_code
        == 200
    )
    assert maintainer.get(f"/api/people/jobs/{worker.job}/publication-ready").json["replacement"]
    publication = maintainer.post("/api/people/publications", json={"jobs": [{"job_id": worker.job, "revision": result["revision"]}], "confirmation": "publish"}, headers=headers)
    assert "requires explicit replacement authorization" in publication.json["publications"][0]["error"]
    with store.transaction(read=True) as db:
        assert db.execute("SELECT COUNT(*) FROM people_publications WHERE job=?", (worker.job,)).fetchone()[0] == 0


def test_partial_artwork_is_identified_and_not_regenerated(console):
    app, store, availability, _ = console
    availability["primary"]["status"] = "present"
    client, headers = login(app)
    existing = client.get("/api/people/tmdb-777/processing/artwork").json
    assert existing["classification"] == "partial" and not existing["can_replace"]
    result = review(client, headers).json["people"][0]
    assert not result["eligible"] and "Missing-output-only" in result["error"]
    assert result["name"] == "Verified Person" and not store.status(777)
    with pytest.raises(JobError, match="Missing-output-only"):
        store.admit({"id": 777, "name": "Verified Person"}, {"id": "111", "name": "Owner"}, image_bytes(), availability)


def test_replacement_inventory_change_after_review_blocks_admission(console):
    app, store, availability, _ = console
    availability["primary"].update(status="present", revision="old")
    availability["transparent"].update(status="present", revision="old")
    client, headers = login(app)
    reviewed = client.post("/api/people/processing/review", json={"ids": [777], "stages": {}, "replacement_ids": [777]}, headers=headers)
    assert reviewed.json["people"][0]["eligible"]
    availability["primary"]["revision"] = "new"
    outcome = submit(client, headers, reviewed).json["people"][0]
    assert outcome["status"] == 409 and "changed after review" in outcome["error"]
    assert not store.status(777)


def ownership_batch(client, headers, ids, action, key=None, **extra):
    return client.post("/api/people/ownership/batch", json={"ids": ids, "action": action, "idempotency_key": key or uuid.uuid4().hex, **extra}, headers=headers)


def test_bulk_claim_unclaim_conflicts_and_idempotent_history(console):
    app, store, _, _ = console
    add_person(store, 778, owner=None)
    add_person(store, 779, owner="222")
    client, headers = login(app, "111")
    key = uuid.uuid4().hex
    first = ownership_batch(client, headers, [778, 779], "claim", key)
    assert [(x["tmdb_id"], x["status"]) for x in first.json["people"]] == [(778, 200), (779, 409)]
    assert [x["name"] for x in first.json["people"]] == ["Person 778", "Person 779"]
    assert ownership_batch(client, headers, [778, 779], "claim", key).json == first.json
    released = ownership_batch(client, headers, [777, 778, 779], "unclaim")
    assert [x["status"] for x in released.json["people"]] == [200, 200, 403]
    assert [x["name"] for x in released.json["people"]] == ["Verified Person", "Person 778", "Person 779"]
    assert ownership_batch(client, headers, [778, 779], "unclaim", key).status_code == 409
    assert store.people.ownership([779])[779]["owner"]["id"] == "222"
    assert [item["source"] for item in store.people.ownership([778])[778]["ownership_history"]] == ["claim", "unclaim"]


def test_bulk_claim_requires_a_verified_photo_and_replay_is_stable(console, monkeypatch):
    app, store, _, _ = console
    for person_id in (778, 779):
        add_person(store, person_id, owner=None)
    from logscan_web import people_sources

    app.config["TEST_TMDB_PROFILE"] = None
    monkeypatch.setattr(people_sources, "verified_tmdb_profiles", lambda person_id: ["/alternate.jpg"] if person_id == 778 else [])
    client, headers = login(app, "111")
    key = uuid.uuid4().hex
    response = ownership_batch(client, headers, [778, 779], "claim", key)
    assert [item["status"] for item in response.json["people"]] == [200, 409]
    assert "No TMDb photograph" in response.json["people"][1]["error"]
    assert store.people.ownership([779])[779]["owner"] is None
    monkeypatch.setattr(people_sources, "verified_tmdb_profiles", lambda _: ["/new.jpg"])
    assert ownership_batch(client, headers, [778, 779], "claim", key).json == response.json


def test_bulk_claim_fails_closed_on_tmdb_outage_and_keeps_existing_claims(console, monkeypatch):
    app, store, _, _ = console
    add_person(store, 778, owner=None)
    from logscan_web import people_sources

    app.config["TEST_TMDB_PROFILE"] = None
    monkeypatch.setattr(people_sources, "verified_tmdb_profiles", lambda _: (_ for _ in ()).throw(JobError("TMDb unavailable", 503)))
    client, headers = login(app, "111")
    response = ownership_batch(client, headers, [777, 778], "claim")
    assert [item["status"] for item in response.json["people"]] == [200, 503]
    assert store.people.ownership([777])[777]["owner"]["id"] == "111"
    assert store.people.ownership([778])[778]["owner"] is None


def test_bulk_claim_stops_tmdb_checks_after_rate_limit(console, monkeypatch):
    app, store, _, _ = console
    for person_id in (778, 779):
        add_person(store, person_id, owner=None)
    calls = []

    def limited(person_id, _verify):
        calls.append(person_id)
        raise JobError("TMDb is rate limiting photo verification.", 429)

    monkeypatch.setattr(people_processing, "require_claim_photo", limited)
    client, headers = login(app, "111")
    response = ownership_batch(client, headers, [778, 779], "claim")
    assert calls == [778]
    assert [item["status"] for item in response.json["people"]] == [429, 429]
    assert all(store.people.ownership([person_id])[person_id]["owner"] is None for person_id in (778, 779))


def test_unclaim_replay_does_not_release_a_new_claim(console):
    app, store, _, _ = console
    client, headers = login(app, "111")
    key = uuid.uuid4().hex
    result = ownership_batch(client, headers, [777], "unclaim", key)
    store.people.claim("tmdb-777", {"id": "222", "name": "New owner"})
    assert ownership_batch(client, headers, [777], "unclaim", key).json == result.json
    ownership = store.people.ownership([777])[777]
    assert ownership["owner"]["id"] == "222"
    assert [item["source"] for item in ownership["ownership_history"]] == ["claim", "unclaim", "claim"]


def test_concurrent_bulk_claims_cannot_transfer_ownership(console):
    _, store, _, _ = console
    add_person(store, 778, owner=None)
    barrier = Barrier(2)

    def claim(identity):
        barrier.wait(timeout=10)
        return store.people.change_ownership([778], {"id": identity, "name": "Contributor"}, "claim", uuid.uuid4().hex)[0]

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(claim, ["111", "222"]))
    assert sorted(item["status"] for item in results) == [200, 409]
    assert len(store.people.ownership([778])[778]["ownership_history"]) == 1


def test_unclaim_racing_admission_never_leaves_an_active_job_without_its_claim(console):
    _, store, availability, _ = console
    actor = {"id": "111", "name": "Owner"}
    barrier = Barrier(2)

    def release():
        barrier.wait(timeout=10)
        return store.people.change_ownership([777], actor, "unclaim", uuid.uuid4().hex)[0]["status"]

    def admit():
        barrier.wait(timeout=10)
        try:
            store.admit({"id": 777, "name": "Verified Person"}, actor, image_bytes(), availability)
            return 200
        except JobError as error:
            return error.status

    with ThreadPoolExecutor(max_workers=2) as executor:
        release_result, admit_result = executor.submit(release), executor.submit(admit)
        assert (release_result.result(), admit_result.result()) in {(200, 403), (409, 200)}
    ownership = store.people.ownership([777])[777]["owner"]
    assert bool(store.status(777)) == bool(ownership)


def test_maintainer_release_binds_claim_and_records_actor(console):
    app, store, _, _ = console
    maintainer, headers = login(app)
    original = store.people.ownership([777])[777]["owner"]
    assert ownership_batch(maintainer, headers, [777], "unclaim").json["people"][0]["status"] == 403
    assert ownership_batch(maintainer, headers, [777], "maintainer_unclaim", expected_claimed_at="old").json["people"][0]["status"] == 409
    contributor, contributor_headers = login(app, "111")
    assert ownership_batch(contributor, contributor_headers, [777], "maintainer_unclaim", expected_claimed_at=original["claimed_at"]).status_code == 403
    assert ownership_batch(maintainer, headers, [777], "maintainer_unclaim", expected_claimed_at=original["claimed_at"]).json["people"][0]["changed"]
    history = store.people.ownership([777])[777]["ownership_history"]
    assert history[-1]["source"] == "maintainer_unclaim" and history[-1]["id"] == "999"


@pytest.mark.parametrize("leased", [False, True])
def test_unclaim_blocks_active_jobs_without_changing_job_or_history(console, leased):
    app, store, _, _ = console
    maintainer, headers = login(app)
    assert submit(maintainer, headers, review(maintainer, headers)).json["people"][0]["status"] == "Queued"
    if leased:
        FakeWorker(app, store).lease()
    before = store.status(777)
    history = store.people.ownership([777])[777]["ownership_history"]
    owner, owner_headers = login(app, "111")
    result = ownership_batch(owner, owner_headers, [777], "unclaim")
    assert result.json["people"][0]["status"] == 409
    assert store.status(777) == before
    assert store.people.ownership([777])[777]["ownership_history"] == history


def test_ownership_batch_csrf_bounds_and_revoked_member(console):
    app, _, _, state = console
    client, headers = login(app, "111")
    assert ownership_batch(client, {}, [777], "unclaim").status_code == 403
    assert ownership_batch(client, headers, list(range(1, 102)), "claim").status_code == 400
    assert ownership_batch(client, headers, [777, 777], "claim").status_code == 400
    state["removed"].add("111")
    with app.extensions["discord_oauth"].store._transaction() as db:
        db.execute("DELETE FROM discord_claim_verification")
    assert ownership_batch(client, headers, [777], "unclaim").status_code == 403


def test_contributor_ownership_inventory_is_paginated_and_processing_stays_private(console):
    app, store, _, _ = console
    for person_id in range(800, 830):
        add_person(store, person_id, owner=None)
    client, _ = login(app, "111")
    first = client.get("/api/people/ownership/inventory?claim=unclaimed&page=1").json
    second = client.get("/api/people/ownership/inventory?claim=unclaimed&page=2").json
    selected = client.get("/api/people/ownership/inventory?claim=unclaimed&select_all=1").json
    assert first["total"] == selected["total"] == 30 and len(first["people"]) == 25 and len(second["people"]) == 5
    assert set(selected["ids"]) == {item["tmdb_id"] for item in first["people"] + second["people"]}
    assert all(set(item) == {"tmdb_id", "name", "claimant", "is_owner"} for item in first["people"])
    assert client.get("/api/people/processing").status_code == 403
    assert app.test_client().get("/api/people/ownership/inventory").status_code == 401


def test_console_reuses_verification_for_filters_review_and_submission(console, monkeypatch):
    app, store, _, _ = console
    client, headers = login(app)
    calls = []
    monkeypatch.setattr(support, "_discord_request", lambda *a, **kw: calls.append(a[0]) or {"roles": ["54321"]})
    for _ in range(5):
        assert client.get("/api/people/processing").status_code == 200
    reviewed = review(client, headers)
    assert reviewed.json["people"][0]["eligible"]
    assert submit(client, headers, reviewed).json["people"][0]["status"] == "Queued"
    assert len(calls) == 1
    # Worker leasing is a separate fresh check, not cache authority.
    monkeypatch.setattr(support, "_discord_request", lambda *a, **kw: (_ for _ in ()).throw(HTTPError("https://discord.com", 404, "gone", {}, None)))
    assert FakeWorker(app, store).poll().json["held"] == "membership_denied"
    assert store.status(777)[0]["attempts"] == 0


def test_console_expired_verification_denies_revoked_member(console, monkeypatch):
    app, store, _, _ = console
    client, headers = login(app)
    reviewed = review(client, headers)
    assert reviewed.json["people"][0]["eligible"]
    with app.extensions["discord_oauth"].store._transaction() as db:
        db.execute("UPDATE discord_claim_verification SET expires=0")
    monkeypatch.setattr(support, "_discord_request", lambda *a, **kw: (_ for _ in ()).throw(HTTPError("https://discord.com", 404, "gone", {}, None)))
    assert submit(client, headers, reviewed).status_code == 403
    assert not store.status(777)


def test_console_role_removal_takes_effect_after_cache_expiry(console):
    app, _, _, state = console
    client, _ = login(app)
    assert client.get("/api/people/processing").status_code == 200
    state["roles"]["999"] = []
    assert client.get("/api/people/processing").status_code == 200
    with app.extensions["discord_oauth"].store._transaction() as db:
        db.execute("UPDATE discord_claim_verification SET expires=0")
    assert client.get("/api/people/processing").status_code == 403


@pytest.mark.parametrize("mode", ["automatic_recovery", "strict_source"])
def test_review_binds_explicit_policy_and_admission_cannot_silently_change_it(console, mode):
    app, store, _, _ = console
    client, headers = login(app)
    reviewed = client.post("/api/people/processing/review", json={"ids": [777], "stages": {}, "processing_mode": mode}, headers=headers)
    assert reviewed.status_code == 200 and reviewed.json["people"][0]["processing_mode"] == mode
    response = submit(client, headers, reviewed)
    assert response.status_code == 200
    saved = store.status(777)[0]
    assert saved["manifest"]["processing_policy"]["mode"] == mode
    assert saved["manifest"]["processing_policy"]["max_candidates"] == (1 if mode == "strict_source" else 13)
    assert store.people.ownership([777])[777]["owner"]["id"] == "111"
    assert client.post("/api/people/processing/review", json={"ids": [777], "stages": {}, "processing_mode": "arbitrary"}, headers=headers).status_code == 400


def test_source_substitution_review_binds_previews_provenance_qa_and_output_hashes(console, monkeypatch):
    from logscan_web import people_sources
    from logscan_web.people_jobs import digest

    app, store, _, _ = console
    client, headers = login(app)
    submit(client, headers, review(client, headers))
    worker = FakeWorker(app, store)
    lease = worker.lease()
    original_sha = lease["manifest"]["input"]["sha256"]
    alternative = image_bytes(color="red")
    selected_sha = digest(alternative)
    monkeypatch.setattr(people_sources, "verified_tmdb_source", lambda *args: alternative)
    assert (
        worker.client.post(
            f"/api/people-worker/jobs/{worker.job}/candidates", json={"path": "/alternative.jpg", "sha256": selected_sha}, headers=worker.attempt_headers
        ).status_code
        == 200
    )
    evaluations = [evaluation(original_sha), evaluation(selected_sha, accepted=True)]
    result = worker.result(selected_input_sha256=selected_sha, candidate_evaluations=evaluations)
    assert result.status_code == 200
    data = client.get(f"/api/people/jobs/{worker.job}/review").json
    assert data["source_changed"] and data["original_source"]["sha256"] == original_sha
    assert data["selected_source_sha256"] == selected_sha
    assert data["candidate_evaluations"] == evaluations
    assert data["sources"][1]["provenance"]["path"] == "/alternative.jpg"
    assert data["approval_binding"]["output_sha256"] == {kind: info["sha256"] for kind, info in data["outputs"].items()}
    assert data["revision"] == result.json["result"]["revision"] and not data["approved"] and not data["published"]
    assert client.get(f"/api/people/jobs/{worker.job}/sources/{selected_sha}").data == alternative
    assert client.get(f"/api/people/jobs/{worker.job}/sources/{'0' * 64}").status_code == 404
    assert app.test_client().get(f"/api/people/jobs/{worker.job}/review").status_code == 401
    outsider, _ = login(app, "222")
    assert outsider.get(f"/api/people/jobs/{worker.job}/review").status_code == 403
    assert outsider.get(f"/api/people/jobs/{worker.job}/sources/{selected_sha}").status_code == 403
    assert "grant_reference" not in json.dumps(data) and '"111"' not in json.dumps(data) and '"999"' not in json.dumps(data)


def test_output_previews_are_private_validated_images_for_authorized_people(console):
    app, store, _, _ = console
    client, headers = login(app)
    submit(client, headers, review(client, headers))
    worker = FakeWorker(app, store)
    worker.lease()
    assert worker.result().status_code == 200
    outsider, _ = login(app, "222")
    for kind, mimetype in (("original", "image/jpeg"), ("transparent", "image/png")):
        path = f"/api/people/jobs/{worker.job}/outputs/{kind}"
        response = client.get(path, headers={"Accept": "image/avif,image/webp,image/*,*/*;q=0.8", "Sec-Fetch-Dest": "image"})
        assert response.status_code == 200 and response.mimetype == mimetype
        assert response.headers["X-Content-Type-Options"] == "nosniff"
        assert response.headers["Cache-Control"] == "private, no-store"
        assert not response.headers.get("Content-Disposition", "").lower().startswith("attachment")
        assert response.data == client.get(path).data
        with Image.open(io.BytesIO(response.data)) as image:
            assert image.size == (1000, 1500)
        assert outsider.get(path).status_code == 403
        assert app.test_client().get(path).status_code == 401


def test_exhausted_quality_has_review_evidence_no_previews_and_no_infrastructure_retry(console):
    app, store, _, _ = console
    client, headers = login(app)
    submit(client, headers, review(client, headers))
    worker = FakeWorker(app, store)
    lease = worker.lease()
    manifest = lease["manifest"]
    sha = manifest["input"]["sha256"]
    evidence = {
        "job_id": worker.job,
        "attempt": 1,
        "tmdb_id": 777,
        "input_sha256": sha,
        "manifest_sha256": lease["manifest_sha256"],
        "contract": manifest["contract"],
        "models": manifest["models"],
        "selected_input_sha256": None,
        "output_sha256": {},
        "processing_outcome": "exhausted",
        "candidate_evaluations": [evaluation(sha)],
    }
    result = worker.client.post(f"/api/people-worker/jobs/{worker.job}/result", data={"evidence": json.dumps(evidence)}, headers=worker.attempt_headers)
    assert result.status_code == 200
    summary = client.get("/api/people/processing").json["people"][0]["job"]
    assert summary["status"] == "Requires review" and summary["attempts"] == 1
    data = client.get(f"/api/people/jobs/{worker.job}/review").json
    assert data["outcome"] == "exhausted" and data["outputs"] == {} and data["selected_source_sha256"] is None
    assert (
        client.post(f"/api/people/jobs/{worker.job}/approve", json={"revision": data["revision"], "approval_binding": data["approval_binding"]}, headers=headers).status_code == 409
    )
    counts = client.get("/api/people/processing?status=Action+required").json
    assert counts["total"] == 1 and counts["counts"]["Requires QA intervention"] == 1
    assert client.get(f"/api/people/jobs/{worker.job}/outputs/original").status_code == 409
    assert client.post(f"/api/people/jobs/{worker.job}/retry", json={"input_sha256": sha}, headers=headers).status_code == 409
    review_item = review(client, headers).json["people"][0]
    assert not review_item["eligible"]
    assert "needs review" in review_item["error"]
    staged = client.post("/api/people/tmdb-777/processing/source", data={"source": (io.BytesIO(image_bytes(color="red")), "new.jpg")}, headers=headers)
    assert staged.status_code == 400


@pytest.mark.parametrize("person_id,outcome", [(777, "exhausted"), (27589, "requires_review")])
def test_maintainer_head_chop_exception_is_revision_and_photo_bound(console, monkeypatch, person_id, outcome):
    app, store, _, _ = console
    client, headers = login(app)
    if person_id != 777:
        add_person(store, person_id)
    submit(client, headers, review(client, headers, ids=(person_id,)))
    worker = FakeWorker(app, store)
    lease = worker.lease()
    manifest = lease["manifest"]
    sha = manifest["input"]["sha256"]
    evidence = {
        "job_id": worker.job,
        "attempt": 1,
        "tmdb_id": person_id,
        "input_sha256": sha,
        "manifest_sha256": lease["manifest_sha256"],
        "contract": manifest["contract"],
        "models": manifest["models"],
        "selected_input_sha256": None,
        "output_sha256": {},
        "processing_outcome": outcome,
        "candidate_evaluations": [evaluation(sha)],
    }
    result = worker.client.post(f"/api/people-worker/jobs/{worker.job}/result", data={"evidence": json.dumps(evidence)}, headers=worker.attempt_headers)
    assert result.status_code == 200
    summary = next(person["job"] for person in client.get("/api/people/processing").json["people"] if person["tmdb_id"] == person_id)
    assert summary["head_chop_candidates"] == [sha]
    old_job = worker.job
    revision = result.json["result"]["revision"]
    staged = client.post(f"/api/people/tmdb-{person_id}/processing/source", json={"source": "tmdb"}, headers=headers)
    assert staged.status_code == 201
    request = {"stage_id": staged.json["stage_id"], "revision": revision, "confirmation": "head_chop_exception"}
    assert client.post(f"/api/people/jobs/{old_job}/head-chop-override", json={**request, "confirmation": ""}, headers=headers).status_code == 400
    monkeypatch.setattr(people_processing, "import_tmdb_profile", lambda person: image_bytes(color="red"))
    other_stage = client.post(f"/api/people/tmdb-{person_id}/processing/source", json={"source": "tmdb"}, headers=headers)
    assert other_stage.status_code == 201
    assert client.post(f"/api/people/jobs/{old_job}/head-chop-override", json={**request, "stage_id": other_stage.json["stage_id"]}, headers=headers).status_code == 409
    saved_path = f"/api/people/jobs/{old_job}/stage-evaluated-source"
    saved_request = {"revision": revision, "sha256": sha}
    assert client.post(saved_path, json={**saved_request, "revision": "0" * 64}, headers=headers).status_code == 409
    assert client.post(saved_path, json={**saved_request, "sha256": "0" * 64}, headers=headers).status_code == 409
    assert client.post(saved_path, json=saved_request).status_code == 403
    outsider, outsider_headers = login(app, "222")
    assert outsider.post(saved_path, json=saved_request, headers=outsider_headers).status_code == 403
    saved = client.post(saved_path, json=saved_request, headers=headers)
    assert saved.status_code == 201 and saved.json["sha256"] == sha
    assert client.get(f"/api/people/processing/sources/{saved.json['stage_id']}").data == store.blob(sha)
    request["stage_id"] = saved.json["stage_id"]
    assert client.post(f"/api/people/jobs/{old_job}/head-chop-override", json=request).status_code == 403
    contributor, contributor_headers = login(app, "111")
    assert contributor.post(f"/api/people/jobs/{old_job}/head-chop-override", json=request, headers=contributor_headers).status_code == 403
    assert client.post(f"/api/people/jobs/{old_job}/head-chop-override", json={**request, "revision": "0" * 64}, headers=headers).status_code == 409
    response = client.post(f"/api/people/jobs/{old_job}/head-chop-override", json=request, headers=headers)
    assert response.status_code == 200 and response.json["created"]
    assert client.post(f"/api/people/jobs/{old_job}/head-chop-override", json=request, headers=headers).json["created"] is False
    assert worker.poll().json["lease"] is None
    with store.transaction() as db:
        db.execute("UPDATE people_workers SET capabilities=json_insert(capabilities, '$[#]', ?) WHERE id=?", ("people-headchop-review-v1", worker.id))
    override_lease = worker.lease()
    assert override_lease["manifest"]["processing_policy"]["head_chop_override"] == {"revision": revision, "source_sha256": sha}
    if outcome == "requires_review":
        exception_job = worker.job
        with store.transaction() as db:
            db.execute("UPDATE people_jobs SET status='dead',attempts=3,error='lease_expired',token=NULL,expires=NULL WHERE id=?", (exception_job,))
        recovered = client.post(
            f"/api/people/jobs/{exception_job}/recover-infrastructure-failure",
            json={"input_sha256": sha, "confirmation": "infrastructure_failure"},
            headers=headers,
        )
        assert recovered.status_code == 200
        override_lease = worker.lease()
        assert override_lease["manifest"]["processing_policy"]["head_chop_override"] == {"revision": revision, "source_sha256": sha}
        with store.transaction(read=True) as db:
            assert tuple(db.execute("SELECT recovery_of,override_of FROM people_jobs WHERE id=?", (worker.job,)).fetchone()) == (exception_job, exception_job)
    allowed = evaluation(sha, accepted=True)
    allowed["reason"] = "head_chop_override"
    allowed["qa"]["head_chop"] = "failed"
    invalid = {**allowed, "qa": {**allowed["qa"], "alpha": "failed"}}
    assert worker.result(candidate_evaluations=[invalid]).status_code == 409
    invalid_colour = {**allowed, "qa": {**allowed["qa"], "color": "failed"}}
    assert worker.result(candidate_evaluations=[invalid_colour]).status_code == 409
    done = worker.result(candidate_evaluations=[allowed])
    assert done.status_code == 200 and not done.json["approved"] and not done.json["published"]
    assert done.json["result"]["evidence"]["candidate_evaluations"][0]["qa"]["head_chop"] == "failed"
    with store.transaction(read=True) as db:
        assert db.execute("SELECT status FROM people_jobs WHERE id=?", (old_job,)).fetchone()[0] == "requires_review"


def test_jackie_browser_and_api_use_exact_saved_evaluated_photo(console, monkeypatch):
    if not shutil.which("node"):
        pytest.skip("Node.js is required for the browser-to-API integration test")
    app, store, _, _ = console
    add_person(store, 27589)
    client, headers = login(app)
    submit(client, headers, review(client, headers, ids=(27589,)))
    worker = FakeWorker(app, store)
    lease = worker.lease()
    manifest = lease["manifest"]
    sha = manifest["input"]["sha256"]
    evidence = {
        "job_id": worker.job,
        "attempt": 1,
        "tmdb_id": 27589,
        "input_sha256": sha,
        "manifest_sha256": lease["manifest_sha256"],
        "contract": manifest["contract"],
        "models": manifest["models"],
        "selected_input_sha256": None,
        "output_sha256": {},
        "processing_outcome": "requires_review",
        "candidate_evaluations": [evaluation(sha)],
    }
    result = worker.client.post(f"/api/people-worker/jobs/{worker.job}/result", data={"evidence": json.dumps(evidence)}, headers=worker.attempt_headers)
    assert result.status_code == 200
    old_job = worker.job
    revision = result.json["result"]["revision"]
    monkeypatch.setattr(people_processing, "import_tmdb_profile", lambda person: image_bytes(color="red"))
    monkeypatch.setattr(people_processing, "verified_tmdb_profiles", lambda person_id: ["/verified.jpg"])
    monkeypatch.setattr(people_processing, "verified_tmdb_profile_details", lambda person_id: [{"path": "/verified.jpg", "width": 120, "height": 180}])
    server = make_server("127.0.0.1", 0, app, threaded=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        config = {"origin": f"http://127.0.0.1:{server.server_port}", "cookie": f"session={client.get_cookie('session').value}"}
        completed = subprocess.run(["node", "tests/people_qa_api_flow.cjs"], input=json.dumps(config), text=True, capture_output=True, timeout=60, check=False)
        assert completed.returncode == 0, completed.stderr
        assert json.loads(completed.stdout)["revision"] == revision
    finally:
        server.shutdown()
        thread.join(timeout=5)
    with store.transaction(read=True) as db:
        row = db.execute("SELECT * FROM people_jobs WHERE override_of=?", (old_job,)).fetchone()
        assert row and row["status"] == "queued" and row["input_sha"] == sha
        assert json.loads(row["manifest"])["processing_policy"]["head_chop_override"] == {"revision": revision, "source_sha256": sha}
        assert not db.execute("SELECT 1 FROM people_result_approvals WHERE job=?", (row["id"],)).fetchone()


@pytest.mark.parametrize("failed_check", ["color", "alpha"])
def test_head_chop_exception_rejects_other_failed_required_qa(console, failed_check):
    app, store, _, _ = console
    client, headers = login(app)
    submit(client, headers, review(client, headers))
    worker = FakeWorker(app, store)
    lease = worker.lease()
    manifest = lease["manifest"]
    sha = manifest["input"]["sha256"]
    candidate = evaluation(sha)
    candidate["qa"][failed_check] = "failed"
    evidence = {
        "job_id": worker.job,
        "attempt": 1,
        "tmdb_id": 777,
        "input_sha256": sha,
        "manifest_sha256": lease["manifest_sha256"],
        "contract": manifest["contract"],
        "models": manifest["models"],
        "selected_input_sha256": None,
        "output_sha256": {},
        "processing_outcome": "requires_review",
        "candidate_evaluations": [candidate],
    }
    result = worker.client.post(f"/api/people-worker/jobs/{worker.job}/result", data={"evidence": json.dumps(evidence)}, headers=worker.attempt_headers)
    assert result.status_code == 200
    summary = client.get("/api/people/processing").json["people"][0]["job"]
    assert summary["head_chop_candidates"] == []
    stage = client.post("/api/people/tmdb-777/processing/source", json={"source": "tmdb"}, headers=headers)
    response = client.post(
        f"/api/people/jobs/{worker.job}/head-chop-override",
        json={"stage_id": stage.json["stage_id"], "revision": result.json["result"]["revision"], "confirmation": "head_chop_exception"},
        headers=headers,
    )
    assert response.status_code == 409


def test_override_migrates_actual_legacy_schema_idempotently():
    db = sqlite3.connect(":memory:")
    db.executescript(
        "CREATE TABLE people_claims(tmdb_id INTEGER PRIMARY KEY,discord_id TEXT,name TEXT);"
        "INSERT INTO people_claims VALUES(777,'111','Owner');"
        "CREATE TABLE people_jobs(id TEXT PRIMARY KEY,tmdb_id INTEGER NOT NULL,owner TEXT NOT NULL,manifest TEXT NOT NULL,input_sha TEXT NOT NULL,created REAL NOT NULL,status TEXT NOT NULL,attempts INTEGER NOT NULL DEFAULT 0,worker TEXT,token TEXT,expires REAL,heartbeat REAL,started REAL,result TEXT,error TEXT);"
        "CREATE UNIQUE INDEX people_job_input ON people_jobs(tmdb_id,input_sha);"
        "INSERT INTO people_jobs(id,tmdb_id,owner,manifest,input_sha,created,status,result) VALUES('old',777,'111','{}','hash',1,'requires_review','evidence');"
        "CREATE TABLE people_job_events(id INTEGER PRIMARY KEY,job TEXT,occurred REAL NOT NULL,event TEXT NOT NULL,actor TEXT NOT NULL);"
        "INSERT INTO people_job_events VALUES(1,'old',1,'admitted','111');"
        "CREATE TABLE people_job_candidates(job TEXT NOT NULL,ordinal INTEGER NOT NULL,sha TEXT NOT NULL,source TEXT NOT NULL,PRIMARY KEY(job,sha),UNIQUE(job,ordinal));"
        "INSERT INTO people_job_candidates VALUES('old',0,'candidate','metadata');"
    )
    PeopleJobStore.schema(db)
    PeopleJobStore.schema(db)
    assert tuple(db.execute("SELECT id,owner,result,override_of FROM people_jobs").fetchone()) == ("old", "111", "evidence", None)
    assert db.execute("SELECT recovery_of FROM people_jobs WHERE id='old'").fetchone()[0] is None
    assert tuple(db.execute("SELECT * FROM people_claims").fetchone()) == (777, "111", "Owner")
    assert tuple(db.execute("SELECT event,actor FROM people_job_events").fetchone()) == ("admitted", "111")
    assert tuple(db.execute("SELECT sha,source FROM people_job_candidates").fetchone()) == ("candidate", "metadata")
    assert "WHERE override_of IS NULL" in db.execute("SELECT sql FROM sqlite_master WHERE name='people_job_input'").fetchone()[0]
    assert "recovery_of IS NULL" in db.execute("SELECT sql FROM sqlite_master WHERE name='people_job_input'").fetchone()[0]
    with pytest.raises(sqlite3.IntegrityError):
        db.execute("INSERT INTO people_jobs(id,tmdb_id,owner,manifest,input_sha,created,status) VALUES('duplicate',777,'111','{}','hash',2,'queued')")


def test_override_index_migrates_without_losing_existing_jobs(console):
    app, store, _, _ = console
    client, headers = login(app)
    submit(client, headers, review(client, headers))
    source_sha = store.status(777)[0]["manifest"]["input"]["sha256"]
    artifact_before = store.blob(source_sha)
    with store.transaction() as db:
        before = db.execute("SELECT id,manifest FROM people_jobs").fetchall()
        db.execute("DROP INDEX people_job_input")
        db.execute("CREATE UNIQUE INDEX people_job_input ON people_jobs(tmdb_id,input_sha)")
        PeopleJobStore.schema(db)
        after = db.execute("SELECT id,manifest FROM people_jobs").fetchall()
        assert [tuple(row) for row in before] == [tuple(row) for row in after]
        assert "WHERE override_of IS NULL" in db.execute("SELECT sql FROM sqlite_master WHERE name='people_job_input'").fetchone()[0]
        with pytest.raises(sqlite3.IntegrityError):
            db.execute("UPDATE people_jobs SET override_of='changed'")
    assert store.blob(source_sha) == artifact_before


def test_override_capability_requires_an_operator_and_a_qualified_worker(console):
    app, store, _, _ = console
    old_worker, _ = store.register("old", ["cpu", "people-source-only"])
    qualified_worker, _ = store.register("qualified", ["cpu", "people-source-only", "high-memory", "people-candidate-recovery-v2"])
    runner = app.test_cli_runner()
    assert runner.invoke(args=["people_jobs", "worker-head-chop-override", old_worker, "--enabled"]).exit_code != 0
    assert runner.invoke(args=["people_jobs", "worker-head-chop-override", qualified_worker, "--enabled"]).exit_code == 0
    with store.transaction(read=True) as db:
        assert "people-headchop-review-v1" in json.loads(db.execute("SELECT capabilities FROM people_workers WHERE id=?", (qualified_worker,)).fetchone()[0])
    assert runner.invoke(args=["people_jobs", "worker-head-chop-override", qualified_worker, "--disabled"]).exit_code == 0


def test_contributor_individual_work_is_own_claim_only_and_console_is_private(console):
    app, store, _, _ = console
    owner, headers = login(app, "111")
    outsider, other_headers = login(app, "222")
    assert app.test_client().get("/api/people/processing").status_code == 401
    assert owner.get("/api/people/processing").status_code == 403
    assert outsider.get("/api/people/tmdb-777/processing").status_code == 403
    assert owner.get("/api/people/tmdb-777/processing").status_code == 200
    assert not review(outsider, other_headers).json["people"][0]["eligible"]
    assert submit(owner, headers, review(owner, headers)).json["people"][0]["status"] == "Queued"
    assert store.status(777)[0]["status"] == "queued"


def test_csrf_identity_spoofing_and_worker_identity_are_rejected(console):
    app, store, _, _ = console
    client, headers = login(app)
    assert review(client, {}).status_code == 403
    assert client.post("/api/people/processing/review", json={"ids": [777], "stages": {}, "maintainer": True}, headers=headers).status_code == 400
    worker = FakeWorker(app, store)
    assert worker.client.get("/api/people/processing", headers=worker.headers).status_code == 401
    assert worker.client.post("/api/people/processing/submit", json={}, headers=worker.headers).status_code == 403


def test_discord_429_cooldown_blocks_calls_and_mutations_then_recovers(console, monkeypatch):
    app, store, _, _ = console
    client, headers = login(app)
    calls = []

    def limited(*args, **kwargs):
        calls.append(1)
        raise HTTPError("https://discord.com", 429, "limited", {"Retry-After": "2"}, None)

    monkeypatch.setattr(support, "_discord_request", limited)
    first = client.get("/api/people/processing")
    assert first.status_code == 503 and "rate limited" in first.json["error"]
    assert client.get("/api/people/processing").status_code == 503
    assert review(client, headers).status_code == 503
    assert app.test_client().get("/api/people/processing").status_code == 401
    assert not store.status(777) and len(calls) == 1
    with client.session_transaction() as cookie:
        assert app.extensions["discord_oauth"].get(cookie["discord_oauth"], app.config)
    with app.extensions["discord_oauth"].store._transaction() as db:
        db.execute("UPDATE discord_membership_gate SET retry_at=0")
    monkeypatch.setattr(support, "_discord_request", lambda *a, **kw: {"roles": ["54321"], "user": {"id": "999", "username": "Maintainer"}})
    assert client.get("/api/people/processing").status_code == 200
    assert review(client, headers).json["people"][0]["eligible"]


@pytest.mark.parametrize(
    "headers,expected", [({}, 30), ({"Retry-After": "nan"}, 30), ({"Retry-After": "9999999"}, 86400), ({"Retry-After": "900"}, 900), ({"X-RateLimit-Reset-After": "1.2"}, 2)]
)
def test_discord_retry_delay_is_bounded(headers, expected):
    assert support._discord_retry_delay(HTTPError("https://discord.com", 429, "limited", headers, None)) == expected


def test_discord_retry_delay_uses_bounded_body_and_most_conservative_header():
    error = HTTPError("https://discord.com", 429, "limited", {"Retry-After": "1", "X-RateLimit-Reset-After": "2.5"}, io.BytesIO(b'{"retry_after": 4}'))
    assert support._discord_retry_delay(error) == 4
    error = HTTPError("https://discord.com", 429, "limited", {}, io.BytesIO(b'{"retry_after": 1' + b" " * 5000 + b"}"))
    assert support._discord_retry_delay(error) == 30


def test_concurrent_verification_shares_one_discord_429(console, monkeypatch):
    app, _, _, _ = console
    first, _ = login(app)
    second, _ = login(app)
    entered, release = Event(), Event()
    calls = []

    def limited(*args, **kwargs):
        calls.append(1)
        entered.set()
        assert release.wait(5)
        raise HTTPError("https://discord.com", 429, "limited", {"Retry-After": "10"}, None)

    monkeypatch.setattr(support, "_discord_request", limited)
    with ThreadPoolExecutor(max_workers=2) as executor:
        a = executor.submit(first.get, "/api/people/processing")
        assert entered.wait(5)
        b = executor.submit(second.get, "/api/people/processing")
        release.set()
        assert a.result().status_code == b.result().status_code == 503
    assert len(calls) == 1


def test_membership_gate_is_shared_across_independent_store_instances(console):
    from logscan_web.discord_oauth import DiscordOAuthStore
    from logscan_web.storage import ScanStore

    app, _, _, _ = console
    first = app.extensions["discord_oauth"]
    second = DiscordOAuthStore(ScanStore(first.store.root))
    lease, _ = first.acquire_membership()
    assert lease and second.acquire_membership() == (None, -1)
    first.finish_membership(lease, 20)
    other, remaining = second.acquire_membership()
    assert other is None and 0 < remaining <= 20


@pytest.mark.parametrize("ids", [[], [777, 777], [True], ["777"], list(range(1, 22))])
def test_batch_identity_and_size_bounds(console, ids):
    client, headers = login(console[0])
    assert review(client, headers, ids).status_code == 400


def test_partial_admission_is_durable_and_same_key_never_duplicates(console):
    app, store, _, _ = console
    add_person(store, 778)
    client, headers = login(app)
    reviewed = review(client, headers, [777, 778])
    # A real canonical-record change after review invalidates just that person.
    store.people.delete("tmdb-778")
    key = uuid.uuid4().hex
    first = submit(client, headers, reviewed, key)
    assert first.json["people"][0]["status"] == "Queued" and first.json["people"][1]["status"] == 409
    assert submit(client, headers, reviewed, key).json == first.json
    with store.transaction(read=True) as db:
        assert db.execute("SELECT COUNT(*) FROM people_jobs").fetchone()[0] == 1
        assert db.execute("SELECT COUNT(*) FROM people_processing_batch_items").fetchone()[0] == 2
    other = review(client, headers, [777])
    assert submit(client, headers, other, key).status_code == 409


def test_batch_daily_limit_reports_partial_success_and_idempotent_retry(console):
    app, store, _, _ = console
    add_person(store, 778)
    seed_daily_history(store)
    client, headers = login(app)
    reviewed = review(client, headers, [777, 778])
    key = uuid.uuid4().hex
    response = submit(client, headers, reviewed, key)
    assert response.status_code == 200
    first, second = response.json["people"]
    assert first["tmdb_id"] == 777 and first["status"] == "Queued" and first["created"]
    assert second["tmdb_id"] == 778 and second["status"] == 429 and "1,000 jobs per owner" in second["error"]
    assert submit(client, headers, reviewed, key).json == response.json
    with store.transaction(read=True) as db:
        assert db.execute("SELECT COUNT(*) FROM people_jobs").fetchone()[0] == 1000
        assert db.execute("SELECT COUNT(*) FROM people_processing_batch_items").fetchone()[0] == 2


def test_batch_queue_limit_is_reported_and_replay_is_idempotent(console):
    app, store, _, _ = console
    seed_daily_history(store, 100)
    with store.transaction() as db:
        db.execute("UPDATE people_jobs SET status='queued'")
    client, headers = login(app)
    reviewed = review(client, headers)
    key = uuid.uuid4().hex
    response = submit(client, headers, reviewed, key)
    assert response.json["people"] == [{"tmdb_id": 777, "status": 429, "error": "The bounded processing queue is full."}]
    assert submit(client, headers, reviewed, key).json == response.json


def test_concurrent_same_batch_has_one_job_and_one_outcome(console):
    app, store, _, _ = console
    client, headers = login(app)
    reviewed = review(client, headers)
    barrier = Barrier(2)
    key = uuid.uuid4().hex
    with client.session_transaction() as cookie:
        saved = dict(cookie)

    def perform(_):
        independent = app.test_client()
        with independent.session_transaction() as cookie:
            cookie.update(saved)
        barrier.wait(timeout=10)
        return submit(independent, headers, reviewed, key)

    with ThreadPoolExecutor(max_workers=2) as executor:
        responses = list(executor.map(perform, range(2)))
    assert responses[0].status_code == responses[1].status_code == 200
    assert responses[0].json == responses[1].json
    with store.transaction(read=True) as db:
        assert db.execute("SELECT COUNT(*) FROM people_jobs").fetchone()[0] == db.execute("SELECT COUNT(*) FROM people_processing_batch_items").fetchone()[0] == 1


def test_review_expiry_cross_account_and_owner_change_are_fenced(console):
    app, store, _, _ = console
    client, headers = login(app)
    reviewed = review(client, headers)
    owner, owner_headers = login(app, "111")
    assert submit(owner, owner_headers, reviewed).status_code == 409
    with store.transaction() as db:
        db.execute("UPDATE people_claims SET discord_id='222' WHERE tmdb_id=777")
    result = submit(client, headers, reviewed)
    assert result.json["people"][0]["status"] == 409 and not store.status(777)
    with store.transaction() as db:
        db.execute("UPDATE people_processing_reviews SET expires=0")
    assert submit(client, headers, reviewed).status_code == 409


@pytest.mark.parametrize("status", ["unknown", "present"])
def test_inventory_unknown_or_complete_cannot_admit(console, status):
    app, store, availability, _ = console
    availability["primary"]["status"] = availability["transparent"]["status"] = status
    client, headers = login(app)
    checked = review(client, headers)
    assert not checked.json["people"][0]["eligible"] and not store.status(777)


@pytest.mark.parametrize("status", ["unknown", "present", "missing"])
def test_selecting_photo_does_not_require_inventory_but_review_still_does(console, status):
    app, store, availability, _ = console
    availability["primary"]["status"] = availability["transparent"]["status"] = status
    owner, headers = login(app, "111")
    outsider, outsider_headers = login(app, "222")
    path = "/api/people/tmdb-777/processing/source"
    assert app.test_client().post(path, json={"source": "tmdb"}).status_code in {401, 403}
    assert outsider.post(path, json={"source": "tmdb"}, headers=outsider_headers).status_code == 403
    staged = owner.post(path, json={"source": "tmdb"}, headers=headers)
    assert staged.status_code == 201
    result = review(owner, headers, stages={"777": staged.json["stage_id"]}).json["people"][0]
    assert result["eligible"] is (status == "missing")
    if status == "unknown":
        assert result["retry_artwork_verification"] and not store.status(777)
    if status == "present":
        assert "already exist" in result["error"] and not store.status(777)
        assert (
            owner.post("/api/people/processing/review", json={"ids": [777], "stages": {"777": staged.json["stage_id"]}, "replacement_ids": [777]}, headers=headers).status_code
            == 403
        )


def test_contributor_browser_stages_before_inventory_retry_and_submits(console, monkeypatch):
    if not shutil.which("node"):
        pytest.skip("Node.js is required for the browser-to-API integration test")
    app, store, availability, _ = console
    availability["primary"]["status"] = availability["transparent"]["status"] = "unknown"

    def artwork_ready():
        availability["primary"]["status"] = availability["transparent"]["status"] = "missing"
        return {"ok": True}

    app.add_url_rule("/__test__/artwork-ready", view_func=artwork_ready, methods=["POST"])
    monkeypatch.setattr(people_processing, "verified_tmdb_profiles", lambda person_id: ["/verified.jpg"])
    monkeypatch.setattr(people_processing, "verified_tmdb_profile_details", lambda person_id: [{"path": "/verified.jpg", "width": 120, "height": 180}])
    owner, _headers = login(app, "111")
    server = make_server("127.0.0.1", 0, app, threaded=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        config = {"origin": f"http://127.0.0.1:{server.server_port}", "cookie": f"session={owner.get_cookie('session').value}"}
        completed = subprocess.run(["node", "tests/people_inventory_api_flow.cjs"], input=json.dumps(config), text=True, capture_output=True, timeout=60, check=False)
        assert completed.returncode == 0, completed.stderr
        assert completed.stdout.strip() == "queued"
    finally:
        server.shutdown()
        thread.join(timeout=5)
    with store.transaction(read=True) as db:
        job = db.execute("SELECT * FROM people_jobs WHERE tmdb_id=777").fetchone()
        assert job and job["status"] == "queued"
        assert json.loads(job["manifest"])["source_provenance"]["path"] == "/verified.jpg"
        assert not db.execute("SELECT 1 FROM people_result_approvals WHERE job=?", (job["id"],)).fetchone()


def test_inventory_change_after_review_requires_new_review(console):
    app, store, availability, _ = console
    client, headers = login(app)
    checked = review(client, headers)
    availability["primary"]["revision"] = "changed"
    response = submit(client, headers, checked)
    assert response.json["people"][0]["status"] == 409 and not store.status(777)


def test_inventory_outage_at_submission_keeps_staged_photo_for_new_review(console):
    app, store, availability, _ = console
    owner, headers = login(app, "111")
    stage = owner.post("/api/people/tmdb-777/processing/source", json={"source": "tmdb"}, headers=headers).json["stage_id"]
    checked = review(owner, headers, stages={"777": stage})
    assert checked.json["people"][0]["eligible"]
    availability["primary"]["status"] = "unknown"
    outcome = submit(owner, headers, checked).json["people"][0]
    assert outcome["retry_artwork_verification"] and not store.status(777)
    assert owner.get(f"/api/people/processing/sources/{stage}").status_code == 200
    availability["primary"]["status"] = "missing"
    retried = review(owner, headers, stages={"777": stage})
    assert retried.json["people"][0]["eligible"]
    assert submit(owner, headers, retried).json["people"][0]["status"] == "Queued"


def test_role_revocation_and_membership_removal_block_dispatch_and_leasing(console):
    app, store, _, state = console
    client, headers = login(app)
    reviewed = review(client, headers)
    state["roles"]["999"] = []
    with app.extensions["discord_oauth"].store._transaction() as db:
        db.execute("UPDATE discord_claim_verification SET expires=0")
    assert submit(client, headers, reviewed).json["people"][0]["status"] == 403
    state["roles"]["999"] = ["54321"]
    with app.extensions["discord_oauth"].store._transaction() as db:
        db.execute("UPDATE discord_claim_verification SET expires=0")
    assert submit(client, headers, review(client, headers)).json["people"][0]["status"] == "Queued"
    worker = FakeWorker(app, store)
    state["roles"]["999"] = []
    assert worker.poll().json["held"] == "dispatch_authority_denied" and store.status(777)[0]["attempts"] == 0
    state["removed"].add("999")
    assert worker.poll().json["held"] == "membership_denied"


def test_different_maintainer_can_recover_revoked_dispatch_without_rewriting_audit(console):
    app, store, _, state = console
    client, headers = login(app)
    submitted = submit(client, headers, review(client, headers))
    job = submitted.json["people"][0]["job_id"]
    sha = store.status(777)[0]["manifest"]["input"]["sha256"]
    with client.session_transaction() as cookie:
        sid = cookie["discord_oauth"]
    app.extensions["discord_oauth"].delete(sid)
    worker = FakeWorker(app, store)
    assert worker.poll().json["held"] == "reauthorization_required"
    state["roles"]["998"] = ["54321"]
    replacement, replacement_headers = login(app, "998")
    route = f"/api/people/jobs/{job}/reauthorize"
    assert replacement.post(route, json={"input_sha256": sha}).status_code == 403
    assert replacement.post(route, json={"input_sha256": "wrong"}, headers=replacement_headers).status_code == 409
    assert replacement.post(route, json={"input_sha256": sha}, headers=replacement_headers).status_code == 200
    with store.transaction(read=True) as db:
        assert db.execute("SELECT actor FROM people_job_submitters WHERE job=?", (job,)).fetchone()[0] == "999"
        assert db.execute("SELECT actor FROM people_job_authorizations WHERE job=?", (job,)).fetchone()[0] == "998"
        assert db.execute("SELECT owner FROM people_jobs WHERE id=?", (job,)).fetchone()[0] == "111"
        assert db.execute("SELECT actor FROM people_job_events WHERE job=? AND event='dispatch_authority_renewed'", (job,)).fetchone()[0] == "998"
    with pytest.raises(sqlite3.IntegrityError, match="Immutable"):
        with store.transaction() as db:
            db.execute("UPDATE people_job_submitters SET actor='998' WHERE job=?", (job,))
    assert worker.lease()["attempt"] == 1
    assert replacement.post(f"/api/people/jobs/{job}/cancel", json={}, headers=replacement_headers).status_code == 200
    assert worker.result().status_code == 403
    history = replacement.get(f"/api/people/jobs/{job}/history")
    assert history.status_code == 200 and any(item["event"] == "dispatch_authority_renewed" for item in history.json["events"])
    assert all(item["actor"] not in {"111", "998", "999", worker.id} for item in history.json["events"])


def test_queue_upgrade_backfills_original_dispatcher_from_immutable_admission(console):
    app, store, _, state = console
    client, headers = login(app)
    job = submit(client, headers, review(client, headers)).json["people"][0]["job_id"]
    # Isolated fixture representing #130 before its additive console table.
    with store.transaction() as db:
        db.execute("DROP TABLE people_job_submitters")
    upgraded = PeopleJobStore(store.people.transactions.root)
    state["roles"]["998"] = ["54321"]
    replacement, replacement_headers = login(app, "998")
    sha = upgraded.status(777)[0]["manifest"]["input"]["sha256"]
    assert replacement.post(f"/api/people/jobs/{job}/reauthorize", json={"input_sha256": sha}, headers=replacement_headers).status_code == 200
    with upgraded.transaction(read=True) as db:
        assert db.execute("SELECT actor FROM people_job_submitters WHERE job=?", (job,)).fetchone()[0] == "999"
        assert db.execute("SELECT owner FROM people_jobs WHERE id=?", (job,)).fetchone()[0] == "111"


def test_maintainer_logout_is_not_revocation_of_existing_dispatch(console):
    app, store, _, _ = console
    client, headers = login(app)
    response = submit(client, headers, review(client, headers))
    assert response.json["people"][0]["status"] == "Queued"
    with client.session_transaction() as cookie:
        sid = cookie["discord_oauth"]
    app.extensions["discord_oauth"].end_session(sid)
    assert client.get("/api/people/processing").status_code == 401
    worker = FakeWorker(app, store)
    assert worker.lease()["attempt"] == 1


def test_decoding_concurrency_is_bounded(console):
    from logscan_web.people_jobs import IMAGE_SLOTS, validate_image

    assert IMAGE_SLOTS.acquire(blocking=False) and IMAGE_SLOTS.acquire(blocking=False)
    try:
        with pytest.raises(JobError, match="busy"):
            validate_image(image_bytes())
    finally:
        IMAGE_SLOTS.release()
        IMAGE_SLOTS.release()


def test_expired_lease_is_fenced_before_dispatch_authentication_failure(console):
    app, store, _, _ = console
    client, headers = login(app)
    submit(client, headers, review(client, headers))
    worker = FakeWorker(app, store)
    worker.lease()
    with client.session_transaction() as cookie:
        sid = cookie["discord_oauth"]
    app.extensions["discord_oauth"].delete(sid)
    with store.transaction() as db:
        db.execute("UPDATE people_jobs SET expires=0")
    assert worker.poll().json["held"] == "reauthorization_required"
    assert store.status(777)[0]["status"] == "queued" and store.status(777)[0]["attempts"] == 1
    assert worker.result().status_code == 403


def test_staged_sources_are_private_bounded_and_integrity_checked(console):
    app, store, _, _ = console
    client, headers = login(app)
    response = client.post("/api/people/tmdb-777/processing/source", json={"source": "tmdb"}, headers=headers)
    assert response.status_code == 201
    stage_id, sha = response.json["stage_id"], response.json["sha256"]
    route = f"/api/people/processing/sources/{stage_id}"
    assert client.get(route).headers["Cache-Control"] == "private, no-store"
    other, _ = login(app, "111")
    assert other.get(route).status_code == 404
    assert app.test_client().get(route).status_code == 401
    assert review(other, {"X-CSRF-Token": "fixture-csrf"}, stages={"777": stage_id}).json["people"][0]["eligible"] is False
    (store.root / sha).write_bytes(b"tampered")
    assert client.get(route).status_code == 409
    assert not review(client, headers, stages={"777": stage_id}).json["people"][0]["eligible"]


def test_malformed_upload_and_url_override_are_rejected(console):
    app, store, _, _ = console
    client, headers = login(app)
    path = "/api/people/tmdb-777/processing/source"
    assert client.post(path, json={"source": "tmdb", "url": "http://127.0.0.1"}, headers=headers).status_code == 400
    assert client.post(path, data={"source": (io.BytesIO(b"bad"), "source.png")}, headers=headers).status_code == 400
    assert not store.status(777)


def test_cancel_and_explicit_retry_fence_previous_lease(console):
    app, store, _, _ = console
    client, headers = login(app)
    response = submit(client, headers, review(client, headers))
    job = response.json["people"][0]["job_id"]
    worker = FakeWorker(app, store)
    worker.lease()
    assert client.post(f"/api/people/jobs/{job}/cancel", json={}, headers=headers).status_code == 200
    assert worker.result().status_code == 403
    sha = store.status(777)[0]["manifest"]["input"]["sha256"]
    assert client.post(f"/api/people/jobs/{job}/retry", json={"input_sha256": "wrong"}, headers=headers).status_code == 409
    assert client.post(f"/api/people/jobs/{job}/retry", json={"input_sha256": sha}, headers=headers).status_code == 200
    assert worker.lease()["attempt"] == 2
    assert worker.result().status_code == 200
    assert client.post(f"/api/people/jobs/{job}/retry", json={"input_sha256": sha}, headers=headers).status_code == 409
    assert client.get(f"/api/people/jobs/{job}/outputs/original").status_code == 200
    other, _ = login(app, "222")
    assert other.get(f"/api/people/jobs/{job}/outputs/original").status_code == 403


def test_manual_retry_cannot_reset_or_exceed_worker_attempt_budget(console):
    app, store, _, _ = console
    client, headers = login(app)
    response = submit(client, headers, review(client, headers))
    job = response.json["people"][0]["job_id"]
    with store.transaction() as db:
        db.execute("UPDATE people_jobs SET status='dead',attempts=3 WHERE id=?", (job,))
    sha = store.status(777)[0]["manifest"]["input"]["sha256"]
    result = client.post(f"/api/people/jobs/{job}/retry", json={"input_sha256": sha}, headers=headers)
    assert result.status_code == 409 and "three-attempt" in result.json["error"]
    assert store.status(777)[0]["attempts"] == 3


def test_pagination_filters_and_select_all_span_filtered_pages(console):
    app, store, _, _ = console
    for number in range(778, 805):
        add_person(store, number)
    client, _ = login(app)
    first = client.get("/api/people/processing?claim=claimed").json
    second = client.get("/api/people/processing?claim=claimed&page=2").json
    selected = client.get("/api/people/processing?claim=claimed&select_all=1").json
    assert first["total"] == selected["total"] == 28 and len(first["people"]) == 25 and len(second["people"]) == 3
    assert first["counts"]["all"] == first["counts"]["Ready to process"] == 28
    assert second["counts"] == first["counts"]
    assert set(selected["ids"]) == {person["tmdb_id"] for person in first["people"] + second["people"]}
    assert client.get("/api/people/processing?q=804").json["total"] == 1
    assert client.get("/api/people/processing?claim=unclaimed").json["total"] == 0
    assert client.get("/api/people/processing?status=Processing").json["total"] == 0
    assert client.get("/api/people/processing?page=bad").status_code == 400
    assert client.get("/api/people/processing?claim=claimed&claim=unclaimed").status_code == 400


def test_ready_view_excludes_unclaimed_and_submitted_but_does_not_trust_cached_profile(console):
    app, store, _, _ = console
    add_person(store, 778, owner=None)
    add_person(store, 779)
    add_person(store, 780)
    store.people.upsert({"key": "tmdb-781", "tmdb_id": 781, "name": "No recorded profile"})
    store.people.claim("tmdb-781", {"id": "111", "name": "Claimant"})
    client, headers = login(app)
    assert submit(client, headers, review(client, headers, ids=(779,))).status_code == 200
    with store.transaction() as db:
        db.execute("UPDATE people_jobs SET status='processed' WHERE tmdb_id=779")
    # The inventory is only a hint: fresh verification still gates review and admission.
    ready = client.get("/api/people/processing?status=Ready+to+process&select_all=1").json
    assert set(ready["ids"]) == {777, 780, 781}
    assert [p["tmdb_id"] for p in client.get("/api/people/processing?claim=unclaimed").json["people"]] == [778]
    assert client.get("/api/people/processing?status=Ready+to+process&claim=unclaimed").json["total"] == 0
    counts = client.get("/api/people/processing?status=Completed").json["counts"]
    assert counts["all"] == 5 and counts["Ready to process"] == 3 and counts["Completed"] == 1
    assert client.get("/api/people/processing?claim=unclaimed").json["counts"]["all"] == 5
    assert client.get("/api/people/processing?claim=unclaimed").json["counts"]["Unclaimed"] == 1


@pytest.mark.parametrize(
    "saved,display",
    [("queued", "Queued"), ("leased", "Processing"), ("processed", "Completed"), ("requires_review", "Requires review"), ("dead", "Failed"), ("cancelled", "Cancelled")],
)
def test_status_counts_use_latest_saved_state_for_the_full_filtered_inventory(console, saved, display):
    app, store, _, _ = console
    client, headers = login(app)
    assert submit(client, headers, review(client, headers)).status_code == 200
    with store.transaction() as db:
        db.execute("UPDATE people_jobs SET status=? WHERE tmdb_id=777", (saved,))
    result = client.get("/api/people/processing?status=Ready+to+process").json
    assert result["total"] == 0
    assert result["counts"]["all"] == result["counts"][display] == 1
    assert result["counts"]["Ready to process"] == 0


def test_default_review_imports_tmdb_and_queues_without_claim_transfer(console):
    app, store, _, _ = console
    client, headers = login(app)
    reviewed = review(client, headers)
    person = reviewed.json["people"][0]
    assert person["eligible"] and person["origin"] == "tmdb" and person["processing_mode"] == "automatic_recovery"
    assert client.get(f"/api/people/processing/sources/{person['stage_id']}").status_code == 200
    assert submit(client, headers, reviewed).json["people"][0]["status"] == "Queued"
    assert store.people.ownership([777])[777]["owner"]["id"] == "111"


@pytest.mark.parametrize("mode", ["strict_source", "automatic_recovery"])
def test_explicit_verified_tmdb_choice_is_bound_to_preview_manifest_and_worker(console, monkeypatch, mode):
    from logscan_web.people_jobs import digest

    app, store, _, _ = console
    client, headers = login(app)
    monkeypatch.setattr(people_processing, "verified_tmdb_profiles", lambda person_id: ["/first.jpg", "/chosen.jpg"] if person_id == 777 else [])
    monkeypatch.setattr(
        people_processing,
        "verified_tmdb_profile_details",
        lambda person_id: [{"path": "/first.jpg", "width": 500, "height": 750}, {"path": "/chosen.jpg", "width": None, "height": None}],
    )
    monkeypatch.setattr(people_processing, "import_tmdb_profile", lambda person: image_bytes(color="red" if person["profile_path"] == "/chosen.jpg" else "blue"))
    photos = client.get("/api/people/tmdb-777/processing/photos")
    assert [item["path"] for item in photos.json["profiles"]] == ["/first.jpg", "/chosen.jpg"]
    assert photos.json["profiles"][1]["preview_url"] == "https://image.tmdb.org/t/p/w185/chosen.jpg"
    assert (photos.json["profiles"][0]["width"], photos.json["profiles"][0]["height"]) == (500, 750)
    assert photos.json["profiles"][1]["width"] is None
    assert app.test_client().get("/api/people/tmdb-777/processing/photos").status_code == 401
    outsider, outsider_headers = login(app, "222")
    assert outsider.get("/api/people/tmdb-777/processing/photos").status_code == 403
    assert client.post("/api/people/tmdb-777/processing/source", json={"source": "tmdb", "path": "/chosen.jpg"}).status_code == 403
    assert client.post("/api/people/tmdb-777/processing/source", json={"source": "tmdb", "path": "/forged.jpg"}, headers=headers).status_code == 409
    assert outsider.post("/api/people/tmdb-777/processing/source", json={"source": "tmdb", "path": "/chosen.jpg"}, headers=outsider_headers).status_code == 403
    staged = client.post("/api/people/tmdb-777/processing/source", json={"source": "tmdb", "path": "/chosen.jpg"}, headers=headers).json
    assert client.get(f"/api/people/processing/sources/{staged['stage_id']}").data == image_bytes(color="red")
    response = client.post("/api/people/processing/review", json={"ids": [777], "stages": {"777": staged["stage_id"]}, "source_modes": {"777": mode}}, headers=headers)
    selected = response.json["people"][0]
    assert selected["tmdb_path"] == "/chosen.jpg" and selected["sha256"] == digest(image_bytes(color="red")) and selected["processing_mode"] == mode
    assert submit(client, headers, response).json["people"][0]["status"] == "Queued"
    worker = FakeWorker(app, store)
    lease = worker.lease()
    assert lease["manifest"]["source_provenance"] == {"kind": "tmdb", "tmdb_id": 777, "path": "/chosen.jpg"}
    assert lease["manifest"]["input"]["sha256"] == selected["sha256"]
    assert lease["manifest"]["processing_policy"]["mode"] == mode
    if os.environ.get("PEOPLE_WORKER_SOURCE"):
        from logscan_web.people_jobs import CONTRACT, MODELS

        location = Path(os.environ["PEOPLE_WORKER_SOURCE"]) / "create_people_posters" / "remote_worker_v2_contract.py"
        spec = importlib.util.spec_from_file_location("worker_contract_for_picker", location)
        contract = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(contract)
        targets = {"original": "Kometa-Team/People-Images-1500", "transparent": "Kometa-Team/People-Images-transparent-1500"}
        assert contract.validate_v2_lease(lease, lease["worker_id"], MODELS, CONTRACT, targets) == lease["manifest"]
    assert worker.result().status_code == 200
    evidence = client.get(f"/api/people/jobs/{worker.job}/review").json
    assert evidence["original_source"]["provenance"]["path"] == "/chosen.jpg"
    assert evidence["selected_source_sha256"] == selected["sha256"]


def test_repeated_photo_staging_reuses_exact_actor_source_without_extending_expiry(console, monkeypatch):
    app, store, _, _ = console
    client, headers = login(app)
    monkeypatch.setattr(people_processing, "verified_tmdb_profiles", lambda _: ["/one.jpg", "/two.jpg"])
    first = client.post("/api/people/tmdb-777/processing/source", json={"source": "tmdb", "path": "/one.jpg"}, headers=headers)
    assert first.status_code == 201
    stage_id = first.json["stage_id"]
    with store.transaction(read=True) as db:
        expiry = db.execute("SELECT expires FROM people_source_stages WHERE id=?", (stage_id,)).fetchone()[0]
    second = client.post("/api/people/tmdb-777/processing/source", json={"source": "tmdb", "path": "/one.jpg"}, headers=headers)
    assert second.json["stage_id"] == stage_id
    with store.transaction(read=True) as db:
        assert db.execute("SELECT expires FROM people_source_stages WHERE id=?", (stage_id,)).fetchone()[0] == expiry
        assert db.execute("SELECT COUNT(*) FROM people_source_stages WHERE actor='999'").fetchone()[0] == 1
    different = client.post("/api/people/tmdb-777/processing/source", json={"source": "tmdb", "path": "/two.jpg"}, headers=headers)
    assert different.status_code == 201 and different.json["stage_id"] != stage_id
    outsider, outsider_headers = login(app, "222")
    assert outsider.post("/api/people/tmdb-777/processing/source", json={"source": "tmdb", "path": "/one.jpg"}, headers=outsider_headers).status_code == 403


def test_staging_works_above_old_limit_and_is_still_bounded(console, monkeypatch):
    app, store, _, _ = console
    client, headers = login(app)
    with store.transaction() as db:
        db.executemany(
            "INSERT INTO people_source_stages VALUES (?,?,?,?,?,?)",
            [(f"{index:032x}", "999", 777, "f" * 64, "tmdb:/old.jpg", 9999999999) for index in range(120)],
        )
    staged = client.post("/api/people/tmdb-777/processing/source", json={"source": "tmdb"}, headers=headers)
    assert staged.status_code == 201
    monkeypatch.setattr(people_processing, "MAX_ACTIVE_STAGES_PER_ACTOR", 121)
    assert client.post("/api/people/tmdb-777/processing/source", json={"source": "tmdb"}, headers=headers).json["stage_id"] == staged.json["stage_id"]
    monkeypatch.setattr(people_processing, "import_tmdb_profile", lambda _: image_bytes(color="red"))
    blocked = client.post("/api/people/tmdb-777/processing/source", json={"source": "tmdb"}, headers=headers)
    assert blocked.status_code == 429 and "staging limit" in blocked.json["error"]


@pytest.mark.parametrize("modes", [{"777": "arbitrary"}, {"777": None}, {"778": "strict_source"}, [], "strict_source"])
def test_per_source_policy_requires_a_staged_selected_person(console, modes):
    app, _, _, _ = console
    client, headers = login(app)
    response = client.post("/api/people/processing/review", json={"ids": [777], "stages": {"777": "a" * 32}, "source_modes": modes}, headers=headers)
    assert response.status_code == 400


def test_selection_cap_is_enforced_server_side(console, monkeypatch):
    app, store, _, _ = console
    add_person(store, 778)
    monkeypatch.setattr(people_processing, "MAX_SELECTION", 1)
    client, _ = login(app)
    assert client.get("/api/people/processing?select_all=1").status_code == 413


def test_completed_batch_replay_and_inspection_survive_review_expiry(console):
    app, store, _, _ = console
    client, headers = login(app)
    reviewed = review(client, headers)
    key = uuid.uuid4().hex
    first = submit(client, headers, reviewed, key)
    with store.transaction() as db:
        db.execute("UPDATE people_processing_reviews SET expires=0")
    assert submit(client, headers, reviewed, key).json == first.json
    inspection = client.get(f"/api/people/processing/batches/{key}")
    assert inspection.status_code == 200 and inspection.json["complete"]
    other, _ = login(app, "222")
    assert other.get(f"/api/people/processing/batches/{key}").status_code == 403


def test_preview_does_not_repeat_discord_authorization_per_thumbnail(console, monkeypatch):
    app, _, _, _ = console
    client, headers = login(app)
    reviewed = review(client, headers)
    stage_id = reviewed.json["people"][0]["stage_id"]
    monkeypatch.setattr(support, "_discord_request", lambda *a, **kw: (_ for _ in ()).throw(AssertionError("Unexpected Discord lookup for own private preview")))
    assert client.get(f"/api/people/processing/sources/{stage_id}").status_code == 200


def test_storage_failure_never_acknowledges_or_partially_commits_person(console, monkeypatch):
    app, store, _, _ = console
    client, headers = login(app)
    reviewed = review(client, headers)
    with monkeypatch.context() as context:
        original = PeopleJobStore.event

        def event(db, job, action, actor):
            if action == "reviewed_batch_admitted":
                raise sqlite3.OperationalError("injected fault")
            original(db, job, action, actor)

        context.setattr(PeopleJobStore, "event", staticmethod(event))
        key = uuid.uuid4().hex
        assert submit(client, headers, reviewed, key).status_code == 503
    assert not store.status(777)
    assert submit(client, headers, reviewed, key).json["people"][0]["status"] == "Queued"


class ImageResponse:
    status = 200

    def __init__(self, data, url, content_type="image/jpeg"):
        self.stream = io.BytesIO(data)
        self.url = url
        self.headers = Message()
        self.headers["Content-Type"] = content_type
        self.headers["Content-Length"] = str(len(data))

    def geturl(self):
        return self.url

    def read1(self, maximum):
        return self.stream.read(maximum)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass


def test_fixed_tmdb_import_rejects_paths_redirects_types_and_overflow(monkeypatch):
    calls = []
    url = "https://image.tmdb.org/t/p/original/verified.jpg"

    def open_image(req, timeout):
        calls.append(req.full_url)
        return ImageResponse(image_bytes(), req.full_url)

    monkeypatch.setattr(people_processing, "urlopen", open_image)
    assert people_processing.import_tmdb_profile({"profile_path": "/verified.jpg"}) == image_bytes()
    for path in ("http://localhost/image.jpg", "/../private.jpg", "//127.0.0.1/a.jpg", "/x.jpg?url=bad"):
        with pytest.raises(JobError):
            people_processing.import_tmdb_profile({"profile_path": path})
    assert calls == [url]
    for response in (ImageResponse(image_bytes(), "http://127.0.0.1/private"), ImageResponse(image_bytes(), url, "text/html"), ImageResponse(b"bad", url)):
        monkeypatch.setattr(people_processing, "urlopen", lambda *a, **kw: response)
        with pytest.raises(JobError):
            people_processing.import_tmdb_profile({"profile_path": "/verified.jpg"})
    monkeypatch.setattr(people_processing, "MAX_IMAGE_BYTES", 128)
    monkeypatch.setattr(people_processing, "urlopen", open_image)
    with pytest.raises(JobError, match="limit"):
        people_processing.import_tmdb_profile({"profile_path": "/verified.jpg"})


def test_tmdb_gallery_cache_is_display_only_and_expires(console, monkeypatch):
    app, _, _, _ = console
    client, _ = login(app)
    now = [100.0]
    calls = []
    monkeypatch.setattr(people_processing.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(people_processing, "verified_tmdb_profile_details", lambda person_id: calls.append(person_id) or [{"path": "/photo.jpg"}])
    url = "/api/people/tmdb-777/processing/photos"
    assert client.get(url).status_code == 200
    assert client.get(url).status_code == 200
    assert calls == [777]
    now[0] += 61
    assert client.get(url).status_code == 200
    assert calls == [777, 777]


def test_tmdb_image_rate_limit_is_identified_without_upstream_details(monkeypatch):
    def limited(*args, **kwargs):
        raise HTTPError("https://example.invalid/private", 429, "secret", {}, None)

    monkeypatch.setattr(people_processing, "urlopen", limited)
    with pytest.raises(JobError, match="TMDb is rate limiting") as failure:
        people_processing.import_tmdb_profile({"profile_path": "/verified.jpg"})
    assert failure.value.status == 429
    assert "secret" not in str(failure.value)


def test_tmdb_metadata_rate_limit_is_identified(console, monkeypatch):
    from logscan_web import people_sources

    app, _, _, _ = console

    def limited(*args, **kwargs):
        raise HTTPError("https://example.invalid/private", 429, "secret", {}, None)

    app.config["TMDB_API_KEY"] = "test-key"
    monkeypatch.setattr(people_sources, "urlopen", limited)
    with app.app_context(), pytest.raises(JobError, match="TMDb is rate limiting") as failure:
        people_sources.verified_tmdb_profile_details(777)
    assert failure.value.status == 429
    assert "secret" not in str(failure.value)


def test_source_colour_hint_is_bounded_advisory_and_handles_invalid_input():
    stream = io.BytesIO()
    Image.new("RGB", (200, 300), (127, 127, 127)).save(stream, "JPEG")
    assert people_processing.source_colour_hint(stream.getvalue()) == "low_saturation"
    assert people_processing.source_colour_hint(image_bytes(color="blue")) == "colour_detected"
    assert people_processing.source_colour_hint(b"invalid") == "unknown"


def test_review_and_selected_photo_include_advisory_colour_hint(console):
    app, _, _, _ = console
    client, headers = login(app)
    selected = client.post("/api/people/tmdb-777/processing/source", json={"source": "tmdb"}, headers=headers)
    assert selected.status_code == 201 and selected.json["colour_hint"] == "colour_detected"
    reviewed = review(client, headers, stages={"777": selected.json["stage_id"]})
    assert reviewed.json["people"][0]["colour_hint"] == "colour_detected"


def test_colour_hint_fails_open_to_unknown_when_image_slots_busy():
    assert people_processing.IMAGE_SLOTS.acquire(blocking=False)
    assert people_processing.IMAGE_SLOTS.acquire(blocking=False)
    try:
        assert people_processing.source_colour_hint(image_bytes()) == "unknown"
    finally:
        people_processing.IMAGE_SLOTS.release()
        people_processing.IMAGE_SLOTS.release()


def test_missing_tmdb_photo_and_legacy_upload_cannot_be_queued(console, monkeypatch):
    app, store, _, _ = console
    client, headers = login(app)
    # Stages created under an older version must not bypass the new restriction.
    with store.transaction() as db:
        sha = store.save_blob(image_bytes())
        db.execute("INSERT INTO people_source_stages VALUES (?,?,?,?,?,?)", ("a" * 32, "999", 777, sha, "upload", 9999999999))
    rejected = review(client, headers, stages={"777": "a" * 32})
    assert not rejected.json["people"][0]["eligible"]
    assert client.post("/api/people/tmdb-777/jobs", data={"source": (io.BytesIO(image_bytes()), "photo.jpg")}, headers=headers).status_code == 410
    assert not store.status(777)


def test_unclaimed_no_recorded_photo_is_identified_for_tmdb_update(console):
    app, store, _, _ = console
    store.people.upsert({"key": "tmdb-779", "tmdb_id": 779, "name": "No profile"})
    client, _ = login(app)
    rows = client.get("/api/people/processing?claim=unclaimed").json["people"]
    assert "check the TMDb photograph picker" in next(row for row in rows if row["tmdb_id"] == 779)["source_readiness"]


def test_missing_current_profile_blocks_review_even_with_existing_tmdb_stage(console, monkeypatch):
    app, store, _, _ = console
    client, headers = login(app)
    staged = client.post("/api/people/tmdb-777/processing/source", json={"source": "tmdb"}, headers=headers)
    assert staged.status_code == 201
    app.config["TEST_TMDB_PROFILE"] = None
    monkeypatch.setattr(people_processing, "verified_tmdb_profiles", lambda _: [])
    result = review(client, headers, stages={"777": staged.json["stage_id"]})
    assert not result.json["people"][0]["eligible"]
    assert "TMDb" in result.json["people"][0]["error"]
    assert not store.status(777)


def test_upload_stage_in_a_preexisting_review_cannot_be_submitted(console):
    app, store, _, _ = console
    client, headers = login(app)
    reviewed = review(client, headers)
    stage_id = reviewed.json["people"][0]["stage_id"]
    with store.transaction() as db:
        db.execute("UPDATE people_source_stages SET origin='upload' WHERE id=?", (stage_id,))
    result = submit(client, headers, reviewed)
    assert result.status_code == 200
    assert "TMDb" in result.json["people"][0]["error"]
    assert not store.status(777)


def test_reject_completed_result_then_process_different_verified_photo(console, monkeypatch):
    app, store, _, _ = console
    client, headers = login(app)
    first = submit(client, headers, review(client, headers)).json["people"][0]["job_id"]
    worker = FakeWorker(app, store)
    worker.lease()
    first_result = worker.result().json["result"]
    revision = first_result["revision"]
    assert not review(client, headers).json["people"][0]["eligible"]
    outsider, outsider_headers = login(app, "222")
    route = f"/api/people/jobs/{first}/reject"
    assert app.test_client().post(route, json={"revision": revision}).status_code in (401, 403)
    assert client.post(route, json={"revision": revision}).status_code == 403
    assert outsider.post(route, json={"revision": revision}, headers=outsider_headers).status_code == 403
    assert client.post(route, json={"revision": "0" * 64}, headers=headers).status_code == 409
    assert client.post(route, json={"revision": revision}, headers=headers).json["rejected"]
    assert client.post(route, json={"revision": revision}, headers=headers).json["rejected"]
    ready = client.get("/api/people/processing?status=Ready+to+process").json
    assert ready["people"][0]["tmdb_id"] == 777 and ready["people"][0]["job"]["rejected"]
    assert client.get(f"/api/people/jobs/{first}/review").json["revision"] == revision
    assert client.get(f"/api/people/jobs/{first}/outputs/transparent").status_code == 200
    assert not review(client, headers).json["people"][0]["eligible"]  # same bytes cannot silently return the old job
    monkeypatch.setattr(people_processing, "verified_tmdb_profiles", lambda _: ["/new.jpg"])
    monkeypatch.setattr(people_processing, "import_tmdb_profile", lambda _: image_bytes(color="red"))
    staged = client.post("/api/people/tmdb-777/processing/source", json={"source": "tmdb", "path": "/new.jpg"}, headers=headers)
    selected = review(client, headers, stages={"777": staged.json["stage_id"]})
    assert selected.json["people"][0]["eligible"]
    second_response = submit(client, headers, selected)
    second = second_response.json["people"][0]["job_id"]
    assert second != first and second_response.json["people"][0]["status"] == "Queued"
    assert store.people.ownership([777])[777]["owner"]["id"] == "111"
    worker.lease()
    assert worker.job == second and worker.result().status_code == 200
    assert client.get(f"/api/people/jobs/{first}/review").json["revision"] == revision
    with store.transaction(read=True) as db:
        assert db.execute("SELECT COUNT(*) FROM people_job_events WHERE job=? AND event='result_rejected'", (first,)).fetchone()[0] == 1


def test_rejection_is_bound_to_the_latest_completed_result(console):
    app, store, _, _ = console
    client, headers = login(app)
    job = submit(client, headers, review(client, headers)).json["people"][0]["job_id"]
    assert client.post(f"/api/people/jobs/{job}/reject", json={"revision": "0" * 64}, headers=headers).status_code == 409
    worker = FakeWorker(app, store)
    worker.lease()
    revision = worker.result().json["result"]["revision"]
    with store.transaction() as db:
        db.execute(
            "INSERT INTO people_jobs(id,tmdb_id,owner,manifest,input_sha,created,status) VALUES (?,?,?,?,?,?,?)", ("f" * 32, 777, "111", "{}", "0" * 64, 9999999999, "cancelled")
        )
    assert client.post(f"/api/people/jobs/{job}/reject", json={"revision": revision}, headers=headers).status_code == 409
    with store.transaction(read=True) as db:
        assert db.execute("SELECT COUNT(*) FROM people_result_rejections").fetchone()[0] == 0


def test_unclaimed_count_uses_full_matching_inventory_not_current_page_or_claim_filter(console):
    app, store, _, _ = console
    for number in range(800, 831):
        add_person(store, number, owner=None)
    client, _ = login(app)
    first = client.get("/api/people/processing?status=Ready+to+process").json
    assert first["counts"]["Unclaimed"] == 31
    assert first["counts"]["all"] == 32
    unclaimed = client.get("/api/people/processing?claim=unclaimed&status=all&page=2").json
    assert unclaimed["total"] == 31 and len(unclaimed["people"]) == 6
    assert unclaimed["counts"]["Unclaimed"] == 31 and unclaimed["counts"]["all"] == 32
    filtered = client.get("/api/people/processing?claim=claimed&q=Person+80").json
    assert filtered["counts"]["Unclaimed"] == 10 and filtered["total"] == 0


@pytest.mark.parametrize("record_original_open", [True, False])
def test_publication_authorization_and_fenced_receipts(console, monkeypatch, tmp_path, record_original_open):
    app, store, _, _ = console
    client, headers, job, result = completed_for_approval(console)
    approval = {"revision": result["revision"], "approval_binding": result["approval_binding"]}
    request_body = {"jobs": [{"job_id": job, "revision": result["revision"]}], "confirmation": "publish"}
    denied = client.post("/api/people/publications", json=request_body, headers=headers)
    assert "not approved" in denied.json["publications"][0]["error"]
    assert client.post(f"/api/people/jobs/{job}/approve", json=approval, headers=headers).status_code == 200
    contributor, contributor_headers = login(app, "111")
    assert contributor.post("/api/people/publications", json=request_body, headers=contributor_headers).status_code == 403
    assert client.post("/api/people/publications", json=request_body).status_code == 403
    assert client.get("/api/people/processing").json["people"][0]["workflow"] == "Approved / Ready to publish"
    first = client.post("/api/people/publications", json=request_body, headers=headers)
    assert first.status_code == 200 and first.json["publications"][0]["status"] == "queued"
    pub = first.json["publications"][0]["id"]
    assert client.post("/api/people/publications", json=request_body, headers=headers).json["publications"][0]["id"] == pub
    assert client.post(f"/api/people/jobs/{job}/reject", json={"revision": result["revision"]}, headers=headers).status_code == 409
    tokenfile = tmp_path / "publisher-token"
    tokenfile.write_text("test-credential-" + "x" * 40)
    monkeypatch.setenv("PEOPLE_PUBLISHER_TOKEN_FILE", str(tokenfile))
    assert client.post("/api/people-publisher/lease").status_code == 401
    auth = {"Authorization": "Bearer " + tokenfile.read_text()}
    lease = client.post("/api/people-publisher/lease", headers=auth).json["publication"]
    assert lease["id"] == pub and lease["binding"] == result["approval_binding"]
    assert client.get(f"/api/people-publisher/{pub}/artifacts/original", headers=auth).status_code == 409
    leased = {**auth, "X-Publication-Lease": lease["lease"]}
    for kind in ("original", "transparent"):
        artifact = client.get(f"/api/people-publisher/{pub}/artifacts/{kind}", headers=leased)
        assert artifact.status_code == 200
        assert hashlib.sha256(artifact.data).hexdigest() == result["outputs"][kind]["sha256"]
    receipts = {}
    for kind, repo, extension in (("original", "People-Images-1500", "jpg"), ("transparent", "People-Images-transparent-1500", "png")):
        receipts[kind] = {
            "repository": "Kometa-Team/" + repo,
            "path": "V/Images/Verified Person." + extension,
            "pr": 10 if kind == "original" else 11,
            "state": "pr_open",
            "merge_commit": None,
            "merged_at": None,
            "default_branch": None,
            "default_commit": None,
            "sha256": None,
        }
    first_receipts = receipts if record_original_open else {"transparent": receipts["transparent"]}
    recorded = client.post(f"/api/people-publisher/{pub}/receipts", json={"targets": first_receipts}, headers=leased)
    assert recorded.status_code == 200
    assert recorded.json["publication"]["status"] == ("awaiting_merge" if record_original_open else "queued")
    assert client.post(f"/api/people-publisher/{pub}/receipts", json={"targets": first_receipts}, headers=leased).status_code == 409
    assert client.post(f"/api/people-publisher/{pub}/heartbeat", headers=leased).status_code == 409
    lease = client.post("/api/people-publisher/lease", headers=auth).json["publication"]
    leased = {**auth, "X-Publication-Lease": lease["lease"]}
    merged = {
        **receipts["original"],
        "state": "merged_verified",
        "merge_commit": "c" * 40,
        "merged_at": "2026-12-12T12:00:00Z",
        "default_branch": "main",
        "default_commit": "a" * 40,
        "sha256": result["outputs"]["original"]["sha256"],
    }
    bad_first = {**merged, "sha256": "0" * 64}
    assert client.post(f"/api/people-publisher/{pub}/receipts", json={"targets": {"original": bad_first}}, headers=leased).status_code == 409
    partial = client.post(f"/api/people-publisher/{pub}/receipts", json={"targets": {"original": merged}}, headers=leased)
    assert partial.status_code == 200 and partial.json["publication"]["status"] == "partially_merged"
    assert client.get("/api/people/processing", query_string={"status": "Partially merged"}).json["total"] == 1
    lease = client.post("/api/people-publisher/lease", headers=auth).json["publication"]
    leased = {**auth, "X-Publication-Lease": lease["lease"]}
    mismatched = {**merged, "pr": 99}
    assert client.post(f"/api/people-publisher/{pub}/receipts", json={"targets": {"original": mismatched}}, headers=leased).status_code == 409
    assert client.post(f"/api/people-publisher/{pub}/failure", json={"code": "github_unavailable"}, headers=leased).status_code == 200
    failure = client.get("/api/people/processing", query_string={"status": "Publication needs attention"}).json
    assert failure["total"] == 1
    assert failure["people"][0]["workflow"] == "Publication needs attention"
    job_summary = failure["people"][0]["job"]
    assert job_summary["status"] == "Completed" and job_summary["approved"] and not job_summary["can_recover_infrastructure"]
    assert job_summary["result_revision"] == result["revision"]
    assert {key: failure["counts"][key] for key in ("Completed", "Failed", "Failed / Needs attention", "Action required", "Publication needs attention")} == {
        "Completed": 1,
        "Failed": 0,
        "Failed / Needs attention": 0,
        "Action required": 1,
        "Publication needs attention": 1,
    }
    assert client.get("/api/people/processing", query_string={"status": "Failed"}).json["total"] == 0
    assert app.blueprints["people_jobs"].card_statuses([777])[777] == "publication_needs_attention"
    assert contributor.get("/api/people/tmdb-777/processing").json["jobs"][0]["publication_status"] == "needs_attention"
    failed = contributor.get(f"/api/people/jobs/{job}/publication").json["publication"]
    assert failed["error"] == "github_unavailable" and failed["targets"]["original"]["receipt"] == merged
    assert client.post("/api/people-publisher/lease", headers=auth).json["publication"] is None
    retry = client.post(f"/api/people/publications/{pub}/retry", json={"confirmation": "retry"}, headers=headers)
    assert retry.json["publication"]["id"] == pub and retry.json["publication"]["targets"]["original"]["receipt"] == merged
    lease = client.post("/api/people-publisher/lease", headers=auth).json["publication"]
    assert lease["id"] == pub and lease["lease"] != leased["X-Publication-Lease"]
    leased = {**auth, "X-Publication-Lease": lease["lease"]}
    merged_png = {
        **receipts["transparent"],
        "state": "merged_verified",
        "merge_commit": "d" * 40,
        "merged_at": "2026-12-12T12:00:00Z",
        "default_branch": "main",
        "default_commit": "b" * 40,
        "sha256": result["outputs"]["transparent"]["sha256"],
    }
    wrong = {**merged_png, "sha256": "0" * 64}
    assert client.post(f"/api/people-publisher/{pub}/receipts", json={"targets": {"transparent": wrong}}, headers=leased).status_code == 409
    finished = client.post(f"/api/people-publisher/{pub}/receipts", json={"targets": {"transparent": merged_png}}, headers=leased)
    assert finished.status_code == 200 and finished.json["publication"]["status"] == "published"
    assert client.get("/api/people/processing").json["people"][0]["workflow"] == "Published"
    assert client.get("/api/people/processing").json["counts"]["Publication needs attention"] == 0
    assert app.blueprints["people_jobs"].card_statuses([777])[777] == "publication_published"
    assert app.blueprints["people_jobs"].published_image_receipts({777, 999}) == {
        777: {"original": merged, "transparent": merged_png},
    }
    assert client.get("/api/people/tmdb-777/processing").json["jobs"][0]["published"] is True
    with store.transaction(read=True) as db:
        assert db.execute("SELECT COUNT(*) FROM people_result_approvals WHERE job=?", (job,)).fetchone()[0] == 1
        assert db.execute("SELECT COUNT(*) FROM people_publications WHERE job=?", (job,)).fetchone()[0] == 1
        assert db.execute("SELECT COUNT(*) FROM people_jobs WHERE tmdb_id=777").fetchone()[0] == 1


def test_publication_reclaims_expired_lease_and_preserves_failure_history(console, monkeypatch, tmp_path):
    app, store, _, _ = console
    client, headers, job, result = completed_for_approval(console)
    approval = {"revision": result["revision"], "approval_binding": result["approval_binding"]}
    assert client.post(f"/api/people/jobs/{job}/approve", json=approval, headers=headers).status_code == 200
    stale = {"jobs": [{"job_id": job, "revision": "0" * 64}], "confirmation": "publish"}
    assert "error" in client.post("/api/people/publications", json=stale, headers=headers).json["publications"][0]
    request_body = {"jobs": [{"job_id": job, "revision": result["revision"]}], "confirmation": "publish"}
    pub = client.post("/api/people/publications", json=request_body, headers=headers).json["publications"][0]["id"]
    tokenfile = tmp_path / "token"
    tokenfile.write_text("a" * 48)
    monkeypatch.setenv("PEOPLE_PUBLISHER_TOKEN_FILE", str(tokenfile))
    auth = {"Authorization": "Bearer " + tokenfile.read_text()}
    old = client.post("/api/people-publisher/lease", headers=auth).json["publication"]
    with store.transaction() as db:
        db.execute("UPDATE people_publications SET lease_until=0 WHERE id=?", (pub,))
    new = client.post("/api/people-publisher/lease", headers=auth).json["publication"]
    assert new["id"] == pub and new["lease"] != old["lease"]
    old_headers = {**auth, "X-Publication-Lease": old["lease"]}
    new_headers = {**auth, "X-Publication-Lease": new["lease"]}
    assert client.post(f"/api/people-publisher/{pub}/heartbeat", headers=old_headers).status_code == 409
    assert client.post(f"/api/people-publisher/{pub}/failure", json={"code": "github_unavailable"}, headers=new_headers).status_code == 200
    assert contributor_cannot_retry(app, pub)
    assert client.post(f"/api/people/publications/{pub}/retry", json={"confirmation": "retry"}, headers=headers).json["publication"]["status"] == "queued"
    with store.transaction(read=True) as db:
        events = [row[0] for row in db.execute("SELECT event FROM people_publication_events WHERE publication=? ORDER BY id", (pub,))]
    assert events == ["authorized", "leased", "leased", "failed", "retry_requested"]


def contributor_cannot_retry(app, pub):
    contributor, headers = login(app, "111")
    return contributor.post(f"/api/people/publications/{pub}/retry", json={"confirmation": "retry"}, headers=headers).status_code == 403


@pytest.mark.parametrize("record_open", [True, False])
def test_publication_closed_pr_requires_maintainer_retry(console, monkeypatch, tmp_path, record_open):
    app, store, _, _ = console
    client, headers, job, result = completed_for_approval(console)
    assert client.post(f"/api/people/jobs/{job}/approve", json={"revision": result["revision"], "approval_binding": result["approval_binding"]}, headers=headers).status_code == 200
    body = {"jobs": [{"job_id": job, "revision": result["revision"]}], "confirmation": "publish"}
    pub = client.post("/api/people/publications", json=body, headers=headers).json["publications"][0]["id"]
    tokenfile = tmp_path / "publisher-token"
    tokenfile.write_text("a" * 48)
    monkeypatch.setenv("PEOPLE_PUBLISHER_TOKEN_FILE", str(tokenfile))
    auth = {"Authorization": "Bearer " + tokenfile.read_text()}
    lease = client.post("/api/people-publisher/lease", headers=auth).json["publication"]
    active = {**auth, "X-Publication-Lease": lease["lease"]}
    pr = {
        "repository": "Kometa-Team/People-Images-1500",
        "path": "V/Images/Verified Person.jpg",
        "pr": 42,
        "state": "pr_open",
        "merge_commit": None,
        "merged_at": None,
        "default_branch": None,
        "default_commit": None,
        "sha256": None,
    }
    closed = {**pr, "state": "pr_closed"}
    if record_open:
        assert client.post(f"/api/people-publisher/{pub}/receipts", json={"targets": {"original": pr}}, headers=active).status_code == 200
        lease = client.post("/api/people-publisher/lease", headers=auth).json["publication"]
        active = {**auth, "X-Publication-Lease": lease["lease"]}
    result = client.post(f"/api/people-publisher/{pub}/receipts", json={"targets": {"original": closed}}, headers=active)
    assert result.json["publication"]["status"] == "needs_attention"
    assert client.post("/api/people-publisher/lease", headers=auth).json["publication"] is None
    assert client.post(f"/api/people/publications/{pub}/retry", json={"confirmation": "retry"}, headers=headers).status_code == 200
    lease = client.post("/api/people-publisher/lease", headers=auth).json["publication"]
    active = {**auth, "X-Publication-Lease": lease["lease"]}
    replacement = {**pr, "pr": 43}
    assert client.post(f"/api/people-publisher/{pub}/receipts", json={"targets": {"original": replacement}}, headers=active).status_code == 200
    with store.transaction(read=True) as db:
        rows = db.execute("SELECT detail FROM people_publication_events WHERE publication=? AND event='receipt_recorded' ORDER BY id", (pub,)).fetchall()
        assert [(json.loads(row[0])["receipt"]["pr"], json.loads(row[0])["receipt"]["state"]) for row in rows] == ([(42, "pr_open")] if record_open else []) + [
            (42, "pr_closed"),
            (43, "pr_open"),
        ]


def test_publication_batch_is_bounded_and_reports_each_item(console):
    app, store, _, _ = console
    client, headers, job, result = completed_for_approval(console)
    assert client.post(f"/api/people/jobs/{job}/approve", json={"revision": result["revision"], "approval_binding": result["approval_binding"]}, headers=headers).status_code == 200
    item = {"job_id": job, "revision": result["revision"]}
    assert client.post("/api/people/publications", json={"jobs": [item] * 21, "confirmation": "publish"}, headers=headers).status_code == 400
    body = {"jobs": [item, {"job_id": "missing", "revision": "a" * 64}], "confirmation": "publish"}
    outcomes = client.post("/api/people/publications", json=body, headers=headers).json["publications"]
    assert outcomes[0]["status"] == "queued"
    assert outcomes[1]["job_id"] == "missing" and "error" in outcomes[1]
    with store.transaction(read=True) as db:
        assert db.execute("SELECT COUNT(*) FROM people_publications").fetchone()[0] == 1


def test_publication_missing_artifact_does_not_block_queue(console, monkeypatch, tmp_path):
    app, store, _, _ = console
    client, headers, job, result = completed_for_approval(console)
    assert client.post(f"/api/people/jobs/{job}/approve", json={"revision": result["revision"], "approval_binding": result["approval_binding"]}, headers=headers).status_code == 200
    body = {"jobs": [{"job_id": job, "revision": result["revision"]}], "confirmation": "publish"}
    pub = client.post("/api/people/publications", json=body, headers=headers).json["publications"][0]["id"]
    tokenfile = tmp_path / "publisher-token"
    tokenfile.write_text("a" * 48)
    monkeypatch.setenv("PEOPLE_PUBLISHER_TOKEN_FILE", str(tokenfile))
    (store.root / result["outputs"]["original"]["sha256"]).unlink()
    auth = {"Authorization": "Bearer " + tokenfile.read_text()}
    assert client.post("/api/people-publisher/lease", headers=auth).json == {"publication": None, "attention": "approval_integrity_failed"}
    assert client.get(f"/api/people/jobs/{job}/publication").json["publication"]["status"] == "needs_attention"
    item = client.get("/api/people/processing").json["people"][0]
    assert item["workflow"] == "Publication needs attention"
    assert item["job"]["status"] == "Completed" and item["job"]["approval_integrity_failed"]
    with store.transaction(read=True) as db:
        assert db.execute("SELECT revision FROM people_result_approvals WHERE job=?", (job,)).fetchone()[0] == result["revision"]
    assert client.post("/api/people-publisher/lease", headers=auth).json == {"publication": None}
    assert client.post(f"/api/people/publications/{pub}/retry", json={"confirmation": "retry"}, headers=headers).status_code == 409


@pytest.mark.parametrize("change", ["newer_job", "substituted_artifact"])
def test_publication_revalidates_approval_after_leasing(console, monkeypatch, tmp_path, change):
    _, store, availability, _ = console
    client, headers, job, result = completed_for_approval(console)
    approved = {"revision": result["revision"], "approval_binding": result["approval_binding"]}
    assert client.post(f"/api/people/jobs/{job}/approve", json=approved, headers=headers).status_code == 200
    body = {"jobs": [{"job_id": job, "revision": result["revision"]}], "confirmation": "publish"}
    pub = client.post("/api/people/publications", json=body, headers=headers).json["publications"][0]["id"]
    tokenfile = tmp_path / "token"
    tokenfile.write_text("a" * 48)
    monkeypatch.setenv("PEOPLE_PUBLISHER_TOKEN_FILE", str(tokenfile))
    auth = {"Authorization": "Bearer " + tokenfile.read_text()}
    lease = client.post("/api/people-publisher/lease", headers=auth).json["publication"]
    active = {**auth, "X-Publication-Lease": lease["lease"]}
    if change == "newer_job":
        newer, created = store.admit({"id": 777, "name": "Verified Person"}, {"id": "111"}, image_bytes(color="red"), availability)
        assert created and newer != job
    else:
        (store.root / result["outputs"]["original"]["sha256"]).write_bytes(image_bytes("original", color="red"))
    routes = f"/api/people-publisher/{pub}"
    assert client.post(routes + "/heartbeat", headers=active).status_code == 409
    assert client.get(routes + "/artifacts/original", headers=active).status_code == 409
    receipt = {
        "repository": "Kometa-Team/People-Images-1500",
        "path": "V/Images/Verified Person.jpg",
        "pr": 1,
        "state": "merged_verified",
        "merge_commit": "c" * 40,
        "merged_at": "2026-12-12T12:00:00Z",
        "default_branch": "main",
        "default_commit": "a" * 40,
        "sha256": result["outputs"]["original"]["sha256"],
    }
    assert client.post(routes + "/receipts", json={"targets": {"original": receipt}}, headers=active).status_code == 409
    with store.transaction() as db:
        db.execute("UPDATE people_publications SET lease_until=0 WHERE id=?", (pub,))
    assert client.post("/api/people-publisher/lease", headers=auth).json == {"publication": None, "attention": "approval_integrity_failed"}
    status = client.get(f"/api/people/jobs/{job}/publication").json["publication"]
    assert status["status"] == "needs_attention"
    assert all(target["receipt"] is None for target in status["targets"].values())


def test_publication_records_cannot_be_deleted(console):
    app, store, _, _ = console
    client, headers, job, result = completed_for_approval(console)
    assert client.post(f"/api/people/jobs/{job}/approve", json={"revision": result["revision"], "approval_binding": result["approval_binding"]}, headers=headers).status_code == 200
    body = {"jobs": [{"job_id": job, "revision": result["revision"]}], "confirmation": "publish"}
    pub = client.post("/api/people/publications", json=body, headers=headers).json["publications"][0]["id"]
    for table in ("people_publications", "people_publication_targets", "people_publication_events"):
        with pytest.raises(sqlite3.IntegrityError):
            with store.transaction() as db:
                db.execute(f"DELETE FROM {table}")
    with store.transaction(read=True) as db:
        assert db.execute("SELECT COUNT(*) FROM people_publications WHERE id=?", (pub,)).fetchone()[0] == 1


def test_automatic_publication_plan_splits_each_repository_independently(console, monkeypatch):
    app, store, _, _ = console
    client, headers, job, result = completed_for_approval(console)
    completed = [(job, result)]
    app.config["TEST_TMDB_NAMES"] = {778: "Second Person", 779: "Third Person"}
    for person in (778, 779):
        add_person(store, person)
        assert submit(client, headers, review(client, headers, ids=(person,))).status_code == 200
        worker = FakeWorker(app, store)
        worker.lease()
        assert worker.result().status_code == 200
        completed.append((worker.job, client.get(f"/api/people/jobs/{worker.job}/review").json))

    for jid, approval in completed:
        body = {"revision": approval["revision"], "approval_binding": approval["approval_binding"]}
        assert client.post(f"/api/people/jobs/{jid}/approve", json=body, headers=headers).status_code == 200

    sizes = sorted(result["outputs"][kind]["bytes"] for kind in ("original", "transparent"))
    cap = max(3 * sizes[0], 2 * sizes[1])
    assert cap < 3 * sizes[1]
    monkeypatch.setenv("PEOPLE_PUBLICATION_BATCH_BYTES", str(cap))
    preview = client.post("/api/people/publications/plan", json={"all": True}, headers=headers)
    assert preview.status_code == 200
    assert preview.json["eligible"] == 3, preview.json
    assert preview.json["pr_count"] == 3
    assert sorted(len(repo["batches"]) for repo in preview.json["repositories"].values()) == [1, 2]
    assert all(batch["bytes"] <= cap for repo in preview.json["repositories"].values() for batch in repo["batches"])
    with store.transaction(read=True) as db:
        assert not db.execute("SELECT 1 FROM people_publications").fetchone()
    confirmation = {"selection": {"all": True}, "fingerprint": preview.json["fingerprint"]}
    wrong = {**confirmation, "fingerprint": "0" * 64}
    assert client.post("/api/people/publications/confirm", json=wrong, headers=headers).status_code == 409
    first = client.post("/api/people/publications/confirm", json=confirmation, headers=headers)
    assert first.status_code == 200 and first.json["authorized"] == 3 and first.json["pr_count"] == 3
    assert client.post("/api/people/publications/confirm", json=confirmation, headers=headers).json == first.json
    with store.transaction(read=True) as db:
        assert db.execute("SELECT count(*) FROM people_publications").fetchone()[0] == 3
        assert db.execute("SELECT count(*) FROM people_publication_batch_members").fetchone()[0] == 6


def test_paired_batch_failure_replans_and_recovers_the_same_publication(console, monkeypatch, tmp_path):
    app, store, _, _ = console
    client, headers, job, result = completed_for_approval(console)
    app.config["TEST_TMDB_NAMES"] = {778: "Second Person"}
    add_person(store, 778)
    assert submit(client, headers, review(client, headers, ids=(778,))).status_code == 200
    worker = FakeWorker(app, store)
    worker.lease()
    assert worker.result().status_code == 200
    other_job = worker.job
    for jid in (job, other_job):
        review_data = client.get(f"/api/people/jobs/{jid}/review").json
        approval = {key: review_data[key] for key in ("revision", "approval_binding")}
        assert client.post(f"/api/people/jobs/{jid}/approve", json=approval, headers=headers).status_code == 200

    plan = client.post("/api/people/publications/plan", json={"all": True}, headers=headers).json
    recorded = client.post("/api/people/publications/confirm", json={"selection": {"all": True}, "fingerprint": plan["fingerprint"]}, headers=headers)
    assert recorded.status_code == 200 and recorded.json["authorized"] == 2 and recorded.json["pr_count"] == 2
    status_path = f"/api/people/jobs/{job}/publication"
    pub = client.get(status_path).json["publication"]["id"]
    other_pub = client.get(f"/api/people/jobs/{other_job}/publication").json["publication"]["id"]
    tokenfile = tmp_path / "publisher-token"
    tokenfile.write_text("a" * 48)
    monkeypatch.setenv("PEOPLE_PUBLISHER_TOKEN_FILE", str(tokenfile))
    auth = {"Authorization": "Bearer " + tokenfile.read_text()}
    base = "/api/people-publisher/batches"

    def lease():
        response = client.post(f"{base}/lease", headers=auth)
        assert response.status_code == 200
        return response.json["batch"]

    def publish_step(batch, action, body, expected=200):
        response = client.post(f"{base}/{batch['id']}/{action}", json=body, headers={**auth, "X-Publication-Lease": batch["lease"]})
        assert response.status_code == expected, response.json
        return response.json

    def split(batch, code):
        return publish_step(batch, "split", {"files": 100, "bytes": 1_500_000_000, "exclude": {pub: code}})["batches"]

    def observe(batch, pr, *, state="merged_verified", paired_pr=None):
        (item,) = batch["members"]
        data = store.blob(item["sha256"])
        blob = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
        publish_step(batch, "seal", {"blobs": {item["publication"]: blob}})
        merged = state == "merged_verified"
        receipt = {
            "repository": batch["repository"],
            "path": item["path"],
            "pr": pr,
            "state": state,
            "merge_commit": "c" * 40 if merged else None,
            "merged_at": "2026-12-12T12:00:00Z" if merged else None,
            "default_branch": "main" if merged else None,
            "default_commit": "a" * 40 if merged else None,
            "sha256": item["sha256"] if merged else None,
            "batch_id": batch["id"],
        }
        publish_step(batch, "results", {"receipts": {item["publication"]: receipt}, "partners": {item["publication"]: paired_pr} if paired_pr else {}, "issues": {}})
        return receipt

    original = lease()
    assert original["kind"] == "original"
    (orig_child,) = split(original, "published_file_conflict")
    transparent = lease()
    assert transparent["kind"] == "transparent"
    assert {member["publication"]: member["blocked"] for member in transparent["members"]} == {pub: True, other_pub: False}
    (png_child,) = split(transparent, "publication_member_unavailable")
    publish_step(original, "heartbeat", {}, expected=409)
    failed = client.get(status_path).json["publication"]
    assert failed["status"] == "needs_attention" and failed["revision"] == result["revision"]
    assert failed["targets"]["original"]["batch"] == {"id": original["id"], "status": "split", "pr": None, "error": "published_file_conflict"}
    assert failed["targets"]["transparent"]["batch"] == {"id": transparent["id"], "status": "split", "pr": None, "error": "publication_member_unavailable"}
    overview = {batch["id"]: batch for batch in client.get("/api/people/publications/batches").json["batches"]}
    assert [issue["code"] for issue in overview[original["id"]]["issues"]] == ["published_file_conflict"]
    assert [issue["code"] for issue in overview[transparent["id"]]["issues"]] == ["publication_member_unavailable"]
    assert not overview[orig_child]["issues"] and not overview[png_child]["issues"]
    assert "lease" not in failed["targets"]["original"]["batch"]

    for batch_id, pr, partner in ((orig_child, 10, None), (png_child, 11, 10)):
        child = lease()
        assert child["id"] == batch_id and child["members"][0]["publication"] == other_pub
        observe(child, pr, paired_pr=partner)
    assert lease() is None

    retry_path = f"/api/people/publications/{pub}/retry"
    assert contributor_cannot_retry(app, pub)
    assert client.post(retry_path, json={"confirmation": "retry"}).status_code == 403
    queued = client.post(retry_path, json={"confirmation": "retry"}, headers=headers).json["publication"]
    assert queued["id"] == pub and queued["status"] == "queued"
    assert client.post(retry_path, json={"confirmation": "retry"}, headers=headers).json["publication"] == queued
    next_original, next_transparent = lease(), lease()
    assert next_original["id"] == queued["targets"]["original"]["batch"]["id"] != original["id"]
    assert next_transparent["id"] == queued["targets"]["transparent"]["batch"]["id"] != transparent["id"]
    assert all(not batch["members"][0]["blocked"] for batch in (next_original, next_transparent))
    closed_receipt = observe(next_original, 12, state="pr_closed")
    merged_png = observe(next_transparent, 13)
    assert client.get(status_path).json["publication"]["error"] == "pull_request_closed"

    queued = client.post(retry_path, json={"confirmation": "retry"}, headers=headers).json["publication"]
    retry_batch = lease()
    assert retry_batch["id"] == queued["targets"]["original"]["batch"]["id"] != next_original["id"]
    publish_step(retry_batch, "results", {"code": "github_unavailable"})
    queued_again = client.post(retry_path, json={"confirmation": "retry"}, headers=headers).json["publication"]
    assert queued_again == queued
    new_lease = lease()
    assert new_lease["id"] == retry_batch["id"] and new_lease["lease"] != retry_batch["lease"]
    publish_step(retry_batch, "heartbeat", {}, expected=409)
    observe(new_lease, 14, paired_pr=13)
    finished = client.get(status_path).json["publication"]
    assert finished["id"] == pub and finished["status"] == "published"
    assert finished["targets"]["transparent"]["receipt"] == merged_png
    assert finished["targets"]["original"]["receipt"]["sha256"] == result["outputs"]["original"]["sha256"]
    with store.transaction(read=True) as db:
        assert db.execute("SELECT COUNT(*) FROM people_publications").fetchone()[0] == 2
        assert db.execute("SELECT COUNT(*) FROM people_jobs").fetchone()[0] == 2
        assert db.execute("SELECT COUNT(*) FROM people_publication_batches").fetchone()[0] == 7
        history = [json.loads(row[0]) for row in db.execute("SELECT detail FROM people_publication_events WHERE publication=? ORDER BY id", (pub,))]
        assert {"kind": "original", "receipt": closed_receipt} in history
        assert {"kind": "transparent", "code": "publication_member_unavailable", "batch_id": transparent["id"]} in history


def test_automatic_batch_file_cap_handles_a_267_person_selection():
    from logscan_web.people_publication_batch import MAX_BYTES, MAX_FILES, partition

    items = [{"job_id": str(index), "path": f"A/Images/Person {index}.jpg", "bytes": 100_000} for index in range(267)]
    result = partition(items, MAX_FILES, MAX_BYTES)
    assert [len(group) for group in result] == [100, 100, 67]
    assert result == partition(reversed(items), MAX_FILES, MAX_BYTES)


def test_publication_batch_history_is_paginated_and_maintainer_only(console):
    app, store, _, _ = console
    client, _ = login(app)
    path = "/api/people/publications/batches"
    with store.transaction() as db:
        db.executemany(
            "INSERT INTO people_publication_batches (id,kind,created,status,pr) VALUES (?,?,?,?,?)",
            [(f"history-{i}", "original", i, "done", i + 1) for i in range(105)]
            + [
                ("superseded", "original", 105, "split", None),
                ("open", "transparent", 106, "watching", 106),
                ("closed", "original", 107, "closed", 107),
                ("conflict", "transparent", 108, "attention", None),
                ("queued", "original", 109, "queued", None),
            ],
        )

    history = client.get(path, query_string={"view": "history"}).json
    assert (history["page"], history["total_pages"], history["total"]) == (1, 11, 106)
    assert len(history["batches"]) == 10
    assert [batch["id"] for batch in history["batches"][:2]] == ["superseded", "history-104"]
    oldest = client.get(path, query_string={"view": "history", "page": 100}).json
    assert oldest["page"] == 11
    assert [batch["pr"] for batch in oldest["batches"]] == [6, 5, 4, 3, 2, 1]

    active = client.get(path, query_string={"view": "active", "page": 0}).json
    assert (active["page"], active["total_pages"], active["total"]) == (1, 1, 4)
    assert [batch["id"] for batch in active["batches"]] == ["queued", "conflict", "closed", "open"]
    assert active["batches"][-1]["created"] == 106
    assert len(client.get(path).json["batches"]) == 100
    assert client.get(path, query_string={"view": "unknown"}).status_code == 400
    contributor, _ = login(app, "111")
    assert contributor.get(path, query_string={"view": "history"}).status_code == 403
