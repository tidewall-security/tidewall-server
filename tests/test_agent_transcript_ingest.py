"""Selected Codex transcript writes through a real HTTP app and SQLite database."""

import asyncio
import copy
import json
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from threading import Barrier
from uuid import uuid4

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, text

from app.db.models import AccessToken, AgentObservation, CollectorProgress, Device
from tests.test_agent_event_ingest import (
    DEVICE,
    EVENTS,
    batch,
    collector_store_fixture,
    counts,
    observation,
    provision,
)
from tests.test_agent_transcript_contract import EXAMPLES, VECTORS
from tests.test_collector_identity import approve, bearer, enrol, register
from tests.test_content_api import _key

store = collector_store_fixture
TRANSCRIPTS = "/v2/collector/observations"


def transcript(name="session_start", **overrides):
    return copy.deepcopy(EXAMPLES[name]) | overrides


def transcript_batch(*rows, device=DEVICE):
    return batch(*rows, device=device) | {"version": 2}


def _receipt(client, headers, body, path=TRANSCRIPTS):
    response = client.post(path, headers=headers, json=body)
    assert response.status_code == 200, response.text
    receipt = response.json()
    assert set(receipt) == {"version", "enrollment_id", "batch_id", "results"}
    assert receipt["version"] == body["version"]
    assert receipt["enrollment_id"] == body["enrollment_id"]
    assert receipt["batch_id"] == body["batch_id"]
    return receipt["results"]


def test_transcript_receipts_share_legacy_ordinals_and_preserve_canonical_bytes(store):
    client, writer, sessions, _ = store
    legacy = observation()
    start, call, result = (transcript(name) for name in ("session_start", "qualified_invocation", "qualified_result"))
    (old,) = _receipt(client, writer, batch((2, legacy)), EVENTS)
    (retired, occupied, accepted) = _receipt(client, writer, transcript_batch((1, call), (2, result), (3, start)))
    assert (retired["reason"], occupied["reason"]) == ("retired_ordinal", "identity_conflict")
    vector = VECTORS["observations"][0]
    assert accepted == {
        "ordinal": 3,
        "digest": vector["sha256"],
        "outcome": "accepted",
        "event_id": accepted["event_id"],
    }
    changed = start | {"availability": "truncated", "gaps": ["content_truncated"]}
    (duplicate,) = _receipt(client, writer, transcript_batch((3, start)))
    assert duplicate == accepted | {"outcome": "duplicate"}
    retry = transcript_batch((4, changed), (5, call), (6, result))
    conflict, added_call, added_result = _receipt(client, writer, retry)
    assert conflict["outcome"] == "rejected" and conflict["reason"] == "identity_conflict"
    assert added_call["outcome"] == added_result["outcome"] == "accepted"
    replay = _receipt(client, writer, retry)
    assert replay == [conflict, added_call | {"outcome": "duplicate"}, added_result | {"outcome": "duplicate"}]
    (repeat_source,) = _receipt(client, writer, transcript_batch((7, start)))
    assert repeat_source == duplicate | {"ordinal": 7}
    (legacy_conflict, legacy_duplicate) = _receipt(client, writer, batch((5, observation(1)), (8, legacy)), EVENTS)
    assert legacy_conflict["reason"] == "identity_conflict"
    assert legacy_duplicate == old | {"ordinal": 8, "outcome": "duplicate"}
    other = str(uuid4())
    other_writer, _ = provision(sessions, other)
    (independent,) = _receipt(client, other_writer, transcript_batch((1, start), device=other))
    assert independent["outcome"] == "accepted" and independent["event_id"] != accepted["event_id"]
    with sessions() as db:
        stored = db.get(AgentObservation, accepted["event_id"])
        assert stored.observation_json == vector["canonical"]
        assert stored.digest == vector["sha256"]
        assert db.get(CollectorProgress, DEVICE).high_water == 8
        assert db.get(CollectorProgress, other).high_water == 1


def test_transcript_route_is_exact_and_uses_only_approved_collector_authority(store, monkeypatch):
    client, writer, sessions, _ = store
    path_variants = (
        "/v1/guard",
        "/v2/collector/observations/",
        "/v2/collector/observations/extra",
        "/v2/collector/heartbeat",
        "/v3/collector/observations",
        "/v1/agent-sessions",
        "/v1/agents",
    )
    payload = transcript_batch((1, transcript()))
    for method in ("GET", "HEAD", "PATCH", "PUT", "DELETE", "OPTIONS"):
        assert client.request(method, TRANSCRIPTS, headers=writer).status_code == 403
    for path in path_variants:
        assert client.post(path, headers=writer, json=payload, follow_redirects=False).status_code == 403
    assert client.post(TRANSCRIPTS, json=payload).status_code == 401
    assert client.post(TRANSCRIPTS, headers=writer, json={"version": 2}).status_code == 422
    admin = _key(sessions, role="admin", policy_id="A")
    with monkeypatch.context() as patch:

        async def unexpected_body(*args):
            pytest.fail("unapproved principal reached the transcript body reader")

        patch.setattr("app.routes.collector_ingest._body", unexpected_body)
        assert client.post(TRANSCRIPTS, headers=admin, content=b"{").status_code == 403
    assert client.post(TRANSCRIPTS, headers=writer, json=payload | {"enrollment_id": str(uuid4())}).status_code == 403
    with sessions.begin() as db:
        row = db.get(Device, DEVICE)
        row.collector_approved_at = None
    assert client.post(TRANSCRIPTS, headers=writer, json=payload).status_code == 401
    with sessions.begin() as db:
        row = db.get(Device, DEVICE)
        row.collector_approved_at = datetime.now(UTC)
        row.purpose = "guard_device"
    assert client.post(TRANSCRIPTS, headers=writer, json=payload).status_code == 403
    assert counts(sessions) == [0, 0, 0, 0]


@pytest.mark.parametrize(
    ("path", "payload", "code"),
    [
        (TRANSCRIPTS, batch((1, observation())), "unsupported_version"),
        (EVENTS, transcript_batch((1, transcript())), "unsupported_version"),
        (TRANSCRIPTS, transcript_batch((1, transcript())) | {"version": "2"}, "invalid_envelope"),
        (TRANSCRIPTS, transcript_batch((1, transcript(source_profile="synthetic-private-path"))), "invalid_row"),
        (TRANSCRIPTS, transcript_batch((1, transcript(agent_version="synthetic-private-version"))), "invalid_row"),
        (TRANSCRIPTS, transcript_batch((1, transcript()), (2, transcript())), "invalid_envelope"),
        (
            TRANSCRIPTS,
            transcript_batch(
                (1, transcript()), (2, transcript("qualified_invocation", arguments="synthetic-private-body"))
            ),
            "invalid_row",
        ),
    ],
)
def test_transcript_refusals_are_closed_and_never_admit_a_prefix(store, caplog, path, payload, code):
    client, writer, sessions, _ = store
    response = client.post(path, headers=writer, json=payload)
    assert response.status_code == 422
    assert response.json() == {"code": code}
    assert counts(sessions) == [0, 0, 0, 0]
    assert "synthetic-private" not in response.text + caplog.text


def test_transcript_representation_and_body_cap_are_checked_before_writing(store):
    client, writer, sessions, _ = store
    for media, encoding in (
        ("text/plain", "identity"),
        ("application/json", "gzip"),
        ("application/json;charset=latin-1", "identity"),
    ):
        response = client.post(
            TRANSCRIPTS, headers=writer | {"Content-Type": media, "Content-Encoding": encoding}, content=b"{}"
        )
        assert response.status_code == 415

    async def stream():
        yield b" " * 65_536
        yield b"x"
        raise AssertionError("read after the first over-budget chunk")

    async def post_stream():
        async with AsyncClient(transport=ASGITransport(app=client.app), base_url="http://test") as transport:
            return await transport.post(
                TRANSCRIPTS, headers=writer | {"Content-Type": "application/json"}, content=stream()
            )

    assert asyncio.run(post_stream()).status_code == 413
    assert counts(sessions) == [0, 0, 0, 0]


def test_transcript_rechecks_device_approval_after_reading_the_body(store):
    client, writer, sessions, _ = store

    def body():
        with sessions.begin() as db:
            db.get(Device, DEVICE).collector_approved_at = None
        yield json.dumps(transcript_batch((1, transcript()))).encode()

    response = client.post(TRANSCRIPTS, headers=writer | {"Content-Type": "application/json"}, content=body())
    assert response.status_code == 401 and "results" not in response.json()
    with sessions() as db:
        assert db.get(Device, DEVICE).collector_approved_at is None
    assert counts(sessions) == [0, 0, 0, 0]


def test_transcript_storage_failure_rolls_back_the_batch_and_sanitizes_retry(store):
    client, writer, sessions, _ = store
    payload = transcript_batch((1, transcript()), (2, transcript("qualified_invocation")))
    with sessions.begin() as db:
        db.execute(
            text(
                "CREATE TRIGGER injected_failure BEFORE INSERT ON collector_outcomes "
                "WHEN NEW.ordinal=2 BEGIN SELECT RAISE(ABORT,'synthetic-private-storage'); END"
            )
        )
    response = client.post(TRANSCRIPTS, headers=writer, json=payload)
    assert response.status_code == 503
    assert response.headers["Retry-After"] == "1"
    assert "results" not in response.json() and "synthetic-private-storage" not in response.text
    assert counts(sessions) == [0, 0, 0, 0]
    with sessions.begin() as db:
        db.execute(text("DROP TRIGGER injected_failure"))
    assert [r["outcome"] for r in _receipt(client, writer, payload)] == ["accepted", "accepted"]


def test_transcript_simultaneous_submissions_commit_before_receipt(store):
    client, writer, sessions, _ = store
    barrier = Barrier(2)
    payload = transcript_batch((1, transcript()))

    def post():
        barrier.wait(timeout=5)
        (result,) = _receipt(client, writer, payload)
        with sessions() as db:
            assert db.scalar(select(AgentObservation.event_id)) == result["event_id"]
        return result

    with ThreadPoolExecutor(max_workers=2) as pool:
        requests = [pool.submit(post) for _ in range(2)]
        results = [future.result() for future in requests]
    assert {r["outcome"] for r in results} == {"accepted", "duplicate"}
    assert results[0]["event_id"] == results[1]["event_id"]
    assert counts(sessions) == [1, 1, 1, 1]


def test_transcript_requires_a_current_access_token(store):
    client, writer, sessions, _ = store
    payload = transcript_batch((1, transcript()))
    with sessions.begin() as db:
        db.scalars(select(AccessToken).where(AccessToken.device_id == DEVICE)).one().expires_at = datetime(2000, 1, 1)
    assert client.post(TRANSCRIPTS, headers=writer, json=payload).status_code == 401
    assert counts(sessions) == [0, 0, 0, 0]


def test_recovered_collector_cannot_adopt_deleted_enrollment_transcript_rows(store):
    client, _, sessions, _ = store
    admin = _key(sessions, role="admin", policy_id="A")["Authorization"].removeprefix("Bearer ")
    install = str(uuid4())
    tok = register(client, admin, policy="A").json()["token"]
    original = enrol(client, tok, install).json()["result"]
    assert approve(client, admin, original).status_code == 200
    device = original["device_id"]
    old_writer = bearer(original["access_token"]["token"])
    old_payload = transcript_batch((1, transcript()), device=device)
    (old_event,) = _receipt(client, old_writer, old_payload)

    path = f"/v1/devices/{device}"
    assert client.patch(path, headers=bearer(admin), json={"status": "revoked"}).status_code == 200
    assert client.delete(path, headers=bearer(admin)).status_code == 204
    assert counts(sessions) == [0, 0, 0, 0]
    recovery = client.post(f"{path}/authorise-recovery", headers=bearer(admin)).json()["recovery_secret"]
    fresh = register(client, admin, policy="A").json()["token"]
    replacement = enrol(client, fresh, install, recovery_secret=recovery).json()["result"]
    new_device = replacement["device_id"]
    assert new_device != device and approve(client, admin, replacement).status_code == 200
    new_writer = bearer(replacement["access_token"]["token"])
    assert client.post(TRANSCRIPTS, headers=new_writer, json=old_payload).status_code == 403
    assert client.post(TRANSCRIPTS, headers=old_writer, json=old_payload).status_code == 401
    assert counts(sessions) == [0, 0, 0, 0]
    (new_event,) = _receipt(client, new_writer, transcript_batch((1, transcript()), device=new_device))
    assert new_event["outcome"] == "accepted" and new_event["event_id"] != old_event["event_id"]
