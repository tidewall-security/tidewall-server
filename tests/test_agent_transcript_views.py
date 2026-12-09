"""Retained selected-source metadata and native prompt evidence stay separately scoped."""

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.db.models import AgentObservation, AgentSession, CollectorProgress, Device
from tests import test_native_prompt_grants as native_fixtures
from tests.test_agent_event_ingest import DEVICE, EVENTS, batch, counts, observation, provision
from tests.test_agent_session_routes import SESSIONS, read
from tests.test_agent_transcript_ingest import TRANSCRIPTS, transcript, transcript_batch
from tests.test_content_api import _key
from tests.test_native_prompt_grants import CAP, GRANT, OBS, enable

fleet = native_fixtures.fleet
store = native_fixtures.store
CODEX_PROFILE = "codex-cli.user-prompt-submit.1"


def _transcript_receipt(client, writer, *rows, device=DEVICE):
    response = client.post(TRANSCRIPTS, headers=writer, json=transcript_batch(*rows, device=device))
    assert response.status_code == 200, response.text
    return response.json()["results"]


def _observation_path(session_id):
    return f"{SESSIONS}/{session_id}/observations"


@pytest.mark.parametrize("native_first", [False, True])
def test_identical_codex_wire_session_token_cannot_join_native_or_authorize_capture(fleet, native_first):
    client, writer, sessions, principal, keys, admin = fleet
    enable(fleet)
    token = "a" * 64
    metadata = {
        "version": 1,
        "occurrence_id": str(uuid4()),
        "agent": "codex-cli",
        "native_profile": CODEX_PROFILE,
        "agent_version": "0.174.0",
        "session_token": token,
    }
    grant_request = {
        "device_id": principal.device_id,
        "native_profile": CODEX_PROFILE,
        "session_token": token,
        "ttl_seconds": 1800,
    }

    def native_session():
        grant = client.post(GRANT, headers=admin, json=grant_request)
        assert grant.status_code == 201, grant.text
        response = client.post(OBS, headers=writer | {CAP: grant.json()["capability"]}, json=metadata)
        assert response.status_code == 200, response.text
        return response.json()["session_id"]

    native_id = native_session() if native_first else None
    (receipt,) = _transcript_receipt(client, writer, (1, transcript(native_session_token=token)))
    with sessions() as db:
        transcript_id = db.get(AgentObservation, receipt["event_id"]).session_id
    reader = keys["viewer", "A"]
    listed = read(client, SESSIONS, reader)["items"]

    def capture_for(session_id):
        return client.post(
            GRANT, headers=admin, json=grant_request | {"capture_allowed": True, "session_id": session_id}
        )

    # Refuse both with and without coexisting native evidence for the same claimed token.
    assert capture_for(transcript_id).status_code == 403
    if not native_first:
        native_id = native_session()
        assert capture_for(transcript_id).status_code == 403
    assert native_id != transcript_id
    assert capture_for(native_id).status_code == 201
    with sessions() as db:
        assert db.get(AgentSession, native_id).native_session_token == token
        encoded = db.get(AgentSession, transcript_id).native_session_token
        assert encoded == "ct1.qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo" and len(encoded) == 47

    selected = read(client, _observation_path(transcript_id), reader)
    assert selected["items"][0]["source_profile"] == "codex-cli.transcript.1"
    assert read(client, _observation_path(native_id), reader)["items"] == []
    assert read(client, f"{SESSIONS}/{transcript_id}/native-prompts", reader)["items"] == []
    assert len(read(client, f"{SESSIONS}/{native_id}/native-prompts", reader)["items"]) == 1
    assert encoded not in str(selected) + str(listed)
    assert token not in str(selected) + str(listed)


def test_scoped_reads_keep_fixture_shape_and_report_selected_transcript_provenance(store):
    client, writer, sessions, _ = store

    class UnexpectedAssessment:
        async def assess(self, *_args, **_kwargs):
            pytest.fail("Transcript collection requested prompt assessment")

    client.app.state.prompt_classifier_client = UnexpectedAssessment()
    assert client.post(EVENTS, headers=writer, json=batch((1, observation()))).status_code == 200
    names = ("session_start", "qualified_invocation", "qualified_result", "orphan_result", "unsupported_sensor")
    _transcript_receipt(client, writer, *((ordinal, transcript(name)) for ordinal, name in enumerate(names, start=2)))
    reader = _key(sessions, policy_id="A")
    visible = {r["agent"]: r for r in read(client, SESSIONS, reader)["items"]}
    legacy = read(client, _observation_path(visible["claude-code"]["session_id"]), reader)["items"][0]
    assert set(legacy) == {
        "event_id",
        "session_id",
        "device_id",
        "policy_id",
        "agent",
        "agent_version",
        "fixture_profile",
        "adapter_version",
        "upstream_sha",
        "kind",
        "channel",
        "received_at",
        "source_at",
        "availability",
        "gaps",
        "assessment_status",
        "tool_name",
        "provenance",
    }
    assert legacy["fixture_profile"] == "claude-fixture-v1" and legacy["agent_version"] == "unknown"
    selected_id = visible["codex-cli"]["session_id"]
    assert visible["codex-cli"]["observation_count"] == 5
    path = _observation_path(selected_id)
    rows = read(client, path, reader)["items"]
    assert len(rows) == 5
    for row in rows:
        assert row["source_profile"] == "codex-cli.transcript.1" and row["agent_version"] == "0.174.0"
        assert "fixture_profile" not in row
        assert row["assessment_status"] == "not_assessed"
        assert row["received_at"].endswith("Z") and row["provenance"]["record_origin"] == "parser_generated"
    start = next(row for row in rows if row["kind"] == "session.start")
    call = next(row for row in rows if row["kind"] == "tool.call")
    result = next(row for row in rows if row["kind"] == "tool.result" and not row["gaps"])
    orphan = next(row for row in rows if row["gaps"] == ["missing_tool_call"])
    assert start["source_at"] == "2026-12-08T04:05:06.123Z"
    assert result["source_at"] is None
    assert call["tool_name"] == result["tool_name"] == "exec_command"
    correlation = call["tool_call_correlation"]
    assert correlation == result["tool_call_correlation"] and len(correlation) == 64
    assert orphan["tool_call_correlation"] is None and orphan["tool_name"] is None
    assert any(row["kind"] == "sensor" and row["gaps"] == ["unsupported_content"] for row in rows)
    source = transcript("qualified_invocation")
    hidden = [source["native_session_token"], source["native_tool_call_token"]]
    hidden.extend(value for key, value in source["source"].items() if key.endswith("_token"))
    assert all(value not in str(rows) for value in hidden)

    other = str(uuid4())
    other_writer, _ = provision(sessions, other)
    with sessions.begin() as db:
        db.get(Device, other).policy_id = "B"
    _transcript_receipt(client, other_writer, (1, source), device=other)
    foreign = _key(sessions, policy_id="B")
    (other_session,) = read(client, SESSIONS, foreign)["items"]
    (other_call,) = read(client, _observation_path(other_session["session_id"]), foreign)["items"]
    assert other_call["tool_call_correlation"] != correlation
    assert client.get(path, headers=foreign).status_code == 404
    assert client.get(path, headers=writer).status_code == 403
    assert (
        counts(
            sessions,
            (
                "interactions",
                "interaction_contents",
                "native_prompt_observations",
                "native_prompt_decisions",
                "native_prompt_assessments",
                "native_prompt_deliveries",
                "activity_log",
            ),
        )
        == [0] * 7
    )


def test_transcript_expiry_and_device_deletion_remove_evidence_but_expiry_keeps_high_water(store):
    from app.agent_transcripts import TranscriptBatch
    from app.services.agent_event_service import ingest
    from app.services.collection_retention import purge_collection

    client, writer, sessions, principal = store
    payload = transcript_batch((1, transcript(source_at="2099-02-04T00:00:00Z")))
    now = datetime.now(UTC)
    with sessions() as db:
        receipt = ingest(db, principal, TranscriptBatch.model_validate(payload), lambda: now - timedelta(days=31))
        assert receipt.version == 2
        assert receipt.results[0].outcome == "accepted"
        expired_id = db.scalar(select(AgentSession.session_id))
    reader = _key(sessions, policy_id="A")
    assert read(client, SESSIONS, reader)["items"] == []
    assert client.get(_observation_path(expired_id), headers=reader).status_code == 404
    with sessions() as db:
        assert purge_collection(db, now) == 3
        assert db.get(CollectorProgress, DEVICE).high_water == 1
    expired = client.post(TRANSCRIPTS, headers=writer, json=payload)
    assert expired.json()["results"][0]["reason"] == "retired_ordinal"
    _transcript_receipt(client, writer, (2, payload["rows"][0]["observation"]))
    (fresh,) = read(client, SESSIONS, reader)["items"]
    assert fresh["session_id"] != expired_id
    admin = _key(sessions, role="admin", policy_id="A")
    device_path = f"/v1/devices/{DEVICE}"
    assert client.patch(device_path, headers=admin, json={"status": "revoked"}).status_code == 200
    assert client.delete(device_path, headers=admin).status_code == 204
    assert client.post(TRANSCRIPTS, headers=writer, json=payload).status_code == 401
    assert counts(sessions) == [0, 0, 0, 0]
    assert client.get(_observation_path(fresh["session_id"]), headers=reader).status_code == 404
