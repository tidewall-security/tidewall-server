import copy
import json
from pathlib import Path

import pytest

from app import agent_events

CONTRACTS = Path(__file__).resolve().parents[1] / "contracts"
VECTORS = json.loads((CONTRACTS / "codex_transcript_v2_vectors.json").read_text())
SCHEMA = json.loads((CONTRACTS / "codex_transcript_v2.json").read_text())
EXAMPLES = {entry["name"]: entry["observation"] for entry in VECTORS["observations"]}
ENROLLMENT = VECTORS["receipt"]["body"]["enrollment_id"]
BATCH = VECTORS["receipt"]["body"]["batch_id"]


@pytest.fixture
def wire():
    from app import agent_transcripts

    return agent_transcripts


def body(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":")).encode()


def batch(*observations):
    return {
        "version": 2,
        "enrollment_id": ENROLLMENT,
        "batch_id": BATCH,
        "rows": [
            {"ordinal": ordinal, "observation": observation}
            for ordinal, observation in enumerate(observations, start=40)
        ],
    }


def changed_observation(vector):
    observation = copy.deepcopy(EXAMPLES[vector["base"]])
    for field, value in vector["set"].items():
        target, _, nested = field.partition(".")
        if nested:
            observation[target][nested] = value
        else:
            observation[target] = value
    for key in vector["remove"]:
        observation.pop(key)
    return observation


@pytest.mark.parametrize("vector", VECTORS["observations"], ids=lambda entry: entry["name"])
def test_wire_roundtrip_preserves_omitted_fields_time_and_canonical_digest(wire, vector):
    encoded = body(batch(vector["observation"]))
    parsed = wire.parse_transcript_batch(encoded)
    assert isinstance(parsed, wire.TranscriptBatch)
    observation = parsed.rows[0].observation
    assert observation.source_key == vector["observation"]["source"]["parser_observation_token"]
    assert observation.model_dump(mode="json", exclude_unset=True) == vector["observation"]
    assert wire.canonical_observation_bytes(observation) == vector["canonical"].encode("ascii")
    assert wire.observation_digest(observation) == vector["sha256"]


@pytest.mark.parametrize("vector", VECTORS["invalid_observations"], ids=lambda entry: entry["name"])
def test_tuple_and_nested_conflicts_have_a_sanitized_invalid_row(wire, vector):
    with pytest.raises(agent_events.WireError, match="^invalid_row$") as error:
        wire.parse_transcript_batch(body(batch(changed_observation(vector))))
    assert error.value.__context__ is None and error.value.__cause__ is None


def test_receipt_retains_v1_outcome_shapes_at_version_two(wire):
    value = VECTORS["receipt"]["body"]
    assert wire.TranscriptReceipt.model_validate(value).model_dump(mode="json") == value


@pytest.mark.parametrize("value", [1, True, 2.0, "2"])
def test_batch_never_coerces_versions_and_v1_remains_separate(wire, value):
    with pytest.raises(agent_events.WireError) as error:
        wire.parse_transcript_batch(body(batch(EXAMPLES["session_start"]) | {"version": value}))
    assert error.value.code == ("unsupported_version" if value == 1 and type(value) is int else "invalid_envelope")
    with pytest.raises(agent_events.WireError, match="^unsupported_version$"):
        agent_events.parse_batch(body(batch(EXAMPLES["session_start"])))


def test_batch_is_bounded_in_bytes_and_rows(wire):
    blank = batch(EXAMPLES["session_start"])
    data = body(blank)
    assert wire.parse_transcript_batch(data + b" " * (65536 - len(data))).version == 2
    with pytest.raises(agent_events.WireError, match="^invalid_envelope$"):
        wire.parse_transcript_batch(data + b" " * (65537 - len(data)))
    observations = [
        EXAMPLES["session_start"]
        | {"source": EXAMPLES["session_start"]["source"] | {"parser_observation_token": f"{index:064x}"}}
        for index in range(33)
    ]
    assert len(wire.parse_transcript_batch(body(batch(*observations[:32]))).rows) == 32
    with pytest.raises(agent_events.WireError, match="^invalid_envelope$"):
        wire.parse_transcript_batch(body(batch(*observations)))


@pytest.mark.parametrize("fault", ["ordinal", "source", "duplicate_json_key"])
def test_batch_framing_and_integrity_take_precedence_over_bad_row(wire, fault):
    envelope = batch(EXAMPLES["session_start"], copy.deepcopy(EXAMPLES["native_record_prompt"]))
    second = envelope["rows"][1]
    second["observation"]["content"] = "private-canary"
    if fault == "ordinal":
        second["ordinal"] = 40
    if fault == "source":
        second["observation"]["source"]["parser_observation_token"] = EXAMPLES["session_start"]["source"][
            "parser_observation_token"
        ]
    data = body(envelope)
    if fault == "duplicate_json_key":
        data = data.replace(b'"ordinal":41', b'"ordinal":41,"ordinal":42')
    with pytest.raises(agent_events.WireError, match="^invalid_envelope$"):
        wire.parse_transcript_batch(data)


def test_published_schema_accepts_wire_vectors():
    from jsonschema import Draft202012Validator

    Draft202012Validator.check_schema(SCHEMA)
    receipt_validator = Draft202012Validator(SCHEMA | {"$ref": "#/$defs/TranscriptReceipt"})
    batch_validator = Draft202012Validator(SCHEMA)
    receipt_validator.validate(VECTORS["receipt"]["body"])
    for example in EXAMPLES.values():
        batch_validator.validate(batch(example))


@pytest.mark.parametrize(
    "vector",
    [
        vector
        for vector in VECTORS["invalid_observations"]
        # Calendar validity and sorted array order are semantic DTO checks.
        if vector["name"] not in ("invalid_calendar_time", "unordered_gap")
    ],
    ids=lambda entry: entry["name"],
)
def test_published_schema_rejects_disallowed_observations(vector):
    from jsonschema import Draft202012Validator

    assert not Draft202012Validator(SCHEMA).is_valid(batch(changed_observation(vector)))
