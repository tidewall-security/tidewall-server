"""Strict metadata wire types for the selected Codex transcript v2 contract."""

import hashlib
import json
from datetime import datetime
from typing import Annotated, Any, Literal, Self

from pydantic import Field, TypeAdapter, ValidationError, field_validator, model_validator

from app.agent_events import (
    _UUID4,
    MAX_BATCH_BYTES,
    Availability,
    Gap,
    Receipt,
    Transcript,
    WireError,
    _AdapterVersion,
    _batch_integrity_error,
    _check_json_depth,
    _HexToken,
    _PositiveCount,
    _reject_nonfinite,
    _SourceIdentity,
    _SourceTime,
    _unique_object,
    _UpstreamSHA,
    _WireModel,
    check_observation_size,
)

AGENT = "codex-cli"
AGENT_VERSION = "0.174.0"
PROFILE = "codex-cli.transcript.1"
VERSION = 2

_Version = Annotated[int, Field(ge=2, le=2)]
_Kind = Literal["session.start", "prompt", "tool.call", "tool.result", "sensor"]
_ToolName = Literal["exec_command", "write_stdin", "unknown"]
_TranscriptGap = Gap | Literal["duplicate_tool_call", "ambiguous_tool_result"]
_LINK_GAPS = {
    "missing_native_tool_call_id",
    "missing_tool_call",
    "duplicate_tool_call",
    "ambiguous_tool_result",
}
_SOURCE_KEY = TypeAdapter(_HexToken)


class TranscriptObservation(_WireModel):
    source: Transcript
    agent: Literal["codex-cli"]
    agent_version: Literal["0.174.0"]
    source_profile: Literal["codex-cli.transcript.1"]
    upstream_sha: _UpstreamSHA
    adapter_version: _AdapterVersion
    kind: _Kind
    availability: Availability
    gaps: Annotated[list[_TranscriptGap], Field(max_length=8)]
    native_session_token: _HexToken
    native_tool_call_token: _HexToken | None = None
    tool_name: _ToolName | None = None
    source_at: _SourceTime | None = None

    @field_validator("native_tool_call_token", "tool_name", "source_at")
    @classmethod
    def _omit_optional_values(cls, value: str | None) -> str:
        if value is None:
            raise ValueError("omit an absent field")
        return value

    @field_validator("source_at")
    @classmethod
    def _valid_source_time(cls, value: str) -> str:
        datetime.fromisoformat(value)
        return value

    @model_validator(mode="after")
    def _source_semantics(self) -> Self:
        gaps = set(self.gaps)
        if self.gaps != sorted(gaps):
            raise ValueError("gap codes must be unique and sorted")
        if "missing_native_session_id" in gaps or (self.kind == "sensor" and not gaps):
            raise ValueError("invalid gap for transcript kind")
        if "content_truncated" in gaps and self.availability != "truncated":
            raise ValueError("truncation gap requires truncated availability")
        if self.kind in {"session.start", "sensor"} and self.source.record_origin != "parser_generated":
            raise ValueError("kind requires parser-generated provenance")

        link_gaps = gaps & _LINK_GAPS
        if self.kind not in {"tool.call", "tool.result"}:
            if self.native_tool_call_token is not None or self.tool_name is not None or link_gaps:
                raise ValueError("kind cannot carry tool linkage")
        else:
            if self.tool_name == "unknown" and "unsupported_content" not in gaps:
                raise ValueError("unknown tool requires an unsupported-content gap")
            if self.native_tool_call_token is not None:
                if link_gaps:
                    raise ValueError("tool token contradicts linkage gaps")
            elif self.kind == "tool.call":
                if link_gaps not in ({"missing_native_tool_call_id"}, {"duplicate_tool_call"}):
                    raise ValueError("unlinked call requires a call gap")
            elif self.tool_name is not None or link_gaps not in (
                {"missing_tool_call"},
                {"missing_native_tool_call_id", "missing_tool_call"},
                {"ambiguous_tool_result"},
            ):
                raise ValueError("unlinked result requires a result gap and forbids a tool name")
        return self

    @property
    def source_key(self) -> str:
        return self.source.parser_observation_token


class TranscriptRow(_WireModel):
    ordinal: _PositiveCount
    observation: TranscriptObservation


class TranscriptBatch(_WireModel):
    version: _Version
    enrollment_id: _UUID4
    batch_id: _UUID4
    rows: Annotated[list[TranscriptRow], Field(min_length=1, max_length=32)]

    @model_validator(mode="after")
    def _unique_ordered_rows(self) -> Self:
        error = _batch_integrity_error(
            (row.ordinal, (AGENT, "transcript", row.observation.source_key)) for row in self.rows
        )
        if error is not None:
            raise ValueError(error)
        return self


class TranscriptReceipt(Receipt):
    version: _Version


def canonical_observation_bytes(value: TranscriptObservation) -> bytes:
    return json.dumps(
        value.model_dump(mode="json", exclude_unset=True),
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")


def observation_digest(value: TranscriptObservation) -> str:
    return hashlib.sha256(canonical_observation_bytes(value)).hexdigest()


def _decode_envelope(data: bytes) -> dict[str, Any]:
    if type(data) is not bytes or len(data) > MAX_BATCH_BYTES:
        raise WireError("invalid_envelope")
    try:
        text = data.decode("utf-8")
        _check_json_depth(text)
        value = json.loads(text, object_pairs_hook=_unique_object, parse_constant=_reject_nonfinite)
    except ValueError:
        pass
    else:
        if isinstance(value, dict) and type(value.get("version")) is int:
            if value["version"] != VERSION:
                raise WireError("unsupported_version")
            return value
    raise WireError("invalid_envelope")


def _read_source_identity(observation: object) -> _SourceIdentity | None:
    if not isinstance(observation, dict) or observation.get("agent") != AGENT:
        return None
    source = observation.get("source")
    if not isinstance(source, dict) or source.get("channel") != "transcript":
        return None
    try:
        key = _SOURCE_KEY.validate_python(source.get("parser_observation_token"), strict=True)
    except ValidationError:
        return None
    return AGENT, "transcript", key


def parse_transcript_batch(data: bytes) -> TranscriptBatch:
    """Decode a bounded v2 request, returning only closed refusal codes."""
    envelope = _decode_envelope(data)
    try:
        batch = TranscriptBatch.model_validate(envelope)
    except ValidationError as error:
        code = "invalid_envelope"
        for issue in error.errors(include_input=False, include_context=False, include_url=False):
            location = issue["loc"]
            if len(location) < 3 or location[0] != "rows" or location[2] != "observation":
                break
        else:
            # Invalid row contents skip the batch's after-validator. Still refuse
            # broken ordering and repeated source keys at the envelope boundary.
            rows = ((row["ordinal"], _read_source_identity(row.get("observation"))) for row in envelope["rows"])
            if _batch_integrity_error(rows) is None:
                code = "invalid_row"
    else:
        for row in batch.rows:
            check_observation_size(canonical_observation_bytes(row.observation))
        return batch
    raise WireError(code)
