# Selected Codex transcript receiver

Send selected Codex CLI transcript metadata as UTF-8 JSON to
`POST /v2/collector/observations`. The server accepts version 2 batches with
1–32 rows and a body of at most 65,536 bytes. The closed observation contract
binds `codex-cli.transcript.1`, `codex-cli`, reported version `0.174.0`,
the pinned upstream revision and the transcript channel. The schema and
vectors specify the fields, eligible tuples and canonical digests.
[Wire schema](../contracts/codex_transcript_v2.json) ·
[Contract vectors](../contracts/codex_transcript_v2_vectors.json)

## Authorization and receipts

Use the access token for the approved `collector_write` enrollment named in
the batch. This capability covers the exact POST endpoint. Sessions reads
still require an authorized dashboard credential. The v1 observations and
heartbeat routes retain their existing request and receipt formats.

The receiver validates the entire batch before starting the write transaction.
An HTTP 422 wire refusal contains a single `code` of `unsupported_version`,
`invalid_envelope` or `invalid_row`. Unsupported media and oversized requests
receive HTTP 415 and 413 respectively.

A successful response contains the version 2 receipt with `enrollment_id`,
`batch_id` and one ordered result per submitted ordinal. The server commits
the batch transaction before sending the receipt. Accepted and duplicate rows
include their event IDs. Row conflicts and retired ordinals use the existing
rejection shape. Both observation endpoints share the enrollment high-water
mark. Continue its ordinal sequence when switching endpoint versions. After a
lost response, replay the same batch and ordinals to the same endpoint.

## Sessions and retention

Sessions shows the reported agent version and source profile, server receipt
time, recorded source time when present, positional provenance and coverage
gaps. `GET /v1/agent-sessions/{session_id}/observations` exposes
`source_profile` and `agent_version` for v2 rows. A linked call and result
share a pseudonymous `tool_call_correlation` scoped to the selected session.
Unlinked rows carry `null` for that field. Details omit the wire identity
tokens and retain the legacy `fixture_profile` shape for v1 rows.

The observations reflect what the selected transcript records. Native prompt
evidence and capture grants refer to a separate session identity. Selected
transcript events have assessment status `not_assessed` and produce no model
requests, guard interactions, policy decisions or operating-system execution
receipts.

The receiver retains metadata for 30 days from server receipt under the
existing collector lifecycle. Expiry removes detail and preserves enrollment
replay protection. Device deletion removes the enrollment's retained
collection data. Recovery requires approval of a new enrollment with its own
ordinal sequence.
