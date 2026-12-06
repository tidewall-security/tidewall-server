# Operate native prompt assessment

For the pinned macOS arm64 Codex prompt preview, follow the
[Tidewall Collector Codex quickstart](https://github.com/tidewall-security/tidewall-collector/blob/main/docs/codex-quickstart.md).

Enable the native profile only for a policy with a supported input rule set. Tidewall freezes its effective report mode,
detector action, failure action, generic malicious-prompt detector, optional malicious and benign lists, and supported
access rules. An access rule can match the callback's application ID, `claude-code` or `codex-cli`.
Activation rejects unsupported controls.
Each decision records the semantic revision of its snapshot. Editing a rule, list, report mode or failure policy can
invalidate an in-flight decision. A fresh callback uses the updated snapshot with its existing eligible grant.

Changing the native profile configuration advances its configuration generation and invalidates grants bound to the
previous generation. Issuing a replacement session grant advances the grant generation and revokes the previous
capability. To withdraw capture for one session, revoke its grant with `DELETE /v1/native-prompt/grants/{grant_id}`. To
withdraw it across the policy, send `{"enabled":false}` to `PUT /v1/policies/{policy_id}/native-prompt` under
policy-scoped admin authorization.

## Connect the standalone classifier

Use the released standalone detector with its pinned base, tokenizer and adapter.
Reuse an existing verified model directory with
`python -m tidewall_lora.prepare --models-from "$MODEL_DIRECTORY" --state "$SERVICE_STATE" --device "$DEVICE"`.
The directory containing `service.json` and the generated key is private to the service operator.
Launch the detector with that config and check `/health/ready` before enabling the profile.
Configure the Server process with the following settings.

| Setting | Value |
| --- | --- |
| `NATIVE_CLASSIFIER_ORIGIN` | Exact classifier origin. Omit path, query and user info. Use HTTPS for remote service. |
| `NATIVE_CLASSIFIER_TENANT_ID` | The tenant UUID in the selected private service config. |
| `NATIVE_CLASSIFIER_KEY_FILE` | Absolute path to the protected bearer key file readable by the Server. |
| `NATIVE_CLASSIFIER_CA_FILE` | Optional trusted CA bundle for the selected HTTPS endpoint. |
| `NATIVE_CLASSIFIER_ALLOW_LOOPBACK_HTTP` | Set to true only for an explicitly selected literal loopback listener. |
| `NATIVE_CLASSIFIER_TIMEOUT_MS` | 1,200 ms by default, subject to the remaining callback budget. |

Allow only the Server to reach the classifier with its bearer. The device keeps its usual enrolled access credential and
the separately issued session capability. These carry no administrative, viewer or model-service authority.

## Grant capture for a selected session

| Agent and version | Native profile | Collector callback |
| --- | --- | --- |
| Claude Code 2.1.330 | `claude-code.user-prompt-submit.1` | `claude-hook` |
| Codex CLI 0.174.0 | `codex-cli.user-prompt-submit.1` | `codex-hook` |

For Codex, use `prepare-native-session --native-profile codex-cli.user-prompt-submit.1 --agent-version 0.174.0`
with the selected session and working directory. Preparing without `--native-profile` selects Claude.
Each grant and callback must match the prepared profile. Confirm the version of the executable used to run the hook
separately from the version configured in Collector.

Server migration `e5c8056fcde3` enables Codex storage. Downgrade to the previous schema requires a database with
only Claude native prompt grants and observations. A downgrade refuses to proceed while Codex rows exist.

1. A policy administrator sends `PUT /v1/policies/{policy_id}/native-prompt` with `{"enabled":true,"threshold":0.5}`.
   Record the returned generation and profile.
2. Enroll and approve the Collector. Prepare a fresh, explicitly selected native session and working directory with its
   installed CLI. Its first preparation returns a keyed session token.
3. Send the device ID, keyed session token, exact native profile and bounded TTL to `POST /v1/native-prompt/grants`
   under policy-scoped admin authorization. Hand the resulting metadata capability to the installed Collector through a
   protected descriptor.
4. Run a genuine metadata-only callback. Read its verified Server session ID. Issue a new session grant with
   `capture_allowed=true` and that ID. Import the grant with the explicit local `--capture` selection. Either permission
   can be withheld.
5. Revoke a grant with `DELETE /v1/native-prompt/grants/{grant_id}`. To stop local capture, prepare the same selected
   session without `--capture`. A new session or re-enrollment needs fresh bootstrap and consent.

The prompt travels only in the bounded inline decision, with one complete user message, up to 8,000 UTF-8 bytes and
1,024 templated production tokens. The ordinary metadata queue, raw guard retention, protected-content exports and
legacy Collector writes retain their existing contracts.

## Read the evidence

Open the native prompt detail in Sessions or read `GET /v1/agent-sessions/{session_id}/native-prompts` with an
authorized viewer. The committed assessment carries the pinned model identity and uncalibrated two-class score only when
inference succeeded. An access rule can deny without a model result. During a classifier failure the frozen policy
determines the Server action. If Tidewall cannot be reached in time, ordinary Collector fallback is exit zero and empty
stdout.

A prepared action describes the Server transaction. The separate reporter stages describe observed output, native
acknowledgement and controlled tool effect. Missing stages remain unknown. A native prevention claim requires the
correlated stdout, agent acknowledgement and complete zero-effect trace. The Collector checkout's
`docs/native-prompt-demo.md` describes the disposable loopback setup and the eight controlled cases. Each Server and
model instance should use its own private state during qualification.
