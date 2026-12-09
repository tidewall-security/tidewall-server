# Investigate a selected Codex session

An approved Collector 1.1.0 device can upload metadata from one explicitly
selected, completed Codex CLI 0.174.0 rollout. Approve the device through the
existing confirmation-code flow. The operator supplies the rollout to the
Collector, imports it locally and then runs `ship`. The Server accepts
selected observations at `POST /v2/collector/observations`. Existing fixture
batches and the device heartbeat continue to use their v1 endpoints.
See the [wire contract](../collector-wire-v2.md) and
[Collector README](https://github.com/tidewall-security/tidewall-collector).

Open **Sessions** under the device's policy. The selected transcript shows
its source profile, reported agent version, observation kinds, source and
receipt times, positional provenance and coverage gaps. A matching recorded
call correlation links a tool invocation to its result within this session.
An unknown tool keeps its coverage gap. Missing source times stay absent.
The file supplies the native IDs and CLI version. A recorded invocation
does not verify a filesystem effect, classifier decision or policy block.
Native prompt sessions have independent identities and capture grants.

A retry may replay an already committed batch. The Server returns a fresh
receipt for the submitted batch. Previously stored rows receive a duplicate
outcome with their original event IDs. Install the compatible Server before
sending selected transcript rows. An older receiver can refuse the request
and the Collector keeps the metadata for retry. Read access remains
policy-scoped. Revoke the device to stop its writes. Local offboarding
erases the device's queue and key, while Server history follows the existing
deletion and same-installation recovery operations. The source file remains
under its owner's control.
