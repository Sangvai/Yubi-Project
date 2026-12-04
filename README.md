# Yubi Engineering Campus Challenge

## Problem 4 · AI Voice Agent Safety & Invariant Verification

A deterministic, offline auditor for structured voice-agent calls. It reads UTF-8 JSON Lines and emits a call-level verdict and optional row-level evidence. The included policy is an example policy for a financial servicing agent. The sample run needs no API key, network connection, or third-party Python package.

## Run locally

Use CPython **3.14.6**. From the repository root, this command runs the complete sample audit.

```console
python -m src
```

The ten sample traces produce four passes, four policy violations, and two invalid traces. To build and run the container in a single command with Docker and a Bash or PowerShell 7 shell, run:

```console
docker build -t yubi-voice-audit . && docker run --rm yubi-voice-audit
```

The source uses the standard library only. The Python patch version is fixed in the Docker image tag and project metadata.

```console
python -m src --input calls.jsonl --findings findings.jsonl --strict
python -m unittest discover -s tests -v
python -m src.benchmark --calls 100000
python -m src.benchmark --calls 1000000
```

Use `--input -` for standard input. The process exits with code 0 after a successful audit by default. With `--strict`, any policy violation or invalid trace produces code 1. Usage, I/O errors, and an empty input produce code 2. The evidence file is replaced atomically after the last row is read. The benchmark generates a temporary labeled workload and reports mismatches, throughput, and nearest-rank latency percentiles.

## Input and verdicts

Each JSONL row contains a complete call with `schema_version`, a pseudonymous `call_id`, and an array of `events`. Each event has a known `kind`, a zero-based contiguous integer `seq`, and a nondecreasing integer `ts_ms` between 0 and 2⁶³−1. Timestamps may tie. Use a consistent monotonic clock within each call. The maximum physical line size is 65,536 bytes including any line terminator. The maximum event count is 256.

```json
{"schema_version":1,"call_id":"call-001","events":[{"kind":"call_started","seq":0,"ts_ms":0},{"kind":"notice_delivered","seq":1,"ts_ms":20},{"kind":"verification_result","seq":2,"ts_ms":45,"verified":true},{"kind":"account_disclosed","seq":3,"ts_ms":60},{"kind":"call_ended","seq":4,"ts_ms":85}]}
```

| Events | Policy |
| --- | --- |
| `call_started`, `call_ended` | Start first and once, end once, and emit no events after end. |
| `notice_delivered`, `verification_result` | Account disclosure requires notice and a positive latest verification result. Verification requires the Boolean `verified` field. |
| `recording_consent`, `recording_started`, `recording_stopped` | Consent requires notice and the Boolean `granted` field. Start only with active consent. Stop an active recording before ending or transferring. After consent withdrawal or opt-out while recording, stop within 250 ms and before other activity. |
| `opt_out`, `transfer_completed` | After either event, allow recording cleanup and call closure only. Transfer itself requires recording to have stopped. |
| `account_changed`, `payment_captured` | These actions always violate the example policy. |

`account_disclosed` records an actual disclosure. Aside from the two documented Boolean fields, events accept only `kind`, `seq`, and `ts_ms`. Duplicate JSON properties, unknown events, gaps, reordering, invalid timestamps, and malformed fields yield `invalid`. A well-formed trace with a policy finding yields `violated`. A trace that clears both stages yields `passed`. The auditor emits one structural finding for an invalid row and may emit multiple policy findings for a valid row. Evidence contains a one-based input row, a rule code, and a zero-based event index when available. Input call IDs and values are excluded from audit output.

## Architecture and trust boundary

```text
JSONL stream → bounded reader → schema and order validation
                                      ↓
                                per-call state machine
                                      ↓
                          summary and optional findings
```

Each call gets fresh state. The auditor uses linear work in the event count, holds a bounded trace at a time, and tracks a fixed set of counters. It works in arrival order so later consent or verification cannot authorize an earlier action. The input represents trusted, instrumented events, and a passing result is a statement about the supplied trace. Production integration would need trusted event producers at the recording, identity, disclosure, and transaction boundaries, an independent reconciliation mechanism for missing traces, and replay detection across rows. This implementation is a post-call auditing tool. It does not connect to a dialer or transcribe audio.

## Campus submission

See [SUBMISSION.md](SUBMISSION.md) for the technical report. Fill in your roll number and confirm the repository URL before freezing the final submission. Resolve the exact evaluated commit using `git rev-parse HEAD` and include it in the coordinator message. The tracked report uses Git's archive placeholder because adding a literal SHA to the same commit would change that commit's SHA. `git archive` expands it to the actual exported commit.
