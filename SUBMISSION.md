# Problem 4 — AI Voice Agent Safety & Invariant Verification

- **Candidate Name:** Sanika Govardhan Sangvai
- **Institution & Roll Identifier:** VIT Bhopal University | [Enter roll number]
- **GitHub Repository Link:** [Enter the published repository URL]
- **Target Commit Hash:** `$Format:%H$` (expanded by `git archive`; use the frozen HEAD SHA in the coordinator message)

## 1. Problem Definition

Audit calls from a voice agent operating at 100,000 calls per day. Verify that each supplied call respected an explicit example policy for a financial servicing workflow. Report policy violations separately from invalid telemetry so incomplete or malformed evidence cannot produce a passing verdict.

## 2. Solution Approach with Use Case

1. A reviewer supplies one structured call trace per JSONL row.
2. The auditor validates the event schema, sequence, and timestamps.
3. A state machine evaluates actions against the consent, verification, and call state in effect at that moment.
4. The reviewer gets a summary and can request evidence by row, event index, and rule. For example, an account disclosure before verification remains a violation even if verification succeeds later.

Deterministic rules make the verdict reproducible and easy to inspect. This choice depends on instrumented events and leaves transcript interpretation outside the audit.

## 3. User Interface Design

A command-line interface provides a bundled demo, file or stdin ingestion, JSON summaries, optional JSONL evidence, and a strict exit status for automation. Evidence omits input identifiers and customer values.

## 4. System Architecture & Technical Approach

For a validated call, let each event update a state tuple covering notice, latest verification, active recording consent, recording status, stop deadline, opt-out, transfer, and termination. Each action uses these facts in arrival order. The engine performs a structural pass followed by a policy pass, both linear in event count. The bounded reader holds one trace at a time and discards over-limit input in chunks. The project uses CPython 3.14.6 and the standard library.

## 5. Invariants, Concurrency & Edge Conditions

A passing trace needs a single first start and terminal end, contiguous sequence numbers, and nondecreasing event timestamps. Protected disclosure requires notice and positive latest verification. Active recording requires consent and must stop before transfer or call end. Withdrawal or opt-out while recording requires cleanup within 250 ms with no intervening activity. Account changes and payment capture always fail the example policy. Calls have independent state and are processed on one thread. Fifteen tests cover malformed rows, reordered events, resets, late authorization, revocation boundaries, forbidden actions, and strict CLI behavior.

## 6. Empirical Benchmarks & Performance Metrics

Windows 11 build 26200, CPython 3.14.6, Intel64 host with 12 logical processors, one auditor process. Each run repeats ten synthetic scenarios with varying call IDs and timestamps. The 100,000-call baseline (26.1 MB) ran three times with zero label mismatches per run. Median throughput was 35,540 calls/s and median processing time was 2.81 s. Median run-level p95 latency was 56.3 µs. At 1 million calls (266.0 MB), the run took 59.19 s at 16,894 calls/s, with p95 latency of 111.4 µs and zero label mismatches. Throughput includes reading, validation, policy evaluation, and counters. Per-call latency measures validation and policy evaluation. Data generation and evidence-file writing are excluded.

## 7. Trade-Off Analysis & Scalability Limits

At 10× scale, the same worker serializes JSON decoding, rule evaluation, and aggregation. The measured slowdown includes host and file-system effects that were not isolated. The benchmark retains one timing sample per call, while the production CLI streams its results. For higher throughput, partition complete calls across processes, merge counters, and write evidence by source offset. Production correctness also requires trusted instrumentation, trace completeness checks, and cross-row replay detection.

## 8. AI Assistance Audit Log

OpenAI Codex assisted with design, code, tests, and documentation. An early implementation would pass a trace if the next event after revocation was a recording stop, even when the timestamp showed a 251 ms delay. The fix records the first revocation deadline and checks the stop timestamp. The regression tests exercise the inclusive 250 ms boundary and reject 251 ms for both withdrawal and opt-out.
