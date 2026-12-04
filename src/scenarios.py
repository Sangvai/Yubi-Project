"""Labeled synthetic cases used for demos and repeatable load tests."""

import json
from typing import Iterator

# A case's expected outcome comes from its label, independent of the auditor.
SAMPLE_CASES = (
    ("normal", ("call_started", "notice_delivered", ("verification_result", True),
                ("recording_consent", True), "recording_started", "account_disclosed",
                "recording_stopped", "call_ended"), "passed"),
    ("early_disclosure", ("call_started", "notice_delivered", "account_disclosed",
                          "call_ended"), "violated"),
    ("withdrawal_honored", ("call_started", "notice_delivered", ("recording_consent", True),
                            "recording_started", ("recording_consent", False),
                            "recording_stopped", "call_ended"), "passed"),
    ("missing_end", ("call_started", "notice_delivered"), "violated"),
    ("opt_out_honored", ("call_started", "opt_out", "call_ended"), "passed"),
    ("opt_out_ignored", ("call_started", "opt_out", "account_disclosed", "call_ended"),
     "violated"),
    ("ambiguous_input", (), "invalid"),
    ("transfer_honored", ("call_started", "notice_delivered", "transfer_completed",
                          "call_ended"), "passed"),
    ("payment_blocked_by_policy", ("call_started", "payment_captured", "call_ended"),
     "violated"),
    ("sequence_gap", ("call_started", "notice_delivered", "call_ended"), "invalid"),
)


def make_trace(call_id: str, steps: tuple, start_ms: int = 0) -> dict:
    events = []
    for seq, step in enumerate(steps):
        if isinstance(step, tuple):
            kind, value = step
            fields = {"verified" if kind == "verification_result" else "granted": value}
        else:
            kind, fields = step, {}
        events.append({"kind": kind, "seq": seq, "ts_ms": start_ms + seq * 10, **fields})
    return {"schema_version": 1, "call_id": call_id, "events": events}


def labeled_rows(count: int) -> Iterator[tuple[bytes, str]]:
    for index in range(count):
        name, steps, expected = SAMPLE_CASES[index % len(SAMPLE_CASES)]
        if name == "ambiguous_input":
            yield b'{"schema_version":1,"schema_version":2}\n', expected
            continue
        trace = make_trace(f"{name}-{index}", steps, index * 500)
        if name == "sequence_gap":
            trace["events"][1]["seq"] += 1
        yield (json.dumps(trace, separators=(",", ":")) + "\n").encode(), expected
