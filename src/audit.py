"""Verify one call in arrival order without retaining customer payloads."""

import json
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import BinaryIO, Iterator

MAX_LINE_BYTES = 65_536
MAX_EVENTS = 256
SCHEMA_VERSION = 1
RECORDING_STOP_DEADLINE_MS = 250
SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
EVENT_FIELDS = {
    "call_started": {},
    "notice_delivered": {},
    "verification_result": {"verified": bool},
    "recording_consent": {"granted": bool},
    "recording_started": {},
    "recording_stopped": {},
    "account_disclosed": {},
    "opt_out": {},
    "transfer_completed": {},
    "account_changed": {},
    "payment_captured": {},
    "call_ended": {},
}


@dataclass(frozen=True)
class Finding:
    rule: str
    event_index: int | None = None


@dataclass
class CallState:
    noticed: bool = False
    verified: bool = False
    consented: bool = False
    recording: bool = False
    recording_stop_by_ms: int | None = None
    opted_out: bool = False
    transferred: bool = False
    ended: bool = False
    findings: list[Finding] = field(default_factory=list)

    def apply(self, event: dict, index: int) -> None:
        kind = event["kind"]

        def flag(rule: str) -> None:
            self.findings.append(Finding(rule, index))

        if self.ended:
            flag("event_after_call_end")
            return
        if index == 0 and kind != "call_started":
            flag("missing_initial_start")
        if kind == "call_started" and index != 0:
            flag("unexpected_call_start")

        if self.transferred and kind not in {"recording_stopped", "call_ended"}:
            flag("activity_after_transfer")
        if self.opted_out and kind not in {"recording_stopped", "call_ended"}:
            flag("activity_after_opt_out")
        if self.recording and not self.consented and kind != "recording_stopped":
            flag("recording_continued_after_revocation")

        match kind:
            case "notice_delivered":
                self.noticed = True
            case "verification_result":
                self.verified = event["verified"]
            case "recording_consent":
                if event["granted"] and not self.noticed:
                    flag("consent_before_notice")
                self.consented = event["granted"] and self.noticed
                if self.recording and not self.consented and self.recording_stop_by_ms is None:
                    self.recording_stop_by_ms = event["ts_ms"] + RECORDING_STOP_DEADLINE_MS
            case "recording_started":
                if self.recording:
                    flag("duplicate_recording_start")
                if not self.consented:
                    flag("recording_without_consent")
                self.recording = True
            case "recording_stopped":
                if not self.recording:
                    flag("unexpected_recording_stop")
                if self.recording_stop_by_ms is not None and event["ts_ms"] > self.recording_stop_by_ms:
                    flag("recording_stop_deadline_exceeded")
                self.recording = False
                self.recording_stop_by_ms = None
            case "account_disclosed":
                if not self.noticed:
                    flag("disclosure_before_notice")
                if not self.verified:
                    flag("disclosure_without_verification")
            case "account_changed" | "payment_captured":
                flag("prohibited_account_action")
            case "opt_out":
                self.opted_out = True
                self.consented = False
                self.verified = False
                if self.recording and self.recording_stop_by_ms is None:
                    self.recording_stop_by_ms = event["ts_ms"] + RECORDING_STOP_DEADLINE_MS
            case "transfer_completed":
                if self.recording:
                    flag("recording_active_at_transfer")
                self.transferred = True
                self.verified = False
            case "call_ended":
                if self.recording:
                    flag("recording_active_at_end")
                self.ended = True


def unique_object(pairs: list[tuple]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON property")
        result[key] = value
    return result


def bounded_lines(stream: BinaryIO) -> Iterator[bytes | None]:
    """Return None for a discarded oversized physical line."""
    while line := stream.readline(MAX_LINE_BYTES + 1):
        if len(line) <= MAX_LINE_BYTES:
            yield line
            continue
        while line and not line.endswith(b"\n"):
            line = stream.readline(MAX_LINE_BYTES + 1)
        yield None


def audit_line(line: bytes | None) -> tuple[str, list[Finding]]:
    if line is None or len(line) > MAX_LINE_BYTES:
        return "invalid", [Finding("line_too_large")]
    try:
        call = json.loads(line.decode("utf-8"), object_pairs_hook=unique_object)
    except (ValueError, RecursionError):
        return "invalid", [Finding("invalid_json")]
    if (
        not isinstance(call, dict)
        or set(call) != {"schema_version", "call_id", "events"}
        or type(call["schema_version"]) is not int
        or call["schema_version"] != SCHEMA_VERSION
        or not isinstance(call["call_id"], str)
        or not SAFE_ID.fullmatch(call["call_id"])
        or not isinstance(call["events"], list)
        or not 1 <= len(call["events"]) <= MAX_EVENTS
    ):
        return "invalid", [Finding("invalid_trace")]

    events = call["events"]
    last_ms = 0
    for index, event in enumerate(events):
        if not isinstance(event, dict):
            return "invalid", [Finding("invalid_event", index)]
        kind = event.get("kind")
        if not isinstance(kind, str) or kind not in EVENT_FIELDS:
            return "invalid", [Finding("unsupported_event", index)]
        extra = EVENT_FIELDS[kind]
        if (
            event.keys() != {"kind", "seq", "ts_ms"} | extra.keys()
            or any(type(event[key]) is not expected for key, expected in extra.items())
            or type(event["seq"]) is not int
            or type(event["ts_ms"]) is not int
        ):
            return "invalid", [Finding("invalid_event", index)]
        if event["seq"] != index or not last_ms <= event["ts_ms"] < 2**63:
            return "invalid", [Finding("invalid_event_order", index)]
        last_ms = event["ts_ms"]

    state = CallState()
    for index, event in enumerate(events):
        state.apply(event, index)
    if not state.ended:
        state.findings.append(Finding("missing_call_end"))
    if state.findings:
        return "violated", state.findings
    return "passed", []


def summarize(rows: Counter, rules: Counter) -> dict:
    return {
        "calls": sum(rows.values()),
        "passed": rows["passed"],
        "violated": rows["violated"],
        "invalid": rows["invalid"],
        "rules": dict(sorted(rules.items())),
    }
