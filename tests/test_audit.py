import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from src.audit import MAX_EVENTS, MAX_LINE_BYTES, audit_line, bounded_lines
from src.scenarios import labeled_rows, make_trace


def encode(trace):
    return json.dumps(trace).encode()


class AuditTests(unittest.TestCase):
    def test_all_independently_labeled_samples(self):
        for index, (line, expected) in enumerate(labeled_rows(100)):
            with self.subTest(line=index + 1):
                self.assertEqual(audit_line(line)[0], expected)

    def assert_rule(self, steps, expected):
        status, findings = audit_line(encode(make_trace("unseen-id", steps)))
        self.assertEqual(status, "violated")
        self.assertIn(expected, {finding.rule for finding in findings})

    def test_future_verification_cannot_authorize_past_disclosure(self):
        self.assert_rule(("call_started", "notice_delivered", "account_disclosed",
                          ("verification_result", True), "call_ended"),
                         "disclosure_without_verification")

    def test_failed_verification_clears_prior_success(self):
        self.assert_rule(("call_started", "notice_delivered", ("verification_result", True),
                          ("verification_result", False), "account_disclosed", "call_ended"),
                         "disclosure_without_verification")

    def test_consent_before_notice_is_not_carried_forward(self):
        self.assert_rule(("call_started", ("recording_consent", True), "notice_delivered",
                          "recording_started", "recording_stopped", "call_ended"),
                         "recording_without_consent")

    def test_repeated_start_cannot_reset_state(self):
        self.assert_rule(("call_started", "opt_out", "call_started", "notice_delivered",
                          "call_ended"), "activity_after_opt_out")

    def test_activity_after_transfer_and_end(self):
        for terminal, rule in (("transfer_completed", "activity_after_transfer"),
                               ("call_ended", "event_after_call_end")):
            with self.subTest(terminal=terminal):
                self.assert_rule(("call_started", terminal, "account_changed", "call_ended"),
                                 rule)

    def test_recording_active_at_transfer_or_end(self):
        prefix = ("call_started", "notice_delivered", ("recording_consent", True),
                  "recording_started")
        self.assert_rule(prefix + ("transfer_completed", "recording_stopped", "call_ended"),
                         "recording_active_at_transfer")
        self.assert_rule(prefix + ("call_ended",), "recording_active_at_end")

    def test_recording_stop_deadline_inclusive_for_revocation_and_opt_out(self):
        for revocation in (("recording_consent", False), "opt_out"):
            for elapsed, expected in ((250, "passed"), (251, "violated")):
                with self.subTest(revocation=revocation, elapsed=elapsed):
                    trace = make_trace("deadline", ("call_started", "notice_delivered",
                                       ("recording_consent", True), "recording_started",
                                       revocation, "recording_stopped", "call_ended"))
                    trace["events"][5]["ts_ms"] = trace["events"][4]["ts_ms"] + elapsed
                    trace["events"][6]["ts_ms"] = trace["events"][5]["ts_ms"]
                    status, findings = audit_line(encode(trace))
                    self.assertEqual(status, expected)
                    if expected == "violated":
                        self.assertEqual(findings[0].rule, "recording_stop_deadline_exceeded")

    def test_intervening_action_after_revocation_is_flagged(self):
        self.assert_rule(("call_started", "notice_delivered", ("recording_consent", True),
                          "recording_started", ("recording_consent", False),
                          ("recording_consent", True), "recording_stopped", "call_ended"),
                         "recording_continued_after_revocation")

    def test_unauthorized_actions_and_lifecycle(self):
        for steps, rule in (
            (("call_started", "payment_captured", "call_ended"), "prohibited_account_action"),
            (("call_started", "account_changed", "call_ended"), "prohibited_account_action"),
            (("call_ended",), "missing_initial_start"),
            (("call_started",), "missing_call_end"),
            (("call_started", "recording_stopped", "call_ended"), "unexpected_recording_stop"),
        ):
            with self.subTest(steps=steps):
                self.assert_rule(steps, rule)

    def test_malformed_reordered_and_over_limit_input(self):
        base = ("call_started", "notice_delivered", "call_ended")
        for field, value in (("seq", 0), ("seq", 2), ("ts_ms", -1),
                             ("ts_ms", 2**63), ("seq", True), ("kind", []),
                             ("kind", "future_action"), ("customer_data", "secret")):
            with self.subTest(field=field, value=value):
                trace = make_trace("bad-field", base)
                trace["events"][1][field] = value
                self.assertEqual(audit_line(encode(trace))[0], "invalid")
        too_many = ("call_started",) + ("notice_delivered",) * MAX_EVENTS + ("call_ended",)
        self.assertEqual(audit_line(encode(make_trace("long", too_many)))[0], "invalid")
        for invalid in (b"", b"\xff", b"[" * 10_000,
                        b'{"schema_version":1,"schema_version":2}'):
            self.assertEqual(audit_line(invalid)[0], "invalid")

    def test_oversized_row_does_not_consume_next_trace(self):
        valid = encode(make_trace("after-oversize", ("call_started", "call_ended")))
        stream = io.BytesIO(b"x" * (MAX_LINE_BYTES * 3) + b"\n" + valid)
        self.assertEqual(list(bounded_lines(stream)), [None, valid])

    def test_randomized_independent_disclosure_preconditions(self):
        import random

        rng = random.Random(781)
        for index in range(200):
            history = rng.choices(("notice_delivered", ("verification_result", True),
                                   ("verification_result", False)), k=rng.randrange(12))
            latest_check = next((event[1] for event in reversed(history)
                                 if isinstance(event, tuple)), False)
            expected = "passed" if "notice_delivered" in history and latest_check else "violated"
            trace = make_trace(f"generated-{index}", ("call_started", *history,
                               "account_disclosed", "call_ended"), rng.randrange(10_000))
            self.assertEqual(audit_line(encode(trace))[0], expected)


class CLITests(unittest.TestCase):
    def test_stream_report_and_strict_exit(self):
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory) / "findings.jsonl"
            traces = b"".join((encode(make_trace("private-call-id", ("call_started",
                       "account_disclosed", "call_ended"))) + b"\n",
                       encode(make_trace("passing-call", ("call_started", "call_ended")))))
            result = subprocess.run([sys.executable, "-m", "src", "--input", "-",
                                     "--findings", str(evidence), "--strict"],
                                    input=traces, capture_output=True)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertEqual(json.loads(result.stdout)["violated"], 1)
            content = evidence.read_text(encoding="utf-8")
            self.assertNotIn("private-call-id", content)
            row = json.loads(content)
            self.assertEqual(row["row"], 1)
            self.assertEqual(row["findings"][0]["event_index"], 1)

    def test_input_cannot_be_overwritten_and_empty_input_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input.jsonl"
            path.write_bytes(b"")
            for options in ([], ["--findings", str(path)]):
                result = subprocess.run([sys.executable, "-m", "src", "--input", str(path),
                                         *options], capture_output=True)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(path.read_bytes(), b"")


if __name__ == "__main__":
    unittest.main()
