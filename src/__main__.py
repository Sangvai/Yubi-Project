"""Run the auditor against bundled samples, JSONL files, or standard input."""

import argparse
import json
import os
import sys
from collections import Counter
from contextlib import nullcontext
from dataclasses import asdict
from pathlib import Path
from tempfile import NamedTemporaryFile

from .audit import audit_line, bounded_lines, summarize
from .scenarios import SAMPLE_CASES, labeled_rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, help="UTF-8 JSONL file, or - for stdin")
    parser.add_argument("--findings", type=Path, help="Write evidence for failed traces as JSONL")
    parser.add_argument("--strict", action="store_true", help="Return status 1 for any failed trace")
    args = parser.parse_args()
    stdin = args.input == Path("-")
    if args.input and not stdin and args.findings:
        same_path = args.input.resolve() == args.findings.resolve()
        same_file = args.findings.exists() and args.input.exists() and args.input.samefile(args.findings)
        if same_path or same_file:
            parser.error("input and findings must be different files")

    rows = Counter()
    rules = Counter()
    temp_path = None
    try:
        if args.input and not stdin:
            input_context = args.input.open("rb")
        else:
            input_context = nullcontext(sys.stdin.buffer if stdin else None)
        with input_context as source:
            if args.findings:
                evidence_context = NamedTemporaryFile(
                    mode="w", encoding="utf-8", newline="\n", delete=False,
                    dir=args.findings.parent, prefix=".voice-audit-",
                )
                temp_path = Path(evidence_context.name)
            else:
                evidence_context = nullcontext()
            with evidence_context as evidence:
                lines = (line for line, _ in labeled_rows(len(SAMPLE_CASES))) if source is None else bounded_lines(source)
                for row, line in enumerate(lines, start=1):
                    status, findings = audit_line(line)
                    rows[status] += 1
                    rules.update(finding.rule for finding in findings)
                    if evidence is not None and findings:
                        print(json.dumps({
                            "row": row, "status": status,
                            "findings": [asdict(finding) for finding in findings],
                        }), file=evidence)
        if not rows:
            parser.error("input contains no call traces")
        if temp_path is not None:
            os.replace(temp_path, args.findings)
            temp_path = None
    except OSError as error:
        parser.exit(2, f"voice-audit: {error}\n")
    finally:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)
    print(json.dumps(summarize(rows, rules), indent=2))
    return int(args.strict and bool(rows["violated"] or rows["invalid"]))


if __name__ == "__main__":
    raise SystemExit(main())
