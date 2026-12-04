"""Measure auditor latency and streaming throughput on labeled scenarios."""

import argparse
import json
import math
import platform
import sys
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter_ns

from .audit import audit_line, bounded_lines, summarize
from .scenarios import SAMPLE_CASES, labeled_rows


def benchmark(count: int) -> dict:
    expected_counts = Counter()
    row_latencies = []
    rows = Counter()
    rules = Counter()
    mismatches = 0
    with TemporaryDirectory() as directory:
        path = Path(directory) / "synthetic.jsonl"
        with path.open("wb") as stream:
            for line, expected in labeled_rows(count):
                expected_counts[expected] += 1
                stream.write(line)
        size = path.stat().st_size
        with path.open("rb") as stream:
            start = perf_counter_ns()
            for index, line in enumerate(bounded_lines(stream)):
                row_start = perf_counter_ns()
                status, findings = audit_line(line)
                row_latencies.append(perf_counter_ns() - row_start)
                expected = SAMPLE_CASES[index % len(SAMPLE_CASES)][2]
                mismatches += status != expected
                rows[status] += 1
                rules.update(finding.rule for finding in findings)
            elapsed = (perf_counter_ns() - start) / 1_000_000_000
    if sum(rows.values()) != count:
        raise RuntimeError("benchmark did not process every trace")
    row_latencies.sort()
    percentiles = {}
    for percentile in (50, 95, 99):
        rank = math.ceil(count * percentile / 100) - 1
        percentiles[f"p{percentile}_microseconds"] = round(row_latencies[rank] / 1_000, 2)
    return {
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "input_bytes": size,
        "expected": dict(sorted(expected_counts.items())),
        "label_mismatches": mismatches,
        "stream_seconds": round(elapsed, 4),
        "calls_per_second": round(count / elapsed, 1),
        **percentiles,
        **summarize(rows, rules),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--calls", type=int, default=100_000)
    args = parser.parse_args()
    if args.calls < 1:
        parser.error("--calls must be positive")
    result = benchmark(args.calls)
    print(json.dumps(result, indent=2))
    return int(result["label_mismatches"] != 0)


if __name__ == "__main__":
    raise SystemExit(main())
