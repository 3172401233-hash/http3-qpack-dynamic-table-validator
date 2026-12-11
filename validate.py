#!/usr/bin/env python3
"""Command-line entry point for the HTTP/3 QPACK guard acceptance suite."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from qpack_guard.acceptance import print_summary, run_acceptance


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate HTTP/3 QPACK migration, cancellation and tenant isolation."
    )
    parser.add_argument("--quick", action="store_true", help="run a smaller chaos/benchmark set")
    parser.add_argument("--report-path", default=None, help="JSON report output path")
    parser.add_argument("--seed", type=int, default=81727)
    args = parser.parse_args(argv)

    report = run_acceptance(
        quick=args.quick,
        report_path=args.report_path,
        seed=args.seed,
    )
    report["report_path"] = str(
        Path(args.report_path) if args.report_path else
        Path(__file__).resolve().parent / "artifacts" / "http3-qpack-guard-report.json"
    )
    print_summary(report)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
