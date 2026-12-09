"""Command-line entry point: analyze an auth log and emit alerts.

Usage::

    python -m log_detection.cli --log sample_auth.log \
        --rules rules --output alerts.jsonl --report report.txt
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import date
from pathlib import Path

from .engine import DetectionEngine
from .parser import parse_log
from .report import format_report
from .rules import load_rules


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="logdetect",
        description="Detect attacks in a Linux auth log using YAML rules.",
    )
    parser.add_argument("--log", required=True, help="Path to the auth log")
    parser.add_argument(
        "--rules", default="rules",
        help="Directory of YAML rule files (default: rules)",
    )
    parser.add_argument(
        "--output", default="alerts.jsonl",
        help="Where to write alerts as JSON lines (default: alerts.jsonl)",
    )
    parser.add_argument(
        "--report", default=None,
        help="Optional path for the human-readable summary report "
        "(the report is always printed to stdout)",
    )
    parser.add_argument(
        "--year", type=int, default=date.today().year,
        help="Year to assign to syslog timestamps, which omit it "
        "(default: current year)",
    )
    args = parser.parse_args(argv)

    log_path = Path(args.log)
    if not log_path.is_file():
        print(f"error: log file not found: {log_path}", file=sys.stderr)
        return 2

    rules = load_rules(args.rules)
    with log_path.open("r", encoding="utf-8", errors="replace") as handle:
        events = parse_log(handle, year=args.year)

    alerts = DetectionEngine(rules).run(events)

    with open(args.output, "w", encoding="utf-8") as handle:
        for alert in alerts:
            handle.write(json.dumps(alert.to_dict()) + "\n")

    report = format_report(events, alerts)
    print(report, end="")
    if args.report:
        Path(args.report).write_text(report, encoding="utf-8")
    print(f"Alerts written to {args.output}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
