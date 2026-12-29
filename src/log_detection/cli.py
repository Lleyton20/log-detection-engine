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

from .correlation import correlate_alerts, link_incidents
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
        "--incidents", default=None,
        help="Optional path for correlated incidents as JSON lines "
        "(alerts grouped by source IP / user within the correlation "
        "window)",
    )
    parser.add_argument(
        "--correlate-window", type=float, default=60.0,
        help="Correlation window in minutes (default: 60)",
    )
    parser.add_argument(
        "--links", default=None,
        help="Optional path for linked incident groups as JSON lines "
        "(incidents sharing a user within the link window)",
    )
    parser.add_argument(
        "--link-window", type=float, default=1440.0,
        help="Cross-incident link window in minutes (default: 1440 = 24h)",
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

    if args.incidents:
        incidents = correlate_alerts(
            alerts, window_minutes=args.correlate_window
        )
        with open(args.incidents, "w", encoding="utf-8") as handle:
            for incident in incidents:
                handle.write(json.dumps(incident.to_dict()) + "\n")
        print(f"Incidents written to {args.incidents}", file=sys.stderr)

    if args.links:
        groups = link_incidents(
            correlate_alerts(alerts, window_minutes=args.correlate_window),
            link_window_minutes=args.link_window,
        )
        with open(args.links, "w", encoding="utf-8") as handle:
            for group in groups:
                handle.write(json.dumps(group.to_dict()) + "\n")
        print(f"Linked groups written to {args.links}", file=sys.stderr)

    report = format_report(
        events,
        alerts,
        window_minutes=args.correlate_window,
        link_window_minutes=args.link_window,
    )
    print(report, end="")
    if args.report:
        Path(args.report).write_text(report, encoding="utf-8")
    print(f"Alerts written to {args.output}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
