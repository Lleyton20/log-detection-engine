#!/usr/bin/env python3
"""End-to-end demo: generate a synthetic auth log, run the detection
engine over it, and print the alerts and summary.

One command, no setup beyond installing the requirements:

    python demo/run_demo.py

Artifacts are written to demo/output/:
    sample_auth.log  - the generated log (benign activity + attacks)
    alerts.jsonl     - one JSON object per alert
    incidents.jsonl  - alerts correlated into incidents (one per line)
    report.txt       - the human-readable summary
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))

from log_detection.correlation import correlate_alerts, link_incidents
from log_detection.engine import DetectionEngine
from log_detection.generator import generate_log
from log_detection.parser import parse_log
from log_detection.report import format_report
from log_detection.rules import load_rules

OUTPUT_DIR = Path(__file__).resolve().parent / "output"
YEAR = 2026


def _banner(title: str) -> None:
    print("=" * 72)
    print(title)
    print("=" * 72)


def main() -> int:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    log_path = OUTPUT_DIR / "sample_auth.log"
    alerts_path = OUTPUT_DIR / "alerts.jsonl"
    report_path = OUTPUT_DIR / "report.txt"

    _banner("LOG DETECTION ENGINE - DEMO")
    print("A one-day auth log from host prod-web-01: ordinary user activity")
    print("with six attacks mixed in. Watch the engine find them.")
    print()

    print("-" * 72)
    print("STEP 1/3  Generate the synthetic auth log")
    print("-" * 72)
    lines = generate_log(year=YEAR, seed=42)
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Generated {len(lines)} log lines -> "
          f"{log_path.relative_to(REPO_ROOT)}")
    print()
    print("First lines of the log:")
    for line in lines[:3]:
        print(f"  {line}")
    print("  ...")
    print()

    print("-" * 72)
    print("STEP 2/3  Parse the log and load the detection rules")
    print("-" * 72)
    events = parse_log(lines, year=YEAR)
    rules = load_rules(REPO_ROOT / "rules")
    print(f"Parsed {len(events)} authentication events "
          f"(failed logins, successful logins, sudo).")
    print(f"Loaded {len(rules)} rules from rules/:")
    for rule in rules:
        print(f"  - {rule.id:<26} {rule.mitre_id:<9} {rule.name}")
    print()

    print("-" * 72)
    print("STEP 3/3  Run the detection engine")
    print("-" * 72)
    alerts = DetectionEngine(rules).run(events)
    with alerts_path.open("w", encoding="utf-8") as handle:
        for alert in alerts:
            handle.write(json.dumps(alert.to_dict()) + "\n")
    incidents_path = OUTPUT_DIR / "incidents.jsonl"
    incidents = correlate_alerts(alerts)
    with incidents_path.open("w", encoding="utf-8") as handle:
        for incident in incidents:
            handle.write(json.dumps(incident.to_dict()) + "\n")
    links_path = OUTPUT_DIR / "links.jsonl"
    with links_path.open("w", encoding="utf-8") as handle:
        for group in link_incidents(incidents):
            handle.write(json.dumps(group.to_dict()) + "\n")
    print(f"{len(alerts)} alerts fired:")
    print()
    for number, alert in enumerate(alerts, start=1):
        print(f"  {number}. [{alert.timestamp:%H:%M:%S}] "
              f"{alert.severity.upper():<8} {alert.rule_id} ({alert.mitre_id})")
        print(f"     {alert.description}")
    print()

    report = format_report(events, alerts)
    report_path.write_text(report, encoding="utf-8")
    print(report, end="")
    print()
    print(f"Artifacts: {log_path.name}, {alerts_path.name}, "
          f"incidents.jsonl, links.jsonl, {report_path.name} in "
          f"{OUTPUT_DIR.relative_to(REPO_ROOT)}/")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
