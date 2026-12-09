"""End-to-end test: the generated demo log must trigger every rule exactly
in the ways the generator intended, and nothing for the benign sudo."""

from pathlib import Path

from log_detection.engine import DetectionEngine
from log_detection.generator import generate_log
from log_detection.parser import parse_log
from log_detection.rules import load_rules

RULES_DIR = Path(__file__).resolve().parent.parent / "rules"


def _run_demo_log():
    lines = generate_log(year=2026, seed=42)
    events = parse_log(lines, year=2026)
    rules = load_rules(RULES_DIR)
    return events, DetectionEngine(rules).run(events)


def test_demo_log_produces_events():
    events, _ = _run_demo_log()
    assert len(events) >= 60


def test_demo_log_triggers_every_rule():
    _, alerts = _run_demo_log()
    fired = {alert.rule_id for alert in alerts}
    assert fired == {
        "ssh_brute_force",
        "password_spraying",
        "success_after_failures",
        "new_ip_login",
        "off_hours_root_login",
        "sudo_privilege_escalation",
    }


def test_demo_log_sudo_alert_is_only_for_the_shell():
    _, alerts = _run_demo_log()
    sudo_alerts = [a for a in alerts if a.rule_id == "sudo_privilege_escalation"]
    assert len(sudo_alerts) == 1
    assert sudo_alerts[0].evidence["user"] == "agarcia"
    assert sudo_alerts[0].evidence["command"] == "/bin/bash"


def test_demo_log_success_after_failures_is_deploy():
    _, alerts = _run_demo_log()
    matches = [a for a in alerts if a.rule_id == "success_after_failures"]
    assert len(matches) == 1
    assert matches[0].evidence["user"] == "deploy"
    assert matches[0].evidence["source_ip"] == "192.0.2.140"


def test_demo_log_new_ip_alert_is_msmith():
    _, alerts = _run_demo_log()
    matches = [a for a in alerts if a.rule_id == "new_ip_login"]
    assert len(matches) == 1
    assert matches[0].evidence["user"] == "msmith"
    assert matches[0].evidence["source_ip"] == "203.0.113.99"


def test_alerts_are_chronological():
    _, alerts = _run_demo_log()
    timestamps = [a.timestamp for a in alerts]
    assert timestamps == sorted(timestamps)
