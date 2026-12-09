"""Tests for the summary report."""

from datetime import datetime

from log_detection.models import Alert
from log_detection.report import format_report, summarize


def make_alert(rule_id="ssh_brute_force", severity="high", mitre="T1110"):
    return Alert(
        rule_id=rule_id,
        rule_name="Rule",
        severity=severity,
        mitre_id=mitre,
        mitre_name="Brute Force",
        timestamp=datetime(2026, 12, 8, 2, 3, 11),
        description="something happened",
        evidence={},
    )


def test_summarize_counts():
    alerts = [
        make_alert(),
        make_alert(),
        make_alert(rule_id="new_ip_login", severity="medium", mitre="T1078"),
    ]
    summary = summarize(alerts)
    assert summary["total_alerts"] == 3
    assert summary["by_severity"] == {"high": 2, "medium": 1}
    assert summary["by_rule"] == {"ssh_brute_force": 2, "new_ip_login": 1}


def test_summarize_empty():
    summary = summarize([])
    assert summary["total_alerts"] == 0
    assert summary["by_severity"] == {}


def test_format_report_sections():
    report = format_report([], [make_alert()])
    assert "Detection Summary" in report
    assert "Alerts by severity:" in report
    assert "Alerts by MITRE ATT&CK technique:" in report
    assert "ssh_brute_force" in report


def test_format_report_no_alerts():
    report = format_report([], [])
    assert "Alerts generated: 0" in report
    assert "(no alerts)" in report
