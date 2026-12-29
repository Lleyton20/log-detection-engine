"""Tests for alert correlation into incidents."""

from datetime import datetime, timedelta
from pathlib import Path

import pytest

from log_detection.correlation import alert_key, correlate_alerts
from log_detection.engine import DetectionEngine
from log_detection.generator import generate_log
from log_detection.models import Alert
from log_detection.parser import parse_log
from log_detection.rules import load_rules

RULES_DIR = Path(__file__).resolve().parent.parent / "rules"
BASE = datetime(2026, 12, 8, 2, 0, 0)


def make_alert(minutes=0, rule_id="ssh_brute_force", severity="high",
               ip="203.0.113.66", user=None, evidence=None):
    ev = dict(evidence or {})
    if ip is not None:
        ev.setdefault("source_ip", ip)
    if user is not None:
        ev.setdefault("user", user)
    return Alert(
        rule_id=rule_id,
        rule_name="Rule",
        severity=severity,
        mitre_id="T1110",
        mitre_name="Brute Force",
        timestamp=BASE + timedelta(minutes=minutes),
        description="something happened",
        evidence=ev,
    )


def test_alert_key_prefers_source_ip_then_user():
    assert alert_key(make_alert()) == ("source_ip", "203.0.113.66")
    sudo = make_alert(ip=None, user="agarcia")
    assert alert_key(sudo) == ("user", "agarcia")
    assert alert_key(make_alert(ip=None)) is None


def test_same_ip_within_window_groups_into_one_incident():
    alerts = [
        make_alert(minutes=0),
        make_alert(minutes=20, rule_id="success_after_failures"),
        make_alert(minutes=50, rule_id="off_hours_root_login"),
    ]
    incidents = correlate_alerts(alerts)
    assert len(incidents) == 1
    incident = incidents[0]
    assert incident.is_correlated
    assert incident.key_value == "203.0.113.66"
    assert incident.rule_ids == [
        "off_hours_root_login", "ssh_brute_force", "success_after_failures",
    ]
    assert incident.start == BASE
    assert incident.end == BASE + timedelta(minutes=50)


def test_gap_larger_than_window_starts_a_new_incident():
    alerts = [make_alert(minutes=0), make_alert(minutes=61)]
    incidents = correlate_alerts(alerts, window_minutes=60)
    assert len(incidents) == 2
    assert all(not i.is_correlated for i in incidents)


def test_window_chains_across_a_long_attack():
    # Each alert is within 60 minutes of the previous one, so a
    # three-hour attack stays one incident.
    alerts = [make_alert(minutes=m) for m in (0, 50, 100, 150)]
    incidents = correlate_alerts(alerts)
    assert len(incidents) == 1
    assert len(incidents[0].alerts) == 4


def test_different_ips_never_group():
    alerts = [
        make_alert(minutes=0, ip="203.0.113.66"),
        make_alert(minutes=5, ip="198.51.100.23"),
    ]
    incidents = correlate_alerts(alerts)
    assert len(incidents) == 2


def test_user_key_groups_sudo_alerts_without_an_ip():
    alerts = [
        make_alert(minutes=0, ip=None, user="agarcia",
                   rule_id="sudo_privilege_escalation"),
        make_alert(minutes=10, ip=None, user="agarcia",
                   rule_id="sudo_privilege_escalation"),
        make_alert(minutes=12, ip=None, user="msmith",
                   rule_id="sudo_privilege_escalation"),
    ]
    incidents = correlate_alerts(alerts)
    assert len(incidents) == 2
    correlated = [i for i in incidents if i.is_correlated]
    assert len(correlated) == 1
    assert correlated[0].key_type == "user"
    assert correlated[0].key_value == "agarcia"


def test_alert_without_any_key_is_never_grouped():
    alerts = [make_alert(minutes=0, ip=None), make_alert(minutes=1, ip=None)]
    incidents = correlate_alerts(alerts)
    assert len(incidents) == 2
    assert all(i.key_type == "none" for i in incidents)


def test_every_alert_lands_in_exactly_one_incident():
    alerts = [make_alert(minutes=m, ip=ip) for m, ip in
              [(0, "203.0.113.66"), (5, "198.51.100.23"),
               (10, "203.0.113.66"), (500, "203.0.113.66")]]
    incidents = correlate_alerts(alerts)
    assert sum(len(i.alerts) for i in incidents) == len(alerts)


def test_unsorted_input_and_severity_and_users():
    alerts = [
        make_alert(minutes=30, severity="medium", user="root",
                   evidence={"targeted_users": ["root", "admin"]}),
        make_alert(minutes=0, severity="critical"),
    ]
    incidents = correlate_alerts(alerts)
    assert len(incidents) == 1
    assert incidents[0].max_severity == "critical"
    assert incidents[0].users == ["admin", "root"]
    payload = incidents[0].to_dict()
    assert payload["alert_count"] == 2
    assert payload["correlated"] is True
    assert payload["key_type"] == "source_ip"


def test_negative_window_is_refused():
    with pytest.raises(ValueError):
        correlate_alerts([make_alert()], window_minutes=-1)


def test_demo_log_correlation_reconciles():
    lines = generate_log(year=2026, seed=42)
    events = parse_log(lines, year=2026)
    alerts = DetectionEngine(load_rules(RULES_DIR)).run(events)
    incidents = correlate_alerts(alerts)
    assert sum(len(i.alerts) for i in incidents) == len(alerts) == 10
    correlated = [i for i in incidents if i.is_correlated]
    # Measured on the seeded demo log: the spraying IP's two rules are
    # one incident, the 203.0.113.66 brute-force bursts chain into the
    # off-hours root login 58 minutes later, and the deploy brute force
    # + its success are one incident. The new-IP login and the local
    # sudo stay standalone.
    assert len(incidents) == 5
    assert len(correlated) == 3
    assert sorted(len(i.alerts) for i in correlated) == [2, 2, 4]
    big = max(correlated, key=lambda i: len(i.alerts))
    assert big.key_value == "203.0.113.66"
    assert big.rule_ids == ["off_hours_root_login", "ssh_brute_force"]
    deploy = [i for i in correlated if i.key_value == "192.0.2.140"]
    assert len(deploy) == 1
    assert deploy[0].rule_ids == [
        "ssh_brute_force", "success_after_failures",
    ]
    assert deploy[0].max_severity == "critical"


def test_link_same_user_from_two_ips_within_window():
    from log_detection.correlation import link_incidents

    alerts = [
        make_alert(minutes=0, ip="203.0.113.66", user="root"),
        make_alert(minutes=30, ip="198.51.100.23", user="root"),
    ]
    incidents = correlate_alerts(alerts)
    assert len(incidents) == 2
    groups = link_incidents(incidents)
    assert len(groups) == 1
    group = groups[0]
    assert group.shared_users == ["root"]
    assert group.alert_count == 2
    assert len(group.incidents) == 2
    payload = group.to_dict()
    assert payload["incident_count"] == 2
    assert payload["shared_users"] == ["root"]
    assert {k["key_value"] for k in payload["incident_keys"]} == {
        "203.0.113.66",
        "198.51.100.23",
    }


def test_link_requires_a_shared_user():
    from log_detection.correlation import link_incidents

    alerts = [
        make_alert(minutes=0, ip="203.0.113.66", user="root"),
        make_alert(minutes=5, ip="198.51.100.23", user="deploy"),
    ]
    groups = link_incidents(correlate_alerts(alerts))
    assert groups == []


def test_link_window_gap_is_refused_and_negative_window_rejected():
    from log_detection.correlation import link_incidents

    alerts = [
        make_alert(minutes=0, ip="203.0.113.66", user="root"),
        make_alert(minutes=60 * 25, ip="198.51.100.23", user="root"),
    ]
    incidents = correlate_alerts(alerts)
    assert link_incidents(incidents) == []
    assert len(link_incidents(incidents, link_window_minutes=60 * 26)) == 1
    with pytest.raises(ValueError):
        link_incidents(incidents, link_window_minutes=-1)


def test_linking_is_transitive_and_never_merges_incidents():
    from log_detection.correlation import link_incidents

    alerts = [
        make_alert(minutes=0, ip="203.0.113.1", user="root"),
        make_alert(minutes=10, ip="203.0.113.2",
                   evidence={"targeted_users": ["root", "deploy"]}),
        make_alert(minutes=20, ip="203.0.113.3", user="deploy"),
    ]
    incidents = correlate_alerts(alerts)
    groups = link_incidents(incidents)
    assert len(groups) == 1
    assert len(groups[0].incidents) == 3
    assert groups[0].shared_users == ["deploy", "root"]
    # Linking records a relationship only: incidents stay distinct and
    # every alert is still accounted for exactly once across incidents.
    assert sum(len(i.alerts) for i in incidents) == len(alerts)


def test_demo_log_has_no_linked_groups():
    # Honest demo result: no two demo incidents share a user, so the
    # linker correctly finds nothing rather than inventing a link.
    from log_detection.correlation import link_incidents

    lines = generate_log(year=2026, seed=42)
    events = parse_log(lines, year=2026)
    alerts = DetectionEngine(load_rules(RULES_DIR)).run(events)
    assert link_incidents(correlate_alerts(alerts)) == []
