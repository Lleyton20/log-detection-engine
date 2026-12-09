"""Tests for each detector, driven by hand-built event sequences."""

from datetime import datetime, timedelta

from log_detection.detectors import build_detector
from log_detection.models import AuthEvent, EventType
from log_detection.rules import Rule

BASE = datetime(2026, 12, 8, 12, 0, 0)


def make_rule(rule_type: str, params: dict, severity: str = "high") -> Rule:
    return Rule(
        id=f"test_{rule_type}",
        name=f"Test {rule_type}",
        type=rule_type,
        description="test rule",
        severity=severity,
        mitre_id="T0000",
        mitre_name="Test Technique",
        params=params,
    )


def failed(minutes: float = 0, user: str = "root", ip: str = "203.0.113.66",
           seconds: float = 0) -> AuthEvent:
    return AuthEvent(
        timestamp=BASE + timedelta(minutes=minutes, seconds=seconds),
        host="prod-web-01",
        service="sshd",
        event_type=EventType.FAILED_PASSWORD,
        user=user,
        source_ip=ip,
    )


def accepted(minutes: float = 0, user: str = "root", ip: str = "203.0.113.66",
             seconds: float = 0) -> AuthEvent:
    return AuthEvent(
        timestamp=BASE + timedelta(minutes=minutes, seconds=seconds),
        host="prod-web-01",
        service="sshd",
        event_type=EventType.ACCEPTED_PASSWORD,
        user=user,
        source_ip=ip,
    )


def sudo(minutes: float = 0, user: str = "agarcia", target: str = "root",
         command: str = "/bin/bash") -> AuthEvent:
    return AuthEvent(
        timestamp=BASE + timedelta(minutes=minutes),
        host="prod-web-01",
        service="sudo",
        event_type=EventType.SUDO,
        user=user,
        target_user=target,
        command=command,
    )


def run(detector, events) -> list:
    alerts = []
    for event in events:
        alerts.extend(detector.process(event))
    return alerts


# --- Brute force -----------------------------------------------------------

def test_brute_force_alerts_at_threshold():
    detector = build_detector(make_rule("brute_force", {"threshold": 5, "window_minutes": 5}))
    events = [failed(seconds=10 * i) for i in range(5)]
    alerts = run(detector, events)
    assert len(alerts) == 1
    assert alerts[0].evidence["failed_attempts"] == 5
    assert alerts[0].evidence["source_ip"] == "203.0.113.66"


def test_brute_force_below_threshold_no_alert():
    detector = build_detector(make_rule("brute_force", {"threshold": 5, "window_minutes": 5}))
    assert run(detector, [failed(seconds=10 * i) for i in range(4)]) == []


def test_brute_force_outside_window_no_alert():
    detector = build_detector(make_rule("brute_force", {"threshold": 3, "window_minutes": 5}))
    events = [failed(minutes=0), failed(minutes=4), failed(minutes=9)]
    assert run(detector, events) == []


def test_brute_force_realerts_on_next_burst():
    detector = build_detector(make_rule("brute_force", {"threshold": 3, "window_minutes": 5}))
    events = [failed(seconds=5 * i) for i in range(6)]
    assert len(run(detector, events)) == 2


def test_brute_force_tracks_ips_independently():
    detector = build_detector(make_rule("brute_force", {"threshold": 3, "window_minutes": 5}))
    events = [
        failed(seconds=0, ip="203.0.113.1"),
        failed(seconds=1, ip="203.0.113.2"),
        failed(seconds=2, ip="203.0.113.1"),
        failed(seconds=3, ip="203.0.113.2"),
    ]
    assert run(detector, events) == []


# --- Password spraying -----------------------------------------------------

def test_password_spraying_alerts_on_distinct_users():
    detector = build_detector(
        make_rule("password_spraying", {"user_threshold": 4, "window_minutes": 10})
    )
    users = ["admin", "oracle", "jdoe", "msmith"]
    events = [failed(minutes=i, user=u, ip="198.51.100.23") for i, u in enumerate(users)]
    alerts = run(detector, events)
    assert len(alerts) == 1
    assert alerts[0].evidence["distinct_user_count"] == 4


def test_password_spraying_same_user_no_alert():
    detector = build_detector(
        make_rule("password_spraying", {"user_threshold": 4, "window_minutes": 10})
    )
    events = [failed(minutes=i, user="root", ip="198.51.100.23") for i in range(6)]
    assert run(detector, events) == []


def test_password_spraying_outside_window_no_alert():
    detector = build_detector(
        make_rule("password_spraying", {"user_threshold": 3, "window_minutes": 10})
    )
    events = [
        failed(minutes=0, user="a", ip="198.51.100.23"),
        failed(minutes=6, user="b", ip="198.51.100.23"),
        failed(minutes=12, user="c", ip="198.51.100.23"),
    ]
    assert run(detector, events) == []


# --- Success after failures -------------------------------------------------

def test_success_after_failures_alerts():
    detector = build_detector(
        make_rule("success_after_failures", {"threshold": 4, "window_minutes": 10},
                  severity="critical")
    )
    events = [failed(minutes=i, user="deploy", ip="192.0.2.140") for i in range(4)]
    events.append(accepted(minutes=5, user="deploy", ip="192.0.2.140"))
    alerts = run(detector, events)
    assert len(alerts) == 1
    assert alerts[0].severity == "critical"
    assert alerts[0].evidence["failed_attempts_before_success"] == 4


def test_success_after_failures_below_threshold_no_alert():
    detector = build_detector(
        make_rule("success_after_failures", {"threshold": 4, "window_minutes": 10})
    )
    events = [failed(minutes=i, user="deploy", ip="192.0.2.140") for i in range(3)]
    events.append(accepted(minutes=4, user="deploy", ip="192.0.2.140"))
    assert run(detector, events) == []


def test_success_after_failures_different_ip_no_alert():
    detector = build_detector(
        make_rule("success_after_failures", {"threshold": 3, "window_minutes": 10})
    )
    events = [failed(minutes=i, user="deploy", ip="192.0.2.140") for i in range(3)]
    events.append(accepted(minutes=4, user="deploy", ip="10.0.0.20"))
    assert run(detector, events) == []


def test_success_after_failures_does_not_realert_on_second_login():
    detector = build_detector(
        make_rule("success_after_failures", {"threshold": 3, "window_minutes": 10})
    )
    events = [failed(minutes=i, user="deploy", ip="192.0.2.140") for i in range(3)]
    events.append(accepted(minutes=4, user="deploy", ip="192.0.2.140"))
    events.append(accepted(minutes=5, user="deploy", ip="192.0.2.140"))
    assert len(run(detector, events)) == 1


# --- New IP login ------------------------------------------------------------

def test_new_ip_login_alerts_after_baseline_forms():
    detector = build_detector(make_rule("new_ip_login", {"min_prior_logins": 3}))
    events = [accepted(minutes=i, user="msmith", ip="10.0.0.14") for i in range(3)]
    events.append(accepted(minutes=10, user="msmith", ip="203.0.113.99"))
    alerts = run(detector, events)
    assert len(alerts) == 1
    assert alerts[0].evidence["previously_seen_ips"] == ["10.0.0.14"]


def test_new_ip_login_cold_start_no_alert():
    detector = build_detector(make_rule("new_ip_login", {"min_prior_logins": 3}))
    events = [
        accepted(minutes=0, user="msmith", ip="10.0.0.14"),
        accepted(minutes=1, user="msmith", ip="203.0.113.99"),
    ]
    assert run(detector, events) == []


def test_new_ip_login_known_ip_no_alert():
    detector = build_detector(make_rule("new_ip_login", {"min_prior_logins": 2}))
    events = [
        accepted(minutes=0, user="msmith", ip="10.0.0.14"),
        accepted(minutes=1, user="msmith", ip="10.0.0.15"),
        accepted(minutes=2, user="msmith", ip="10.0.0.14"),
        accepted(minutes=3, user="msmith", ip="10.0.0.15"),
    ]
    # The 10.0.0.15 login at minute 1 is during cold start (1 prior login);
    # by minute 3 it is a known IP, so no alert at all.
    assert run(detector, events) == []


def test_new_ip_becomes_known_after_alert():
    detector = build_detector(make_rule("new_ip_login", {"min_prior_logins": 2}))
    events = [accepted(minutes=i, user="msmith", ip="10.0.0.14") for i in range(2)]
    events.append(accepted(minutes=5, user="msmith", ip="203.0.113.99"))
    events.append(accepted(minutes=6, user="msmith", ip="203.0.113.99"))
    assert len(run(detector, events)) == 1


# --- Off-hours root login ----------------------------------------------------

def test_off_hours_root_login_alerts_at_night():
    detector = build_detector(
        make_rule("off_hours_root_login", {"start_hour": 6, "end_hour": 22})
    )
    night = AuthEvent(
        timestamp=datetime(2026, 12, 8, 3, 7, 44), host="h", service="sshd",
        event_type=EventType.ACCEPTED_PASSWORD, user="root",
        source_ip="203.0.113.66",
    )
    assert len(detector.process(night)) == 1


def test_off_hours_root_login_business_hours_no_alert():
    detector = build_detector(
        make_rule("off_hours_root_login", {"start_hour": 6, "end_hour": 22})
    )
    day = AuthEvent(
        timestamp=datetime(2026, 12, 8, 10, 0, 0), host="h", service="sshd",
        event_type=EventType.ACCEPTED_PASSWORD, user="root",
        source_ip="10.0.0.5",
    )
    assert detector.process(day) == []


def test_off_hours_non_root_no_alert():
    detector = build_detector(
        make_rule("off_hours_root_login", {"start_hour": 6, "end_hour": 22})
    )
    night = AuthEvent(
        timestamp=datetime(2026, 12, 8, 3, 0, 0), host="h", service="sshd",
        event_type=EventType.ACCEPTED_PASSWORD, user="jdoe",
        source_ip="10.0.0.12",
    )
    assert detector.process(night) == []


def test_off_hours_boundary_hours():
    detector = build_detector(
        make_rule("off_hours_root_login", {"start_hour": 6, "end_hour": 22})
    )
    at_start = AuthEvent(
        timestamp=datetime(2026, 12, 8, 6, 0, 0), host="h", service="sshd",
        event_type=EventType.ACCEPTED_PASSWORD, user="root", source_ip="10.0.0.5",
    )
    at_end = AuthEvent(
        timestamp=datetime(2026, 12, 8, 22, 0, 0), host="h", service="sshd",
        event_type=EventType.ACCEPTED_PASSWORD, user="root", source_ip="10.0.0.5",
    )
    assert detector.process(at_start) == []
    assert len(detector.process(at_end)) == 1


# --- Sudo escalation ----------------------------------------------------------

def test_sudo_root_shell_alerts():
    detector = build_detector(make_rule("sudo_escalation", {}))
    assert len(detector.process(sudo(command="/bin/bash"))) == 1


def test_sudo_routine_command_no_alert_by_default():
    detector = build_detector(make_rule("sudo_escalation", {}))
    assert detector.process(sudo(command="/usr/bin/systemctl restart app")) == []


def test_sudo_to_non_root_no_alert():
    detector = build_detector(make_rule("sudo_escalation", {}))
    assert detector.process(sudo(target="postgres", command="/bin/bash")) == []


def test_sudo_alert_all_mode_alerts_on_routine_command():
    detector = build_detector(
        make_rule("sudo_escalation", {"alert_all_sudo_to_root": True})
    )
    alerts = detector.process(sudo(command="/usr/bin/systemctl restart app"))
    assert len(alerts) == 1
    assert alerts[0].evidence["interactive_shell"] is False


def test_sudo_shell_evidence_flag():
    detector = build_detector(make_rule("sudo_escalation", {}))
    alerts = detector.process(sudo(command="/bin/bash"))
    assert alerts[0].evidence["interactive_shell"] is True
    assert alerts[0].evidence["command"] == "/bin/bash"
