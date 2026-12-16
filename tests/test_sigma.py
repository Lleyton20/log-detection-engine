"""Tests for the Sigma export (log_detection.sigma)."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from log_detection.rules import Rule, load_rules
from log_detection.sigma import SigmaExportError, export_rules, sigma_rule

RULES_DIR = Path(__file__).resolve().parent.parent / "rules"


def make_rule(rule_type: str, params: dict | None = None, **overrides) -> Rule:
    data = {
        "id": "test_rule",
        "name": "Test Rule",
        "type": rule_type,
        "description": "A rule used in tests.",
        "severity": "high",
        "mitre_id": "T1110",
        "mitre_name": "Brute Force",
        "params": params or {},
    }
    data.update(overrides)
    return Rule.from_dict(data)


def test_brute_force_threshold_maps_to_sigma_aggregation():
    rule = make_rule("brute_force", {"threshold": 5, "window_minutes": 5})
    document, notes = sigma_rule(rule)
    detection = document["detection"]
    # Engine alerts when the count *reaches* 5; Sigma's > N fires on the
    # (N+1)-th event, so the exported bound is 4 for the same trigger.
    assert detection["condition"] == "selection | count() by src_ip > 4"
    assert detection["timeframe"] == "5m"
    assert detection["selection"] == {"Message|contains": "Failed password for"}
    assert notes == []


def test_password_spraying_counts_distinct_users():
    rule = make_rule(
        "password_spraying", {"user_threshold": 5, "window_minutes": 10}
    )
    document, notes = sigma_rule(rule)
    detection = document["detection"]
    assert detection["condition"] == "selection | count(user) by src_ip > 4"
    assert detection["timeframe"] == "10m"
    assert notes == []


def test_common_sigma_fields():
    document, _notes = sigma_rule(make_rule("brute_force"))
    assert document["title"] == "Test Rule"
    assert document["id"] == "log-detection-engine-test-rule"
    assert document["status"] == "experimental"
    assert document["level"] == "high"
    assert document["logsource"] == {"product": "linux", "service": "auth"}
    assert document["tags"] == ["attack.t1110"]
    assert "x-export-notes" not in document  # no notes for exact rules


def test_subtechnique_tag_is_lowercased():
    rule = make_rule(
        "password_spraying",
        mitre_id="T1110.003",
        mitre_name="Brute Force: Password Spraying",
    )
    document, _notes = sigma_rule(rule)
    assert document["tags"] == ["attack.t1110.003"]


def test_success_after_failures_declares_sequence_approximation():
    rule = make_rule(
        "success_after_failures", {"threshold": 4, "window_minutes": 10}
    )
    document, notes = sigma_rule(rule)
    detection = document["detection"]
    assert "selection_failed" in detection
    assert "selection_success" in detection
    assert "count() by src_ip > 3" in detection["condition"]
    assert notes and "sequence" in notes[0]
    assert document["x-export-notes"] == notes


def test_new_ip_login_declares_baseline_approximation():
    rule = make_rule("new_ip_login", {"min_prior_logins": 3})
    document, notes = sigma_rule(rule)
    assert document["detection"]["condition"] == "selection"
    assert notes and "baseline" in notes[0]
    assert "3 prior logins" in notes[0]


def test_off_hours_declares_missing_time_filter():
    rule = make_rule(
        "off_hours_root_login", {"start_hour": 6, "end_hour": 22}
    )
    document, notes = sigma_rule(rule)
    assert document["detection"]["selection"]["user"] == "root"
    assert notes and "06:00" in notes[0] and "22:00" in notes[0]


def test_sudo_export_lists_shell_commands_by_default():
    rule = make_rule("sudo_escalation", {"alert_all_sudo_to_root": False})
    document, notes = sigma_rule(rule)
    selection = document["detection"]["selection"]
    assert selection["user"] == "root"
    assert "/bin/bash" in selection["CommandLine"]
    assert "su" in selection["CommandLine"]
    assert notes  # the endswith-suffix gap is declared


def test_sudo_export_alert_all_has_no_command_filter():
    rule = make_rule("sudo_escalation", {"alert_all_sudo_to_root": True})
    document, notes = sigma_rule(rule)
    selection = document["detection"]["selection"]
    assert "CommandLine" not in selection
    assert notes and "alert_all_sudo_to_root" in notes[0]


def test_unknown_rule_type_is_refused_not_partially_exported():
    with pytest.raises(SigmaExportError):
        sigma_rule(make_rule("some_future_type"))


def test_export_rules_writes_valid_yaml_for_every_shipped_rule(tmp_path):
    rules = load_rules(RULES_DIR)
    written = export_rules(rules, tmp_path)
    assert len(written) == len(rules) == 6
    for path in written:
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
        assert document["title"]
        assert document["detection"]["condition"]
        assert document["tags"][0].startswith("attack.t")


def test_shipped_rules_export_notes_match_statefulness():
    """Threshold rules export exactly; the three stateful ones declare it."""
    rules = {rule.id: rule for rule in load_rules(RULES_DIR)}
    for rule_id in ("ssh_brute_force", "password_spraying"):
        _document, notes = sigma_rule(rules[rule_id])
        assert notes == [], rule_id
    for rule_id in (
        "success_after_failures",
        "new_ip_login",
        "off_hours_root_login",
        "sudo_privilege_escalation",
    ):
        _document, notes = sigma_rule(rules[rule_id])
        assert notes, rule_id
