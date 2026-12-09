"""Tests for YAML rule loading and validation."""

from pathlib import Path

import pytest

from log_detection.detectors import build_detector
from log_detection.rules import Rule, load_rules

RULES_DIR = Path(__file__).resolve().parent.parent / "rules"

EXPECTED_IDS = {
    "ssh_brute_force",
    "password_spraying",
    "success_after_failures",
    "new_ip_login",
    "off_hours_root_login",
    "sudo_privilege_escalation",
}


def test_shipped_rules_load():
    rules = load_rules(RULES_DIR)
    assert {rule.id for rule in rules} == EXPECTED_IDS


def test_shipped_rules_have_mitre_mappings():
    rules = {rule.id: rule for rule in load_rules(RULES_DIR)}
    assert rules["ssh_brute_force"].mitre_id == "T1110"
    assert rules["password_spraying"].mitre_id == "T1110.003"
    assert rules["success_after_failures"].mitre_id == "T1078"
    assert rules["new_ip_login"].mitre_id == "T1078"
    assert rules["off_hours_root_login"].mitre_id == "T1078"
    assert rules["sudo_privilege_escalation"].mitre_id == "T1548.003"


def test_every_shipped_rule_builds_a_detector():
    for rule in load_rules(RULES_DIR):
        assert build_detector(rule) is not None


def test_missing_rules_directory_raises():
    with pytest.raises(FileNotFoundError):
        load_rules(RULES_DIR / "does-not-exist")


def test_rule_missing_field_raises():
    with pytest.raises(ValueError, match="missing fields"):
        Rule.from_dict({"id": "x", "name": "X"})


def test_rule_invalid_severity_raises():
    data = {
        "id": "x", "name": "X", "type": "brute_force", "description": "d",
        "severity": "extreme", "mitre_id": "T1110", "mitre_name": "Brute Force",
    }
    with pytest.raises(ValueError, match="invalid severity"):
        Rule.from_dict(data)


def test_unknown_detector_type_raises():
    rule = Rule(
        id="x", name="X", type="not_a_detector", description="d",
        severity="low", mitre_id="T0000", mitre_name="N", params={},
    )
    with pytest.raises(ValueError, match="unknown type"):
        build_detector(rule)
