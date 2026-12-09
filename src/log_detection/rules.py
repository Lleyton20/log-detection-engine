"""Loading and validation of YAML detection rules."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

_REQUIRED_FIELDS = (
    "id",
    "name",
    "type",
    "description",
    "severity",
    "mitre_id",
    "mitre_name",
)

VALID_SEVERITIES = ("low", "medium", "high", "critical")


@dataclass(frozen=True)
class Rule:
    """A detection rule loaded from a YAML definition file.

    The YAML file carries the rule's metadata (name, severity, MITRE ATT&CK
    mapping) and its tunable parameters (thresholds, time windows). The
    detection logic itself lives in :mod:`log_detection.detectors` and is
    selected by the rule's ``type`` field.
    """

    id: str
    name: str
    type: str
    description: str
    severity: str
    mitre_id: str
    mitre_name: str
    params: dict[str, Any]

    @classmethod
    def from_dict(cls, data: dict[str, Any], source: str = "<rule>") -> "Rule":
        """Build a rule from a parsed YAML mapping, validating required fields."""
        missing = [name for name in _REQUIRED_FIELDS if name not in data]
        if missing:
            raise ValueError(f"Rule in {source} is missing fields: {missing}")
        if data["severity"] not in VALID_SEVERITIES:
            raise ValueError(
                f"Rule {data['id']!r} in {source} has invalid severity "
                f"{data['severity']!r}; expected one of {VALID_SEVERITIES}"
            )
        return cls(
            id=str(data["id"]),
            name=str(data["name"]),
            type=str(data["type"]),
            description=str(data["description"]),
            severity=str(data["severity"]),
            mitre_id=str(data["mitre_id"]),
            mitre_name=str(data["mitre_name"]),
            params=dict(data.get("params") or {}),
        )


def load_rules(rules_dir: str | Path) -> list[Rule]:
    """Load every ``*.yaml`` / ``*.yml`` rule file in a directory.

    Files are processed in sorted filename order so rule ordering is
    deterministic.
    """
    directory = Path(rules_dir)
    if not directory.is_dir():
        raise FileNotFoundError(f"Rules directory not found: {directory}")

    rules: list[Rule] = []
    paths = sorted(directory.glob("*.yaml")) + sorted(directory.glob("*.yml"))
    for path in paths:
        with path.open("r", encoding="utf-8") as handle:
            data = yaml.safe_load(handle)
        if not isinstance(data, dict):
            raise ValueError(f"Rule file {path} did not contain a YAML mapping")
        rules.append(Rule.from_dict(data, source=str(path)))
    return rules
