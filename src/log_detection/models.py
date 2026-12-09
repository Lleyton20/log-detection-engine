"""Core data models for the log detection engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any


class EventType(str, Enum):
    """Types of authentication events the parser extracts from auth logs."""

    FAILED_PASSWORD = "failed_password"
    ACCEPTED_PASSWORD = "accepted_password"
    SUDO = "sudo"


@dataclass(frozen=True)
class AuthEvent:
    """A single parsed authentication event from a syslog auth log."""

    timestamp: datetime
    host: str
    service: str
    event_type: EventType
    user: str | None = None
    source_ip: str | None = None
    target_user: str | None = None
    command: str | None = None
    raw: str = ""


@dataclass(frozen=True)
class Alert:
    """A detection alert produced when a rule matches a sequence of events."""

    rule_id: str
    rule_name: str
    severity: str
    mitre_id: str
    mitre_name: str
    timestamp: datetime
    description: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the alert to a JSON-friendly dictionary."""
        return {
            "timestamp": self.timestamp.isoformat(),
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "severity": self.severity,
            "mitre_technique": self.mitre_id,
            "mitre_technique_name": self.mitre_name,
            "description": self.description,
            "evidence": self.evidence,
        }
