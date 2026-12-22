"""A lightweight detection engine for Linux authentication logs.

Parses SSH/auth events from syslog-style logs, applies YAML-defined
detection rules mapped to MITRE ATT&CK techniques, and emits alerts as
JSON lines plus a human-readable summary.
"""

from .correlation import Incident, correlate_alerts
from .engine import DetectionEngine
from .models import Alert, AuthEvent, EventType
from .parser import parse_line, parse_log
from .rules import Rule, load_rules

__all__ = [
    "Alert",
    "AuthEvent",
    "DetectionEngine",
    "EventType",
    "Incident",
    "Rule",
    "correlate_alerts",
    "load_rules",
    "parse_line",
    "parse_log",
]

__version__ = "0.1.0"
