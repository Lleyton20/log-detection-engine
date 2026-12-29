"""Alert correlation: group related alerts into incidents.

Individual rules intentionally overlap — a password spray can also trip
the brute-force rule, and a successful login after those failures is a
third alert about the *same* attack. Analysts do not triage ten loose
alerts; they triage the handful of incidents those alerts describe.
This module performs that grouping after detection:

- Alerts are keyed by ``source_ip`` when the rule's evidence carries
  one (most network rules do), otherwise by ``user`` (the sudo rule has
  no source IP — the account is the only honest key).
- An alert joins the most recent open incident for its key when it
  fires within ``window_minutes`` of that incident's latest alert;
  a larger gap starts a new incident. Windows chain: a steady stream
  of alerts each within the window of the previous one stays a single
  incident, however long the whole attack runs.
- Alerts with neither key are never grouped — each is its own
  single-alert incident, rather than being merged on a guess.

Correlation never drops or merges alerts themselves: every alert stays
in the alert list and in exactly one incident, so counts reconcile.
An incident is only called *correlated* when it holds 2+ alerts.

Cross-incident linking is a second, separate step: two incidents that
share a targeted or acting user and fall within a link window (default
24 hours, measured between the incidents' time ranges) are *linked*
into a group — the shape of one attacker returning from a second IP
against the same account. Linking never merges incidents either; a
group only records that its incidents look related, and why (the
shared users). Incidents sharing no user are never linked, however
close in time they are.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from .models import Alert

_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def alert_key(alert: Alert) -> tuple[str, str] | None:
    """Return the correlation key for an alert, or None if it has none.

    Source IP is preferred because most attacks in this engine are
    network-shaped; the acting user is the fallback for local events
    such as sudo, whose evidence carries no source IP.
    """
    source_ip = alert.evidence.get("source_ip")
    if source_ip:
        return ("source_ip", str(source_ip))
    user = alert.evidence.get("user")
    if user:
        return ("user", str(user))
    return None


@dataclass
class Incident:
    """A group of alerts about what looks like one attack or actor."""

    key_type: str
    key_value: str
    alerts: list[Alert] = field(default_factory=list)

    @property
    def start(self) -> datetime:
        return min(a.timestamp for a in self.alerts)

    @property
    def end(self) -> datetime:
        return max(a.timestamp for a in self.alerts)

    @property
    def rule_ids(self) -> list[str]:
        return sorted({a.rule_id for a in self.alerts})

    @property
    def mitre_ids(self) -> list[str]:
        return sorted({a.mitre_id for a in self.alerts})

    @property
    def max_severity(self) -> str:
        return min(
            (a.severity for a in self.alerts),
            key=lambda s: _SEVERITY_RANK.get(s, len(_SEVERITY_RANK)),
        )

    @property
    def users(self) -> list[str]:
        """Every user named in the member alerts' evidence."""
        found: set[str] = set()
        for alert in self.alerts:
            for field_name in ("user", "targeted_users", "distinct_users"):
                value = alert.evidence.get(field_name)
                if isinstance(value, str):
                    found.add(value)
                elif isinstance(value, (list, tuple)):
                    found.update(str(v) for v in value)
        return sorted(found)

    @property
    def is_correlated(self) -> bool:
        return len(self.alerts) >= 2

    def to_dict(self) -> dict[str, Any]:
        return {
            "key_type": self.key_type,
            "key_value": self.key_value,
            "start": self.start.isoformat(),
            "end": self.end.isoformat(),
            "alert_count": len(self.alerts),
            "correlated": self.is_correlated,
            "max_severity": self.max_severity,
            "rule_ids": self.rule_ids,
            "mitre_techniques": self.mitre_ids,
            "users": self.users,
            "alerts": [a.to_dict() for a in self.alerts],
        }


def correlate_alerts(
    alerts: list[Alert], window_minutes: float = 60.0
) -> list[Incident]:
    """Group alerts into incidents by key + a chaining time window.

    Returns incidents ordered by their first alert's time. Every input
    alert appears in exactly one incident.
    """
    if window_minutes < 0:
        raise ValueError("window_minutes must be >= 0")
    window = timedelta(minutes=window_minutes)
    ordered = sorted(alerts, key=lambda a: a.timestamp)

    incidents: list[Incident] = []
    open_by_key: dict[tuple[str, str], Incident] = {}
    for alert in ordered:
        key = alert_key(alert)
        if key is None:
            incidents.append(
                Incident(key_type="none", key_value="", alerts=[alert])
            )
            continue
        current = open_by_key.get(key)
        if current is not None and alert.timestamp - current.end <= window:
            current.alerts.append(alert)
        else:
            current = Incident(key_type=key[0], key_value=key[1], alerts=[alert])
            incidents.append(current)
            open_by_key[key] = current

    incidents.sort(key=lambda i: i.start)
    return incidents


@dataclass
class LinkedGroup:
    """Incidents linked by a shared user within the link window."""

    incidents: list[Incident] = field(default_factory=list)
    shared_users: list[str] = field(default_factory=list)

    @property
    def start(self) -> datetime:
        return min(i.start for i in self.incidents)

    @property
    def end(self) -> datetime:
        return max(i.end for i in self.incidents)

    @property
    def alert_count(self) -> int:
        return sum(len(i.alerts) for i in self.incidents)

    @property
    def max_severity(self) -> str:
        return min(
            (i.max_severity for i in self.incidents),
            key=lambda s: _SEVERITY_RANK.get(s, len(_SEVERITY_RANK)),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "start": self.start.isoformat(),
            "end": self.end.isoformat(),
            "incident_count": len(self.incidents),
            "alert_count": self.alert_count,
            "max_severity": self.max_severity,
            "shared_users": self.shared_users,
            "incident_keys": [
                {"key_type": i.key_type, "key_value": i.key_value}
                for i in self.incidents
            ],
            "incidents": [i.to_dict() for i in self.incidents],
        }


def _gap_minutes(a: Incident, b: Incident) -> float:
    """Minutes between two incidents' ranges (0 when they overlap)."""
    if a.end < b.start:
        return (b.start - a.end).total_seconds() / 60.0
    if b.end < a.start:
        return (a.start - b.end).total_seconds() / 60.0
    return 0.0


def link_incidents(
    incidents: list[Incident], link_window_minutes: float = 1440.0
) -> list[LinkedGroup]:
    """Link incidents sharing a user within ``link_window_minutes``.

    Union-find over pairwise shared-user edges; linking is transitive
    (A–B and B–C put A, B, C in one group even if A and C share no user
    directly). Returns only groups of 2+ incidents, ordered by start.
    Incidents themselves are returned unchanged inside the groups.
    """
    if link_window_minutes < 0:
        raise ValueError("link_window_minutes must be >= 0")
    ordered = sorted(incidents, key=lambda i: i.start)
    parent = list(range(len(ordered)))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    shared: dict[int, set[str]] = {i: set() for i in range(len(ordered))}
    for i in range(len(ordered)):
        for j in range(i + 1, len(ordered)):
            common = set(ordered[i].users) & set(ordered[j].users)
            if not common:
                continue
            if _gap_minutes(ordered[i], ordered[j]) > link_window_minutes:
                continue
            ri, rj = find(i), find(j)
            if ri != rj:
                parent[rj] = ri
            shared[i].update(common)
            shared[j].update(common)

    by_root: dict[int, list[int]] = {}
    for idx in range(len(ordered)):
        by_root.setdefault(find(idx), []).append(idx)
    groups: list[LinkedGroup] = []
    for members in by_root.values():
        if len(members) < 2:
            continue
        users: set[str] = set()
        for idx in members:
            users.update(shared[idx])
        groups.append(
            LinkedGroup(
                incidents=[ordered[idx] for idx in members],
                shared_users=sorted(users),
            )
        )
    groups.sort(key=lambda g: g.start)
    return groups
