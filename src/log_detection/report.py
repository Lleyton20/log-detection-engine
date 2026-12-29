"""Human-readable summary reports for a set of alerts."""

from __future__ import annotations

from collections import Counter

from .correlation import correlate_alerts, link_incidents
from .models import Alert, AuthEvent

_SEVERITY_ORDER = ("critical", "high", "medium", "low")


def summarize(alerts: list[Alert]) -> dict:
    """Aggregate alert counts by severity, MITRE technique, and rule."""
    return {
        "total_alerts": len(alerts),
        "by_severity": dict(Counter(a.severity for a in alerts)),
        "by_technique": dict(
            Counter(f"{a.mitre_id} {a.mitre_name}" for a in alerts)
        ),
        "by_rule": dict(Counter(a.rule_id for a in alerts)),
    }


def format_report(
    events: list[AuthEvent],
    alerts: list[Alert],
    window_minutes: float = 60.0,
    link_window_minutes: float = 1440.0,
) -> str:
    """Render a plain-text summary of an analysis run."""
    lines: list[str] = []
    lines.append("Detection Summary")
    lines.append("=================")
    lines.append(f"Authentication events parsed: {len(events)}")
    if events:
        start = min(e.timestamp for e in events)
        end = max(e.timestamp for e in events)
        lines.append(f"Log time range: {start.isoformat()} to {end.isoformat()}")
    lines.append(f"Alerts generated: {len(alerts)}")
    lines.append("")

    summary = summarize(alerts)

    lines.append("Alerts by severity:")
    if summary["by_severity"]:
        for severity in _SEVERITY_ORDER:
            if severity in summary["by_severity"]:
                lines.append(f"  {severity}: {summary['by_severity'][severity]}")
    else:
        lines.append("  (none)")
    lines.append("")

    lines.append("Alerts by MITRE ATT&CK technique:")
    if summary["by_technique"]:
        for technique, count in sorted(summary["by_technique"].items()):
            lines.append(f"  {technique}: {count}")
    else:
        lines.append("  (none)")
    lines.append("")

    lines.append("Alerts by rule:")
    if summary["by_rule"]:
        for rule_id, count in sorted(summary["by_rule"].items()):
            lines.append(f"  {rule_id}: {count}")
    else:
        lines.append("  (none)")
    lines.append("")

    incidents = correlate_alerts(alerts, window_minutes=window_minutes)
    correlated = [i for i in incidents if i.is_correlated]
    standalone = len(incidents) - len(correlated)
    window_label = int(window_minutes) if float(window_minutes).is_integer() else window_minutes
    lines.append("Correlated incidents (alerts grouped by source IP / user, "
                 f"{window_label}-minute window):")
    lines.append(f"  {len(correlated)} correlated incident(s), "
                 f"{standalone} standalone alert(s)")
    for incident in correlated:
        lines.append(
            f"  [{incident.start.isoformat()} .. {incident.end.isoformat()}] "
            f"{incident.max_severity.upper()} {incident.key_type}="
            f"{incident.key_value}: {len(incident.alerts)} alerts "
            f"({', '.join(incident.rule_ids)})"
        )
    lines.append("")

    groups = link_incidents(incidents, link_window_minutes=link_window_minutes)
    link_label = (
        int(link_window_minutes)
        if float(link_window_minutes).is_integer()
        else link_window_minutes
    )
    lines.append(
        "Linked incident groups (incidents sharing a user, "
        f"{link_label}-minute link window):"
    )
    lines.append(f"  {len(groups)} linked group(s)")
    for group in groups:
        keys = ", ".join(
            f"{i.key_type}={i.key_value}" for i in group.incidents
        )
        lines.append(
            f"  [{group.start.isoformat()} .. {group.end.isoformat()}] "
            f"{group.max_severity.upper()} shared user(s): "
            f"{', '.join(group.shared_users)} — {len(group.incidents)} "
            f"incidents ({keys}), {group.alert_count} alerts"
        )
    lines.append("")

    lines.append("Alert detail:")
    if alerts:
        for alert in alerts:
            lines.append(
                f"  [{alert.timestamp.isoformat()}] {alert.severity.upper()} "
                f"{alert.rule_id} ({alert.mitre_id}): {alert.description}"
            )
    else:
        lines.append("  (no alerts)")
    return "\n".join(lines) + "\n"
