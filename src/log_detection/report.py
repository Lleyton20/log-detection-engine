"""Human-readable summary reports for a set of alerts."""

from __future__ import annotations

from collections import Counter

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


def format_report(events: list[AuthEvent], alerts: list[Alert]) -> str:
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
