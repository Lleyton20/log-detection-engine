"""Export rules to the Sigma detection format.

Sigma (https://sigmahq.io) is the vendor-neutral rule format SIEMs such
as Splunk, Elastic, Microsoft Sentinel, and Chronicle convert into
native queries. Exporting this engine's rules to Sigma makes the same
detections reviewable and runnable outside this codebase.

The export is deliberately honest about fidelity. Sigma expresses
single-event selections plus threshold aggregations
(``| count() by <field> > N`` over a timeframe); this engine also keeps
state Sigma cannot express (per-user IP baselines, failure-then-success
sequences). :func:`sigma_rule` therefore returns, next to the Sigma
document, a list of human-readable *limitations* naming exactly what
the Sigma version approximates or drops, and the exported YAML carries
those notes in a custom ``x-export-notes`` field so they travel with
the rule. Nothing is silently
changed: a rule whose core logic cannot be represented at all raises
:class:`SigmaExportError` instead of emitting a misleading rule.

Field map (the names used in the exported selections; a Sigma backend
pipeline may remap them to a concrete schema):

- ``Message`` — raw syslog message text; sshd patterns are matched with
  ``|contains`` using the same substrings the parser looks for.
- ``src_ip`` — source IP of the SSH event.
- ``user`` — account the event is about (target account for sudo).
- ``CommandLine`` — the command a sudo invocation ran.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

from .rules import Rule

# Sigma levels share this engine's severity vocabulary one-to-one.
_LEVELS = ("low", "medium", "high", "critical")

# Every export is marked experimental: the Sigma version is a faithful
# approximation for threshold rules and a documented approximation for
# stateful ones — it has not been tuned against a production SIEM.
_STATUS = "experimental"

_AUTHOR = "Lleyton Magama"


class SigmaExportError(ValueError):
    """Raised when a rule cannot be represented in Sigma honestly."""


def _slug(text: str) -> str:
    """Lowercase, hyphenated slug for use in Sigma rule ids."""
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def _attack_tags(rule: Rule) -> list[str]:
    """Sigma ATT&CK tags for a rule, e.g. ``attack.t1110.003``."""
    return [f"attack.{rule.mitre_id.lower()}"]


def _base_document(rule: Rule) -> dict[str, Any]:
    return {
        "title": rule.name,
        "id": f"log-detection-engine-{_slug(rule.id)}",
        "status": _STATUS,
        "description": " ".join(rule.description.split()),
        "references": ["https://github.com/Lleyton20/log-detection-engine"],
        "author": _AUTHOR,
        "logsource": {"product": "linux", "service": "auth"},
        "level": rule.severity if rule.severity in _LEVELS else "medium",
        "tags": _attack_tags(rule),
    }


_FAILED = {"Message|contains": "Failed password for"}
_ACCEPTED = {
    "Message|contains": ["Accepted password for", "Accepted publickey for"]
}


def _threshold_condition(count: int, group_field: str, window_minutes: int) -> str:
    """Sigma aggregation condition: ``selection | count() by f > N``.

    Sigma's ``> N`` fires on the (N+1)-th event; the engine alerts when
    the count *reaches* its threshold, so the exported bound is
    ``threshold - 1`` to preserve the same trigger point.
    """
    return f"selection | count() by {group_field} > {count - 1}"


def _window(window_minutes: int) -> str:
    return f"{window_minutes}m"


def _brute_force(rule: Rule) -> tuple[dict[str, Any], list[str]]:
    threshold = int(rule.params.get("threshold", 5))
    window = int(rule.params.get("window_minutes", 5))
    detection = {
        "selection": dict(_FAILED),
        "condition": _threshold_condition(threshold, "src_ip", window),
        "timeframe": _window(window),
    }
    return detection, []


def _password_spraying(rule: Rule) -> tuple[dict[str, Any], list[str]]:
    user_threshold = int(rule.params.get("user_threshold", 5))
    window = int(rule.params.get("window_minutes", 10))
    detection = {
        "selection": dict(_FAILED),
        # Count distinct usernames per source IP, as the engine does.
        "condition": (
            f"selection | count(user) by src_ip > {user_threshold - 1}"
        ),
        "timeframe": _window(window),
    }
    return detection, []


def _success_after_failures(rule: Rule) -> tuple[dict[str, Any], list[str]]:
    threshold = int(rule.params.get("threshold", 4))
    window = int(rule.params.get("window_minutes", 10))
    detection = {
        "selection_failed": dict(_FAILED),
        "selection_success": dict(_ACCEPTED),
        "condition": (
            "selection_success and "
            f"(selection_failed | count() by src_ip > {threshold - 1})"
        ),
        "timeframe": _window(window),
    }
    notes = [
        "Approximation: Sigma cannot express the engine's per-IP "
        "sequence (failures first, then a success from the same IP "
        "inside the window). The exported rule requires a success and "
        "an over-threshold failure count from grouped source IPs in "
        "the same timeframe, but does not enforce their order or that "
        "the success came from the very IP that failed.",
    ]
    return detection, notes


def _new_ip_login(rule: Rule) -> tuple[dict[str, Any], list[str]]:
    min_prior = int(rule.params.get("min_prior_logins", 3))
    detection = {
        "selection": dict(_ACCEPTED),
        "condition": "selection",
    }
    notes = [
        "Approximation: the engine's core logic — comparing the source "
        "IP against a per-user baseline of previously seen IPs, after "
        f"at least {min_prior} prior logins — is state Sigma cannot "
        "express. The exported rule matches every successful login; "
        "baseline comparison must happen in the SIEM (lookup table of "
        "known user/IP pairs) before this is safe to alert on.",
    ]
    return detection, notes


def _off_hours_root_login(rule: Rule) -> tuple[dict[str, Any], list[str]]:
    start = int(rule.params.get("start_hour", 6))
    end = int(rule.params.get("end_hour", 22))
    detection = {
        "selection": {**_ACCEPTED, "user": "root"},
        "condition": "selection",
    }
    notes = [
        "Approximation: Sigma has no portable hour-of-day condition. "
        f"The engine alerts on root logins outside {start:02d}:00–"
        f"{end:02d}:00 local time; the exported rule matches root "
        "logins at any hour, and the off-hours filter must be applied "
        "in the SIEM query or schedule.",
    ]
    return detection, notes


def _sudo_escalation(rule: Rule) -> tuple[dict[str, Any], list[str]]:
    from .detectors import SHELL_COMMANDS

    alert_all = bool(rule.params.get("alert_all_sudo_to_root", False))
    selection: dict[str, Any] = {"user": "root"}
    if not alert_all:
        selection["CommandLine"] = list(SHELL_COMMANDS)
    detection = {"selection": selection, "condition": "selection"}
    notes: list[str] = []
    if alert_all:
        notes.append(
            "This rule was configured with alert_all_sudo_to_root, so "
            "the export matches every sudo-to-root invocation. Without "
            "a CommandLine or process filter it cannot distinguish "
            "sudo events from other root events in the auth log; scope "
            "it to the sudo service in the SIEM."
        )
    else:
        notes.append(
            "The engine also matches commands merely *ending* in "
            "/bin/bash, /bin/sh, or /bin/zsh (e.g. a script path); the "
            "export lists the exact shell commands only, so a suffixed "
            "path the engine would catch is not matched here."
        )
    return detection, notes


_BUILDERS = {
    "brute_force": _brute_force,
    "password_spraying": _password_spraying,
    "success_after_failures": _success_after_failures,
    "new_ip_login": _new_ip_login,
    "off_hours_root_login": _off_hours_root_login,
    "sudo_escalation": _sudo_escalation,
}


def sigma_rule(rule: Rule) -> tuple[dict[str, Any], list[str]]:
    """Convert one engine rule to a Sigma document.

    Returns the Sigma rule as a plain dict (ready for ``yaml.safe_dump``)
    plus the list of fidelity limitations for stateful behaviour Sigma
    cannot express. Raises :class:`SigmaExportError` for rule types with
    no builder, rather than emitting a partial rule.
    """
    builder = _BUILDERS.get(rule.type)
    if builder is None:
        raise SigmaExportError(
            f"No Sigma export for rule type {rule.type!r} (rule {rule.id!r}); "
            "refusing to emit a partial rule"
        )
    detection, notes = builder(rule)
    document = _base_document(rule)
    document["detection"] = detection
    if notes:
        document["x-export-notes"] = notes
    return document, notes


def export_rules(rules: list[Rule], out_dir: str | Path) -> list[Path]:
    """Write one Sigma YAML file per rule into ``out_dir``.

    Returns the written paths, in the order the rules were given.
    """
    directory = Path(out_dir)
    directory.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for rule in rules:
        document, _notes = sigma_rule(rule)
        path = directory / f"{_slug(rule.id)}.yml"
        with path.open("w", encoding="utf-8") as handle:
            yaml.safe_dump(document, handle, sort_keys=False)
        written.append(path)
    return written
