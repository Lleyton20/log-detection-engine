"""Stateful streaming detectors.

Each detector consumes authentication events one at a time (in timestamp
order) and emits :class:`Alert` objects when the pattern described by its
rule is observed. Thresholds and windows come from the rule's YAML
parameters; the matching logic lives here and is selected by rule ``type``.
"""

from __future__ import annotations

from collections import defaultdict, deque
from datetime import datetime, timedelta

from .models import Alert, AuthEvent, EventType
from .rules import Rule

# Commands that hand the caller an interactive root shell (or an editor /
# pager commonly used to escape into one).
SHELL_COMMANDS = (
    "/bin/bash",
    "/bin/sh",
    "/bin/zsh",
    "/usr/bin/bash",
    "/usr/bin/sh",
    "bash",
    "sh",
    "su",
    "/bin/su",
    "visudo",
)


class Detector:
    """Base class for detectors. Subclasses implement :meth:`process`."""

    def __init__(self, rule: Rule) -> None:
        self.rule = rule

    def process(self, event: AuthEvent) -> list[Alert]:
        """Consume one event and return any alerts it triggers."""
        raise NotImplementedError

    def _alert(
        self,
        event: AuthEvent,
        description: str,
        evidence: dict,
    ) -> Alert:
        return Alert(
            rule_id=self.rule.id,
            rule_name=self.rule.name,
            severity=self.rule.severity,
            mitre_id=self.rule.mitre_id,
            mitre_name=self.rule.mitre_name,
            timestamp=event.timestamp,
            description=description,
            evidence=evidence,
        )


def _prune(window: deque, cutoff: datetime) -> None:
    """Drop timestamps older than ``cutoff`` from the left of a deque."""
    while window and window[0] < cutoff:
        window.popleft()


class BruteForceDetector(Detector):
    """Many failed logins from a single source IP in a short window.

    Once the threshold is hit an alert fires and the window is reset, so a
    sustained attack re-alerts for each additional threshold-sized burst
    rather than producing one alert per failed attempt.
    """

    def __init__(self, rule: Rule) -> None:
        super().__init__(rule)
        self.threshold = int(rule.params.get("threshold", 5))
        self.window = timedelta(minutes=float(rule.params.get("window_minutes", 5)))
        self._failures: dict[str, deque] = defaultdict(deque)
        self._targets: dict[str, deque] = defaultdict(deque)

    def process(self, event: AuthEvent) -> list[Alert]:
        if event.event_type is not EventType.FAILED_PASSWORD or not event.source_ip:
            return []
        ip = event.source_ip
        window = self._failures[ip]
        window.append(event.timestamp)
        self._targets[ip].append(event.user)
        _prune(window, event.timestamp - self.window)
        while len(self._targets[ip]) > len(window):
            self._targets[ip].popleft()

        if len(window) < self.threshold:
            return []

        targets = sorted({user for user in self._targets[ip] if user})
        alert = self._alert(
            event,
            f"{len(window)} failed login attempts from {ip} within "
            f"{int(self.window.total_seconds() // 60)} minutes "
            f"(targeted users: {', '.join(targets) or 'unknown'}).",
            {
                "source_ip": ip,
                "failed_attempts": len(window),
                "targeted_users": targets,
                "window_minutes": int(self.window.total_seconds() // 60),
                "first_failure": window[0].isoformat(),
                "last_failure": window[-1].isoformat(),
            },
        )
        window.clear()
        self._targets[ip].clear()
        return [alert]


class PasswordSprayingDetector(Detector):
    """One source IP failing logins against many distinct users.

    Password spraying tries a small number of common passwords against many
    accounts, so the signal is breadth (distinct usernames) rather than the
    volume of failures against any single account.
    """

    def __init__(self, rule: Rule) -> None:
        super().__init__(rule)
        self.user_threshold = int(rule.params.get("user_threshold", 5))
        self.window = timedelta(minutes=float(rule.params.get("window_minutes", 10)))
        self._attempts: dict[str, deque] = defaultdict(deque)

    def process(self, event: AuthEvent) -> list[Alert]:
        if event.event_type is not EventType.FAILED_PASSWORD or not event.source_ip:
            return []
        attempts = self._attempts[event.source_ip]
        attempts.append((event.timestamp, event.user))
        cutoff = event.timestamp - self.window
        while attempts and attempts[0][0] < cutoff:
            attempts.popleft()

        users = sorted({user for _, user in attempts if user})
        if len(users) < self.user_threshold:
            return []

        alert = self._alert(
            event,
            f"Failed login attempts from {event.source_ip} against "
            f"{len(users)} distinct users within "
            f"{int(self.window.total_seconds() // 60)} minutes, consistent "
            f"with password spraying.",
            {
                "source_ip": event.source_ip,
                "distinct_users": users,
                "distinct_user_count": len(users),
                "total_attempts": len(attempts),
                "window_minutes": int(self.window.total_seconds() // 60),
            },
        )
        attempts.clear()
        return [alert]


class SuccessAfterFailuresDetector(Detector):
    """A successful login shortly after repeated failures for that account.

    This is the moment a brute-force or guessing attack may have succeeded,
    so it is alerted separately from the failures themselves.
    """

    def __init__(self, rule: Rule) -> None:
        super().__init__(rule)
        self.threshold = int(rule.params.get("threshold", 4))
        self.window = timedelta(minutes=float(rule.params.get("window_minutes", 10)))
        self._failures: dict[tuple[str, str], deque] = defaultdict(deque)

    def process(self, event: AuthEvent) -> list[Alert]:
        if not event.source_ip or not event.user:
            return []
        key = (event.source_ip, event.user)
        if event.event_type is EventType.FAILED_PASSWORD:
            self._failures[key].append(event.timestamp)
            return []
        if event.event_type is not EventType.ACCEPTED_PASSWORD:
            return []

        window = self._failures[key]
        _prune(window, event.timestamp - self.window)
        if len(window) < self.threshold:
            return []

        count = len(window)
        alert = self._alert(
            event,
            f"Successful login for user '{event.user}' from "
            f"{event.source_ip} after {count} failed attempts within "
            f"{int(self.window.total_seconds() // 60)} minutes. The account "
            f"may be compromised.",
            {
                "source_ip": event.source_ip,
                "user": event.user,
                "failed_attempts_before_success": count,
                "window_minutes": int(self.window.total_seconds() // 60),
                "first_failure": window[0].isoformat(),
                "success_time": event.timestamp.isoformat(),
            },
        )
        window.clear()
        return [alert]


class NewIPLoginDetector(Detector):
    """A successful login from an IP the user has never logged in from.

    The detector builds a per-user baseline of source IPs from successful
    logins earlier in the log. To avoid alerting on every user's first few
    logins (the cold-start period while the baseline is still forming), a
    user must have at least ``min_prior_logins`` successful logins before
    a new-IP login is alerted.
    """

    def __init__(self, rule: Rule) -> None:
        super().__init__(rule)
        self.min_prior_logins = int(rule.params.get("min_prior_logins", 3))
        self._seen_ips: dict[str, set[str]] = defaultdict(set)
        self._login_counts: dict[str, int] = defaultdict(int)

    def process(self, event: AuthEvent) -> list[Alert]:
        if event.event_type is not EventType.ACCEPTED_PASSWORD:
            return []
        if not event.user or not event.source_ip:
            return []

        user, ip = event.user, event.source_ip
        alerts: list[Alert] = []
        if (
            self._login_counts[user] >= self.min_prior_logins
            and ip not in self._seen_ips[user]
        ):
            alerts.append(
                self._alert(
                    event,
                    f"User '{user}' logged in from {ip}, an IP address not "
                    f"seen in their previous {self._login_counts[user]} "
                    f"successful logins.",
                    {
                        "user": user,
                        "source_ip": ip,
                        "previously_seen_ips": sorted(self._seen_ips[user]),
                        "prior_login_count": self._login_counts[user],
                    },
                )
            )
        self._seen_ips[user].add(ip)
        self._login_counts[user] += 1
        return alerts


class OffHoursRootLoginDetector(Detector):
    """A successful root login outside configured business hours."""

    def __init__(self, rule: Rule) -> None:
        super().__init__(rule)
        self.start_hour = int(rule.params.get("start_hour", 6))
        self.end_hour = int(rule.params.get("end_hour", 22))

    def process(self, event: AuthEvent) -> list[Alert]:
        if event.event_type is not EventType.ACCEPTED_PASSWORD:
            return []
        if event.user != "root":
            return []
        hour = event.timestamp.hour
        if self.start_hour <= hour < self.end_hour:
            return []
        return [
            self._alert(
                event,
                f"Successful root login from {event.source_ip} at "
                f"{event.timestamp:%H:%M}, outside the configured hours "
                f"{self.start_hour:02d}:00-{self.end_hour:02d}:00.",
                {
                    "user": "root",
                    "source_ip": event.source_ip,
                    "login_hour": hour,
                    "allowed_start_hour": self.start_hour,
                    "allowed_end_hour": self.end_hour,
                },
            )
        ]


class SudoEscalationDetector(Detector):
    """A sudo invocation that escalates to root with an interactive shell.

    Alerting on every sudo-to-root command is too noisy for most
    environments (package installs, service restarts, and other routine
    admin work all use it), so by default this detector fires when the
    command grants an interactive shell or root-equivalent access. Set
    ``alert_all_sudo_to_root`` to ``true`` in the rule to alert on every
    sudo-to-root invocation instead.
    """

    def __init__(self, rule: Rule) -> None:
        super().__init__(rule)
        self.alert_all = bool(rule.params.get("alert_all_sudo_to_root", False))

    def process(self, event: AuthEvent) -> list[Alert]:
        if event.event_type is not EventType.SUDO:
            return []
        if event.target_user != "root" or not event.command:
            return []
        is_shell = event.command.strip() in SHELL_COMMANDS or any(
            event.command.strip().endswith(shell)
            for shell in ("/bin/bash", "/bin/sh", "/bin/zsh")
        )
        if not self.alert_all and not is_shell:
            return []
        return [
            self._alert(
                event,
                f"User '{event.user}' used sudo to run "
                f"'{event.command}' as root"
                + (" (interactive shell)." if is_shell else "."),
                {
                    "user": event.user,
                    "target_user": event.target_user,
                    "command": event.command,
                    "interactive_shell": is_shell,
                },
            )
        ]


_DETECTOR_TYPES: dict[str, type[Detector]] = {
    "brute_force": BruteForceDetector,
    "password_spraying": PasswordSprayingDetector,
    "success_after_failures": SuccessAfterFailuresDetector,
    "new_ip_login": NewIPLoginDetector,
    "off_hours_root_login": OffHoursRootLoginDetector,
    "sudo_escalation": SudoEscalationDetector,
}


def build_detector(rule: Rule) -> Detector:
    """Instantiate the detector implementation for a rule's ``type``."""
    try:
        detector_cls = _DETECTOR_TYPES[rule.type]
    except KeyError:
        raise ValueError(
            f"Rule {rule.id!r} has unknown type {rule.type!r}; "
            f"expected one of {sorted(_DETECTOR_TYPES)}"
        ) from None
    return detector_cls(rule)
