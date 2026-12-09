"""Parser for Linux syslog-style authentication logs (auth.log / secure).

Extracts SSH password authentication events and sudo invocations into
structured :class:`AuthEvent` records. Lines that do not match a known
authentication event are ignored.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Iterable

from .models import AuthEvent, EventType

_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

_SYSLOG_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<service>[\w.\-/]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$"
)

_FAILED_RE = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from "
    r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3}) port \d+"
)

_ACCEPTED_RE = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) from "
    r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3}) port \d+"
)

_SUDO_RE = re.compile(
    r"^(?P<user>\S+) : .*?USER=(?P<target>\S+) ; COMMAND=(?P<command>.+)$"
)


def parse_line(line: str, year: int) -> AuthEvent | None:
    """Parse a single syslog line into an :class:`AuthEvent`.

    Args:
        line: The raw log line.
        year: The year to assign to the event (syslog timestamps omit it).

    Returns:
        The parsed event, or ``None`` if the line is not a recognized
        authentication event.
    """
    match = _SYSLOG_RE.match(line.rstrip("\n"))
    if match is None:
        return None

    timestamp = datetime(
        year,
        _MONTHS[match.group("month")],
        int(match.group("day")),
        int(match.group("hour")),
        int(match.group("minute")),
        int(match.group("second")),
    )
    host = match.group("host")
    service = match.group("service")
    message = match.group("msg")

    failed = _FAILED_RE.search(message)
    if failed is not None:
        return AuthEvent(
            timestamp=timestamp,
            host=host,
            service=service,
            event_type=EventType.FAILED_PASSWORD,
            user=failed.group("user"),
            source_ip=failed.group("ip"),
            raw=line.rstrip("\n"),
        )

    accepted = _ACCEPTED_RE.search(message)
    if accepted is not None:
        return AuthEvent(
            timestamp=timestamp,
            host=host,
            service=service,
            event_type=EventType.ACCEPTED_PASSWORD,
            user=accepted.group("user"),
            source_ip=accepted.group("ip"),
            raw=line.rstrip("\n"),
        )

    if service == "sudo":
        sudo = _SUDO_RE.match(message)
        if sudo is not None:
            return AuthEvent(
                timestamp=timestamp,
                host=host,
                service=service,
                event_type=EventType.SUDO,
                user=sudo.group("user"),
                target_user=sudo.group("target"),
                command=sudo.group("command").strip(),
                raw=line.rstrip("\n"),
            )

    return None


def parse_log(lines: Iterable[str], year: int) -> list[AuthEvent]:
    """Parse an iterable of log lines into a list of authentication events.

    Unrecognized lines are skipped. The returned events preserve file order.
    """
    events: list[AuthEvent] = []
    for line in lines:
        event = parse_line(line, year)
        if event is not None:
            events.append(event)
    return events
