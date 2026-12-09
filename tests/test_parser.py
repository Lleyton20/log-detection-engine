"""Tests for the auth log parser."""

from datetime import datetime

from log_detection.models import EventType
from log_detection.parser import parse_line, parse_log

YEAR = 2026


def test_parse_failed_password():
    line = (
        "Dec  8 02:03:11 prod-web-01 sshd[1234]: Failed password for root "
        "from 203.0.113.66 port 51234 ssh2"
    )
    event = parse_line(line, YEAR)
    assert event is not None
    assert event.event_type is EventType.FAILED_PASSWORD
    assert event.user == "root"
    assert event.source_ip == "203.0.113.66"
    assert event.host == "prod-web-01"
    assert event.timestamp == datetime(2026, 12, 8, 2, 3, 11)


def test_parse_failed_password_invalid_user():
    line = (
        "Dec  8 01:12:05 prod-web-01 sshd[1200]: Failed password for "
        "invalid user admin from 198.51.100.23 port 40211 ssh2"
    )
    event = parse_line(line, YEAR)
    assert event is not None
    assert event.event_type is EventType.FAILED_PASSWORD
    assert event.user == "admin"
    assert event.source_ip == "198.51.100.23"


def test_parse_accepted_password():
    line = (
        "Dec  8 08:02:31 prod-web-01 sshd[1300]: Accepted password for "
        "msmith from 10.0.0.14 port 51100 ssh2"
    )
    event = parse_line(line, YEAR)
    assert event is not None
    assert event.event_type is EventType.ACCEPTED_PASSWORD
    assert event.user == "msmith"
    assert event.source_ip == "10.0.0.14"


def test_parse_accepted_publickey():
    line = (
        "Dec  8 09:00:00 prod-web-01 sshd[1400]: Accepted publickey for "
        "jdoe from 10.0.0.12 port 51101 ssh2"
    )
    event = parse_line(line, YEAR)
    assert event is not None
    assert event.event_type is EventType.ACCEPTED_PASSWORD
    assert event.user == "jdoe"


def test_parse_sudo():
    line = (
        "Dec  8 15:41:09 prod-web-01 sudo: agarcia : TTY=pts/0 ; "
        "PWD=/home/agarcia ; USER=root ; COMMAND=/bin/bash"
    )
    event = parse_line(line, YEAR)
    assert event is not None
    assert event.event_type is EventType.SUDO
    assert event.user == "agarcia"
    assert event.target_user == "root"
    assert event.command == "/bin/bash"


def test_session_opened_line_is_ignored():
    line = (
        "Dec  8 08:02:32 prod-web-01 sshd[1300]: pam_unix(sshd:session): "
        "session opened for user msmith by (uid=0)"
    )
    assert parse_line(line, YEAR) is None


def test_cron_line_is_ignored():
    line = "Dec  8 06:17:01 prod-web-01 CRON[881]: (root) CMD (run-parts /etc/cron.hourly)"
    assert parse_line(line, YEAR) is None


def test_garbage_line_is_ignored():
    assert parse_line("this is not a log line", YEAR) is None
    assert parse_line("", YEAR) is None


def test_parse_log_skips_unrecognized_lines():
    lines = [
        "Dec  8 08:02:31 prod-web-01 sshd[1300]: Accepted password for "
        "msmith from 10.0.0.14 port 51100 ssh2",
        "Dec  8 08:02:32 prod-web-01 sshd[1300]: pam_unix(sshd:session): "
        "session opened for user msmith by (uid=0)",
        "Dec  8 08:03:00 prod-web-01 sshd[1301]: Failed password for "
        "msmith from 10.0.0.14 port 51102 ssh2",
    ]
    events = parse_log(lines, YEAR)
    assert len(events) == 2
    assert events[0].event_type is EventType.ACCEPTED_PASSWORD
    assert events[1].event_type is EventType.FAILED_PASSWORD
