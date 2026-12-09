"""Synthetic auth.log generator.

Produces a realistic one-day Linux authentication log for host
``prod-web-01`` containing ordinary benign activity plus a set of embedded
attacks, so the detection engine can be demonstrated end to end without
needing a real server log.

Benign activity:
  * Four users (jdoe, msmith, agarcia, deploy) logging in successfully from
    their usual IP addresses during work hours.
  * Occasional single typos (one failed password just before a success).
  * A routine sudo service restart by msmith (not a shell, so no alert).

Embedded attacks (all use RFC 5737 documentation IP ranges):
  1. Password spraying from 198.51.100.23 against 8 usernames.
  2. SSH brute force against root from 203.0.113.66 (18 failures).
  3. Successful root login from that same IP at 03:07 (off hours).
  4. The deploy account brute-forced from 192.0.2.140: 6 failures, then a
     successful login.
  5. msmith logging in from a never-before-seen IP (203.0.113.99).
  6. agarcia opening an interactive root shell with sudo at 15:41.

Run as a module::

    python -m log_detection.generator --output sample_auth.log
"""

from __future__ import annotations

import argparse
import random
from datetime import datetime, timedelta

HOST = "prod-web-01"
MONTH_ABBR = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun",
    "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
]

# user -> usual source IP
USUAL_IPS = {
    "jdoe": "10.0.0.12",
    "msmith": "10.0.0.14",
    "agarcia": "192.168.1.30",
    "deploy": "10.0.0.20",
}


class LogBuilder:
    """Accumulates timestamped syslog lines and renders them sorted."""

    def __init__(self, day: datetime, rng: random.Random) -> None:
        self.day = day
        self.rng = rng
        self._entries: list[tuple[datetime, str]] = []
        self._pid = 1000

    def _next_pid(self) -> int:
        self._pid += self.rng.randint(1, 17)
        return self._pid

    def _line(self, ts: datetime, service: str, message: str) -> str:
        stamp = (
            f"{MONTH_ABBR[ts.month - 1]} {ts.day:2d} "
            f"{ts.hour:02d}:{ts.minute:02d}:{ts.second:02d}"
        )
        return f"{stamp} {HOST} {service}: {message}"

    def _at(self, hour: int, minute: int, second: int = 0) -> datetime:
        return self.day.replace(hour=hour, minute=minute, second=second)

    def failed(
        self, ts: datetime, user: str, ip: str, invalid_user: bool = False
    ) -> None:
        pid = self._next_pid()
        who = f"invalid user {user}" if invalid_user else user
        msg = (
            f"Failed password for {who} from {ip} port "
            f"{self.rng.randint(1024, 65535)} ssh2"
        )
        self._entries.append((ts, self._line(ts, f"sshd[{pid}]", msg)))

    def accepted(self, ts: datetime, user: str, ip: str) -> None:
        pid = self._next_pid()
        msg = (
            f"Accepted password for {user} from {ip} port "
            f"{self.rng.randint(1024, 65535)} ssh2"
        )
        self._entries.append((ts, self._line(ts, f"sshd[{pid}]", msg)))
        opened = ts + timedelta(seconds=1)
        self._entries.append(
            (
                opened,
                self._line(
                    opened,
                    f"sshd[{pid}]",
                    f"pam_unix(sshd:session): session opened for user "
                    f"{user} by (uid=0)",
                ),
            )
        )

    def sudo(self, ts: datetime, user: str, command: str) -> None:
        msg = (
            f"{user} : TTY=pts/0 ; PWD=/home/{user} ; USER=root ; "
            f"COMMAND={command}"
        )
        self._entries.append((ts, self._line(ts, "sudo", msg)))

    def noise(self, ts: datetime) -> None:
        """Add a non-authentication line the parser should ignore."""
        msg = "(root) CMD (run-parts /etc/cron.hourly)"
        self._entries.append((ts, self._line(ts, "CRON[881]", msg)))

    def render(self) -> list[str]:
        return [line for _, line in sorted(self._entries)]


def _benign_day(builder: LogBuilder) -> None:
    """Ordinary logins (with a few typos) spread across work hours."""
    schedule = [
        ("jdoe", 7, 58), ("msmith", 8, 2), ("agarcia", 8, 15),
        ("deploy", 8, 31), ("jdoe", 9, 12), ("msmith", 9, 15),
        ("agarcia", 9, 47), ("jdoe", 10, 5), ("msmith", 10, 40),
        ("deploy", 10, 52), ("agarcia", 11, 20), ("jdoe", 12, 30),
        ("msmith", 12, 5), ("agarcia", 13, 2), ("deploy", 13, 18),
        ("jdoe", 14, 22), ("agarcia", 14, 50), ("deploy", 15, 5),
        ("jdoe", 16, 11), ("agarcia", 16, 44), ("deploy", 17, 9),
        ("jdoe", 17, 37),
    ]
    typo_slots = {("msmith", 9, 15), ("jdoe", 14, 22), ("agarcia", 11, 20)}
    for user, hour, minute in schedule:
        ts = builder._at(hour, minute, builder.rng.randint(0, 59))
        if (user, hour, minute) in typo_slots:
            builder.failed(ts - timedelta(seconds=24), user, USUAL_IPS[user])
        builder.accepted(ts, user, USUAL_IPS[user])

    # Routine admin work: msmith restarts a service with sudo (no shell).
    builder.sudo(
        builder._at(10, 43, 12), "msmith", "/usr/bin/systemctl restart app"
    )
    builder.noise(builder._at(6, 17, 1))
    builder.noise(builder._at(12, 17, 1))


def _attacks(builder: LogBuilder) -> None:
    """The malicious activity the detection rules are expected to catch."""
    # 1. Password spraying: one failure each against many users.
    spray_ip = "198.51.100.23"
    spray_targets = [
        "admin", "oracle", "test", "ubuntu", "jdoe", "msmith", "agarcia",
        "deploy",
    ]
    ts = builder._at(1, 12, 5)
    for user in spray_targets:
        builder.failed(
            ts, user, spray_ip, invalid_user=user in {"admin", "oracle", "test", "ubuntu"}
        )
        ts += timedelta(seconds=builder.rng.randint(35, 70))

    # 2. Brute force against root, then (3) a successful off-hours root login.
    brute_ip = "203.0.113.66"
    ts = builder._at(2, 3, 11)
    for _ in range(18):
        builder.failed(ts, "root", brute_ip)
        ts += timedelta(seconds=builder.rng.randint(12, 40))
    builder.accepted(builder._at(3, 7, 44), "root", brute_ip)

    # 4. deploy account: repeated failures from a new IP, then success.
    deploy_ip = "192.0.2.140"
    ts = builder._at(11, 42, 3)
    for _ in range(6):
        builder.failed(ts, "deploy", deploy_ip)
        ts += timedelta(seconds=builder.rng.randint(20, 45))
    builder.accepted(ts + timedelta(seconds=18), "deploy", deploy_ip)

    # 5. msmith logs in from an IP never seen for that account.
    builder.accepted(builder._at(13, 26, 31), "msmith", "203.0.113.99")

    # 6. agarcia escalates to an interactive root shell with sudo.
    builder.sudo(builder._at(15, 41, 9), "agarcia", "/bin/bash")


def generate_log(year: int = 2026, seed: int = 42) -> list[str]:
    """Generate the synthetic log lines for a single day (December 8)."""
    rng = random.Random(seed)
    builder = LogBuilder(datetime(year, 12, 8), rng)
    _benign_day(builder)
    _attacks(builder)
    return builder.render()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate a synthetic auth.log with benign activity "
        "and embedded attacks for demo purposes."
    )
    parser.add_argument(
        "--output", default="sample_auth.log",
        help="Where to write the generated log (default: sample_auth.log)",
    )
    parser.add_argument("--seed", type=int, default=42,
                        help="Random seed (default: 42)")
    parser.add_argument("--year", type=int, default=2026,
                        help="Year the log is dated in (default: 2026)")
    args = parser.parse_args(argv)

    lines = generate_log(year=args.year, seed=args.seed)
    with open(args.output, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")
    print(f"Wrote {len(lines)} log lines to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
