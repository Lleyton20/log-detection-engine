# Log Detection Engine

A lightweight detection engine for Linux authentication logs, written in
Python. It parses SSH and sudo events from syslog-style logs
(`/var/log/auth.log`, `/var/log/secure`), evaluates them against
YAML-defined detection rules mapped to
[MITRE ATT&CK](https://attack.mitre.org/) techniques, and outputs alerts as
JSON lines plus a human-readable summary report.

It is a small, self-contained take on what a SIEM detection pipeline does:
**parse → detect → alert**, with stateful rules that reason about sequences
of events (failed logins over time, per-user IP baselines) rather than
single lines.

![Demo output](images/demo-output.png)

## Quick start (the demo)

```bash
pip install -r requirements.txt
python demo/run_demo.py
```

That single command:

1. Generates a synthetic one-day `auth.log` for a fictional host
   (`prod-web-01`) — ordinary user activity with six attacks mixed in.
2. Parses it into structured authentication events.
3. Runs all six detection rules and prints every alert plus a summary.

Artifacts land in `demo/output/` (`sample_auth.log`, `alerts.jsonl`,
`report.txt`). No real log file is needed to try it out.

## Architecture

![Architecture](images/architecture.png)

```mermaid
flowchart LR
    GEN["Log generator<br/>(demo data)"] --> LOG["auth.log<br/>syslog events"]
    LOG --> PARSER["Parser<br/>regex extraction"]
    PARSER --> ENGINE["Detection Engine<br/>stateful streaming detectors"]
    RULES["rules/*.yaml<br/>thresholds + MITRE mapping"] --> ENGINE
    ENGINE --> JSONL["alerts.jsonl"]
    ENGINE --> REPORT["Summary report"]
```

- **`parser.py`** — Regex-based extraction of three event types from syslog
  lines: failed passwords, accepted passwords/publickeys, and sudo
  invocations. Everything else (cron, session notices, …) is ignored.
- **`rules.py`** — Loads and validates the YAML rule files. A rule carries
  metadata (name, severity, MITRE technique) and tunable parameters
  (thresholds, windows, hours).
- **`detectors.py`** — One stateful detector class per rule *type*. Each
  consumes events in timestamp order and keeps the minimal state it needs
  (sliding time windows, per-IP counters, per-user IP baselines).
- **`engine.py`** — Sorts events, fans them out to every detector, and
  returns alerts in chronological order.
- **`report.py`** — Aggregates alerts by severity, MITRE technique, and
  rule, and renders the plain-text summary.
- **`generator.py`** — Builds the synthetic demo log (deterministic, seeded)
  so the whole pipeline can be exercised end to end.
- **`sigma.py`** — Exports every rule to the Sigma detection format
  (see below), declaring in writing anything Sigma cannot express.
- **`correlation.py`** — Groups alerts into incidents after detection:
  alerts sharing a source IP (or, for local events like sudo, the acting
  user) within a 60-minute chaining window become one incident, so an
  analyst triages attacks, not loose alerts. No alert is dropped or
  merged away — every alert stays in exactly one incident. A second
  step, `link_incidents`, links incidents that share a targeted user
  within 24 hours — the same account attacked from a second IP —
  without merging them.
- **`cli.py`** — Command-line front end for analyzing a real log file.

## Detection rules

| Rule | What it detects | MITRE ATT&CK | Default trigger |
|---|---|---|---|
| `ssh_brute_force` | Many failed logins from one IP | T1110 Brute Force | ≥ 5 failures / 5 min from one IP |
| `password_spraying` | One IP failing against many usernames | T1110.003 Password Spraying | ≥ 5 distinct users / 10 min from one IP |
| `success_after_failures` | A login succeeds right after repeated failures | T1078 Valid Accounts | Success after ≥ 4 failures / 10 min from the same IP |
| `new_ip_login` | Login from an IP never seen for that user | T1078 Valid Accounts | New source IP after ≥ 3 prior logins |
| `off_hours_root_login` | Root login outside business hours | T1078 Valid Accounts | Root login outside 06:00–22:00 |
| `sudo_privilege_escalation` | Sudo to an interactive root shell | T1548.003 Sudo and Sudo Caching | `sudo` running a shell (e.g. `/bin/bash`) as root |

Every threshold, window, and hour range lives in the rule's YAML file under
`rules/` — tuning a rule never requires touching code. Adding a rule of an
existing type is a new YAML file; adding a new *kind* of detection is a new
detector class plus one registry entry.

### The demo scenario

The generated log contains four benign users going about their day
(including the occasional typo'd password and a routine
`sudo systemctl restart`), plus:

1. Password spraying from `198.51.100.23` against 8 usernames.
2. An 18-attempt brute force against `root` from `203.0.113.66`.
3. A successful root login from that IP at 03:07.
4. The `deploy` account brute-forced from `192.0.2.140` — 6 failures, then
   a success.
5. `msmith` logging in from a never-before-seen IP.
6. `agarcia` opening a root shell with `sudo /bin/bash`.

Expected result: **10 alerts** — all six rules fire, and the benign sudo
and typo'd passwords do not alert. (Attacker IPs use the RFC 5737
documentation ranges `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`.)

Correlation then groups those 10 alerts into **5 incidents**: 3
correlated incidents (the spraying IP's 2 alerts; the `203.0.113.66`
brute-force bursts chained into the off-hours root login — 4 alerts;
the `deploy` brute force plus its success — 2 alerts, critical) and 2
standalone alerts (the new-IP login and the local sudo shell). The
summary report prints this section, and the CLI can write it out:

```bash
logdetect --log /var/log/auth.log --rules rules \
          --output alerts.jsonl --report report.txt \
          --incidents incidents.jsonl [--correlate-window 60]
```

```
Correlated incidents (alerts grouped by source IP / user, 60-minute window):
  3 correlated incident(s), 2 standalone alert(s)
  [2026-12-08T01:15:40 .. 2026-12-08T01:15:40] HIGH source_ip=198.51.100.23: 2 alerts (password_spraying, ssh_brute_force)
  [2026-12-08T02:04:55 .. 2026-12-08T03:07:44] HIGH source_ip=203.0.113.66: 4 alerts (off_hours_root_login, ssh_brute_force)
  [2026-12-08T11:44:23 .. 2026-12-08T11:46:00] CRITICAL source_ip=192.0.2.140: 2 alerts (ssh_brute_force, success_after_failures)
```

Grouping is deliberately conservative: the key is the source IP when an
alert's evidence carries one, else the acting user; an alert with
neither is never grouped. The window chains — each alert only needs to
land within the window of the incident's *latest* alert — so a slow,
steady attack stays one incident instead of fragmenting.

### Cross-incident linking

Correlation cannot see an attacker who returns from a second IP:
each IP becomes its own incident. `link_incidents` closes that gap
without merging anything: two incidents that share a targeted or
acting user and whose time ranges fall within a link window
(default 24 hours) are recorded as a linked group, with the shared
users named as the reason. Linking is transitive (A–B and B–C form
one group), and incidents sharing no user are never linked, however
close in time. The report prints a "Linked incident groups" section
and the CLI can write the groups out:

```bash
logdetect --log /var/log/auth.log --rules rules \
          --output alerts.jsonl --links links.jsonl [--link-window 1440]
```

On the seeded demo the honest result is **0 linked groups** — no two
demo incidents share a user, so the linker correctly finds nothing
rather than inventing a relationship. The behaviour is proven on
hand-built fixtures in the test suite (same user from two IPs links;
different users do not; a gap beyond the window does not).

## Sigma export

The same six rules also ship in [Sigma](https://sigmahq.io) format —
the vendor-neutral detection format that Splunk, Elastic, Microsoft
Sentinel, Chronicle, and other SIEMs convert into native queries — in
the [`sigma/`](sigma/) directory:

```bash
python scripts/export_sigma.py            # regenerates sigma/*.yml
python scripts/export_sigma.py --out /tmp/sigma
```

```yaml
title: SSH Brute Force
id: log-detection-engine-ssh-brute-force
status: experimental
description: A single source IP produced many failed password attempts in a short
  window, consistent with an automated brute-force attack against SSH.
references:
- https://github.com/Lleyton20/log-detection-engine
author: Lleyton Magama
logsource:
  product: linux
  service: auth
level: high
tags:
- attack.t1110
detection:
  selection:
    Message|contains: Failed password for
  condition: selection | count() by src_ip > 4
  timeframe: 5m
```

(The `> 4` is deliberate: this engine alerts when the count *reaches*
its threshold of 5, and Sigma's `> N` fires on the (N+1)-th event, so
the exported bound is threshold − 1 for the same trigger point.)

**Fidelity is stated, not implied.** Sigma expresses single-event
selections and threshold aggregations; three of this engine's rules
keep state Sigma has no portable way to express. Their exports are
approximations, and each one says so in an `x-export-notes` field that
travels with the rule:

- `success_after_failures` — Sigma cannot enforce the failures-*then*-
  success order per IP; the export requires both patterns in the same
  timeframe instead.
- `new_ip_login` — the per-user IP baseline is not expressible; the
  export matches every successful login and needs a SIEM-side lookup
  of known user/IP pairs before it is safe to alert on.
- `off_hours_root_login` — Sigma has no portable hour-of-day
  condition; the export matches root logins at any hour and the
  06:00–22:00 filter must be applied in the SIEM.
- `sudo_privilege_escalation` — the export lists the exact shell
  commands; the engine additionally matches paths merely *ending* in
  a shell name.

All exports are marked `status: experimental` — they have not been
tuned against a production SIEM. Field names (`src_ip`, `user`,
`CommandLine`, `Message`) follow the map documented in `sigma.py`; a
Sigma backend pipeline may need to remap them to a concrete schema.

## Analyzing a real log

Install the package to get the `logdetect` command:

```bash
pip install -e .
logdetect --log /var/log/auth.log --rules rules \
          --output alerts.jsonl --report report.txt
```

Or without installing, from the repo root:

```bash
PYTHONPATH=src python -m log_detection.cli --log /var/log/auth.log
```

Syslog timestamps carry no year, so the parser assigns one — the current
year by default, or `--year 2025` if you are analyzing an older log.

### Alert format

Alerts are JSON lines — one object per alert, easy to pipe into `jq`, a
database, or another tool:

```json
{
  "timestamp": "2026-12-08T01:15:40",
  "rule_id": "password_spraying",
  "rule_name": "Password Spraying",
  "severity": "high",
  "mitre_technique": "T1110.003",
  "mitre_technique_name": "Brute Force: Password Spraying",
  "description": "Failed login attempts from 198.51.100.23 against 5 distinct users within 10 minutes, consistent with password spraying.",
  "evidence": {
    "source_ip": "198.51.100.23",
    "distinct_users": ["admin", "jdoe", "oracle", "test", "ubuntu"],
    "distinct_user_count": 5,
    "total_attempts": 5,
    "window_minutes": 10
  }
}
```

The summary report counts alerts by severity, MITRE technique, and rule,
and lists each alert on one line.

## Design decisions and tradeoffs

- **YAML configures, code detects.** Thresholds, windows, severities, and
  MITRE mappings are data (YAML), so rules can be tuned or added without
  code changes. The detection *logic* is Python, because sliding windows
  and per-user baselines don't express well in config alone. The rule's
  `type` field selects the detector implementation.
- **Streaming, stateful detectors.** Events are processed once, in order,
  with small in-memory state — the same shape as a real detection pipeline
  consuming a log stream. State is per-run: baselines (e.g. known IPs per
  user) are built from the log being analyzed, not persisted.
- **Brute-force alerts re-fire per burst.** When the threshold is hit, the
  window resets; a continuing attack alerts again for each additional
  threshold-sized burst instead of producing one alert per attempt or
  silently swallowing the rest of the attack.
- **New-IP detection has a cold start.** A user needs `min_prior_logins`
  (default 3) successful logins before a new IP alerts. Without this, the
  start of every log would flood alerts while baselines form. The tradeoff:
  an attacker who is a user's *first ever* login source in the log won't
  be flagged by this rule.
- **Sudo rule targets shells, not all sudo.** Alerting on every
  sudo-to-root command buries the signal under routine admin work
  (restarts, package installs). The default fires on interactive shells
  and shell-escape-prone commands; `alert_all_sudo_to_root: true` in the
  YAML switches to alerting on everything.
- **Overlapping rules are intentional — correlation is a separate
  step.** A password spray that is fast enough also trips the
  brute-force rule. Both alerts are kept, because each carries
  different evidence; `correlation.py` then groups them into one
  incident for triage without deleting either alert, so alert counts
  and incident counts always reconcile.
- **Syslog's missing year.** Standard syslog timestamps have no year or
  timezone. The parser takes an explicit year parameter rather than
  guessing, and the engine works on naive local timestamps throughout.
- **Sigma export refuses rather than misleads.** A rule type with no
  exporter raises an error instead of emitting a partial rule, and
  every lossy conversion carries its limitation in the exported file
  itself — a detection that silently changed meaning in transit would
  be worse than no export.
- **Scope kept deliberately small.** Three event types, one log format,
  six rules, two dependencies (PyYAML; pytest for tests). No database, no
  daemon, no ML — the point is a correct, readable core that is easy to
  extend.

## Project structure

```
.
├── demo/
│   ├── run_demo.py          # one-command end-to-end demo
│   ├── render_images.py     # regenerates the README images
│   └── output/              # demo artifacts (generated, gitignored)
├── images/
│   ├── demo-output.png      # rendered from real demo output
│   └── architecture.png
├── rules/                   # one YAML file per detection rule
├── scripts/
│   ├── generate_logs.py     # standalone log-generator entry point
│   └── export_sigma.py      # regenerates the Sigma export
├── sigma/                   # the six rules in Sigma format (generated)
├── src/log_detection/
│   ├── models.py            # AuthEvent / Alert dataclasses
│   ├── parser.py            # syslog auth log parser
│   ├── rules.py             # YAML rule loading + validation
│   ├── detectors.py         # the six stateful detectors
│   ├── engine.py            # event fan-out and alert collection
│   ├── report.py            # summary report rendering
│   ├── generator.py         # synthetic log generator
│   ├── sigma.py             # Sigma-format export with fidelity notes
│   ├── correlation.py       # alert → incident grouping for triage
│   └── cli.py               # `logdetect` command
└── tests/                   # pytest suite (79 tests)
```

## Tests

```bash
pip install -r requirements.txt
python -m pytest
```

79 tests cover the parser (each line format, ignored lines), every
detector (threshold, window expiry, cold start, boundary hours, alert-all
sudo mode), rule loading/validation, the report, the Sigma export (exact
threshold mapping, declared approximations for the stateful rules,
refusal of unknown rule types, valid YAML for all six shipped rules),
alert correlation (key choice, window chaining, gap splitting, no-key
alerts never grouped, every alert in exactly one incident, and the demo
log's measured 10 alerts → 5 incidents), cross-incident linking
(shared user from two IPs links, different users and out-of-window
gaps do not, linking is transitive and never merges incidents, and
the demo log honestly yields 0 linked groups), and an end-to-end run over the
generated log asserting that each planted attack — and only the planted
attacks — alerts.

## Limitations / possible extensions

- Only syslog-format SSH/sudo logs are parsed; journald JSON or cloud
  audit logs (e.g. CloudTrail) would need new parsers feeding the same
  event model.
- Baselines don't persist across runs; a long-running deployment would
  store per-user IP history in a small database.
- Correlation groups by one key (source IP, else user) and one time
  window only. Cross-incident linking connects incidents sharing a
  user within 24 hours, but a shared user is the only link signal —
  it cannot prove two incidents are the same attacker (a popular
  target account links unrelated attacks against it), and there is
  no deduplication of repeated alerts. No output integrations
  (webhooks, email) — JSON lines are the integration point.
- The Sigma exports are approximations for the stateful rules, as
  documented above and in each exported file; they are a starting point
  for a SIEM deployment, not drop-in production detections.

## License

MIT
