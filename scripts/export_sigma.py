#!/usr/bin/env python3
"""Export the engine's rules to Sigma YAML files.

Usage::

    python scripts/export_sigma.py [--rules rules] [--out sigma]

Writes one ``.yml`` per rule and prints, for each rule, the fidelity
limitations of its Sigma version (stateful behaviour Sigma cannot
express) so nothing about the conversion is hidden.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from log_detection.rules import load_rules  # noqa: E402
from log_detection.sigma import export_rules, sigma_rule  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="export_sigma",
        description="Export detection rules to the Sigma format.",
    )
    parser.add_argument(
        "--rules", default="rules",
        help="Directory of YAML rule files (default: rules)",
    )
    parser.add_argument(
        "--out", default="sigma",
        help="Output directory for Sigma YAML files (default: sigma)",
    )
    args = parser.parse_args(argv)

    rules = load_rules(args.rules)
    written = export_rules(rules, args.out)
    for rule, path in zip(rules, written):
        _document, notes = sigma_rule(rule)
        print(f"{rule.id}: wrote {path}")
        for note in notes:
            print(f"  note: {note}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
