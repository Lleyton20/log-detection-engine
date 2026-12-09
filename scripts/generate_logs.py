#!/usr/bin/env python3
"""Generate a synthetic auth.log for the demo.

Thin wrapper around ``log_detection.generator`` so the demo works without
installing the package:

    python scripts/generate_logs.py --output sample_auth.log
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from log_detection.generator import main

if __name__ == "__main__":
    raise SystemExit(main())
