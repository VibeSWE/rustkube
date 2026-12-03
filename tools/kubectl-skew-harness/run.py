#!/usr/bin/env python3
"""kubectl skew harness entry point (`run.py --help` for commands and exit codes)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from skewharness.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
