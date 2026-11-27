#!/usr/bin/env python3
"""Convenience wrapper: python repair.py program.json [options].

The explicit sys.path insertion also makes the wrapper work under ``python -I``
from an arbitrary working directory.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from taskisolation.cli import main  # noqa: E402

if __name__ == "__main__":
    args = sys.argv[1:]
    if args and args[0] == "repair":
        args = args[1:]
    raise SystemExit(main(["repair", *args]))
