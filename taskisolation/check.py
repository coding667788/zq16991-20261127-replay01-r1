"""``python -m taskisolation.check program.json`` entry point."""

import sys

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main(["check", *sys.argv[1:]]))
