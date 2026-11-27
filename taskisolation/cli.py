"""JSON command line interface for taskisolation."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Optional, Sequence

from .errors import InputError, TaskIsolationError
from .model import load_model
from .repair import repair_model
from .verify import verify_model


def _configure_utf8() -> None:
    """Make Chinese evidence/IDs robust on Windows console and redirected pipes."""

    for stream in (sys.stdin, sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            if stream is sys.stdin:
                reconfigure(encoding="utf-8-sig")
            else:
                reconfigure(encoding="utf-8")
        except (ValueError, OSError):
            # Some test capture streams are already closed or non-configurable.
            pass


def read_document(path: Optional[str]) -> dict[str, Any]:
    if path is None or path == "-":
        text = sys.stdin.read()
    else:
        text = Path(path).read_text(encoding="utf-8-sig")
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        raise InputError(f"invalid JSON: {exc}") from exc
    if not isinstance(doc, dict):
        raise InputError("top-level JSON value must be an object")
    return doc


def print_json(value: Any, output: Optional[str] = None, compact: bool = False) -> None:
    text = json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":") if compact else None,
        indent=None if compact else 2,
        sort_keys=False,
    )
    if output:
        Path(output).write_text(text + "\n", encoding="utf-8")
    else:
        sys.stdout.write(text + "\n")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="taskisolation",
        description="Finite-state isolation contract checker and checkpoint repair synthesizer.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    for name, help_text in (
        ("check", "check safety and fair-liveness contracts"),
        ("repair", "synthesize a minimum-cost checkpoint set"),
    ):
        p = sub.add_parser(name, help=help_text)
        p.add_argument("input", nargs="?", help="path to JSON program document; - or omitted reads stdin")
        p.add_argument("-i", "--input", dest="input_option", help="input JSON path")
        p.add_argument("-o", "--output", help="write JSON report to this file instead of stdout")
        p.add_argument("--compact", action="store_true", help="emit compact JSON")

    replay = sub.add_parser("replay", help="replay an evidence schedule (utility)")
    replay.add_argument("input", nargs="?")
    replay.add_argument("-i", "--input", dest="input_option")
    replay.add_argument("--schedule", help="comma-separated executor ids")
    replay.add_argument("--checkpoints", default="", help="comma-separated enabled checkpoint ids")
    replay.add_argument("-o", "--output")
    replay.add_argument("--compact", action="store_true")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    _configure_utf8()
    parser = build_parser()
    args = parser.parse_args(argv)
    input_path = getattr(args, "input_option", None) or getattr(args, "input", None)

    try:
        doc = read_document(input_path)
        model = load_model(doc)

        if args.command == "check":
            graph, result = verify_model(model)
            report = {
                "schema": "taskisolation/check-report/1.0",
                "command": "check",
                "input": input_path or "<stdin>",
                **result,
            }
            print_json(report, args.output, args.compact)
            return 0 if result["ok"] else 1

        if args.command == "repair":
            report, _graph = repair_model(model)
            envelope = {
                "schema": "taskisolation/repair-report/1.0",
                "command": "repair",
                "input": input_path or "<stdin>",
                **report,
            }
            print_json(envelope, args.output, args.compact)
            return 0 if report["repair_found"] else 1

        if args.command == "replay":
            from .evidence import replay_schedule

            schedule = [s.strip() for s in (args.schedule or "").split(",") if s.strip()]
            cps = frozenset(s.strip() for s in args.checkpoints.split(",") if s.strip())
            states = replay_schedule(model, schedule, cps)
            report = {
                "schema": "taskisolation/replay-report/1.0",
                "ok": True,
                "steps": len(states) - 1,
                "final_state": states[-1].to_jsonable(model.executor_ids),
            }
            print_json(report, args.output, args.compact)
            return 0

        parser.error(f"unknown command {args.command}")
        return 2

    except TaskIsolationError as exc:
        error_report = {
            "schema": "taskisolation/error/1.0",
            "ok": False,
            "error_type": type(exc).__name__,
            "error": str(exc),
        }
        print_json(error_report, getattr(args, "output", None), getattr(args, "compact", False))
        return 2
    except (OSError, json.JSONDecodeError) as exc:
        error_report = {
            "schema": "taskisolation/error/1.0",
            "ok": False,
            "error_type": type(exc).__name__,
            "error": str(exc),
        }
        print_json(error_report, getattr(args, "output", None), getattr(args, "compact", False))
        return 2
    except Exception as exc:  # noqa: BLE001 - CLI boundary must emit JSON.
        error_report = {
            "schema": "taskisolation/error/1.0",
            "ok": False,
            "error_type": type(exc).__name__,
            "error": str(exc),
        }
        print_json(error_report, getattr(args, "output", None), getattr(args, "compact", False))
        return 2


def check_main() -> int:
    return main(["check", *sys.argv[1:]])


def repair_main() -> int:
    return main(["repair", *sys.argv[1:]])


if __name__ == "__main__":
    raise SystemExit(main())
