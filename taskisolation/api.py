"""Small JSON-document API used by the CLI and suitable for library callers."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .model import load_model
from .repair import repair_model
from .verify import verify_model


def check_document(doc: dict[str, Any]) -> dict[str, Any]:
    """Validate a JSON-compatible document and return the check report."""

    model = load_model(doc)
    _graph, report = verify_model(model)
    return report


def check_file(path: str | Path) -> dict[str, Any]:
    import json

    doc = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    return check_document(doc)


def repair_document(doc: dict[str, Any]) -> dict[str, Any]:
    """Validate a document and return only the JSON-serializable repair report."""

    model = load_model(doc)
    report, _graph = repair_model(model)
    return report


def repair_file(path: str | Path) -> dict[str, Any]:
    import json

    doc = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    return repair_document(doc)
