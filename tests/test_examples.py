from __future__ import annotations

import json
import unittest
from pathlib import Path

from taskisolation.model import load_model
from taskisolation.repair import repair_model
from taskisolation.verify import verify_model

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


class SyntheticExampleTests(unittest.TestCase):
    def test_all_examples_load_verify_and_repair_without_schema_errors(self):
        paths = sorted(EXAMPLES.glob("*.json"))
        self.assertGreaterEqual(len(paths), 6)
        for path in paths:
            with self.subTest(example=path.name):
                doc = json.loads(path.read_text(encoding="utf-8"))
                model = load_model(doc)
                _graph, report = verify_model(model)
                self.assertIn("ok", report)
                repair_report, _ = repair_model(model)
                self.assertIn("repair_found", repair_report)

    def test_expected_example_outcomes(self):
        expected = {
            "safe_approval.json": True,
            "unfair_cycle.json": True,
            "atomic_mutex.json": True,
            "isolation_violation.json": False,
            "transient_enabled.json": False,
            "revoke_deadlock.json": False,
            "repair_tie.json": False,
        }
        for name, expected_ok in expected.items():
            with self.subTest(example=name):
                doc = json.loads((EXAMPLES / name).read_text(encoding="utf-8"))
                report = __import__("taskisolation").check_document(doc)
                self.assertIs(report["ok"], expected_ok)


if __name__ == "__main__":
    unittest.main()
