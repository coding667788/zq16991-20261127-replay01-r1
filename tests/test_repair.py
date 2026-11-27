from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from taskisolation.errors import InputError
from taskisolation.model import load_model
from taskisolation.repair import repair_model
from taskisolation.verify import verify_model

ROOT = Path(__file__).resolve().parents[1]


def isolation_doc():
    return json.loads((ROOT / "examples" / "isolation_violation.json").read_text(encoding="utf-8"))


class RepairTests(unittest.TestCase):
    def test_minimum_cost_checkpoint_repairs_safety_without_breaking_liveness(self):
        doc = isolation_doc()
        model = load_model(doc)
        report, graph = repair_model(model)

        self.assertTrue(report["repair_found"])
        self.assertEqual(report["minimum_cost"], 2)
        self.assertEqual(report["selected_checkpoints"], ["cp_deny_mallory_approve"])
        patched = report["patched_document"]
        self.assertEqual(patched["inserted_checkpoints"], ["cp_deny_mallory_approve"])
        marks = {cp["id"]: cp["inserted"] for cp in patched["checkpoints"]}
        self.assertTrue(marks["cp_deny_mallory_approve"])
        self.assertFalse(marks["cp_expensive_late"])
        self.assertTrue(report["verification"]["ok"])
        self.assertTrue(report["verification"]["safety"]["ok"])
        self.assertTrue(report["verification"]["liveness"]["ok"])
        self.assertIn("pay", report["verification"]["preservation"]["completable_actions"])
        self.assertTrue(graph is not None)

        _, repaired = verify_model(model, frozenset(report["selected_checkpoints"]))
        self.assertTrue(repaired["ok"])

    def test_equal_cost_tie_is_decided_by_sorted_checkpoint_ids(self):
        doc = isolation_doc()
        doc["checkpoints"] = [
            {
                "id": "cp_z",
                "address": "mallory:acquire_approve",
                "cost": 1,
                "rule": {"kind": "prevent_forbidden_grant", "contract": "iso_doc_approve"},
                "on_deny": "block",
            },
            {
                "id": "cp_a",
                "address": "mallory:acquire_approve",
                "cost": 1,
                "rule": {"kind": "prevent_forbidden_grant", "contract": "iso_doc_approve"},
                "on_deny": "block",
            },
        ]
        report, _ = repair_model(load_model(doc))
        self.assertTrue(report["repair_found"])
        self.assertEqual(report["minimum_cost"], 1)
        self.assertEqual(report["selected_checkpoints"], ["cp_a"])
        self.assertEqual(
            sorted(report["tie_alternatives_at_same_cost"]),
            [["cp_a"], ["cp_z"]],
        )

    def test_no_repair_when_candidate_is_too_late_to_remove_reachable_violation(self):
        doc = isolation_doc()
        doc["checkpoints"] = [
            {
                "id": "cp_late",
                "address": "mallory:done",
                "cost": 1,
                "rule": {
                    "kind": "forbid_holding",
                    "subject": "mallory",
                    "object": "doc",
                    "permission": "approve",
                },
                "on_deny": "block",
            }
        ]
        report, graph = repair_model(load_model(doc))
        self.assertFalse(report["repair_found"])
        self.assertIsNone(graph)
        self.assertEqual(report["valid_subsets"], 0)

    def test_at_most_ten_candidates_are_accepted(self):
        doc = isolation_doc()
        doc["checkpoints"] = [
            {
                "id": f"cp_{i:02d}",
                "address": "mallory:acquire_approve",
                "cost": i + 1,
                "rule": {"kind": "deny_all"},
            }
            for i in range(11)
        ]
        with self.assertRaises(InputError):
            load_model(doc)

    def test_repair_enumerates_all_subsets(self):
        doc = isolation_doc()
        report, _ = repair_model(load_model(doc))
        self.assertEqual(report["candidate_count"], 2)
        self.assertEqual(report["evaluated_subsets"], 4)


if __name__ == "__main__":
    unittest.main()
