from __future__ import annotations

import json
import unittest
from pathlib import Path

from taskisolation.evidence import fairness_report, replay_evidence, replay_schedule
from taskisolation.graph import build_graph
from taskisolation.model import load_model
from taskisolation.verify import (
    find_liveness_counterexample,
    verify_liveness,
    verify_model,
    verify_safety,
)

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


def load_example(name: str):
    doc = json.loads((EXAMPLES / name).read_text(encoding="utf-8"))
    return load_model(doc)


class ContractVerificationTests(unittest.TestCase):
    def test_safety_evidence_is_shortest_replayable_prefix(self):
        model = load_example("isolation_violation.json")
        graph = build_graph(model)
        safety = verify_safety(graph)

        self.assertFalse(safety["ok"])
        evidence = safety["evidence"]
        self.assertEqual(evidence["kind"], "shortest_finite_prefix")
        self.assertEqual(evidence["length"], 1)
        self.assertEqual(evidence["schedule"], ["mallory"])
        self.assertEqual(
            evidence["violation"]["matching_handles"][0]["held_forbidden_permissions"],
            ["approve"],
        )

        states = replay_schedule(model, evidence["schedule"])
        self.assertEqual(states[-1], graph.states[evidence["length"]])
        self.assertTrue(verify_safety(graph)["violations"])

    def test_safety_prefix_reconstruction_for_multi_step_path(self):
        doc = {
            "executors": [
                {"id": "a", "entry": "prelude", "nodes": {
                    "prelude": {"op": "nop", "next": "acquire"},
                    "acquire": {"op": "acquire", "handle": "h", "object": "doc",
                                "rights": ["approve"], "next": "end"},
                    "end": {"op": "terminate"},
                }},
                {"id": "b", "entry": "end", "nodes": {"end": {"op": "terminate"}}},
            ],
            "objects": [{"id": "doc", "permissions": ["approve"]}],
            "contracts": {"forbidden_holdings": [
                {"subject": "a", "object": "doc", "permissions": ["approve"]}
            ]},
        }
        model = load_model(doc)
        graph = build_graph(model)
        safety = verify_safety(graph)
        self.assertFalse(safety["ok"])
        evidence = safety["evidence"]
        self.assertEqual(evidence["length"], 2)
        self.assertEqual(evidence["schedule"], ["a", "a"])
        states = replay_schedule(model, evidence["schedule"])
        self.assertTrue(verify_safety(graph)["violations"])
        self.assertEqual(states[-1], graph.states[graph.index[states[-1]]])
        self.assertIn("approve", states[-1].handles[0].rights)

    def test_transient_enablement_is_not_continuous_enablement(self):
        model = load_example("transient_enabled.json")
        graph = build_graph(model)
        result = verify_liveness(graph, ("pay",))
        self.assertFalse(result["ok"])

        ce = find_liveness_counterexample(graph, "pay")
        self.assertIsNotNone(ce)
        self.assertEqual(ce["mode"], "cycle")
        self.assertTrue(ce["fair"])
        self.assertEqual(ce["cycle_schedule"], ["producer", "producer"])

        replayed = replay_evidence(model, ce)
        cycle_len = ce["cycle_length"]
        prefix_len = ce["prefix_length"]
        self.assertEqual(replayed[prefix_len], replayed[prefix_len + 2 * cycle_len])

        clerk_report = next(f for f in ce["fairness"] if f["executor"] == "clerk")
        self.assertFalse(clerk_report["continuously_enabled"])
        self.assertFalse(clerk_report["scheduled_in_cycle"])
        self.assertTrue(clerk_report["satisfied"])

        # The clerk really is runnable at one state of the returned cycle;
        # it is merely runnable only transiently.
        from taskisolation.verify import _shortest_fair_cycle

        refs = _shortest_fair_cycle(graph, 0, "pay")
        self.assertIsNotNone(refs)
        clerk_bit = 1 << model.executor_by_id["clerk"].index
        enabled_in = []
        for sid, edge_index in refs:
            enabled_in.append(bool(graph.enabled_mask(sid) & clerk_bit))
        self.assertIn(True, enabled_in)
        self.assertIn(False, enabled_in)
        self.assertFalse(all(enabled_in))

    def test_revocation_followed_by_deadlock_uses_stationary_suffix(self):
        model = load_example("revoke_deadlock.json")
        graph = build_graph(model)
        ce = find_liveness_counterexample(graph, "release_funds")

        self.assertIsNotNone(ce)
        self.assertEqual(ce["mode"], "stutter")
        self.assertEqual(ce["kind"], "prefix_plus_infinite_stutter")
        self.assertEqual(ce["schedule"], ["revoker", "revoker"])
        self.assertTrue(ce["fair"])

        revoker = next(f for f in ce["fairness"] if f["executor"] == "revoker")
        clerk = next(f for f in ce["fairness"] if f["executor"] == "clerk")
        self.assertTrue(revoker["terminated"])
        self.assertFalse(clerk["continuously_enabled"])
        self.assertTrue(clerk["satisfied"])

        final_states = replay_schedule(model, ce["schedule"])
        self.assertEqual(final_states[-1].pcs[0], "__terminated__")
        self.assertNotIn("release_funds", final_states[-1].done)
        self.assertEqual(graph.enabled_mask(graph.index[final_states[-1]]), 0)

    def test_legal_but_unfair_cycle_is_not_a_liveness_counterexample(self):
        model = load_example("unfair_cycle.json")
        graph = build_graph(model)

        # Recover the two-state spinner-only syntactic cycle.
        refs = []
        sid = 0
        while True:
            edge_index = next(
                i for i, edge in enumerate(graph.edges[sid]) if edge.actor == 0
            )
            refs.append((sid, edge_index))
            sid = graph.edges[sid][edge_index].dst
            if sid == 0:
                break
            if len(refs) > 4:
                self.fail("did not recover spinner cycle")

        report = fairness_report(graph, refs, 0)
        clerk = next(f for f in report if f["executor"] == "clerk")
        spinner = next(f for f in report if f["executor"] == "spinner")
        self.assertTrue(spinner["satisfied"])
        self.assertTrue(clerk["continuously_enabled"])
        self.assertFalse(clerk["scheduled_in_cycle"])
        self.assertFalse(clerk["satisfied"])
        self.assertFalse(all(item["satisfied"] for item in report))

        # Weak fairness forces clerk to run; then pay is done.
        _, result = verify_model(model, graph=graph)
        self.assertTrue(result["liveness"]["ok"])
        self.assertTrue(result["ok"])
        self.assertIsNone(find_liveness_counterexample(graph, "pay"))

    def test_expanded_cycle_can_concatenate_loops_to_schedule_all_executors(self):
        doc = {
            "executors": [
                {"id": "a", "entry": "one", "nodes": {
                    "one": {"op": "nop", "next": "two"},
                    "two": {"op": "nop", "next": "one"},
                }},
                {"id": "b", "entry": "one", "nodes": {
                    "one": {"op": "nop", "next": "two"},
                    "two": {"op": "nop", "next": "one"},
                }},
            ],
            "objects": [],
            "actions": [{"id": "pay"}],
            "contracts": {"required_actions": ["pay"]},
        }
        model = load_model(doc)
        graph = build_graph(model)
        ce = find_liveness_counterexample(graph, "pay")
        self.assertIsNotNone(ce)
        self.assertEqual(ce["mode"], "cycle")
        self.assertTrue(ce["fair"])
        scheduled = set(ce["cycle_schedule"])
        self.assertEqual(scheduled, {"a", "b"})
        replayed = replay_evidence(model, ce)
        self.assertEqual(replayed[ce["prefix_length"]], replayed[-1])

    def test_graph_is_finite_for_looping_program(self):
        model = load_example("unfair_cycle.json")
        graph = build_graph(model)
        self.assertLessEqual(len(graph.states), 100)
        # Repeated verification is stable and does not depend on step cutoff.
        again = build_graph(model)
        self.assertEqual(len(graph.states), len(again.states))


if __name__ == "__main__":
    unittest.main()
