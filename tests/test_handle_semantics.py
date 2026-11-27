from __future__ import annotations

import copy
import unittest
from dataclasses import replace

from taskisolation.graph import build_graph
from taskisolation.model import load_model
from taskisolation.semantics import initial_state, successor
from taskisolation.states import get_handle


def two_executor_doc(a_node, *, handles=None, objects=None, regions=None):
    return {
        "schema": "taskisolation/1.0",
        "executors": [
            {
                "id": "a",
                "entry": "n",
                "nodes": {
                    "n": copy.deepcopy(a_node),
                    "fail": {"op": "terminate"},
                    "end": {"op": "terminate"},
                },
            },
            {
                "id": "b",
                "entry": "spin",
                "nodes": {"spin": {"op": "nop", "next": "spin"}},
            },
        ],
        "objects": objects or [{"id": "doc", "permissions": ["read", "write", "approve"]}],
        "initial": {"handles": handles or []},
        "atomic_regions": regions or [],
    }


class HandleSemanticsTests(unittest.TestCase):
    def test_copy_preserves_source_and_attenuates_only(self):
        doc = two_executor_doc(
            {"op": "copy", "source": "src", "target": "dst", "rights": ["read"], "next": "end"},
            handles=[{"id": "src", "object": "doc", "holder": "a", "rights": ["read", "write"]}],
        )
        model = load_model(doc)
        state = initial_state(model)
        succ = successor(model, state, 0)
        self.assertIsNotNone(succ)

        source = get_handle(succ.state, "src")
        target = get_handle(succ.state, "dst")
        self.assertEqual(source.status, "active")
        self.assertEqual(source.rights, ("read", "write"))
        self.assertEqual(target.status, "active")
        self.assertEqual(target.rights, ("read",))
        self.assertEqual(target.parent, "src")
        self.assertEqual(target.root, "src")

    def test_copy_cannot_escalate_and_can_use_explicit_failure_branch(self):
        doc = two_executor_doc(
            {
                "op": "copy",
                "source": "src",
                "target": "dst",
                "rights": ["approve"],
                "on_illegal": "failure",
                "failure": "fail",
                "next": "end",
            },
            handles=[{"id": "src", "object": "doc", "holder": "a", "rights": ["read"]}],
        )
        model = load_model(doc)
        state = initial_state(model)
        succ = successor(model, state, 0)
        self.assertEqual(succ.kind, "illegal_failure")
        self.assertEqual(succ.state.pcs[0], "fail")
        self.assertIsNone(get_handle(succ.state, "dst"))

        blocked_doc = copy.deepcopy(doc)
        blocked_doc["executors"][0]["nodes"]["n"].pop("failure")
        blocked_doc["executors"][0]["nodes"]["n"]["on_illegal"] = "block"
        blocked_model = load_model(blocked_doc)
        blocked_state = initial_state(blocked_model)
        self.assertIsNone(successor(blocked_model, blocked_state, 0))

    def test_cede_transfers_holder_or_yields_handle(self):
        handles = [{"id": "h", "object": "doc", "holder": "a", "rights": ["read"]}]

        transfer_doc = two_executor_doc(
            {"op": "cede", "handle": "h", "to": "b", "next": "end"},
            handles=handles,
        )
        model = load_model(transfer_doc)
        succ = successor(model, initial_state(model), 0)
        handle = get_handle(succ.state, "h")
        self.assertEqual(handle.status, "active")
        self.assertEqual(handle.holder, "b")

        yield_doc = two_executor_doc(
            {"op": "cede", "handle": "h", "next": "end"},
            handles=handles,
        )
        model = load_model(yield_doc)
        succ = successor(model, initial_state(model), 0)
        self.assertEqual(get_handle(succ.state, "h").status, "yielded")

    def test_revocation_reaches_all_transitive_copies(self):
        handles = [
            {"id": "root", "object": "doc", "holder": "a", "rights": ["read", "approve"]},
            {"id": "child", "object": "doc", "holder": "b", "rights": ["read"], "parent": "root", "root": "root"},
            {"id": "grand", "object": "doc", "holder": "b", "rights": ["read"], "parent": "child", "root": "root"},
        ]
        doc = two_executor_doc(
            {"op": "revoke", "handle": "root", "next": "end"},
            handles=handles,
        )
        model = load_model(doc)
        state = initial_state(model)
        succ = successor(model, state, 0)
        for hid in ("root", "child", "grand"):
            self.assertEqual(get_handle(succ.state, hid).status, "revoked")

    def test_revocation_can_forbid_new_acquisition(self):
        doc = two_executor_doc(
            {"op": "revoke", "handle": "root", "forbid_new_acquisition": True, "next": "end"},
            handles=[{"id": "root", "object": "doc", "holder": "a", "rights": ["read"]}],
        )
        model = load_model(doc)
        state = initial_state(model)
        revoked = successor(model, state, 0).state
        self.assertIn("*", revoked.bans)

        acquire_node = {"op": "acquire", "handle": "new", "object": "doc", "rights": ["read"], "next": "end"}
        acquire_doc = two_executor_doc(acquire_node)
        acquire_model = load_model(acquire_doc)
        banned_state = replace(initial_state(acquire_model), bans=("*",))
        self.assertIsNone(successor(acquire_model, banned_state, 0))

    def test_read_public_flag_into_local_flag(self):
        doc = two_executor_doc(
            {"op": "read_flag", "flag": "mode", "target": "seen_mode", "next": "end"},
        )
        doc["flags"] = [
            {"id": "mode", "scope": "public", "values": ["open", "sealed"], "initial": "sealed"},
            {"id": "seen_mode", "scope": "local", "values": ["open", "sealed"], "initial": "open"},
        ]
        model = load_model(doc)
        state = initial_state(model)
        succ = successor(model, state, 0)
        self.assertEqual(succ.state.local_dict(0)["seen_mode"], "sealed")
        self.assertEqual(succ.detail["value"], "sealed")

    def test_atomic_region_prevents_two_executors_inside_same_region(self):
        doc = {
            "schema": "taskisolation/1.0",
            "executors": [
                {"id": "a", "entry": "start", "nodes": {
                    "start": {"op": "nop", "next": "cs"},
                    "cs": {"op": "nop", "next": "outside"},
                    "outside": {"op": "terminate"},
                }},
                {"id": "b", "entry": "start", "nodes": {
                    "start": {"op": "nop", "next": "cs"},
                    "cs": {"op": "nop", "next": "outside"},
                    "outside": {"op": "terminate"},
                }},
            ],
            "objects": [],
            "atomic_regions": [
                {"id": "mutex", "addresses": ["a:cs", "b:cs"]}
            ],
        }
        model = load_model(doc)
        graph = build_graph(model)
        a_index = model.executor_by_id["a"].index
        b_index = model.executor_by_id["b"].index
        for state in graph.states:
            self.assertFalse(state.pcs[a_index] == "cs" and state.pcs[b_index] == "cs")

        # From a state with a in cs, b's enter transition is disabled.
        a_in_cs = next(state for state in graph.states if state.pcs[a_index] == "cs")
        self.assertIsNone(successor(model, a_in_cs, b_index))


if __name__ == "__main__":
    unittest.main()
