"""Minimum-cost checkpoint subset repair synthesis."""

from __future__ import annotations

import copy
from decimal import Decimal
from typing import Any, Optional

from .graph import Graph, build_graph
from .model import Checkpoint, Model
from .verify import action_reachable, verify_model


def cost_to_jsonable(value: Decimal) -> int | float:
    if value == value.to_integral_value():
        return int(value)
    return float(value)


def _candidate_json(cp: Checkpoint) -> dict[str, Any]:
    return {
        "id": cp.id,
        "address": cp.address,
        "node": cp.node,
        "executor": cp.executor_id,
        "cost": cp.cost_json,
        "rule": cp.rule,
        "on_deny": cp.deny_policy if cp.deny_policy == "block" else {
            "policy": "goto",
            "target": cp.deny_target,
        },
    }


def evaluate_subset(model: Model, ids: frozenset[str]) -> tuple[Graph, dict[str, Any], dict[str, bool]]:
    graph = build_graph(model, ids)
    _, verification = verify_model(model, ids, graph=graph)
    preservation = {
        action: action_reachable(graph, action)
        for action in model.completable_actions
    }
    preserved = all(preservation.values())
    verification["preservation"] = {
        "ok": preserved,
        "completable_actions": preservation,
    }
    verification["ok"] = bool(verification["ok"] and preserved)
    return graph, verification, preservation


def repair_model(model: Model) -> tuple[dict[str, Any], Optional[Graph]]:
    candidates = model.checkpoints
    by_id = {cp.id: cp for cp in candidates}
    count = len(candidates)
    valid: list[tuple[Decimal, tuple[str, ...], frozenset[str], Graph, dict[str, Any]]] = []
    invalid_count = 0
    first_invalid: Optional[dict[str, Any]] = None

    # At most 2**10 = 1024 complete finite-state evaluations.
    for mask in range(1 << count):
        ids = frozenset(candidates[i].id for i in range(count) if mask & (1 << i))
        cost = sum((by_id[cid].cost for cid in ids), Decimal(0))
        ordered_ids = tuple(sorted(ids))
        graph, verification, _ = evaluate_subset(model, ids)
        if verification["ok"]:
            valid.append((cost, ordered_ids, ids, graph, verification))
        else:
            invalid_count += 1
            if first_invalid is None and mask == 0:
                first_invalid = {
                    "selected_checkpoints": [],
                    "safety_ok": verification["safety"]["ok"],
                    "liveness_ok": verification["liveness"]["ok"],
                    "preservation_ok": verification["preservation"]["ok"],
                }

    if not valid:
        report = {
            "ok": False,
            "repair_found": False,
            "candidate_count": count,
            "evaluated_subsets": 1 << count,
            "valid_subsets": 0,
            "invalid_subsets": invalid_count,
            "reason": "no checkpoint subset satisfies safety, fair liveness and action preservation",
            "unprotected_baseline": first_invalid,
        }
        return report, None

    cost, ordered_ids, ids, graph, verification = min(
        valid, key=lambda item: (item[0], item[1])
    )

    same_cost = [item for item in valid if item[0] == cost]
    tie_ids = sorted(item[1] for item in same_cost)
    patched_document = copy.deepcopy(model.doc)
    if isinstance(patched_document.get("checkpoints"), list):
        for raw_cp in patched_document["checkpoints"]:
            if isinstance(raw_cp, dict) and "id" in raw_cp:
                raw_cp["inserted"] = raw_cp["id"] in ordered_ids
    patched_document["inserted_checkpoints"] = list(ordered_ids)

    report = {
        "ok": True,
        "repair_found": True,
        "minimum_cost": cost_to_jsonable(cost),
        "selected_checkpoints": list(ordered_ids),
        "inserted_checkpoints": list(ordered_ids),
        "patched_document": patched_document,
        "selected": [_candidate_json(by_id[cid]) for cid in ordered_ids],
        "tie_break": "minimum total cost, then lexicographically smallest sorted checkpoint ids",
        "tie_alternatives_at_same_cost": [list(ids_tuple) for ids_tuple in tie_ids],
        "candidate_count": count,
        "evaluated_subsets": 1 << count,
        "valid_subsets": len(valid),
        "invalid_subsets": invalid_count,
        "verification": verification,
    }
    return report, graph
