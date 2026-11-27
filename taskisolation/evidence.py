"""Evidence construction and deterministic replay helpers."""

from __future__ import annotations

from typing import Any, Optional

from .errors import ReplayError
from .graph import Graph
from .semantics import successor
from .states import TERMINATED


def prefix_refs(graph: Graph, target: int) -> list[tuple[int, int]]:
    """Return ``(source_state_id, edge_index)`` refs from initial to target."""

    refs: list[tuple[int, int]] = []
    current = target
    while graph.parent[current] is not None:
        source, edge_index = graph.parent[current]  # type: ignore[misc]
        refs.append((source, edge_index))
        current = source
    refs.reverse()
    return refs


def step_json(graph: Graph, ref: tuple[int, int], number: Optional[int] = None,
              include_state: bool = False) -> dict[str, Any]:
    sid, edge_index = ref
    edge = graph.edges[sid][edge_index]
    ex = graph.model.executors[edge.actor]
    before = graph.states[sid]
    after = graph.states[edge.dst]
    node = ex.nodes.get(before.pcs[edge.actor], {})
    result: dict[str, Any] = {
        "step": number,
        "executor": ex.id,
        "actor_index": edge.actor,
        "address": f"{ex.id}:{before.pcs[edge.actor]}",
        "instruction": node.get("id", before.pcs[edge.actor]),
        "op": node.get("_norm_op", edge.kind),
        "kind": edge.kind,
        "summary": edge.summary,
        "detail": edge.detail,
        "next_address": (
            TERMINATED if after.pcs[edge.actor] == TERMINATED
            else f"{ex.id}:{after.pcs[edge.actor]}"
        ),
    }
    if include_state:
        result["state_after"] = after.to_jsonable(graph.model.executor_ids)
    return result


def refs_schedule(graph: Graph, refs: list[tuple[int, int]]) -> list[str]:
    return [graph.model.executors[graph.edges[sid][idx].actor].id for sid, idx in refs]


def fairness_report(graph: Graph, cycle_refs: list[tuple[int, int]], cycle_start: int) -> list[dict[str, Any]]:
    """Check weak fairness for a concrete cycle or empty stationary suffix."""

    count = len(graph.model.executors)
    if not cycle_refs:
        mask = graph.enabled_mask(cycle_start)
        report = []
        for i, ex in enumerate(graph.model.executors):
            enabled = bool(mask & (1 << i))
            terminated = graph.states[cycle_start].pcs[i] == TERMINATED
            report.append({
                "executor": ex.id,
                "terminated": terminated,
                "continuously_enabled": enabled and not terminated,
                "scheduled_in_cycle": False,
                "obligation": enabled and not terminated,
                "satisfied": not enabled,
            })
        return report

    state_ids = [cycle_refs[0][0]]
    scheduled_mask = 0
    for sid, edge_index in cycle_refs:
        edge = graph.edges[sid][edge_index]
        state_ids.append(edge.dst)
        scheduled_mask |= 1 << edge.actor

    report = []
    for i, ex in enumerate(graph.model.executors):
        bit = 1 << i
        continuously = all(graph.enabled_mask(sid) & bit for sid in state_ids)
        terminated = all(graph.states[sid].pcs[i] == TERMINATED for sid in state_ids)
        scheduled = bool(scheduled_mask & bit)
        report.append({
            "executor": ex.id,
            "terminated_in_all_cycle_states": terminated,
            "continuously_enabled": continuously and not terminated,
            "scheduled_in_cycle": scheduled,
            "obligation": continuously and not terminated,
            "satisfied": (not continuously) or scheduled,
        })
    return report


def lasso_evidence(
    graph: Graph,
    action: str,
    cycle_start: int,
    cycle_refs: list[tuple[int, int]],
    *,
    include_states: bool = False,
) -> dict[str, Any]:
    p_refs = prefix_refs(graph, cycle_start)
    prefix_steps = [step_json(graph, ref, i + 1, include_states) for i, ref in enumerate(p_refs)]
    cycle_steps = [step_json(graph, ref, i + 1, include_states) for i, ref in enumerate(cycle_refs)]
    fair = fairness_report(graph, cycle_refs, cycle_start)
    is_fair = all(item["satisfied"] for item in fair)

    if cycle_refs:
        kind = "prefix_plus_fair_cycle"
        mode = "cycle"
        replay_obj: dict[str, Any] = {
            "prefix_schedule": refs_schedule(graph, p_refs),
            "cycle_schedule": refs_schedule(graph, cycle_refs),
            "repeat_cycle_forever": True,
        }
    else:
        kind = "prefix_plus_infinite_stutter"
        mode = "stutter"
        replay_obj = {
            "prefix_schedule": refs_schedule(graph, p_refs),
            "stationary_state": cycle_start,
            "repeat_last_state_forever": True,
        }

    start_state = graph.states[cycle_start]
    return {
        "contract": "eventually_completed",
        "action": action,
        "kind": kind,
        "mode": mode,
        "fair": is_fair,
        "prefix_length": len(p_refs),
        "cycle_length": len(cycle_refs),
        "schedule": refs_schedule(graph, p_refs + cycle_refs),
        "cycle_schedule": refs_schedule(graph, cycle_refs),
        "prefix": prefix_steps,
        "cycle": cycle_steps,
        "steps": prefix_steps + cycle_steps,
        "fairness": fair,
        "replay": replay_obj,
        "enabled_checkpoints": sorted(graph.enabled_checkpoints),
        "cycle_start_state": start_state.to_jsonable(graph.model.executor_ids),
        "state": graph.states[graph.edges[cycle_refs[-1][0]][cycle_refs[-1][1]].dst].to_jsonable(
            graph.model.executor_ids
        ) if cycle_refs else start_state.to_jsonable(graph.model.executor_ids),
    }


def finite_prefix_evidence(graph: Graph, target: int, contract: dict[str, Any]) -> dict[str, Any]:
    refs = prefix_refs(graph, target)
    steps = [step_json(graph, ref, i + 1, include_state=False) for i, ref in enumerate(refs)]
    state = graph.states[target]
    return {
        "contract": "no_forbidden_holding",
        "kind": "shortest_finite_prefix",
        "fair": None,
        "length": len(refs),
        "schedule": refs_schedule(graph, refs),
        "steps": steps,
        "violation": contract,
        "state": state.to_jsonable(graph.model.executor_ids),
        "enabled_checkpoints": sorted(graph.enabled_checkpoints),
        "replay": {"schedule": refs_schedule(graph, refs)},
    }


def replay_schedule(model, schedule: list[str], enabled_checkpoints=frozenset()) -> list:
    """Replay executor ids from the initial state; raise ReplayError if blocked."""

    from .semantics import initial_state

    state = initial_state(model)
    states = [state]
    by_id = model.executor_by_id
    for n, executor_id in enumerate(schedule, 1):
        if executor_id not in by_id:
            raise ReplayError(f"step {n}: unknown executor {executor_id!r}")
        idx = by_id[executor_id].index
        succ = successor(model, state, idx, frozenset(enabled_checkpoints))
        if succ is None:
            raise ReplayError(f"step {n}: executor {executor_id!r} is not enabled at {state.pcs[idx]}")
        state = succ.state
        states.append(state)
    return states


def replay_evidence(model, evidence: dict[str, Any]) -> list:
    """Replay a finite prefix, or prefix plus one extra copy of a lasso cycle."""

    cps = frozenset(evidence.get("enabled_checkpoints", ()))
    schedule = list(evidence.get("schedule", ()))
    if evidence.get("mode") == "cycle":
        schedule.extend(evidence.get("cycle_schedule", ()))
    return replay_schedule(model, schedule, cps)
