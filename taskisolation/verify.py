"""Safety and weak-fairness liveness verification on finite state graphs."""

from __future__ import annotations

from typing import Any, Optional

from .evidence import finite_prefix_evidence, lasso_evidence
from .graph import Graph, build_graph
from .model import Model
from .states import State


def forbidden_holdings_at(model: Model, state: State) -> list[dict[str, Any]]:
    violations: list[dict[str, Any]] = []
    for contract in model.forbidden:
        matches = []
        for handle in state.handles:
            if handle.status != "active":
                continue
            if handle.holder != contract.subject or handle.object != contract.object:
                continue
            overlap = sorted(set(handle.rights) & set(contract.permissions))
            if overlap:
                matches.append({
                    "handle": handle.id,
                    "holder": handle.holder,
                    "object": handle.object,
                    "held_forbidden_permissions": overlap,
                    "all_rights": list(handle.rights),
                    "parent": handle.parent,
                    "root": handle.root,
                })
        if matches:
            violations.append({
                "contract_id": contract.id,
                "subject": contract.subject,
                "object": contract.object,
                "permissions": list(contract.permissions),
                "matching_handles": matches,
            })
    return violations


def verify_safety(graph: Graph) -> dict[str, Any]:
    first_sid: Optional[int] = None
    first_violations: list[dict[str, Any]] = []
    for sid, state in enumerate(graph.states):
        violations = forbidden_holdings_at(graph.model, state)
        if violations:
            first_sid = sid
            first_violations = violations
            break

    if first_sid is None:
        return {
            "contract": "no_reachable_forbidden_holding",
            "ok": True,
            "reachable_states": len(graph.states),
        }

    first = first_violations[0]
    evidence = finite_prefix_evidence(graph, first_sid, first)
    return {
        "contract": "no_reachable_forbidden_holding",
        "ok": False,
        "reachable_states": len(graph.states),
        "violation_count_at_first_state": len(first_violations),
        "violations": first_violations,
        "evidence": evidence,
    }


def _shortest_fair_cycle(
    graph: Graph,
    start: int,
    action: str,
    allowed: Optional[set[int]] = None,
) -> Optional[list[tuple[int, int]]]:
    """BFS the expanded ``(state, always-enabled mask, scheduled mask)`` graph.

    The expansion lets one closed walk concatenate several loops when that is
    necessary to schedule every executor that remains continuously enabled.
    """

    count = graph.executor_count
    all_bits = (1 << count) - 1
    enabled0 = graph.enabled_mask(start)
    start_key = (start, enabled0, 0)
    queue: list[tuple[int, int, int]] = [start_key]
    head = 0
    parents: dict[tuple[int, int, int], tuple[tuple[int, int, int], tuple[int, int]]] = {}

    while head < len(queue):
        key = queue[head]
        head += 1
        sid, always_mask, scheduled_mask = key

        for edge_index, edge in enumerate(graph.edges[sid]):
            dst = edge.dst
            if action in graph.states[dst].done:
                continue
            if allowed is not None and dst not in allowed:
                continue
            ref = (sid, edge_index)
            next_always = always_mask & graph.enabled_mask(dst)
            next_scheduled = scheduled_mask | (1 << edge.actor)
            next_key = (dst, next_always, next_scheduled)

            if dst == start and (next_always & (all_bits ^ next_scheduled)) == 0:
                refs: list[tuple[int, int]] = [ref]
                current = key
                while current != start_key:
                    previous, previous_ref = parents[current]
                    refs.append(previous_ref)
                    current = previous
                refs.reverse()
                return refs

            if next_key not in parents and next_key != start_key:
                parents[next_key] = (key, ref)
                queue.append(next_key)

    return None


def _bad_sccs(graph: Graph, action: str) -> list[set[int]]:
    """Return SCCs of the subgraph in which ``action`` is not yet complete."""

    bad = {sid for sid, state in enumerate(graph.states) if action not in state.done}
    if not bad:
        return []

    adjacency: dict[int, list[int]] = {sid: [] for sid in bad}
    reverse: dict[int, list[int]] = {sid: [] for sid in bad}
    for sid in bad:
        for edge in graph.edges[sid]:
            if edge.dst in bad:
                adjacency[sid].append(edge.dst)
                reverse[edge.dst].append(sid)

    visited: set[int] = set()
    order: list[int] = []
    for root in sorted(bad):
        if root in visited:
            continue
        visited.add(root)
        stack: list[tuple[int, int]] = [(root, 0)]
        while stack:
            node, next_index = stack[-1]
            if next_index < len(adjacency[node]):
                nxt = adjacency[node][next_index]
                stack[-1] = (node, next_index + 1)
                if nxt not in visited:
                    visited.add(nxt)
                    stack.append((nxt, 0))
            else:
                order.append(node)
                stack.pop()

    components: list[set[int]] = []
    assigned: set[int] = set()
    for root in reversed(order):
        if root in assigned:
            continue
        component: set[int] = set()
        stack = [root]
        assigned.add(root)
        while stack:
            node = stack.pop()
            component.add(node)
            for nxt in reverse[node]:
                if nxt not in assigned:
                    assigned.add(nxt)
                    stack.append(nxt)
        components.append(component)
    return components


def find_liveness_counterexample(graph: Graph, action: str) -> Optional[dict[str, Any]]:
    """Find the shortest prefix then shortest weak-fair bad lasso."""

    if all(action in state.done for state in graph.states):
        return None

    best_rank: Optional[tuple[Any, ...]] = None
    best: Optional[dict[str, Any]] = None

    sccs = _bad_sccs(graph, action)
    sccs.sort(key=lambda component: min((graph.depth[sid], sid) for sid in component))

    for component in sccs:
        min_depth = min(graph.depth[sid] for sid in component)
        if best_rank is not None and min_depth > best_rank[0]:
            break
        min_starts = sorted(sid for sid in component if graph.depth[sid] == min_depth)

        cyclic = len(component) > 1 or any(
            edge.dst in component
            for sid in component
            for edge in graph.edges[sid]
        )

        for start in min_starts:
            depth = graph.depth[start]

            # Termination/deadlock: an infinite stationary suffix is fair
            # exactly when no unterminated executor remains enabled.
            if graph.enabled_mask(start) == 0:
                rank = (depth, 0, (), (), start)
                if best_rank is None or rank < best_rank:
                    best_rank = rank
                    best = lasso_evidence(graph, action, start, [])
                continue

            if not cyclic:
                continue

            cycle_refs = _shortest_fair_cycle(graph, start, action, allowed=component)
            if cycle_refs is None:
                continue

            cycle_schedule = tuple(
                graph.model.executors[graph.edges[sid][idx].actor].id for sid, idx in cycle_refs
            )
            prefix_schedule = tuple(
                graph.model.executors[graph.edges[sid][idx].actor].id
                for sid, idx in _safe_prefix_refs(graph, start)
            )
            rank = (depth, len(cycle_refs), prefix_schedule, cycle_schedule, start)
            if best_rank is None or rank < best_rank:
                best_rank = rank
                best = lasso_evidence(graph, action, start, cycle_refs)

    return best


def _safe_prefix_refs(graph: Graph, target: int) -> list[tuple[int, int]]:
    # Local import avoids a module cycle only conceptually; evidence has no
    # import of verify, so a top-level import would also work.
    from .evidence import prefix_refs

    return prefix_refs(graph, target)


def verify_liveness(graph: Graph, actions: Optional[tuple[str, ...] | list[str]] = None) -> dict[str, Any]:
    requested = tuple(actions if actions is not None else graph.model.required_actions)
    action_results = []
    ok = True
    for action in requested:
        counterexample = find_liveness_counterexample(graph, action)
        item: dict[str, Any] = {"action": action, "ok": counterexample is None}
        if counterexample is not None:
            ok = False
            item["counterexample"] = counterexample
            item["evidence"] = counterexample
        action_results.append(item)

    return {
        "contract": "declared_required_actions_eventually_complete_under_weak_fairness",
        "fairness": "each continuously enabled unterminated executor is scheduled again",
        "ok": ok,
        "actions": action_results,
    }


def verify_model(model: Model,
                 enabled_checkpoints: Optional[frozenset[str] | set[str]] = None,
                 graph: Optional[Graph] = None) -> tuple[Graph, dict[str, Any]]:
    graph = graph or build_graph(model, enabled_checkpoints)
    safety = verify_safety(graph)
    liveness = verify_liveness(graph)
    result = {
        "ok": bool(safety["ok"] and liveness["ok"]),
        "safety": safety,
        "liveness": liveness,
        "stats": {
            "executors": len(model.executors),
            "objects": len(model.objects),
            "reachable_states": len(graph.states),
            "checkpoints_enabled": sorted(graph.enabled_checkpoints),
        },
    }
    return graph, result


def action_reachable(graph: Graph, action: str) -> bool:
    return any(action in state.done for state in graph.states)
