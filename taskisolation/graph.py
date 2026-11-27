"""Reachable finite-state graph construction."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Any, Optional

from .model import Model
from .semantics import initial_state, successor
from .states import State


@dataclass(frozen=True)
class EdgeInfo:
    actor: int
    kind: str
    summary: str
    detail: dict[str, Any]
    dst: int


@dataclass
class Graph:
    model: Model
    initial: State
    states: list[State]
    index: dict[State, int]
    edges: list[list[EdgeInfo]]
    depth: list[int]
    parent: list[Optional[tuple[int, int]]]
    enabled_checkpoints: frozenset[str]

    @property
    def executor_count(self) -> int:
        return len(self.model.executors)

    def enabled_mask(self, sid: int) -> int:
        mask = 0
        for edge in self.edges[sid]:
            mask |= 1 << edge.actor
        return mask


def build_graph(model: Model,
                enabled_checkpoints: Optional[frozenset[str] | set[str]] = None) -> Graph:
    """Build the complete reachable graph.

    There is deliberately no step-count cutoff: termination follows from the
    finite canonical state space declared by the input.
    """

    cps = frozenset(enabled_checkpoints or ())
    start = initial_state(model)
    states: list[State] = [start]
    index: dict[State, int] = {start: 0}
    edges: list[list[EdgeInfo]] = [[]]
    depth: list[int] = [0]
    parent: list[Optional[tuple[int, int]]] = [None]

    queue: deque[int] = deque([0])
    while queue:
        sid = queue.popleft()
        state = states[sid]
        for actor in range(len(model.executors)):
            succ = successor(model, state, actor, cps)
            if succ is None:
                continue
            dst_state = succ.state
            dst = index.get(dst_state)
            edge_index = len(edges[sid])
            if dst is None:
                dst = len(states)
                index[dst_state] = dst
                states.append(dst_state)
                edges.append([])
                depth.append(depth[sid] + 1)
                # Store the source adjacency-list index for trace reconstruction.
                parent.append((sid, edge_index))
                queue.append(dst)
            edges[sid].append(EdgeInfo(
                actor=actor,
                kind=succ.kind,
                summary=succ.summary,
                detail=dict(succ.detail),
                dst=dst,
            ))
            # The initial state remains the BFS root even when a cycle returns
            # to it; never overwrite parent[0].

    return Graph(
        model=model,
        initial=start,
        states=states,
        index=index,
        edges=edges,
        depth=depth,
        parent=parent,
        enabled_checkpoints=cps,
    )


def edge_at(graph: Graph, sid: int, edge_index: int) -> EdgeInfo:
    return graph.edges[sid][edge_index]
