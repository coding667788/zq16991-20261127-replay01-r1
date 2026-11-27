"""Immutable finite VM states and JSON conversion helpers."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Optional


TERMINATED = "__terminated__"


def sorted_pairs(mapping: Mapping[str, Any]) -> tuple[tuple[str, Any], ...]:
    """Return a canonical ordered association tuple."""

    return tuple(sorted((str(k), v) for k, v in mapping.items()))


def pairs_to_dict(pairs: Iterable[tuple[str, Any]]) -> dict[str, Any]:
    return {k: v for k, v in pairs}


@dataclass(frozen=True)
class Handle:
    """An abstract capability handle.

    ``status`` is one of ``active``, ``revoked`` or ``yielded``.  Inactive
    handles remain in the canonical state so that evidence and re-acquisition
    have stable identities, but they never satisfy a holding contract.
    """

    id: str
    status: str
    object: Optional[str] = None
    holder: Optional[str] = None
    rights: tuple[str, ...] = ()
    parent: Optional[str] = None
    root: Optional[str] = None

    def to_jsonable(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "status": self.status,
            "object": self.object,
            "holder": self.holder,
            "rights": list(self.rights),
            "parent": self.parent,
            "root": self.root,
        }


@dataclass(frozen=True)
class State:
    """A complete canonical VM state.

    Local flags are stored one sorted association tuple per executor.
    """

    pcs: tuple[str, ...]
    public: tuple[tuple[str, Any], ...]
    locals: tuple[tuple[tuple[str, Any], ...], ...]
    handles: tuple[Handle, ...] = ()
    bans: tuple[str, ...] = ()
    done: tuple[str, ...] = ()

    def public_dict(self) -> dict[str, Any]:
        return pairs_to_dict(self.public)

    def local_dict(self, executor: int) -> dict[str, Any]:
        return pairs_to_dict(self.locals[executor])

    def handle_map(self) -> dict[str, Handle]:
        return {h.id: h for h in self.handles}

    def to_jsonable(self, executor_ids: Optional[list[str]] = None) -> dict[str, Any]:
        locals_json: dict[str, Any] = {}
        for i, pairs in enumerate(self.locals):
            key = executor_ids[i] if executor_ids is not None else str(i)
            locals_json[key] = dict(pairs)
        return {
            "pcs": {
                (executor_ids[i] if executor_ids is not None else str(i)): self.pcs[i]
                for i in range(len(self.pcs))
            },
            "public_flags": dict(self.public),
            "local_flags": locals_json,
            "handles": [h.to_jsonable() for h in self.handles if h.status == "active"],
            "all_handle_records": [h.to_jsonable() for h in self.handles],
            "acquisition_bans": list(self.bans),
            "completed_actions": list(self.done),
        }


def active_handles(state: State) -> list[Handle]:
    return [h for h in state.handles if h.status == "active"]


def get_handle(state: State, handle_id: str) -> Optional[Handle]:
    for handle in state.handles:
        if handle.id == handle_id:
            return handle
    return None


def subject_holds(
    state: State,
    subject: str,
    obj: str,
    permission: str,
) -> list[Handle]:
    """Return active handles through which ``subject`` holds a permission."""

    result: list[Handle] = []
    for handle in active_handles(state):
        if (
            handle.holder == subject
            and handle.object == obj
            and permission in handle.rights
        ):
            result.append(handle)
    return result


def atomic_region_allowed(state: State, address_regions: Mapping[tuple[int, str], str],
                          regions_by_id: Mapping[str, Any]) -> bool:
    """Check declared mutex regions: at most one executor may be inside."""

    occupied: dict[str, int] = {}
    for executor, pc in enumerate(state.pcs):
        region_id = address_regions.get((executor, pc))
        if region_id is None:
            continue
        previous = occupied.get(region_id)
        if previous is not None and previous != executor:
            return False
        occupied[region_id] = executor
    return True
