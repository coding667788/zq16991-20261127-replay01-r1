"""Finite VM semantics: conditions, handle operations and executor successors."""

from __future__ import annotations

from typing import Any, Optional

from .errors import InputError
from .model import Checkpoint, Model
from .states import (
    TERMINATED,
    Handle,
    State,
    atomic_region_allowed,
    get_handle,
    subject_holds,
)


class IllegalOperation(Exception):
    """Raised internally when an instruction cannot legally proceed."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _set_pair(pairs: tuple[tuple[str, Any], ...], key: str, value: Any) -> tuple[tuple[str, Any], ...]:
    data = dict(pairs)
    data[key] = value
    return tuple(sorted(data.items(), key=lambda kv: kv[0]))


def _set_local(state: State, index: int, key: str, value: Any) -> State:
    locals_ = list(state.locals)
    locals_[index] = _set_pair(locals_[index], key, value)
    return State(
        pcs=state.pcs,
        public=state.public,
        locals=tuple(locals_),
        handles=state.handles,
        bans=state.bans,
        done=state.done,
    )


def _replace_handle(state: State, handle: Handle) -> State:
    others = tuple(h for h in state.handles if h.id != handle.id)
    handles = tuple(sorted(others + (handle,), key=lambda h: h.id))
    return State(
        pcs=state.pcs,
        public=state.public,
        locals=state.locals,
        handles=handles,
        bans=state.bans,
        done=state.done,
    )


def _replace_many_handles(state: State, handles: list[Handle]) -> State:
    by_id = {h.id: h for h in state.handles}
    for handle in handles:
        by_id[handle.id] = handle
    return State(
        pcs=state.pcs,
        public=state.public,
        locals=state.locals,
        handles=tuple(sorted(by_id.values(), key=lambda h: h.id)),
        bans=state.bans,
        done=state.done,
    )


def initial_state(model: Model) -> State:
    init = model.initial_doc

    public_values: dict[str, Any] = {
        spec.id: spec.initial for spec in model.public_flags
    }
    pub_override = init.get("public_flags", init.get("public", {})) or {}
    for key, value in pub_override.items():
        if key in model.flags and model.flags[key].scope == "public":
            spec = model.flags[key]
            if value not in spec.values:
                raise InputError(f"initial public flag {key}={value!r} is outside its enum")
        public_values[key] = value

    locals_tuple: list[tuple[tuple[str, Any], ...]] = []
    local_override = init.get("local_flags", init.get("locals", {})) or {}
    for ex in model.executors:
        values = {
            spec.id: spec.initial
            for spec in model.local_flags
            if spec.executor is None or spec.executor == ex.id
        }
        ex_override = local_override.get(ex.id, {})
        if not isinstance(ex_override, dict):
            raise InputError(f"initial local_flags for {ex.id!r} must be an object")
        for key, value in ex_override.items():
            spec = model.flags.get(key)
            if spec is not None and spec.scope == "local" and value not in spec.values:
                raise InputError(f"initial local flag {ex.id}.{key}={value!r} outside enum")
            values[key] = value
        locals_tuple.append(tuple(sorted(values.items())))

    handles: list[Handle] = []
    for raw in init.get("handles", []):
        if isinstance(raw, str):
            raw = {"id": raw}
        hid = str(raw["id"])
        rights = tuple(sorted(_as_string_list(raw.get("rights", raw.get("permissions", ())) or ())))
        status = str(raw.get("status", "active"))
        if raw.get("active") is False:
            status = "revoked"
        parent = raw.get("parent", raw.get("source"))
        root = raw.get("root")
        if root is None:
            root = hid if parent is None else str(parent)
        handles.append(Handle(
            id=hid,
            status=status,
            object=raw.get("object"),
            holder=raw.get("holder", raw.get("subject")),
            rights=rights,
            parent=None if parent is None else str(parent),
            root=None if root is None else str(root),
        ))

    bans = tuple(sorted(str(b) for b in init.get("acquisition_bans", init.get("bans", []))))
    for ban_id in bans:
        if ban_id != "*" and ban_id not in model.bans:
            raise InputError(f"initial state activates undeclared acquisition ban {ban_id!r}")

    done = tuple(sorted(str(a) for a in init.get("completed_actions", init.get("done", []))))
    for action_id in done:
        if action_id not in model.actions:
            raise InputError(f"initial state completes undeclared action {action_id!r}")

    pcs = tuple(ex.entry for ex in model.executors)
    state = State(
        pcs=pcs,
        public=tuple(sorted(public_values.items())),
        locals=tuple(locals_tuple),
        handles=tuple(sorted(handles, key=lambda h: h.id)),
        bans=bans,
        done=done,
    )
    if not atomic_region_allowed(state, model.address_regions, model.regions):
        raise InputError("initial state violates mutual exclusion of an atomic region")
    return state


def eval_condition(cond: Any, model: Model, state: State, actor: int) -> bool:
    """Evaluate a finite branch/checkpoint predicate."""

    if cond is None:
        return True
    if isinstance(cond, bool):
        return cond
    if not isinstance(cond, dict):
        raise InputError(f"condition must be object/bool, got {cond!r}")

    if "all" in cond:
        return all(eval_condition(c, model, state, actor) for c in cond["all"])
    if "any" in cond:
        return any(eval_condition(c, model, state, actor) for c in cond["any"])
    if "not" in cond:
        return not eval_condition(cond["not"], model, state, actor)

    ex = model.executors[actor]

    if "holds" in cond:
        hcond = cond["holds"] or {}
        subject = str(hcond.get("subject", hcond.get("holder", ex.subject)))
        obj = str(hcond.get("object", ""))
        right = str(hcond.get("permission", hcond.get("right", "")))
        result = bool(subject_holds(state, subject, obj, right))
        return not result if cond.get("negated", False) else result

    if "action_completed" in cond or "completed_action" in cond:
        action = str(cond.get("action_completed", cond.get("completed_action")))
        expected = bool(cond.get("completed", True))
        return (action in state.done) == expected

    if "ban_active" in cond:
        ban = str(cond["ban_active"])
        return ban in state.bans

    if "region_free" in cond or "atomic_region_free" in cond:
        rid = str(cond.get("region_free", cond.get("atomic_region_free")))
        occupied = any(
            model.address_regions.get((i, state.pcs[i])) == rid
            for i in range(len(model.executors))
        )
        return not occupied

    # Flag comparisons.
    scope = cond.get("scope")
    flag = cond.get("flag", cond.get("local", cond.get("public", cond.get("local_flag", cond.get("public_flag")))))
    if flag is not None:
        flag = str(flag)
        executor_ref = cond.get("executor", cond.get("for"))
        if "public" in cond or cond.get("public_flag") is not None or scope == "public":
            actual = state.public_dict().get(flag)
        elif "local" in cond or cond.get("local_flag") is not None or scope == "local":
            idx = actor
            if executor_ref is not None:
                ref = str(executor_ref)
                idx = model.executor_by_id[ref].index if ref in model.executor_by_id else int(ref)
            actual = state.local_dict(idx).get(flag)
        else:
            # Unscoped shorthand: executor-local flag shadows a public flag.
            local_values = state.local_dict(actor)
            actual = local_values[flag] if flag in local_values else state.public_dict().get(flag)

        if "equals" in cond or "eq" in cond:
            expected = cond.get("equals", cond.get("eq"))
            return actual == expected
        if "not_equals" in cond or "ne" in cond:
            expected = cond.get("not_equals", cond.get("ne"))
            return actual != expected
        if cond.get("truthy"):
            return bool(actual)
        return actual is not None

    raise InputError(f"unsupported condition shape: {cond!r}")


def _op_subject(node: dict[str, Any], executor_name: str) -> str:
    return str(node.get("as", node.get("subject", node.get("actor_subject", executor_name))))


def _ban_denied(model: Model, state: State, subject: str, obj: str, rights: tuple[str, ...]) -> Optional[str]:
    if "*" in state.bans:
        return "new_acquisition_forbidden"
    requested = set(rights)
    for ban_id in state.bans:
        ban = model.bans.get(ban_id)
        if ban is None:
            continue
        if ban.subject is not None and ban.subject not in {"*", subject}:
            continue
        if ban.object is not None and ban.object not in {"*", obj}:
            continue
        if ban.rights is None:
            return f"ban:{ban_id}"
        if requested & set(ban.rights):
            return f"ban:{ban_id}"
    return None


def _validate_rights(model: Model, obj: str, rights: tuple[str, ...]) -> None:
    spec = model.objects.get(obj)
    if spec is None:
        raise InputError(f"instruction references undeclared object {obj!r}")
    if spec.permissions is not None:
        unknown = [r for r in rights if r not in spec.permissions]
        if unknown:
            raise InputError(f"object {obj!r} has no permissions {unknown!r}")


def apply_instruction(model: Model, state: State, actor: int,
                      node: dict[str, Any]) -> tuple[State, dict[str, Any]]:
    """Apply one non-branch instruction, without changing PC or checkpoint guards."""

    ex = model.executors[actor]
    op = node["_norm_op"]
    event: dict[str, Any] = {"op": op, "node": node["id"], "executor": ex.id}

    if op == "nop":
        return state, event

    if op == "terminate":
        pcs = list(state.pcs)
        pcs[actor] = TERMINATED
        return State(
            pcs=tuple(pcs),
            public=state.public,
            locals=state.locals,
            handles=state.handles,
            bans=state.bans,
            done=state.done,
        ), event

    if op == "read_flag":
        flag = str(node.get("flag", node.get("public_flag", node.get("source", ""))))
        target = str(node.get("target", node.get("into", flag)))
        if not flag:
            raise InputError(f"{ex.id}:{node['id']}: read_flag needs 'flag'")
        if flag not in state.public_dict():
            raise IllegalOperation("public_flag_not_found")
        value = state.public_dict()[flag]
        spec = model.flags.get(target)
        if spec is not None and spec.scope == "local" and value not in spec.values:
            raise InputError(f"read of {flag!r} yields {value!r}, outside {target} enum")
        event.update(flag=flag, target=target, value=value)
        return _set_local(state, actor, target, value), event

    if op == "acquire":
        hid = str(node.get("handle", node.get("target", node.get("id", ""))))
        obj = str(node.get("object", ""))
        _require_instruction(hid and obj, f"{ex.id}:{node['id']}: acquire needs handle and object")
        subject = _op_subject(node, ex.subject)
        rights = tuple(sorted(_as_string_list(node.get("rights", node.get("permissions", ())) or ())))
        _validate_rights(model, obj, rights)
        existing = get_handle(state, hid)
        if existing is not None and existing.status == "active":
            raise IllegalOperation("handle_already_active")
        ban_reason = _ban_denied(model, state, subject, obj, rights)
        if ban_reason is not None and not node.get("ignore_ban", False):
            raise IllegalOperation(ban_reason)
        handle = Handle(id=hid, status="active", object=obj, holder=subject,
                        rights=rights, parent=None, root=hid)
        event.update(handle=hid, object=obj, subject=subject, rights=list(rights))
        return _replace_handle(state, handle), event

    if op == "copy":
        src_id = str(node.get("source", node.get("source_handle", node.get("from", ""))))
        dst_id = str(node.get("target", node.get("target_handle", node.get("handle", node.get("id", "")))))
        _require_instruction(src_id and dst_id, f"{ex.id}:{node['id']}: copy needs source and target")
        source = get_handle(state, src_id)
        if source is None or source.status != "active":
            raise IllegalOperation("source_handle_missing")
        if node.get("require_source_holder", node.get("require_holder", False)):
            subject = _op_subject(node, ex.subject)
            if source.holder != subject:
                raise IllegalOperation("source_held_by_other")
        destination = get_handle(state, dst_id)
        if destination is not None and destination.status == "active":
            raise IllegalOperation("target_handle_already_active")

        requested = node.get("rights", node.get("permissions"))
        if requested is None:
            rights = source.rights
        else:
            rights = tuple(sorted(_as_string_list(requested)))
            if not set(rights).issubset(set(source.rights)):
                raise IllegalOperation("delegated_rights_exceed_source")
        target_subject = str(node.get("holder", node.get("target_holder", node.get("to", ex.subject))))
        handle = Handle(
            id=dst_id,
            status="active",
            object=source.object,
            holder=target_subject,
            rights=rights,
            parent=source.id,
            root=source.root or source.id,
        )
        event.update(source=src_id, target=dst_id, subject=target_subject, rights=list(rights))
        return _replace_handle(state, handle), event

    if op == "cede":
        hid = str(node.get("handle", node.get("target", node.get("id", ""))))
        handle = get_handle(state, hid)
        if handle is None or handle.status != "active":
            raise IllegalOperation("handle_missing")
        subject = _op_subject(node, ex.subject)
        if node.get("require_holder", False) and handle.holder != subject:
            raise IllegalOperation("handle_held_by_other")

        to = node.get("to", node.get("target_holder", node.get("new_holder")))
        if to is None:
            yielded = Handle(**{**handle.__dict__, "status": "yielded"})
            event.update(handle=hid, yielded=True)
            return _replace_handle(state, yielded), event

        rights_value = node.get("rights", node.get("permissions"))
        if rights_value is None:
            rights = handle.rights
        else:
            rights = tuple(sorted(_as_string_list(rights_value)))
            if not set(rights).issubset(set(handle.rights)):
                raise IllegalOperation("ceded_rights_exceed_source")
        transferred = Handle(**{**handle.__dict__, "holder": str(to), "rights": rights})
        event.update(handle=hid, **{"from": handle.holder, "to": str(to), "rights": list(rights)})
        return _replace_handle(state, transferred), event

    if op == "revoke":
        hid = str(node.get("handle", node.get("target", node.get("id", ""))))
        target = get_handle(state, hid)
        if target is None or target.status != "active":
            if node.get("idempotent", False):
                new_state = state
            else:
                raise IllegalOperation("handle_missing")
        else:
            by_id = state.handle_map()
            revoked_ids = {hid}
            changed = True
            while changed:
                changed = False
                for handle in state.handles:
                    if handle.id in revoked_ids or handle.status != "active":
                        continue
                    parent = handle.parent
                    while parent:
                        if parent in revoked_ids:
                            revoked_ids.add(handle.id)
                            changed = True
                            break
                        parent_handle = by_id.get(parent)
                        parent = parent_handle.parent if parent_handle is not None else None

            updated: list[Handle] = []
            for handle in state.handles:
                if handle.id in revoked_ids and handle.status == "active":
                    updated.append(Handle(**{**handle.__dict__, "status": "revoked"}))
            new_state = _replace_many_handles(state, updated)
            event.update(handle=hid, revoked=sorted(revoked_ids))

        new_bans = set(new_state.bans)
        for ban_id in _as_string_list(node.get("ban", node.get("bans", node.get("activate_bans")))):
            if ban_id not in model.bans:
                raise InputError(f"{ex.id}:{node['id']}: unknown acquisition ban {ban_id!r}")
            new_bans.add(ban_id)
        if node.get("forbid_new_acquisition", node.get("forbid_acquisition", False)) is True:
            new_bans.add("*")
        if new_bans != set(new_state.bans):
            new_state = State(
                pcs=new_state.pcs,
                public=new_state.public,
                locals=new_state.locals,
                handles=new_state.handles,
                bans=tuple(sorted(new_bans)),
                done=new_state.done,
            )
        event.setdefault("handle", hid)
        event["bans"] = list(new_state.bans)
        return new_state, event

    if op == "submit_action":
        action_id = str(node.get("action", node.get("action_id", node.get("name", ""))))
        _require_instruction(action_id, f"{ex.id}:{node['id']}: submit_action needs action")
        spec = model.actions.get(action_id)
        if spec is None:
            raise InputError(f"{ex.id}:{node['id']}: action {action_id!r} is not predeclared")
        subject = _op_subject(node, ex.subject)

        handle_id = node.get("handle", node.get("permission_handle"))
        if handle_id is not None:
            handle = get_handle(state, str(handle_id))
            if handle is None or handle.status != "active":
                raise IllegalOperation("permission_handle_missing")
            if node.get("require_holder", True) and handle.holder != subject:
                raise IllegalOperation("permission_handle_held_by_other")
            needed = node.get("permission", node.get("required_permission"))
            if needed is not None and str(needed) not in handle.rights:
                raise IllegalOperation("missing_required_permission")

        for req in spec.required_rights:
            obj = str(req.get("object", ""))
            right = str(req.get("permission", req.get("right", "")))
            req_subject = str(req.get("subject", req.get("holder", subject)))
            if not subject_holds(state, req_subject, obj, right):
                raise IllegalOperation(f"missing_right:{obj}:{right}")

        done = tuple(sorted(set(state.done) | {action_id}))
        public = dict(state.public_dict())
        for flag, value in spec.publishes:
            flag_spec = model.flags.get(flag)
            if flag_spec is not None and value not in flag_spec.values:
                raise InputError(f"action {action_id} publishes {flag}={value!r} outside enum")
            public[flag] = value
        new_state = State(
            pcs=state.pcs,
            public=tuple(sorted(public.items())),
            locals=state.locals,
            handles=state.handles,
            bans=state.bans,
            done=done,
        )
        event.update(action=action_id, subject=subject)
        return new_state, event

    raise InputError(f"operator {op!r} is not implemented")


def _as_string_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v) for v in value]
    return [str(value)]


def _require_instruction(condition: bool, message: str) -> None:
    if not condition:
        raise InputError(message)


def _checkpoint_forbidden_poststate(cp: Checkpoint, model: Model,
                                   state: State, actor: int,
                                   node: dict[str, Any]) -> Optional[dict[str, Any]]:
    rule = cp.rule
    kind = rule.get("kind", "prevent_forbidden_grant")

    if kind in {"always", "pass"}:
        return None
    if kind == "deny_all":
        return {"checkpoint": cp.id, "reason": "deny_all"}

    if kind == "condition":
        if eval_condition(rule.get("condition", True), model, state, actor):
            return None
        return {"checkpoint": cp.id, "reason": "condition_false"}

    if kind in {"deny_if", "deny_when"}:
        if eval_condition(rule.get("condition", rule.get("when", True)), model, state, actor):
            return {"checkpoint": cp.id, "reason": "deny_condition_true"}
        return None

    if kind == "require_permission":
        ex = model.executors[actor]
        subject = rule.get("subject", rule.get("holder", ex.subject))
        if subject == "current":
            subject = ex.subject
        obj = str(rule.get("object", ""))
        right = str(rule.get("permission", rule.get("right", "")))
        if subject_holds(state, str(subject), obj, right):
            return None
        return {"checkpoint": cp.id, "reason": f"missing_permission:{obj}:{right}"}

    if kind == "forbid_holding":
        subject = str(rule.get("subject", "*"))
        obj = str(rule.get("object", "*"))
        rights = set(_as_string_list(rule.get("permissions", rule.get("permission", rule.get("right", [])))))
        for handle in state.handles:
            if handle.status != "active":
                continue
            if subject not in {"*", handle.holder}:
                continue
            if obj not in {"*", handle.object}:
                continue
            if rights & set(handle.rights) or (not rights and handle.rights):
                return {"checkpoint": cp.id, "reason": "forbidden_holding_present"}
        return None

    if kind in {"prevent_forbidden_grant", "would_violate_isolation", "isolation_guard"}:
        # Branch guards have no grant to dry-run; evaluate their condition if given.
        if node.get("_norm_op") == "branch":
            cond = rule.get("condition")
            if cond is not None and not eval_condition(cond, model, state, actor):
                return {"checkpoint": cp.id, "reason": "guard_condition_false"}
            return None

        try:
            post, _ = apply_instruction(model, state, actor, node)
        except IllegalOperation:
            # The ordinary illegal-operation semantics own this case.
            return None

        contract_id = rule.get("contract", rule.get("forbidden_contract"))
        rules = model.forbidden
        if contract_id is not None:
            rules = tuple(r for r in rules if r.id == contract_id)
            _require_instruction(bool(rules), f"checkpoint {cp.id} references unknown contract {contract_id}")

        explicit_subject = rule.get("subject")
        explicit_object = rule.get("object")
        explicit_rights = set(_as_string_list(rule.get(
            "permissions", rule.get("permission", rule.get("right", []))
        )))

        checks: list[tuple[str, str, str, set[str]]] = []
        if explicit_subject is not None and explicit_object is not None and explicit_rights:
            checks.append((
                str(rule.get("id", "inline")),
                str(explicit_subject),
                str(explicit_object),
                explicit_rights,
            ))
        else:
            for contract in rules:
                if explicit_subject is not None and contract.subject != explicit_subject:
                    continue
                if explicit_object is not None and contract.object != explicit_object:
                    continue
                rights = explicit_rights or set(contract.permissions)
                checks.append((contract.id, contract.subject, contract.object, rights))

        for contract_id_label, subject, obj, rights in checks:
            for handle in post.handles:
                if handle.status != "active":
                    continue
                if handle.holder != subject or handle.object != obj:
                    continue
                overlap = rights & set(handle.rights)
                if overlap:
                    return {
                        "checkpoint": cp.id,
                        "reason": "would_create_forbidden_holding",
                        "contract": contract_id_label,
                        "subject": subject,
                        "object": obj,
                        "permissions": sorted(overlap),
                    }
        return None

    raise InputError(f"checkpoint {cp.id} uses unsupported rule kind {kind!r}")


def _goto_state(state: State, actor: int, target: str) -> State:
    pcs = list(state.pcs)
    pcs[actor] = target
    return State(
        pcs=tuple(pcs),
        public=state.public,
        locals=state.locals,
        handles=state.handles,
        bans=state.bans,
        done=state.done,
    )


def successor(model: Model, state: State, actor: int,
              enabled_checkpoints: frozenset[str] = frozenset()) -> Optional["Successor"]:
    """Return the single deterministic successor for an executor, if enabled."""

    pc = state.pcs[actor]
    if pc == TERMINATED:
        return None
    ex = model.executors[actor]
    node = ex.nodes.get(pc)
    if node is None:
        return None

    # Enabled checkpoints are sorted by id so multiple guards have stable semantics.
    matching = sorted(
        (cp for cp in model.checkpoints
         if cp.id in enabled_checkpoints and cp.executor_index == actor and cp.node == pc),
        key=lambda cp: cp.id,
    )
    for cp in matching:
        denial = _checkpoint_forbidden_poststate(cp, model, state, actor, node)
        if denial is None:
            continue
        if cp.deny_policy == "block":
            return None
        next_state = _goto_state(state, actor, cp.deny_target or TERMINATED)
        if not atomic_region_allowed(next_state, model.address_regions, model.regions):
            return None
        return Successor(next_state, actor, "checkpoint_denied",
                         f"checkpoint {cp.id} denied: {denial.get('reason')}",
                         {"checkpoint": cp.id, **denial})

    if node["_norm_op"] == "branch":
        condition = node.get("when", node.get("condition", True))
        chosen = "true" if eval_condition(condition, model, state, actor) else "false"
        target = str(node[chosen])
        next_state = _goto_state(state, actor, target)
        if not atomic_region_allowed(next_state, model.address_regions, model.regions):
            return None
        return Successor(next_state, actor, "branch",
                         f"branch {pc} chose {chosen} -> {target}",
                         {"choice": chosen, "target": target})

    try:
        next_state, event = apply_instruction(model, state, actor, node)
    except IllegalOperation as illegal:
        policy = node.get("_illegal_policy", "block")
        if policy == "block":
            return None
        target = node.get("_illegal_target")
        next_state = _goto_state(state, actor, str(target))
        if not atomic_region_allowed(next_state, model.address_regions, model.regions):
            return None
        return Successor(next_state, actor, "illegal_failure",
                         f"illegal op at {pc}: {illegal.reason}; failure -> {target}",
                         {"reason": illegal.reason, "target": target})

    next_state = _goto_state(next_state, actor, str(node["next"]))
    if not atomic_region_allowed(next_state, model.address_regions, model.regions):
        return None
    return Successor(next_state, actor, node["_norm_op"],
                     f"{ex.id}:{pc} {node['_norm_op']}", event)


class Successor:
    __slots__ = ("state", "actor", "kind", "summary", "detail")

    def __init__(self, state: State, actor: int, kind: str, summary: str, detail: dict[str, Any]):
        self.state = state
        self.actor = actor
        self.kind = kind
        self.summary = summary
        self.detail = detail

    def __repr__(self) -> str:
        return f"<Successor actor={self.actor} kind={self.kind}>"
