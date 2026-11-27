"""Schema parsing and static validation for taskisolation programs."""

from __future__ import annotations

from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any, Optional

from .errors import InputError
from .states import TERMINATED


OP_ALIASES = {
    "read": "read_flag",
    "read_flag": "read_flag",
    "read_public": "read_flag",
    "read_public_flag": "read_flag",
    "读取公开标志": "read_flag",
    "acquire": "acquire",
    "request": "acquire",
    "申请": "acquire",
    "copy": "copy",
    "delegate": "copy",
    "duplicate": "copy",
    "复制": "copy",
    "cede": "cede",
    "yield": "cede",
    "transfer": "cede",
    "让渡": "cede",
    "release": "cede",
    "revoke": "revoke",
    "撤回": "revoke",
    "submit": "submit_action",
    "submit_action": "submit_action",
    "action": "submit_action",
    "提交动作": "submit_action",
    "terminate": "terminate",
    "stop": "terminate",
    "终止": "terminate",
    "nop": "nop",
    "skip": "nop",
}


@dataclass(frozen=True)
class FlagSpec:
    id: str
    scope: str  # "public" or "local"
    values: tuple[Any, ...]
    initial: Any = False
    executor: Optional[str] = None


@dataclass(frozen=True)
class ObjectSpec:
    id: str
    permissions: Optional[tuple[str, ...]] = None


@dataclass(frozen=True)
class ActionSpec:
    id: str
    publishes: tuple[tuple[str, Any], ...] = ()
    required_rights: tuple[dict[str, Any], ...] = ()
    completable: bool = True


@dataclass(frozen=True)
class BanSpec:
    id: str
    subject: Optional[str] = None
    object: Optional[str] = None
    rights: Optional[tuple[str, ...]] = None


@dataclass(frozen=True)
class ForbiddenHolding:
    id: str
    subject: str
    object: str
    permissions: tuple[str, ...]


@dataclass(frozen=True)
class Executor:
    id: str
    index: int
    subject: str
    entry: str
    nodes: dict[str, dict[str, Any]]


@dataclass(frozen=True)
class AtomicRegion:
    id: str
    addresses: tuple[tuple[int, str], ...]


@dataclass(frozen=True)
class Checkpoint:
    id: str
    executor_index: int
    executor_id: str
    address: str
    node: str
    cost: Decimal
    cost_json: int | float
    rule: dict[str, Any]
    deny_policy: str  # "block" or "goto"
    deny_target: Optional[str] = None
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass
class Model:
    doc: dict[str, Any]
    executors: tuple[Executor, ...]
    executor_by_id: dict[str, Executor]
    objects: dict[str, ObjectSpec]
    subjects: tuple[str, ...]
    isolated_subjects: tuple[str, ...]
    flags: dict[str, FlagSpec]
    local_flags: tuple[FlagSpec, ...]
    public_flags: tuple[FlagSpec, ...]
    actions: dict[str, ActionSpec]
    bans: dict[str, BanSpec]
    forbidden: tuple[ForbiddenHolding, ...]
    required_actions: tuple[str, ...]
    completable_actions: tuple[str, ...]
    regions: tuple[AtomicRegion, ...]
    address_regions: dict[tuple[int, str], str]
    checkpoints: tuple[Checkpoint, ...]
    initial_doc: dict[str, Any]

    @property
    def executor_ids(self) -> list[str]:
        return [e.id for e in self.executors]


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise InputError(message)


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _get_id(item: Any, what: str) -> str:
    if isinstance(item, str):
        return item
    if isinstance(item, dict) and item.get("id") is not None:
        return str(item["id"])
    raise InputError(f"{what} must be a string or an object with an 'id'")


def _parse_illegal(node: dict[str, Any]) -> tuple[str, Optional[str]]:
    """Return (policy, target) for an illegal operation."""

    explicit_failure = node.get("failure", node.get("on_failure", node.get("failure_node")))
    policy_value = node.get("on_illegal", node.get("illegal", node.get("when_illegal")))

    if isinstance(policy_value, dict):
        policy = str(policy_value.get("policy", policy_value.get("do", ""))).lower()
        target = policy_value.get("target", policy_value.get("node", explicit_failure))
        if policy in {"block", "wait", "stall"}:
            return "block", None
        if policy in {"failure", "goto", "branch"}:
            _require(target is not None, "an illegal goto policy needs a target")
            return "goto", str(target)
        raise InputError(f"unknown on_illegal policy {policy!r}")

    if policy_value is None:
        if explicit_failure is not None:
            return "goto", str(explicit_failure)
        return "block", None

    policy_text = str(policy_value)
    if policy_text in {"block", "wait", "stall"}:
        return "block", None
    if policy_text in {"failure", "fail"}:
        _require(explicit_failure is not None, f"{node.get('id')}: failure policy needs a failure node")
        return "goto", str(explicit_failure)
    if policy_text.startswith("goto:"):
        return "goto", policy_text.split(":", 1)[1]
    # A bare node id is accepted as an explicit failure branch.
    return "goto", policy_text


def _normalize_nodes(executor_id: str, raw_nodes: Any) -> dict[str, dict[str, Any]]:
    if isinstance(raw_nodes, list):
        nodes = {_get_id(n, "node"): n for n in raw_nodes}
    elif isinstance(raw_nodes, dict):
        nodes = {}
        for node_id, node in raw_nodes.items():
            if not isinstance(node, dict):
                raise InputError(f"node {executor_id}:{node_id} must be an object")
            node = dict(node)
            node.setdefault("id", str(node_id))
            nodes[str(node_id)] = node
    else:
        raise InputError(f"executor {executor_id!r} needs a nodes list/object")

    _require(nodes, f"executor {executor_id!r} has no nodes")

    for node_id, node in nodes.items():
        # Normalize numeric JSON ids to their object-key/string address.
        node["id"] = node_id

        is_branch = (
            node.get("type") == "branch"
            or node.get("kind") == "branch"
            or "when" in node
            or "condition" in node
        )
        if is_branch:
            node["_norm_op"] = "branch"
            node.setdefault("when", node.get("condition"))
            node.setdefault("true", node.get("then", node.get("on_true")))
            node.setdefault("false", node.get("else", node.get("on_false")))
            _require(node.get("true") is not None and node.get("false") is not None,
                     f"branch {executor_id}:{node_id} needs true/then and false/else targets")
        else:
            raw_op = node.get(
                "op",
                node.get("operation", node.get("kind", node.get("type", "nop"))),
            )
            op = OP_ALIASES.get(str(raw_op))
            _require(op is not None, f"node {executor_id}:{node_id} has unknown op {raw_op!r}")
            node["_norm_op"] = op
            if op == "terminate":
                node.setdefault("next", TERMINATED)
            else:
                _require(node.get("next") is not None,
                         f"node {executor_id}:{node_id} ({op}) needs 'next'")
            policy, target = _parse_illegal(node)
            node["_illegal_policy"] = policy
            node["_illegal_target"] = target
            if target is not None:
                node["failure"] = target

        # Validate static edge targets now that all nodes are known.
        if node["_norm_op"] == "branch":
            for key in ("true", "false"):
                target = str(node[key])
                _require(target in nodes,
                         f"branch {executor_id}:{node_id} {key} target {target!r} does not exist")
        else:
            nxt = str(node["next"])
            _require(nxt == TERMINATED or nxt in nodes,
                     f"node {executor_id}:{node_id} next {nxt!r} does not exist")
            if node.get("_illegal_target") is not None:
                target = node["_illegal_target"]
                _require(target in nodes,
                         f"node {executor_id}:{node_id} failure target {target!r} does not exist")
    return nodes


def _parse_flags(doc: dict[str, Any]) -> tuple[dict[str, FlagSpec], tuple[FlagSpec, ...], tuple[FlagSpec, ...]]:
    raw_flags = doc.get("flags", [])
    specs: list[FlagSpec] = []

    # Convenience dictionary form: {"public": {"mode": {...}}, "local": {...}}
    if isinstance(raw_flags, dict):
        for scope in ("public", "local"):
            group = raw_flags.get(scope, {}) or {}
            for flag_id, spec in group.items():
                if isinstance(spec, list):
                    spec = {"values": spec}
                spec = dict(spec or {})
                spec["id"] = flag_id
                spec["scope"] = scope
                specs.append(spec)
    else:
        for spec in _as_list(raw_flags):
            if isinstance(spec, str):
                specs.append({"id": spec, "scope": "local", "values": [False, True], "initial": False})
            else:
                specs.append(dict(spec))

    parsed: dict[str, FlagSpec] = {}
    for raw in specs:
        flag_id = str(raw.get("id", ""))
        _require(flag_id, "flag needs an id")
        scope = str(raw.get("scope", raw.get("kind", "local"))).lower()
        if scope in {"pub", "global", "public_flag"}:
            scope = "public"
        if scope in {"loc", "private", "local_flag"}:
            scope = "local"
        _require(scope in {"public", "local"}, f"flag {flag_id} scope must be public/local")
        values = raw.get("values", raw.get("enum"))
        if values is None:
            values = [False, True] if raw.get("type", "bool") == "bool" else []
        values_tuple = tuple(values)
        _require(len(values_tuple) > 0, f"flag {flag_id} must declare finite values")
        _require(
            all(v is None or isinstance(v, (str, int, float, bool)) for v in values_tuple),
            f"flag {flag_id} enum values must be hashable JSON scalars",
        )
        initial = raw.get("initial", values_tuple[0])
        _require(initial in values_tuple,
                 f"flag {flag_id} initial {initial!r} is not in values {list(values_tuple)!r}")
        parsed[flag_id] = FlagSpec(
            id=flag_id,
            scope=scope,
            values=values_tuple,
            initial=initial,
            executor=raw.get("executor"),
        )

    public = tuple(f for f in parsed.values() if f.scope == "public")
    local = tuple(f for f in parsed.values() if f.scope == "local")
    return parsed, local, public


def _parse_actions(doc: dict[str, Any]) -> dict[str, ActionSpec]:
    result: dict[str, ActionSpec] = {}
    for raw in _as_list(doc.get("actions", [])):
        if isinstance(raw, str):
            spec = ActionSpec(id=raw)
        else:
            action_id = str(raw["id"])
            publishes = raw.get("publishes", raw.get("publish", {})) or {}
            if isinstance(publishes, list):
                pub_pairs = tuple(sorted((str(p["flag"]), p.get("value")) for p in publishes))
            else:
                pub_pairs = tuple(sorted((str(k), v) for k, v in publishes.items()))
            rights = tuple(raw.get("required_rights", raw.get("requires", [])) or ())
            spec = ActionSpec(
                id=action_id,
                publishes=pub_pairs,
                required_rights=rights,
                completable=bool(raw.get("completable", raw.get("declared_completable", True))),
            )
        _require(spec.id not in result, f"duplicate action {spec.id!r}")
        result[spec.id] = spec
    return result


def _parse_bans(doc: dict[str, Any]) -> dict[str, BanSpec]:
    result = {}
    for raw in _as_list(doc.get("acquisition_bans", doc.get("bans", []))):
        if isinstance(raw, str):
            ban = BanSpec(id=raw)
        else:
            rights = raw.get("rights", raw.get("permissions"))
            ban = BanSpec(
                id=str(raw["id"]),
                subject=raw.get("subject", raw.get("holder")),
                object=raw.get("object"),
                rights=None if rights is None else tuple(str(r) for r in _as_list(rights)),
            )
        result[ban.id] = ban
    return result


def _parse_forbidden(doc: dict[str, Any], objects: dict[str, ObjectSpec]) -> tuple[ForbiddenHolding, ...]:
    contracts = doc.get("contracts", {}) or {}
    if isinstance(contracts, list):
        raw_rules: Any = []
        for item in contracts:
            if isinstance(item, dict) and item.get("type") in {"isolation", "forbidden_holding"}:
                raw_rules.append(item)  # type: ignore[union-attr]
    else:
        raw_rules = contracts.get("forbidden_holdings", contracts.get("isolation", []))
    if isinstance(raw_rules, dict):
        raw_rules = [raw_rules]

    expanded_rules: list[Any] = []
    for raw in _as_list(raw_rules):
        if isinstance(raw, dict) and ("subjects" in raw or "holders" in raw):
            subjects = _as_list(raw.get("subjects", raw.get("holders")))
            obj_values = _as_list(raw.get("objects", raw.get("object")))
            perms = _as_list(raw.get("permissions", raw.get("permission", raw.get("rights", []))))
            for subject in subjects:
                for obj in obj_values:
                    expanded_rules.append({
                        "id": raw.get("id"),
                        "subject": _get_id(subject, "subject"),
                        "object": _get_id(obj, "object"),
                        "permissions": perms,
                    })
        else:
            expanded_rules.append(raw)

    # Convenience top-level isolation declaration.
    if not expanded_rules:
        iso_subjects = doc.get("isolated_subjects", doc.get("isolated", []))
        iso_perms = doc.get("forbidden_permissions", doc.get("isolated_permissions", []))
        iso_objects = doc.get("forbidden_objects", [])
        if iso_subjects and iso_perms and iso_objects:
            for subject in _as_list(iso_subjects):
                for obj in _as_list(iso_objects):
                    expanded_rules.append({
                        "subject": _get_id(subject, "subject"),
                        "object": _get_id(obj, "object"),
                        "permissions": _as_list(iso_perms),
                    })

    result: list[ForbiddenHolding] = []
    for i, raw in enumerate(expanded_rules):
        if isinstance(raw, str):
            # Compact form: "mallory:doc:approve"
            parts = raw.split(":")
            _require(len(parts) == 3, f"forbidden holding {raw!r} must be subject:object:right")
            subject, obj, right = parts
            perms = (right,)
            rid = f"iso_{i+1}"
        else:
            subject = str(raw.get("subject", raw.get("holder", "")))
            obj = str(raw.get("object", ""))
            perms = tuple(_as_list(raw.get("permissions", raw.get("permission", raw.get("rights", [])))))
            _require(subject and obj and perms,
                     "forbidden holding needs subject, object and at least one permission")
            rid = str(raw.get("id") or f"iso_{i+1}")
        _require(obj in objects, f"forbidden holding references undeclared object {obj!r}")
        obj_spec = objects[obj]
        if obj_spec.permissions is not None:
            unknown = [p for p in perms if p not in obj_spec.permissions]
            _require(not unknown, f"object {obj!r} has no permissions {unknown!r}")
        result.append(ForbiddenHolding(rid, subject, obj, tuple(str(p) for p in perms)))
    return tuple(result)


def _address_parts(address: Any) -> tuple[Optional[str], str]:
    if isinstance(address, dict):
        ex = address.get("executor", address.get("executor_id"))
        node = address.get("node", address.get("pc", address.get("address")))
        _require(node is not None, "checkpoint address object needs node")
        return None if ex is None else str(ex), str(node)
    text = str(address)
    for sep in (":", "/", "@", "#"):
        if sep in text:
            ex, node = text.split(sep, 1)
            return ex, node
    return None, text


def _parse_regions(doc: dict[str, Any], executor_by_id: dict[str, Executor]) -> tuple[tuple[AtomicRegion, ...], dict[tuple[int, str], str]]:
    regions: list[AtomicRegion] = []
    mapping: dict[tuple[int, str], str] = {}
    for raw in _as_list(doc.get("atomic_regions", doc.get("atomic_zones", []))):
        rid = str(raw.get("id", f"region_{len(regions)+1}")) if isinstance(raw, dict) else str(raw)
        raw_addresses: list[Any] = []
        if isinstance(raw, dict):
            raw_addresses.extend(_as_list(raw.get("addresses")))
            for member in _as_list(raw.get("members", raw.get("blocks", []))):
                if isinstance(member, str):
                    raw_addresses.append(member)
                else:
                    ex = member.get("executor", member.get("executor_id"))
                    nodes = member.get("nodes", member.get("addresses", []))
                    entry = member.get("entry", member.get("start"))
                    exit_node = member.get("exit", member.get("end"))
                    if entry is not None and not nodes:
                        # Entry/exit blocks can be expanded by an explicit node list
                        # or treated as the two declared boundary addresses.
                        nodes = [entry] + ([exit_node] if exit_node and exit_node != entry else [])
                    for node in _as_list(nodes):
                        raw_addresses.append({"executor": ex, "node": node})
        addresses: list[tuple[int, str]] = []
        for addr in raw_addresses:
            ex_id, node = _address_parts(addr)
            _require(ex_id is not None, f"atomic region {rid}: address {addr!r} needs executor")
            _require(ex_id in executor_by_id, f"atomic region {rid}: unknown executor {ex_id!r}")
            ex = executor_by_id[ex_id]
            _require(node in ex.nodes, f"atomic region {rid}: unknown address {ex_id}:{node}")
            key = (ex.index, node)
            old = mapping.get(key)
            _require(old is None, f"address {ex_id}:{node} cannot belong to regions {old} and {rid}")
            mapping[key] = rid
            addresses.append(key)
        regions.append(AtomicRegion(id=rid, addresses=tuple(addresses)))
    return tuple(regions), mapping


def _parse_checkpoints(doc: dict[str, Any], executor_by_id: dict[str, Executor]) -> tuple[Checkpoint, ...]:
    raw_list = _as_list(doc.get("checkpoints", doc.get("checkpoint_candidates", [])))
    _require(len(raw_list) <= 10, "at most 10 checkpoint candidates are supported")
    result: list[Checkpoint] = []
    seen_ids: set[str] = set()
    for raw in raw_list:
        _require(isinstance(raw, dict), "checkpoint candidate must be an object")
        cid = str(raw.get("id", ""))
        _require(cid and cid not in seen_ids, f"checkpoint has missing/duplicate id {cid!r}")
        seen_ids.add(cid)

        ex_hint, node = _address_parts(raw.get("address", raw.get("at", "")))
        if raw.get("executor") is not None:
            ex_hint = str(raw["executor"])
        matches: list[Executor]
        if ex_hint is not None:
            _require(ex_hint in executor_by_id, f"checkpoint {cid}: unknown executor {ex_hint!r}")
            ex = executor_by_id[ex_hint]
            _require(node in ex.nodes, f"checkpoint {cid}: unknown address {ex_hint}:{node}")
        else:
            matches = [e for e in executor_by_id.values() if node in e.nodes]
            _require(len(matches) >= 1, f"checkpoint {cid}: address {node!r} not found")
            _require(len(matches) == 1,
                     f"checkpoint {cid}: node {node!r} is ambiguous; add executor to address")
            ex = matches[0]

        cost_json = raw.get("cost", raw.get("weight", 1))
        _require(isinstance(cost_json, (int, float)) and not isinstance(cost_json, bool)
                 and Decimal(str(cost_json)) >= 0,
                 f"checkpoint {cid}: cost must be a non-negative number")
        cost = Decimal(str(cost_json))

        rule = raw.get("rule")
        if rule is None:
            if "condition" in raw:
                rule = {"kind": "condition", "condition": raw["condition"]}
            elif "requires" in raw:
                rule = {"kind": "require_permission", **_as_dict(raw["requires"])}
            else:
                rule = {"kind": "always"}
        rule = dict(rule)
        rule.setdefault("kind", "condition" if "condition" in rule else "always")

        deny = raw.get("on_deny", raw.get("on_violation", raw.get("deny", "block")))
        if isinstance(deny, dict):
            policy = str(deny.get("policy", "goto")).lower()
            target = deny.get("target", deny.get("node"))
        elif str(deny) in {"block", "wait", "stall"}:
            policy, target = "block", None
        else:
            policy, target = "goto", str(deny)
        if policy == "goto":
            _require(target is not None, f"checkpoint {cid}: goto deny policy needs target")
            _require(target in ex.nodes, f"checkpoint {cid}: deny target {target!r} does not exist")
        else:
            policy = "block"

        address = f"{ex.id}:{node}"
        result.append(Checkpoint(
            id=cid,
            executor_index=ex.index,
            executor_id=ex.id,
            address=address,
            node=node,
            cost=cost,
            cost_json=cost_json,
            rule=rule,
            deny_policy=policy,
            deny_target=target,
            raw=raw,
        ))
    return tuple(result)


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {"value": value}


def load_model(doc: dict[str, Any]) -> Model:
    """Validate and normalize a JSON-compatible program document."""

    _require(isinstance(doc, dict), "top-level JSON value must be an object")
    raw_executors = doc.get("executors", doc.get("threads", doc.get("actors", [])))
    if isinstance(raw_executors, dict):
        executor_items = [{"id": k, **(v if isinstance(v, dict) else {"nodes": v})}
                          for k, v in raw_executors.items()]
    else:
        executor_items = list(raw_executors)
    _require(2 <= len(executor_items) <= 4, "input must list 2–4 executors")

    executors: list[Executor] = []
    executor_by_id: dict[str, Executor] = {}
    for i, raw_ex in enumerate(executor_items):
        ex_id = _get_id(raw_ex, "executor")
        _require(ex_id not in executor_by_id, f"duplicate executor id {ex_id!r}")
        if isinstance(raw_ex, dict):
            subject = str(raw_ex.get("subject", ex_id))
            entry = str(raw_ex.get("entry", raw_ex.get("start", "start")))
            raw_nodes = raw_ex.get("nodes", raw_ex.get("cfg"))
            if raw_nodes is None:
                # Allow the compact form {"executors": {"a": {"n1": {...}}}}.
                reserved = {"id", "subject", "entry", "start"}
                direct_nodes = {
                    key: value for key, value in raw_ex.items()
                    if key not in reserved and isinstance(value, dict)
                }
                raw_nodes = direct_nodes or None
            nodes = _normalize_nodes(ex_id, raw_nodes)
        else:
            raise InputError(f"executor {ex_id!r} must be an object")
        _require(entry in nodes, f"executor {ex_id!r} entry {entry!r} does not exist")
        ex = Executor(ex_id, i, subject, entry, nodes)
        executors.append(ex)
        executor_by_id[ex_id] = ex

    raw_objects = doc.get("objects", doc.get("resources", []))
    _require(len(raw_objects) <= 12, "at most 12 objects are supported")
    objects: dict[str, ObjectSpec] = {}
    for raw_obj in raw_objects:
        if isinstance(raw_obj, str):
            obj = ObjectSpec(raw_obj)
        else:
            perms = raw_obj.get("permissions", raw_obj.get("rights"))
            obj = ObjectSpec(
                str(raw_obj["id"]),
                None if perms is None else tuple(str(p) for p in _as_list(perms)),
            )
        _require(obj.id not in objects, f"duplicate object {obj.id!r}")
        objects[obj.id] = obj

    raw_subjects = doc.get("subjects", [])
    if isinstance(raw_subjects, dict):
        subjects = tuple(str(k) for k in raw_subjects)
    else:
        subjects = tuple(_get_id(item, "subject") for item in _as_list(raw_subjects))
    if not subjects:
        subjects = tuple(dict.fromkeys([e.subject for e in executors]))
    isolated_raw = doc.get("isolated_subjects", doc.get("isolated", []))
    isolated = tuple(_get_id(item, "isolated subject") for item in _as_list(isolated_raw))

    flags, local_flags, public_flags = _parse_flags(doc)
    actions = _parse_actions(doc)
    bans = _parse_bans(doc)
    forbidden = _parse_forbidden(doc, objects)

    contracts = doc.get("contracts", {}) or {}
    if isinstance(contracts, list):
        required_values: list[Any] = []
        completable_values: list[Any] = []
        for item in contracts:
            if not isinstance(item, dict):
                continue
            ctype = str(item.get("type", "")).lower()
            if "required_actions" in item or ctype in {"required_actions", "liveness"}:
                required_values.extend(_as_list(item.get(
                    "required_actions", item.get("actions", item.get("action"))
                )))
            if "completable_actions" in item:
                completable_values.extend(_as_list(item.get("completable_actions")))
        required = tuple(_as_list(required_values or doc.get("required_actions", [])))
        completable_raw: Any = completable_values or doc.get(
            "completable_actions", [a.id for a in actions.values() if a.completable]
        )
    else:
        required = tuple(_as_list(contracts.get(
            "required_actions", doc.get("required_actions", [])
        )))
        completable_raw = contracts.get(
            "completable_actions",
            doc.get("completable_actions", [a.id for a in actions.values() if a.completable]),
        )
    for action_id in required:
        _require(action_id in actions, f"required action {action_id!r} is not predeclared")

    completable = tuple(_as_list(completable_raw))
    for action_id in completable:
        _require(action_id in actions, f"completable action {action_id!r} is not predeclared")

    regions, address_regions = _parse_regions(doc, executor_by_id)
    checkpoints = _parse_checkpoints(doc, executor_by_id)

    initial_doc = doc.get("initial") or doc.get("initial_state") or doc.get("state") or {}
    _require(isinstance(initial_doc, dict), "initial must be an object")

    return Model(
        doc=doc,
        executors=tuple(executors),
        executor_by_id=executor_by_id,
        objects=objects,
        subjects=tuple(str(s) for s in subjects),
        isolated_subjects=tuple(str(s) for s in isolated),
        flags=flags,
        local_flags=local_flags,
        public_flags=public_flags,
        actions=actions,
        bans=bans,
        forbidden=forbidden,
        required_actions=required,
        completable_actions=completable,
        regions=regions,
        address_regions=address_regions,
        checkpoints=checkpoints,
        initial_doc=initial_doc,
    )
