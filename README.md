# taskisolation

面向本地审批脚本的有限虚拟机对象隔离验证与检查点修复工具。仅依赖 Python 3.12 标准库，可在 Windows / PowerShell 离线运行。

程序、对象、标志和合同均由 JSON 输入完全合成。验证器构造完整有限状态图，不使用固定步数截断；循环通过 SCC、公平 lasso 和无限静止后缀处理。

## 快速开始

在仓库根目录运行：

```powershell
# 检查安全合同与公平活性合同
python -m taskisolation check examples\safe_approval.json

# 输出 JSON 报告；违约时进程退出码为 1
python -m taskisolation check examples\isolation_violation.json

# 求最小成本检查点集合
python -m taskisolation repair examples\isolation_violation.json

# 也可以使用包装脚本
python .\check.py check examples\transient_enabled.json
python .\repair.py repair examples\repair_tie.json

# Windows CMD 包装
.\check.cmd examples\unfair_cycle.json
.\repair.cmd examples\repair_tie.json
```

CLI 也支持：

```powershell
Get-Content program.json -Raw | python -m taskisolation check
python -m taskisolation check -i program.json -o report.json --compact
python -m taskisolation repair program.json -o repair.json
python -m taskisolation replay program.json --schedule mallory
```

退出码：

- `0`：`check` 全部合同成立，或 `repair` 找到修复集合。
- `1`：检查发现违约，或不存在满足条件的修复集合。
- `2`：JSON、输入 schema 或命令行用法错误；错误本身也是 JSON。

## 内置合成程序

| 文件 | 用途 | 预期 |
|---|---|---|
| `examples/safe_approval.json` | 申请、复制衰减、句柄条件分支、动作公开状态 | 合同成立 |
| `examples/atomic_mutex.json` | 输入声明的双执行器互斥/原子地址区 | 合同成立，无两 PC 同区状态 |
| `examples/isolation_violation.json` | 最短安全违约前缀与最小修复 | 安全失败，可修复 |
| `examples/transient_enabled.json` | 执行器只在一个循环状态中瞬时可运行 | 存在公平坏循环，活性失败 |
| `examples/revoke_deadlock.json` | 撤回、激活禁止新申请、最终死锁 | 公平静止后缀违约 |
| `examples/unfair_cycle.json` | 语法合法但对持续可运行执行器不公平的循环 | 该循环被拒绝，合同成立 |
| `examples/repair_tie.json` | 同成本按排序后的检查点 ID 决胜 | 选择 `cp_a` |

运行全部 unittest：

```powershell
python -m unittest discover -s tests -v
# 或 Windows CMD/PowerShell 使用仓库自带脚本
.\run_tests.cmd
```

## JSON 输入结构

最小顶层结构：

```json
{
  "executors": [ ... 2–4 个 ... ],
  "objects": [ ... 最多 12 个 ... ],
  "flags": [ ... 有限枚举 ... ],
  "actions": [ ... 预声明动作 ... ],
  "initial": { ... },
  "contracts": { ... },
  "atomic_regions": [ ... 可选 ... ],
  "checkpoints": [ ... 最多 10 个候选 ... ]
}
```

### 执行器和 CFG

```json
{
  "id": "clerk",
  "subject": "clerk",
  "entry": "decide",
  "nodes": {
    "decide": {
      "type": "branch",
      "when": {
        "holds": {"subject": "clerk", "object": "doc", "permission": "approve"}
      },
      "true": "submit",
      "false": "wait"
    },
    "wait": {"op": "nop", "next": "decide"},
    "submit": {
      "op": "submit_action",
      "action": "pay",
      "handle": "h_clerk",
      "permission": "approve",
      "require_holder": true,
      "on_illegal": "block",
      "next": "end"
    },
    "end": {"op": "terminate"}
  }
}
```

节点既可用对象映射，也可用带 `id` 的数组。边目标必须存在；`"__terminated__"` 是终止 PC。

### 允许的操作

| `op` | 主要字段 | 语义 |
|---|---|---|
| `read_flag` | `flag`, `target` | 把公开枚举标志读取到当前执行器的本地标志 |
| `acquire` | `handle`, `object`, `holder?`, `rights?` | 申请新的抽象句柄；会检查已激活的申请禁令 |
| `copy` / `delegate` | `source`, `target`, `holder?`, `rights?` | 复制来源句柄；来源保留，权利只能是来源权利子集，建立转授谱系 |
| `cede` / `yield` / `transfer` | `handle`, `to?`, `rights?` | 无 `to` 时让渡/停用句柄；有 `to` 时转移持有主体，可衰减权利 |
| `revoke` | `handle`, `ban?`, `forbid_new_acquisition?` | 撤回目标及所有传递转授副本；可激活预声明 ban 或全局新申请禁令 |
| `submit_action` | `action`, `handle?`, `permission?` | 提交预声明动作；完成状态单调保留，并可发布公开枚举标志 |
| `terminate` | — | 执行器进入终止状态 |

`nop` 仅作为 CFG 连接点提供；分支是控制流而不是状态修改操作。

非法操作由每条指令显式指定：

```json
"on_illegal": "block"
```

或：

```json
"on_illegal": {"policy": "goto", "target": "failure"}
```

也支持简写 `"failure": "failure_node"`。阻塞时执行器在该状态不可执行；当有限等待条件恢复后，后继会重新变为可用。

### 有限标志和条件

```json
"flags": [
  {"id": "mode", "scope": "public", "values": ["open", "sealed"], "initial": "open"},
  {"id": "seen", "scope": "local", "values": ["no", "yes"], "initial": "no"}
]
```

分支/检查点条件支持：

```json
{"all": [ ... ]}
{"any": [ ... ]}
{"not": { ... }}
{"local": "seen", "equals": "yes"}
{"public": "mode", "equals": "sealed"}
{"action_completed": "pay"}
{"holds": {"subject": "mallory", "object": "doc", "permission": "approve"}}
{"ban_active": "no_mallory_doc"}
{"atomic_region_free": "mutex"}
```

无 `scope` 的 `{"flag":"x","equals":...}` 先查当前执行器本地标志，再查公开标志。

### 对象、权利和申请禁令

```json
"objects": [
  {"id": "doc", "permissions": ["read", "write", "approve"]}
],
"acquisition_bans": [
  {"id": "no_mallory_approve", "subject": "mallory", "object": "doc",
   "rights": ["read", "approve"]}
]
```

撤回节点可 `"ban": "no_mallory_approve"`，或用 `"forbid_new_acquisition": true` 激活全局禁令。

### 合同

```json
"contracts": {
  "forbidden_holdings": [
    {"id": "iso_doc_approve", "subject": "mallory",
     "object": "doc", "permissions": ["approve"]}
  ],
  "required_actions": ["pay"],
  "completable_actions": ["pay", "audit"]
}
```

- 安全合同：所有可达活动句柄中，指定主体不得持有任一禁止权利。
- 活性合同：每个 `required_actions` 动作在所有弱公平调度下最终完成。
- 修复时还会保证 `completable_actions` 中每个动作至少仍有一条可达完成路径；未显式给出时使用声明为 `completable` 的全部动作。

### 原子/互斥区

```json
"atomic_regions": [
  {
    "id": "doc_mutex",
    "addresses": ["revoker:revoke", "clerk:acquire"]
  }
]
```

也支持 `members: [{"executor":"a","nodes":[...]}]`。被声明为同一区域的地址集合按互斥临界区处理：任何可达状态中最多一个执行器的 PC 位于该区域。试图进入已有其他执行器的区域时，该转换不可执行，等待条件仍由有限 PC/状态决定。

### 检查点候选

```json
"checkpoints": [
  {
    "id": "cp_a",
    "address": "mallory:acquire",
    "cost": 1,
    "rule": {"kind": "prevent_forbidden_grant", "contract": "iso"},
    "on_deny": "block"
  }
]
```

地址可写成 `"executor:node"`、`"executor/node"`，或在节点 ID 全局唯一时直接写节点 ID。

规则类型：

- `always` / `deny_all`
- `condition`：条件必须成立。
- `deny_if`：条件成立则拒绝。
- `require_permission`：当前主体必须持有指定权利。
- `forbid_holding`：当前状态不得存在指定持有。
- `prevent_forbidden_grant` / `would_violate_isolation`：试执行当前指令；若结果会造成禁止持有，则在指令生效前拒绝。可引用合同 ID 或内联 `subject/object/permission(s)`。

`on_deny` 默认为 `block`，也可指定显式 `"goto"` 失败地址。修复器不会发明新地址或规则，只会启用/停用输入候选。

## 验证算法和证据

### 状态空间

`State` 包含：

- 每个执行器的 PC；
- 公开标志和各执行器本地标志；
- 静态句柄 ID、持有主体、权利、转授父节点/根；
- 已激活申请禁令；
- 已完成动作集合。

所有组件均来自有限枚举、2–4 个执行器、最多 12 个对象和输入中的静态地址/句柄 ID，因此规范状态空间有限。

### 安全违约

BFS 构造完整可达图，按 BFS 状态顺序找第一个禁止持有状态。证据字段：

```json
"evidence": {
  "kind": "shortest_finite_prefix",
  "length": 1,
  "schedule": ["mallory"],
  "steps": [ ... ],
  "state": { ... }
}
```

`schedule` 是可重放的执行器 ID 序列；`python -m taskisolation replay ... --schedule ...` 可重放。

### 公平性和活性违约

采用弱公平：若一个未终止执行器从某时刻起在所有后续状态持续可执行，则它最终必须再执行一步。

对每个尚未完成动作的子图：

1. 求 SCC；
2. 对循环起点扩展状态 `(state, always_enabled_mask, scheduled_mask)` 做 BFS；
3. 找到前缀最短、循环长度最短的公平闭合游走；
4. 终止/死锁状态用空前缀循环表示无限静止后缀，仅当所有未终止执行器均不可执行时才公平。

证据中的 `fairness` 逐执行器给出：

- `continuously_enabled`
- `scheduled_in_cycle`
- `obligation`
- `satisfied`

瞬时可运行会表现为循环中至少一个状态 enabled、但并非所有状态 enabled，因此 `continuously_enabled=false`，不产生调度义务。

`examples/unfair_cycle.json` 中的 spinner-only 循环虽然语法可无限重复，但 clerk 持续可运行且未被调度，所以证据检查会判定该循环不公平，不能作为活性反例。

### 修复

最多 10 个候选，因此完整枚举至多 `2^10=1024` 个子集。每个子集都重新进行完整有限状态检查，并要求：

1. 安全合同成立；
2. 所有必需动作在所有公平调度下最终完成；
3. 声明保留的动作仍可完成。

排序键为：

```python
(total_cost, tuple(sorted(selected_checkpoint_ids)))
```

因此先取最小总成本；同成本时取排序后 ID 元组字典序最小者。修复报告还包含 `patched_document`，其中候选会标记 `"inserted": true/false`，并给出顶层 `inserted_checkpoints`。

## 编程 API

```python
import json
from taskisolation import check_document, repair_document
from taskisolation import load_model, verify_model
from taskisolation.graph import build_graph
from taskisolation.repair import repair_model

with open("program.json", encoding="utf-8") as f:
    report = check_document(json.load(f))

model = load_model(json.load(open("program.json", encoding="utf-8")))
graph, report = verify_model(model)
repair_report, repaired_graph = repair_model(model)
json_report = repair_document(json.load(open("program.json", encoding="utf-8")))
```

## 目录结构

```text
taskisolation/
  __init__.py
  __main__.py
  cli.py          # JSON argparse CLI
  model.py        # schema 校验/归一化
  states.py       # 不可变规范状态
  semantics.py    # VM 指令、条件、检查点试执行
  graph.py        # 完整可达图
  evidence.py     # 证据与 replay
  verify.py       # 安全/公平活性/SCC/lasso
  repair.py       # 子集枚举与最优修复
examples/         # 合成 JSON 程序
tests/            # unittest 覆盖
check.py          # check 包装 CLI
repair.py         # repair 包装 CLI
```

## 设计边界

这里的“原子区”是输入声明的有限互斥地址集合，不调用操作系统锁、进程或真正系统边界。句柄也是完全抽象的合成对象；其 ID、权利枚举和转授谱系均由输入/程序静态确定。
