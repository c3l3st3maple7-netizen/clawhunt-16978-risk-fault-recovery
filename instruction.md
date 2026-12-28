# 任务：反欺诈决策服务故障诊断与恢复：规则版本漂移检出、隔离回滚、决策重放、黑名单重建与事故闭环

## 0. 背景

一次规则同步事故把风控决策服务打乱了：上线的新规则没有写版本历史、一半交易没落到决策表、同一笔交易出了两条互相矛盾的决策、黑名单缓存比源库旧了一天、拦截率一小时飙到七成却没人发现；事故处理后还要能把受影响的决策按修复后的规则重放、把漏记的补上、把黑名单重建回来，并把事故单关掉。

本任务要求你在这个仓库里交付一个**可复现、可判分的 Harbor 任务环境**：完整的任务说明（本文件）、可稳定复现的环境骨架（`environment/`）、空提交骨架（`starter/`）、参考解（`solution/`）、判分测试（`tests/test_outputs.py`）、一键门禁（`scripts/run.sh`）、变异测试（`scripts/mutation_check.py`）、里程碑拆解与依赖图（`milestones.json` + `docs/dag.md`）、里程碑遥测回放（`scripts/run_milestones.py` → `docs/run-telemetry.jsonl`）、模型试做与反作弊审计记录（`docs/audit_record.json`、`docs/model-trial.md`、`docs/anti-cheat-audit.md`）、来源与授权说明（`docs/SOURCES.md`、`docs/PROVENANCE.md`、`LICENSE`）、以及 GitHub Actions CI（`.github/workflows/ci.yml`）。

**被评测对象是 `app/fraud_incident_recovery.py` 这一个模块。** 参考解与判分测试都必须严格实现并锁定下面第 2–9 节的全部契约；`instruction.md` 本身必须逐字写明这些契约（常量、异常、函数签名、表结构 DDL、判定顺序、边界、排序与返回形态），使只读本文件与 `starter/` 桩的模型也能从零写出通过判分的实现。

## 1. 运行环境与交付约定

- **Python 3.12**（开发与判分实测 3.12.16），仅标准库 + `sqlite3`（SQLite 3.46.1）；**无网络访问**（判分测试用 autouse 夹具把 `socket.socket` / `socket.create_connection` 置为抛错），无第三方 SDK、无 GPU、无外部服务。
- 交付目录：`app/`（包内模块 `fraud_incident_recovery.py`），`HARBOR_WORKDIR` 指向提交根目录（判分测试把 `HARBOR_WORKDIR` 放进 `sys.path` 后 `import app.fraud_incident_recovery`；未设置时默认为仓库的 `solution/` 目录）。`starter/` 是空提交骨架（未实现桩），`solution/solve.sh <workdir>` 把参考解注入提交目录。
- 金额统一用**整数分（cents）**；时间戳统一用 **Unix 秒（float）**，时区无关；所有时间由调用方以 `now` 实参传入，**实现不得读取系统时钟、随机源或环境变量**。
- 运行期配置只读环境变量，代码内不得出现任何真实凭证、真实个人数据或生产数据；测试夹具全部为虚构内联字面量。
- 数据库连接 `conn` 为调用方可控的 `sqlite3.Connection`（`:memory:` 或文件均可，允许 `row_factory = sqlite3.Row`）。每个写接口在成功结束时 `commit()`；失败时只回滚本函数自己的写入（见第 6 节），不得吞掉调用方已有事务。
- 所有 SQL 必须参数化（运行期值以 `?` 绑定）；不得把 f-string 插值进 `execute()` 的 SQL 文本。DDL 与 `ORDER BY` 使用固定字面量。

## 2. 公共接口总表

### 2.1 模块常量（必须逐字存在且取值/类型一致）

| 常量 | 取值 | 类型 | 含义 |
|---|---|---|---|
| `REVIEW_SCORE` | `40` | `int` | 总分 ≥ 40 判 `REVIEW` |
| `BLOCK_SCORE` | `80` | `int` | 总分 ≥ 80 判 `BLOCK` |
| `BLACKLIST_TTL_SEC` | `86400.0` | `float` | 黑名单缓存有效期 86400 秒 |
| `DEFAULT_STORM_WINDOW_SEC` | `3600.0` | `float` | `detect_incidents` 的 `storm_window_sec` 默认值 3600 |
| `DEFAULT_STORM_RATIO` | `0.6` | `float` | `storm_ratio` 默认值 0.6 |
| `DEFAULT_STORM_MIN` | `5` | `int` | `storm_min` 默认值 5 |
| `RATIO_EPS` | `1e-9` | `float` | 占比比较的浮点容差 |
| `AUTO_DECISION_PREFIX` | `"auto-"` | `str` | 补记决策 id 前缀 |
| `BLACKLIST_VERSION_KEY` | `"blacklist_version"` | `str` | `meta` 表中版本键 |

另需导出以下状态字面量常量（`str`，供实现引用，判分测试不强制其变量名，但字面量必须一致）：`STATUS_ACTIVE = "ACTIVE"`、`STATUS_QUARANTINED = "QUARANTINED"`、`VERDICT_ALLOW = "ALLOW"`、`VERDICT_REVIEW = "REVIEW"`、`VERDICT_BLOCK = "BLOCK"`、`INCIDENT_OPEN = "OPEN"`、`INCIDENT_RESOLVED = "RESOLVED"`、`ACTION_OPENED = "OPENED"`、`ACTION_RESOLVED = "RESOLVED"`。

### 2.2 异常类（全部直接继承 `Exception`，不得互相继承）

| 异常 | 触发条件 |
|---|---|
| `InvalidWeight` | `weight` 不是 1..100 的 `int`（`bool` 不算 `int`） |
| `DuplicateTransaction` | `transactions.txn_id` 已存在 |
| `InvalidAmount` | `amount_cents` 不是 ≥ 0 的 `int`（`bool` 不算 `int`） |
| `DuplicateDecision` | `decisions.decision_id` 已存在；或 `backfill_decisions` 生成的 id 与既有决策撞键 |
| `UnknownRule` | `rule_id` 不在 `rules` 表 |
| `VersionNotFound` | `to_version` 不在该规则的 `rule_versions` 历史里 |
| `InvalidRollback` | `to_version >=` 该规则当前版本 |
| `DuplicateIncident` | `incidents.incident_id` 已存在 |
| `UnknownIncident` | `incident_id` 不在 `incidents` 表 |
| `IncidentStateError` | 事故存在但 `status != 'OPEN'` |
| `UnresolvedFindings` | `resolve_incident` 时 `detect_incidents(conn, now)` 仍有任意发现 |

参数**类型/空白违例**（空白 ID、非 str ID、非法 `name`、`threshold_cents` 非法、`now` 非有限、`to_version` 非 int、风暴参数非法等）一律抛内建 `ValueError`（不是上表业务异常）。

上表异常与 `ValueError` 的**消息文本不计分**：判分只检查异常类型（`type`/`isinstance`）与调用后的数据库状态；异常实参（如 `DuplicateDecision(decision_id)`）可自选，但建议带上相关 ID 便于排障。

### 2.3 函数签名与返回形态（15 个公开函数）

| 函数 | 签名 | 返回 |
|---|---|---|
| `init_db` | `(conn)` | `None` |
| `register_rule` | `(conn, rule_id, name, weight, threshold_cents, now)` | `int`（新版本号） |
| `evaluate` | `(conn, amount_cents)` | `tuple[int, str, int]` = `(score, verdict, rule_version)` |
| `ingest_transaction` | `(conn, txn_id, account_id, amount_cents, now)` | `None` |
| `decide` | `(conn, decision_id, txn_id, account_id, amount_cents, now)` | `dict`：键序 `decision_id, score, verdict, rule_version` |
| `backfill_decisions` | `(conn, now)` | `list[str]`（按 `txn_id` 升序生成的 `decision_id`） |
| `detect_incidents` | `(conn, now, storm_window_sec=3600.0, storm_ratio=0.6, storm_min=5)` | `list[dict]`（元素键序 `kind, key, detail`，均为 `str`） |
| `quarantine_rule` | `(conn, rule_id, now)` | `None` |
| `rollback_rule` | `(conn, rule_id, to_version, now)` | `int`（新版本号） |
| `replay_decisions` | `(conn, from_ts, to_ts, now)` | `dict`：键序 `total, changed, to_allow, to_review, to_block` |
| `rebuild_blacklist` | `(conn, now)` | `dict`：键序 `added, refreshed, removed, version` |
| `is_blacklisted` | `(conn, account_id, now)` | `bool`（`True` / `False`） |
| `create_incident` | `(conn, incident_id, now)` | `None` |
| `resolve_incident` | `(conn, incident_id, now)` | `None` |
| `recovery_report` | `(conn, now)` | `dict`：键序 `rules_active, rules_quarantined, transactions, decisions, open_incidents, blacklist_cache, blacklist_version, findings`，值全为 `int` |

## 3. 输入校验总则

所有公开函数在**任何写入之前**完成实参校验；校验失败不得留下任何写入。`bool` 是 `int` 的子类，凡要求 `int`/`float` 的实参必须显式以 `isinstance(value, bool)` 排除 `True` / `False`。

- **ID 类实参**（`rule_id`、`name`、`txn_id`、`account_id`、`decision_id`、`incident_id`）：必须是 `str` 且 `value.strip() != ""`，否则 `ValueError`。`str.strip()` 只用于判定，**原样存储、不裁剪**：`" R1 "` 与 `"R1"` 是两个不同 ID。非 `str`（`None`、`int` 等）同样 `ValueError`。
- **`now` / `from_ts` / `to_ts` / `listed_at` 型时间戳**：必须是 `int` 或 `float`，不得为 `bool`，且 `math.isfinite(float(value))` 为真（拒绝 `NaN`、`Inf`、`-Inf`），否则 `ValueError`。入库时转为 `float`。
- **`weight`**：`int`（非 `bool`）且 `1 <= weight <= 100`，否则 `InvalidWeight`。`1.0`、`"5"`、`None`、`0`、`101`、`-1`、`True` 全部 `InvalidWeight`。
- **`threshold_cents`**：`int`（非 `bool`）且 `>= 0`，否则 `ValueError`。
- **`amount_cents`**（`ingest_transaction` / `decide`）：`int`（非 `bool`）且 `>= 0`，否则 `InvalidAmount`。`0` 合法；`1.0`、`"1"`、`None`、`-1`、`True` 全部 `InvalidAmount`。
- **`evaluate(conn, amount_cents)`**：`amount_cents` 必须是 `int`（非 `bool`），否则 `ValueError`；**负数不抛异常**，按正常阈值比较处理（所有规则阈值 ≥ 0，因此负金额命中 0 条规则，score 0）。
- **`to_version`**：必须是 `int`（非 `bool`），否则 `ValueError`（`1.0`、`"1"`、`True`、`None` 均 `ValueError`）。
- **风暴参数**（`detect_incidents`）：`storm_window_sec` 为有限数（非 `bool`）且 `> 0`；`storm_ratio` 为有限数（非 `bool`）且 `0.0 <= storm_ratio <= 1.0`；`storm_min` 为 `int`（非 `bool`）且 `>= 1`。任一违例抛 `ValueError`。
- 调用任何依赖表的函数之前须已调用 `init_db`；未建表时 `sqlite3.OperationalError` 原样传播，不捕获、不转换。

**异常优先级（多参数同时非法时先抛哪个）**：

| 函数 | 判定顺序（1 → n） |
|---|---|
| `register_rule` | ① `rule_id` → ② `name` → ③ `weight`（`InvalidWeight`）→ ④ `threshold_cents`（`ValueError`）→ ⑤ `now` → ⑥ 查表写库 |
| `evaluate` | ① `amount_cents` 类型（`ValueError`）→ ② 计算 |
| `ingest_transaction` | ① `txn_id` → ② `account_id` → ③ `amount_cents`（`InvalidAmount`）→ ④ `now` → ⑤ 重复（`DuplicateTransaction`） |
| `decide` | ① `decision_id` → ② `txn_id` → ③ `account_id` → ④ `amount_cents`（`InvalidAmount`）→ ⑤ `now` → ⑥ 重复 `decision_id`（`DuplicateDecision`）→ ⑦ 评分并写入 |
| `backfill_decisions` | ① `now` → ② 选择无决策交易 → ③ 逐条插入 |
| `detect_incidents` | ① `now` → ② `storm_window_sec` → ③ `storm_ratio` → ④ `storm_min` → ⑤ 扫描 |
| `quarantine_rule` | ① `rule_id` → ② `now` → ③ 存在性（`UnknownRule`） |
| `rollback_rule` | ① `rule_id` → ② `to_version` 类型（`ValueError`）→ ③ `now` → ④ 规则存在性（`UnknownRule`）→ ⑤ 历史存在性（`VersionNotFound`）→ ⑥ `to_version >= current`（`InvalidRollback`） |
| `replay_decisions` | ① `from_ts` → ② `to_ts` → ③ `now` → ④ 重放 |
| `rebuild_blacklist` | ① `now` → ② 重建 |
| `is_blacklisted` | ① `account_id` → ② `now` → ③ 查询 |
| `create_incident` | ① `incident_id` → ② `now` → ③ 重复（`DuplicateIncident`） |
| `resolve_incident` | ① `incident_id` → ② `now` → ③ 存在性（`UnknownIncident`）→ ④ 状态 `OPEN`（`IncidentStateError`）→ ⑤ 仍有发现（`UnresolvedFindings`）→ ⑥ 关闭 |
| `recovery_report` | ① `now` → ② 统计（其中 `findings` = `len(detect_incidents(conn, now))`，使用默认风暴参数） |

## 4. 数据库模式（DDL）

`init_db(conn)` 执行下列**全部** `CREATE TABLE IF NOT EXISTS` 与 `CREATE INDEX IF NOT EXISTS` 语句并 `commit()`；**幂等**：重复调用不报错、不删除既存数据、不改变既有行。表名、列名、列序、主键、约束与索引名必须与本文完全一致（判分用 `PRAGMA table_info` 与 `sqlite_master` 核对）。`rules`、`rule_versions`、`transactions`、`decisions`、`blacklist_source`、`blacklist_cache`、`incidents`、`incident_actions`、`meta` 共 **9 张表** + **3 个索引**。

```sql
CREATE TABLE IF NOT EXISTS rules (
    rule_id TEXT PRIMARY KEY CHECK(length(trim(rule_id)) > 0),
    name TEXT NOT NULL CHECK(length(trim(name)) > 0),
    weight INTEGER NOT NULL CHECK(weight BETWEEN 1 AND 100),
    threshold_cents INTEGER NOT NULL CHECK(threshold_cents >= 0),
    version INTEGER NOT NULL CHECK(version >= 1),
    status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK(status IN ('ACTIVE', 'QUARANTINED')),
    updated_at REAL NOT NULL DEFAULT 0.0
);
CREATE TABLE IF NOT EXISTS rule_versions (
    rule_id TEXT NOT NULL CHECK(length(trim(rule_id)) > 0),
    version INTEGER NOT NULL CHECK(version >= 1),
    name TEXT NOT NULL CHECK(length(trim(name)) > 0),
    weight INTEGER NOT NULL CHECK(weight BETWEEN 1 AND 100),
    threshold_cents INTEGER NOT NULL CHECK(threshold_cents >= 0),
    recorded_at REAL NOT NULL,
    PRIMARY KEY (rule_id, version)
);
CREATE TABLE IF NOT EXISTS transactions (
    txn_id TEXT PRIMARY KEY CHECK(length(trim(txn_id)) > 0),
    account_id TEXT NOT NULL CHECK(length(trim(account_id)) > 0),
    amount_cents INTEGER NOT NULL CHECK(amount_cents >= 0),
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS decisions (
    decision_id TEXT PRIMARY KEY CHECK(length(trim(decision_id)) > 0),
    txn_id TEXT NOT NULL CHECK(length(trim(txn_id)) > 0),
    account_id TEXT NOT NULL CHECK(length(trim(account_id)) > 0),
    amount_cents INTEGER NOT NULL CHECK(amount_cents >= 0),
    score INTEGER NOT NULL CHECK(score >= 0),
    verdict TEXT NOT NULL CHECK(verdict IN ('ALLOW', 'REVIEW', 'BLOCK')),
    rule_version INTEGER NOT NULL CHECK(rule_version >= 0),
    decided_at REAL NOT NULL,
    replayed_verdict TEXT CHECK(replayed_verdict IS NULL OR replayed_verdict IN ('ALLOW', 'REVIEW', 'BLOCK')),
    replayed_score INTEGER CHECK(replayed_score IS NULL OR replayed_score >= 0),
    replayed_at REAL
);
CREATE TABLE IF NOT EXISTS blacklist_source (
    account_id TEXT PRIMARY KEY CHECK(length(trim(account_id)) > 0),
    listed_at REAL NOT NULL,
    reason TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS blacklist_cache (
    account_id TEXT PRIMARY KEY CHECK(length(trim(account_id)) > 0),
    synced_at REAL NOT NULL,
    source_listed_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY CHECK(length(trim(incident_id)) > 0),
    opened_at REAL NOT NULL,
    resolved_at REAL,
    status TEXT NOT NULL DEFAULT 'OPEN' CHECK(status IN ('OPEN', 'RESOLVED'))
);
CREATE TABLE IF NOT EXISTS incident_actions (
    action_id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL CHECK(length(trim(incident_id)) > 0),
    action TEXT NOT NULL CHECK(action IN ('OPENED', 'RESOLVED')),
    detail TEXT NOT NULL DEFAULT '',
    at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (
    k TEXT PRIMARY KEY,
    v TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_decisions_txn ON decisions(txn_id);
CREATE INDEX IF NOT EXISTS idx_decisions_decided_at ON decisions(decided_at);
CREATE INDEX IF NOT EXISTS idx_incident_actions_incident ON incident_actions(incident_id);
```

- `meta` 只用于键 `blacklist_version`（值为十进制字符串，如 `'1'`）；键不存在等价于版本 `0`（`init_db` 不预置该行）。
- `decisions.replayed_score` 是重放时按当前 ACTIVE 规则重算出的 `score`，未重放时为 `NULL`。
- `PRAGMA table_info(decisions)` 的列序为：`decision_id, txn_id, account_id, amount_cents, score, verdict, rule_version, decided_at, replayed_verdict, replayed_score, replayed_at`。

## 5. 接口逐项规范

### 5.1 `init_db(conn) -> None`

执行第 4 节 DDL 并 `commit()`。幂等（参第 4 节）。

### 5.2 `register_rule(conn, rule_id, name, weight, threshold_cents, now) -> int`

- 判定顺序见第 3 节。
- 若 `rule_id` 不在 `rules`：新版本 `version = 1`，插入 `rules(rule_id, name, weight, threshold_cents, version, status='ACTIVE', updated_at=now)`。
- 若 `rule_id` 已在 `rules`：`version = 当前 rules.version + 1`，更新该行 `name, weight, threshold_cents, version, status='ACTIVE', updated_at=now`（即对已隔离 `QUARANTINED` 的规则再登记会**重新激活**并继续递增版本）。
- 两种情形都向 `rule_versions` 插入一行 `(rule_id, version, name, weight, threshold_cents, recorded_at=now)`：首次登记也写历史。
- 返回新版本号 `int`。成功写入后 `commit()`；两步写入（`rules` 与 `rule_versions`）包在 `SAVEPOINT` 中，任一步失败则整体回滚（不留下孤立的 `rules` 更新）并向上抛原异常。

### 5.3 `evaluate(conn, amount_cents) -> tuple[int, str, int]`

- 只读：不得写入或 `commit()`。
- 取全部 `status = 'ACTIVE'` 的 `rules` 行；对每一行，若 `amount_cents >= threshold_cents`（**含等号**）则累加其 `weight` 到 `score`。
- `rule_version` = 所有 ACTIVE 规则行的**最大** `version`；没有任何 ACTIVE 规则时为 `0`（隔离的 `QUARANTINED` 规则既不计分也不参与版本号）。
- `verdict`：`score >= BLOCK_SCORE`（80）→ `'BLOCK'`；否则 `score >= REVIEW_SCORE`（40）→ `'REVIEW'`；否则 `'ALLOW'`（等号归入更高档：40→REVIEW、80→BLOCK、39→ALLOW、79→REVIEW）。
- 返回三元组 `(score, verdict, rule_version)`，顺序固定。

### 5.4 `ingest_transaction(conn, txn_id, account_id, amount_cents, now) -> None`

- 判定顺序见第 3 节。
- 插入 `transactions(txn_id, account_id, amount_cents, created_at=now)`；`txn_id` 已存在（主键/`IntegrityError`）→ `DuplicateTransaction`。
- `amount_cents == 0` 合法。不创建决策。

### 5.5 `decide(conn, decision_id, txn_id, account_id, amount_cents, now) -> dict`

- 判定顺序见第 3 节（`InvalidAmount` 先于 `DuplicateDecision`）。
- 调 `evaluate(conn, amount_cents)` 得 `(score, verdict, rule_version)`，插入 `decisions(decision_id, txn_id, account_id, amount_cents, score, verdict, rule_version, decided_at=now)`（`replayed_verdict / replayed_score / replayed_at` 保持 `NULL`）。
- **不要求 `txn_id` 存在于 `transactions`，也不向 `transactions` 插入行**；`decide` 与 `ingest_transaction` 相互独立。
- 返回 `{"decision_id": decision_id, "score": score, "verdict": verdict, "rule_version": rule_version}`（键序固定）；`decision_id` 已存在 → `DuplicateDecision`。

### 5.6 `backfill_decisions(conn, now) -> list[str]`

- 选出所有**没有任何 `decisions` 行**（`NOT EXISTS (SELECT 1 FROM decisions d WHERE d.txn_id = t.txn_id)`）的 `transactions`，按 `txn_id` 升序（`ORDER BY t.txn_id ASC`）遍历。
- 对每笔交易：`decision_id = AUTO_DECISION_PREFIX + txn_id`（即 `'auto-' + txn_id`），按当前 ACTIVE 规则调用 `evaluate(conn, amount_cents)` 得 `score, verdict, rule_version`，插入 `decisions`，`decided_at = now`，其余 `account_id / amount_cents` 取自 `transactions` 行。
- 返回按处理顺序（即 `txn_id` 升序）排列的生成 `decision_id` 列表。再次调用时为无缺失交易 → 返回 `[]`（幂等）。
- 若生成的 `decision_id` 与既有 `decisions.decision_id` 撞键（例如别处已有 `'auto-t2'` 但挂在另一笔交易上）：整批 `SAVEPOINT` 回滚（**一条也不保留**）并抛 `DuplicateDecision`。

### 5.7 `detect_incidents(conn, now, storm_window_sec=3600.0, storm_ratio=0.6, storm_min=5) -> list[dict]`

只读扫描，返回发现字典列表；每个元素恰好三个键 `kind, key, detail`（值均为 `str`，键序 `kind, key, detail`）。**最终按 `(kind, key)` 的 Unicode 码点升序排序**（`findings.sort(key=lambda f: (f["kind"], f["key"]))`）。同类别的 `detail` 文本格式逐字固定如下：

| `kind` | 触发条件 | `key` | `detail` |
|---|---|---|---|
| `RULE_DRIFT` | `rules.status = 'ACTIVE'` 且 `rules.version` 在该 `rule_id` 的 `rule_versions` 中**没有**对应行（隔离的 `QUARANTINED` 规则不报） | `rule_id` | `"version {version}"`，如 `"version 5"` |
| `MISSING_DECISION` | `transactions` 中某 `txn_id` 在 `decisions` 中没有任何行 | `txn_id` | `"no decision"` |
| `DUPLICATE_DECISION` | 同一 `txn_id` 在 `decisions` 中有 `COUNT(*) > 1` 行 | `txn_id` | `"multiple decisions"` |
| `VERSION_DRIFT` | `decisions` 某行 `replayed_verdict IS NULL` 且 `rule_version <` 当前最大 ACTIVE 版本（当前最大 ACTIVE 版本 = `COALESCE(MAX(version), 0)` over `rules WHERE status='ACTIVE'`；为 0 时不会命中）。**已重放的决策（`replayed_verdict IS NOT NULL`）不再计入** | `decision_id` | `"{rule_version}<{current_version}"`，如 `"1<5"` |
| `BLACKLIST_STALE` | 对 `blacklist_cache` 的每一行（按 `account_id` 升序）：① `account_id` 不在 `blacklist_source` → `"orphan"`；② 否则 `blacklist_cache.source_listed_at != blacklist_source.listed_at`（浮点精确不等）→ `"listed_at mismatch"`；③ 否则 `now - synced_at > BLACKLIST_TTL_SEC`（86400）→ `"expired"`。三种条件按 ①②③ 优先级只报**一条** | `account_id` | `"orphan"` / `"listed_at mismatch"` / `"expired"` |
| `BLACKLIST_MISSING` | `blacklist_source` 中有而 `blacklist_cache` 中没有的 `account_id` | `account_id` | `"not cached"` |
| `BLOCK_STORM` | 窗口内 `total >= storm_min` **且** `blocks >= 1` **且** `blocks + RATIO_EPS >= storm_ratio * total`（占比含等号，浮点容差 `1e-9`） | 固定 `"block_storm"` | `"{blocks}/{total}"`，如 `"3/5"` |

`BLOCK_STORM` 窗口：`decided_at` 落在**闭区间** `[now - storm_window_sec, now]`（两端都含；`decided_at >= now - storm_window_sec AND decided_at <= now`）的**全部** `decisions` 行计入 `total`，其中 `verdict = 'BLOCK'` 的计入 `blocks`（以原始 `verdict` 列判定，不看重放后的 `replayed_verdict`）。`BLOCK_STORM` 最多报一条（即使窗口里有多段）。

### 5.8 `quarantine_rule(conn, rule_id, now) -> None`

- 判定顺序见第 3 节。规则不存在 → `UnknownRule`。
- 置该规则 `status = 'QUARANTINED'`、`updated_at = now` 并 `commit()`。不修改 `rule_versions`，不写 `incident_actions`。
- 对已经 `QUARANTINED` 的规则再次调用是幂等的（不报错，`status` 仍为 `QUARANTINED`，`updated_at` 更新为 `now`）。
- 隔离后该规则不参与 `evaluate` 计分与版本号，也不触发 `RULE_DRIFT`。

### 5.9 `rollback_rule(conn, rule_id, to_version, now) -> int`

- 判定顺序见第 3 节：`rule_id` → `to_version` 必须为 `int`（非 `bool`，否则 `ValueError`）→ `now` → 规则不存在 `UnknownRule` → `to_version` 在当前 `rules.version` 对应 `rule_id` 的 `rule_versions` 中不存在 `VersionNotFound` → `to_version >= current`（`current = rules.version`）`InvalidRollback`。
- 注意因此：`to_version` **大于**当前版本且不在历史中 → `VersionNotFound`（不是 `InvalidRollback`）；`to_version == current` 且该版本在历史中 → `InvalidRollback`；`to_version <= 0` → `VersionNotFound`。
- 成功时（包在 `SAVEPOINT` 中）：取历史行 `(name, weight, threshold_cents)`，把 `rules` 更新为这些值、`version = current + 1`、`status = 'ACTIVE'`（**对 `QUARANTINED` 规则回滚会重新激活**）、`updated_at = now`；向 `rule_versions` 插入 `(rule_id, current + 1, name, weight, threshold_cents, recorded_at=now)`（复制历史行的值，不改写旧版本）。旧版本行保留。
- 返回新版本号 `current + 1`（`int`）。任一步失败整体回滚并向上抛。

### 5.10 `replay_decisions(conn, from_ts, to_ts, now) -> dict`

- 判定顺序见第 3 节。区间为**半开** `[from_ts, to_ts)`：`decided_at >= from_ts AND decided_at < to_ts`；`from_ts >= to_ts` 时无匹配行，返回全 0（不报错）。按 `decision_id` 升序处理。
- 对区间内每条 `decisions` 行：用当前 ACTIVE 规则 `evaluate(conn, decisions.amount_cents)` 重算 `(new_score, new_verdict, _)`，更新该行 `replayed_verdict = new_verdict`、`replayed_score = new_score`、`replayed_at = now`。**`score`、`verdict`、`rule_version`、`decided_at` 保持不变。**
- `changed` = `new_verdict != verdict`（与原始 `verdict` 比较）的条数；`to_allow` / `to_review` / `to_block` 分别统计 `changed` 中 `new_verdict` 为 `ALLOW` / `REVIEW` / `BLOCK` 的条数（三者之和 = `changed`）；`total` = 区间内决策总条数（含未改变的）。
- 全部更新包在 `SAVEPOINT` 中（失败整体回滚），成功 `commit()`。
- 重复执行结果一致（幂等：`verdict` 列不变，重算结果不变；`replayed_at` 更新为新的 `now`）。已重放的决策在 `detect_incidents` 中不再报 `VERSION_DRIFT`。
- 返回 `{"total": total, "changed": changed, "to_allow": to_allow, "to_review": to_review, "to_block": to_block}`（键序固定）。

### 5.11 `rebuild_blacklist(conn, now) -> dict`

- 判定顺序见第 3 节。以 `blacklist_source` 为唯一真值：
  - `added`：源有、缓存无 → 插入 `(account_id, synced_at=now, source_listed_at=源.listed_at)`。
  - `refreshed`：源与缓存都有，且（`cache.source_listed_at != source.listed_at` 或 `now - cache.synced_at > BLACKLIST_TTL_SEC`）→ 更新 `synced_at = now`、`source_listed_at = 源.listed_at`。每个账户只计一次。
  - `removed`：缓存有、源无 → 从 `blacklist_cache` 删除。
- `version`：从 `meta` 表读键 `blacklist_version`（不存在视为 `0`）；**仅当本次发生至少一项变化（added/refreshed/removed 任一非 0）时** `version += 1` 并 upsert 回 `meta`（`INSERT ... ON CONFLICT(k) DO UPDATE`）；无变化时版本不变、不写 `meta`。
- 全部写入包在 `SAVEPOINT` 中（失败整体回滚），成功 `commit()`。
- 返回 `{"added": n_added, "refreshed": n_refreshed, "removed": n_removed, "version": version}`（键序固定，值均为 `int`）。重复调用时返回 `{"added": 0, "refreshed": 0, "removed": 0, "version": <当前版本>}`（全 0 且版本不变）。

### 5.12 `is_blacklisted(conn, account_id, now) -> bool`

- 判定顺序见第 3 节。查 `blacklist_cache`：不存在 → 返回 `False`。
- 存在且 `now - synced_at <= BLACKLIST_TTL_SEC`（**含等号**：恰好 86400 秒仍有效，86400.01 秒视为过期未命中）→ 返回 `True`；否则 `False`。返回真正的 `bool`（`is True` / `is False` 成立）。`now < synced_at`（负差值）按 `<= 86400` 视为有效。只读。

### 5.13 `create_incident(conn, incident_id, now) -> None` 与 `resolve_incident(conn, incident_id, now) -> None`

`create_incident`：
- 判定顺序见第 3 节。插入 `incidents(incident_id, opened_at=now, resolved_at=NULL, status='OPEN')`，并向 `incident_actions` 插入 `(incident_id, 'OPENED', '', now)`（`detail` 为空字符串）。
- `incident_id` 已存在 → `DuplicateIncident`，且不留下任何 `incident_actions` 行。两处写入包在 `SAVEPOINT` 中。

`resolve_incident`：
- 判定顺序见第 3 节：`UnknownIncident` → 若 `status != 'OPEN'` 抛 `IncidentStateError` → 调 `detect_incidents(conn, now)`（**默认风暴参数**），若返回非空列表抛 `UnresolvedFindings`（此时事故保持 `OPEN`，不写入任何行）→ 否则置 `status = 'RESOLVED'`、`resolved_at = now`，并向 `incident_actions` 插入 `(incident_id, 'RESOLVED', '', now)`。
- 两处写入包在 `SAVEPOINT` 中；成功 `commit()`。

### 5.14 `recovery_report(conn, now) -> dict`

- 判定顺序见第 3 节。返回 8 个键（键序固定，值均为 `int`）：
  - `rules_active` = `rules` 中 `status = 'ACTIVE'` 的行数；`rules_quarantined` = `status = 'QUARANTINED'` 的行数；
  - `transactions` = `transactions` 行数；`decisions` = `decisions` 行数；
  - `open_incidents` = `incidents` 中 `status = 'OPEN'` 的行数；
  - `blacklist_cache` = `blacklist_cache` 行数；
  - `blacklist_version` = `meta` 表 `blacklist_version` 的整数值（键不存在 → `0`）；
  - `findings` = `len(detect_incidents(conn, now))`（默认风暴参数）。
- 只读。

## 6. 事务与原子性（SAVEPOINT）

- 所有含**多次写入**的公开函数（`register_rule`、`rollback_rule`、`replay_decisions`、`rebuild_blacklist`、`backfill_decisions`、`create_incident`、`resolve_incident`）必须在写入前 `SAVEPOINT <name>`，成功后 `RELEASE SAVEPOINT <name>` 再 `commit()`；任一步抛异常时 `ROLLBACK TO SAVEPOINT <name>` + `RELEASE SAVEPOINT <name>` 后原样重抛。
- 单次写入的函数（`ingest_transaction`、`decide`、`quarantine_rule`）同样以 `SAVEPOINT` 包裹写入并保证失败原子；重复判断在写入前用查询完成（重复 → 对应业务异常 `DuplicateTransaction` / `DuplicateDecision` / `DuplicateIncident`），写入本身若被中止（例如触发器 `RAISE(ABORT)`）则回滚并原样重抛 `sqlite3.IntegrityError`（不转换成重复类异常）。
- 失败后数据库中不得留下该函数的任何部分写入（例如：`rule_versions` 插入被触发器 `RAISE(ABORT)` 打断时，`rules` 表也不得被更新；`replay_decisions` 中途失败时，之前已更新的决策也必须恢复为 `replayed_verdict IS NULL`；`rebuild_blacklist` 在写 `meta` 失败时缓存改动全部回滚）。
- 失败回滚之后，调用方清障（如删除故障触发器）重试同一调用必须能成功。失败不得吞掉调用方在函数调用前已开启的外层事务。

## 7. 确定性、排序与 tie-break

- 实现不得导入 `time`、`datetime`、`random`、`secrets`、`uuid` 或任何网络模块（`socket`、`urllib`、`http`、`requests`、`httpx`、`ftplib`、`smtplib`）；不得读取环境变量或文件。
- 固定排序（`ORDER BY`）：
  - `backfill_decisions`：`ORDER BY t.txn_id ASC`（返回列表顺序同）；
  - `detect_incidents`：最终 `findings.sort(key=lambda f: (f["kind"], f["key"]))`；各扫描查询同样带 `ORDER BY`（`r.rule_id ASC`、`t.txn_id ASC`、`GROUP BY txn_id ... ORDER BY txn_id ASC`、`decision_id ASC`、`account_id ASC`）；
  - `replay_decisions`：`ORDER BY decision_id ASC`；
  - `rule_versions`：主键 `(rule_id, version)`；
  - `incident_actions`：按 `action_id ASC`（插入顺序）。
- 字符串比较为 SQLite 默认的二进制（Unicode 码点）排序；`sort` 为 Python 码点序。
- 返回 dict 键序固定如第 2.3 节所列（Python 3.7+ 插入序）。
- 所有数值为 `int`（`bool` 不算）或 `float`；`is_blacklisted` 返回 `bool`。

## 8. 边界速查表

| 项 | 合法 / 命中 | 非法 / 不命中 |
|---|---|---|
| `weight` | `1`、`100` | `0`、`101`、`-1`、`True`、`1.0`、`"5"` → `InvalidWeight` |
| `threshold_cents` | `0`、任意正整数 | `-1`、`True`、`1.0`、`"1"` → `ValueError` |
| `amount_cents` | `0`、正整数；`evaluate` 负数不抛（命中 0 条） | `-1`、`True`、`1.0`、`"1"` → `InvalidAmount`（`ingest_transaction`/`decide`）；非 int 的 `evaluate` → `ValueError` |
| 评分等号 | `score == 40` → `REVIEW`；`score == 80` → `BLOCK` | `39` → `ALLOW`；`79` → `REVIEW` |
| 阈值等号 | `amount_cents == threshold_cents` 命中该规则 | `threshold_cents - 1` 不命中 |
| 无 ACTIVE 规则 | `evaluate` → `(0, "ALLOW", 0)` | — |
| 空白 ID | `" R1 "` 合法且原样存储，与 `"R1"` 不同 | `""`、`"   "`、`"\t"`、`None` → `ValueError` |
| `now` 类 | `0`、`0.0`、负值、大数 | `NaN`、`Inf`、`-Inf`、`True`、`"0"`、`None` → `ValueError` |
| 黑名单 TTL 等号 | `now - synced_at == 86400` → 有效（`is_blacklisted` True；不算 `BLACKLIST_STALE`） | `86400.01` → 过期（False / `"expired"`）；`now - synced_at > 86400` 才 stale |
| 风暴最小样本 | `total == storm_min`（如 5）可触发 | `total == storm_min - 1` 不触发 |
| 风暴占比等号 | `3/5 == 0.6` 触发；`5/8 = 0.625` 触发 | `3/6 = 0.5` 不触发；`4/7 ≈ 0.571` 不触发 |
| 风暴窗口 | `decided_at == now - storm_window_sec` 与 `== now` 都计入 | `now - storm_window_sec - 0.01` 与 `now + 0.01` 不计入 |
| 风暴参数 | `storm_window_sec=60`、`storm_ratio=0.5`、`storm_min=2` | 窗口 `<= 0`；`ratio < 0` 或 `> 1`；`storm_min < 1`；任意 `bool`/`NaN`/`Inf` → `ValueError` |
| 回滚 | `to_version < current` 且存在于 `rule_versions` → 新版本 `current+1` | `to_version == current` → `InvalidRollback`；不存在 → `VersionNotFound` |
| 重放区间 | `decided_at == from_ts` 含；`== to_ts` 不含 | `from_ts == to_ts` → 全 0；`from_ts > to_ts` → 全 0 |
| 事故关闭 | `detect_incidents` 为空 → `RESOLVED` | 仍有任意发现 → `UnresolvedFindings`；已关闭再关 → `IncidentStateError` |
| `version`（`rules`/`rule_versions`） | `>= 1` | `0`、`-1`（原始 SQL 违反 `CHECK`） |

## 9. 数值与状态示例

1. `register_rule(conn, "R1", "amount-10k", 30, 10000, 0.0)` → `1`；`register_rule(conn, "R2", "amount-50k", 30, 50000, 0.0)` → `1`；`evaluate(conn, 9999)` → `(0, "ALLOW", 1)`；`evaluate(conn, 10000)` → `(30, "ALLOW", 1)`；`evaluate(conn, 50000)` → `(60, "REVIEW", 1)`。再登记 `R3 = 30 / 100000` → `evaluate(conn, 100000)` → `(90, "BLOCK", 1)`。
2. 改规则 `register_rule(conn, "R1", "amount-10k-v2", 40, 10000, 1.0)` → `2`；`rule_versions` 中 `R1` 为 `(1, 30)`、`(2, 40)`；`evaluate(conn, 10000)` → `(40, "REVIEW", 2)`；`evaluate(conn, 0)` → `(0, "ALLOW", 2)`。
3. `decide(conn, "d1", "t1", "a1", 20000, 10.0)`（当前仅 R1=30/10000 v1）→ `{"decision_id": "d1", "score": 30, "verdict": "ALLOW", "rule_version": 1}`。随后 `R1` 升到 v2（40/10000）：`d1.rule_version = 1 < 2` 且 `replayed_verdict IS NULL` → `VERSION_DRIFT`，`key = "d1"`，`detail = "1<2"`。`replay_decisions(conn, 0.0, 25.0, 50.0)` 后 `d1.replayed_verdict = "REVIEW"`、`replayed_score = 40`、`replayed_at = 50.0`，`VERSION_DRIFT` 消失；返回 `{"total": 1, "changed": 1, "to_allow": 0, "to_review": 1, "to_block": 0}`。
4. 风暴：窗口内 5 条决策 `[BLOCK, BLOCK, BLOCK, REVIEW, REVIEW]` → `total=5, blocks=3, 3/5 = 0.6 >= 0.6` → `BLOCK_STORM`，`key = "block_storm"`，`detail = "3/5"`；删掉 1 条后 `total=4 < storm_min=5` → 不报；`[BLOCK×3, REVIEW×3]` → `3/6 = 0.5` → 不报；`[BLOCK×5, REVIEW×3]` → `5/8 = 0.625` → 报 `"5/8"`。
5. 黑名单：`blacklist_source = {a1: 5.0, a2: 6.0}`；`blacklist_cache = {a2: (synced=now-90000, source_listed_at=6.0), a3: (synced=now-10, source_listed_at=1.0)}` → `detect_incidents(conn, now)` 给出 `BLACKLIST_MISSING/a1`（`"not cached"`）、`BLACKLIST_STALE/a2`（`"expired"`）、`BLACKLIST_STALE/a3`（`"orphan"`）；`rebuild_blacklist(conn, now)` → `{"added": 1, "refreshed": 1, "removed": 1, "version": 1}`；再次调用 → `{"added": 0, "refreshed": 0, "removed": 0, "version": 1}`；此时 `is_blacklisted(conn, "a1", now)` → `True`，`is_blacklisted(conn, "a3", now)` → `False`；`detect_incidents(conn, now)` → `[]`。
6. 事故闭环：`create_incident(conn, "inc1", 20.0)` → `incidents` 行 `(inc1, opened_at=20.0, resolved_at=NULL, status='OPEN')` + `incident_actions` 行 `('inc1', 'OPENED', '', 20.0)`；仍存在发现时 `resolve_incident(conn, "inc1", 22.0)` → `UnresolvedFindings`；`backfill_decisions(conn, 30.0)` 返回 `["auto-t2"]`、再调 `[]`；清完发现后 `resolve_incident(conn, "inc1", 40.0)` → `status='RESOLVED', resolved_at=40.0`，`incident_actions` 顺序为 `["OPENED", "RESOLVED"]`；再次 `resolve_incident` → `IncidentStateError`。
7. 回滚：`R1` 为 v2（`name="v2", weight=70, threshold=10000`），`rollback_rule(conn, "R1", 1, 2.0)` → `3`；`rules` 行变为 `name="v1", weight=30, threshold_cents=10000, version=3, status='ACTIVE'`；`rule_versions` 中 `R1` 有 3 行（1、2、3）；`evaluate(conn, 10000)` → `(30, "ALLOW", 3)`。
8. 隔离：`quarantine_rule(conn, "R1", 3.0)` 后 `evaluate(conn, 10000)` → `(0, "ALLOW", 0)`；`register_rule(conn, "R1", "v4", 40, 5000, 4.0)` → `4` 且 `status='ACTIVE'`。

## 10. 判分与包级检查

```sh
HARBOR_WORKDIR=<submission> python3 -m pytest tests/test_outputs.py -v
```

判分测试（`tests/test_outputs.py`，`autouse` 夹具禁网）覆盖两部分：

1. **行为契约**：第 2–9 节全部接口、边界、异常优先级、排序、`CHECK` 约束（原始 SQL 违反 `CHECK` 必须 `sqlite3.IntegrityError`）、`SAVEPOINT` 触发器故障注入回滚、`sqlite3.Row` 连接、同文件双连接隔离、端到端恢复链路。
2. **包级检查（验收对照）**：
   - AC1：`task.yaml`（harbor、id=16978、grading 开关）、`instruction.md`、`milestones.json`、`environment/`、`solution/`、`tests/`、`scripts/run.sh`（100755）、`README.md`、`LICENSE`、`.github/workflows/ci.yml`、`.gitignore`、`docs/*` 齐全且 `sh scripts/run.sh` 退出 0；`instruction.md` 逐字记载公共常量/异常/函数/表/列/索引/边界短语（≥ 8,000 字符）。`environment/check_env.py` 退出 0。
   - AC2：`solution/solve.sh` 注入后参考解全量通过；`starter/` 为空提交桩（`NotImplementedError`，< 600 字节）且空提交必失败（`scripts/run.sh` 第 2 步非 0 退出）。
   - AC3：`scripts/mutation_check.py` 施加 **≥ 15 个语义变异体**（单点精确子串替换），每个都必须被测试杀死；`docs/mutation_report.json` 记 `task_id=16978`、`python=3.12.x`、`mutants`、`killed`、`kill_rate=1.0`、`invalid=[]`，以及每个变异体的 `label`、`description`、`module`、`status="killed"`、`returncode`、`failed_tests`（非空）。运行变异体时设 `HARBOR_MUTATION_RUN=1`，此时依赖产物文档的测试跳过（`return`）。
   - AC4：`milestones.json` 至少 5 个里程碑（M1..M6），每项有 `checkpoint`、`check`、`depends_on`、`est_minutes`，`edges` 与 `depends_on` 完全一致且无环；`telemetry.fields` 含 `milestone_id, timestamp, started_at, finished_at, wait_ms, tokens_in, tokens_out, agent_turns`，`log_path = "docs/run-telemetry.jsonl"`；`scripts/run_milestones.py` 按拓扑序回放每个 `check` 命令并写出 6 行遥测（每行 8 字段 + `check`、`exit_code`、`duration_ms`、`mode`，全部 `exit_code == 0`）；`docs/dag.md` 含 Mermaid 依赖图与检查点表。
   - AC5：`docs/audit_record.json` 中 `model_trial.status = "completed"`、`result = "passed"`、`tokens_in > 0`、`tokens_out > 0`、`run_at`、`duration_sec > 0`、`pytest` 含 `passed`；`anti_cheat.status = "passed"` 且 `checks` ≥ 5 项、每项 `result = "pass"` 并有 `method`/`evidence`；`docs/model-trial.md`、`docs/anti-cheat-audit.md` 存在。模型试做在隔离目录 `.trial-16978/` 完成（仅依据本文件 + `starter/` 重写实现），该目录被 `.gitignore` 排除、**不进入交付仓库**。
   - AC6：`docs/SOURCES.md` 含 `原创`、`AI 训练`、`授权`、`许可`、`不含任何真实生产数据`；`LICENSE` 含 AI training/evaluation/modify/redistribute；`docs/PROVENANCE.md` 记录原创与对抗性 QA 加固。
   - 反作弊静态项：参考解只导入标准库（`math`、`sqlite3`、`typing` 等），不含测试夹具字面量（如 `fx_` 前缀的夹具 ID），不含凭证形态字符串（`ghp_`、`github_pat_`、`AKIA`、`-----BEGIN`、`PRIVATE KEY`），含 `isinstance(value, bool)`、`math.isfinite`、`SAVEPOINT`、`ROLLBACK TO SAVEPOINT`、`?` 占位符、`ORDER BY ... ASC` 短语，且 `execute()` 无 f-string 插值。
   - `docs/test-results.txt` 为 `sh scripts/run.sh` 的原样输出（绝对路径已脱敏为 `<workdir>` / `<task>`），含 `ALL GATES PASSED`、无 `FAIL:`、无绝对工作区路径。

## 11. 实现禁忌

- 不得联网、读取系统时钟/随机源、读取环境变量或外部文件。
- 不得在参考解或 starter 中写入任何测试夹具字面量、测试路径或 `HARBOR_WORKDIR` 引用。
- 不得用字符串拼接/f-string 构造 SQL；不得禁用 `CHECK` 约束。
- 不得使用 SQLite 之外的存储（不得写临时文件）。
- 不得 `except Exception: pass` 吞掉错误；失败必须回滚并向上抛。
