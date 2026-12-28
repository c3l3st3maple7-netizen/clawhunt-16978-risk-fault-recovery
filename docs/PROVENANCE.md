# 可追溯性 / Provenance · #16978

| 项 | 内容 |
|---|---|
| 任务 ID | 16978 |
| 标题 | 反欺诈决策服务故障诊断与恢复：规则版本漂移检出、隔离回滚、决策重放、黑名单重建与事故闭环 |
| 类型 / 领域 | 故障诊断与恢复 · 风控反欺诈 · expert · Ultra Long Horizon（估算 18h / 72h 窗口） |
| 作者 | maple-api（原创，2026-12-26 初版；2026-12-28 对抗性 QA 加固） |
| 初版位置 | 本地 PoC `bids-20261226/16978`（归档，不改动） |
| 加固版本 | `poc-16978`（本仓库，公开 GitHub 仓库交付） |
| 构造方式 | 依据题面规格从零编写参考解、判分测试、变异体、遥测回放与审计记录；未使用任何第三方代码、题面或数据集 |
| 外部素材 | 无。所有规则号、交易号、决策号、账户号、事故号、时间戳与金额均为测试内联生成的虚构夹具（`fx_` 前缀） |
| 真实数据 / 凭证 / 隐私 | 无（审计脚本对夹具字面量与凭证形态做静态扫描，0 命中） |
| 运行期依赖 | Python 3.12 标准库 + sqlite3（PSF License / Public Domain） |
| 判分工具依赖 | pytest、ruff、mypy、PyYAML（MIT 系许可，仅开发/判分） |
| 授权 | 见根目录 `LICENSE` 与 `docs/SOURCES.md`：允许买方用于 AI 模型训练与评测、改写加工与再分发 |
| 复现产物 | `docs/test-results.txt`（`sh scripts/run.sh` 原样输出，绝对路径已脱敏）、`docs/mutation_report.json`、`docs/run-telemetry.jsonl`、`docs/audit_record.json` |
| 提交历史 | 公开仓库 `clawhunt-16978-risk-fault-recovery` 的 Git 提交保留每一步构造记录 |

## 对抗性 QA 加固记录（2026-12-28）

对初版 PoC（`bids-20261226/16978`：instruction 5,132 字节 / 136 行；14 条测试；3 个变异体；`audit_record.json` 为 pending；无 `environment/`、`LICENSE`、`docs/dag.md`、遥测、CI）逐函数做输入矩阵、异常优先级、布尔/浮点边界、SQL 触发器故障注入与静态检查，共发现并修复以下真实缺陷：

| # | 发现 | 处置 |
|---|---|---|
| 1 | 初版 `instruction.md`（5,132 字节）只有目标概述：未列 9 常量取值与类型、11 异常触发条件、15 个函数签名与返回 dict 键序、9 表 DDL 列序/主键/`CHECK`/3 索引、各接口判定顺序与异常优先级、7 类发现的 `key`/`detail` 逐字格式、全部 `ORDER BY`/tie-break、风暴窗口与占比等号口径、边界表 → 仅依据题面的模型必然漏实现或口径不一致 | 重写 `instruction.md`（30,033 字符，385 行）：逐字列全上述规格、8 个数值/状态示例与边界速查表；`test_instruction_documents_public_api` 校验 120+ 符号与 35 个短语，`validate_structure.py` 每次 gate 复核 |
| 2 | **`bool` 冒充 `int`/`float` 全面通过**：`weight=True`（==1 在 1..100）→ 登记成功；`threshold_cents=True`（==1 ≥ 0）；`amount_cents=True` → 交易/决策金额记 1；**`rollback_rule(conn, "R1", True, now)` 中 `True == 1` 命中历史版本 1 且 `True >= current` 为假 → 静默回滚成功**；`now=True` 入库 | 全部数值守卫显式 `isinstance(value, bool)` 拒绝（`InvalidWeight` / `InvalidAmount` / `ValueError`）；测试逐路径覆盖 `True`/`False` |
| 3 | **`NaN`/`Inf` 绕过比较**：`now=NaN` 写入 `created_at`/`decided_at`/`opened_at`；`replay_decisions(conn, NaN, 10, now)` 中 `decided_at >= NaN` 恒假 → 静默返回全 0；`detect_incidents(conn, NaN)` 静默无发现；`is_blacklisted(conn, acct, NaN)` 静默 `False`；`storm_window_sec=NaN` 窗口失效 | 新增 `_require_finite`：非 `bool` 的 `int/float` 且 `math.isfinite`，否则 `ValueError`；覆盖 `now`/`from_ts`/`to_ts`/风暴参数全部时间型实参；测试覆盖 `NaN`、`Inf`、`-Inf` |
| 4 | **空白/非 `str` ID 完全未校验**：`rule_id=""`、`name="  "`、`txn_id=""`、`decision_id=""`、`account_id=""`、`incident_id=""` 全部写入成功；`None`/`123` 泄漏为 `sqlite3.InterfaceError`/`TypeError` | 统一 `_require_id`：`isinstance(str)` 且 `value.strip() != ""`（否则 `ValueError`），**原样存储不裁剪**（`" R1 "` ≠ `"R1"`，测试锁定）；并加 `CHECK(length(trim(...)) > 0)` 兜底 |
| 5 | **`to_version` 非 `int` 静默生效**：`to_version=1.0` 或 `"1"` 在 SQLite 列亲和性下匹配历史版本 1 → 回滚照常执行；`to_version=True` 同 #2 | `rollback_rule` 先校验 `to_version` 为 `int`（非 `bool`，否则 `ValueError`），且顺序在 `UnknownRule` 之前；测试 `True/False/1.0/"1"/None` |
| 6 | 非法类型泄漏 `TypeError`：`evaluate(conn, "x")` 在比较处崩溃；`evaluate(conn, True)` 被当作 1 计分 | `evaluate` 校验 `amount_cents` 为 `int`（非 `bool`）否则 `ValueError`；**负数不抛异常**（所有阈值 ≥ 0 恒命中 0 条，score 0），文档与测试明确 |
| 7 | **7 个多步写入函数无原子性**：`register_rule`（`rules` + `rule_versions`）、`rollback_rule`（`rules` + `rule_versions`）、`replay_decisions`（N 条 UPDATE）、`rebuild_blacklist`（缓存 + `meta`）、`backfill_decisions`（N 条 INSERT）、`create_incident`（`incidents` + `incident_actions`）、`resolve_incident`（`incidents` + `incident_actions`）——中途失败（触发器 `RAISE(ABORT)`）会留下部分写入，后续任意 `commit()` 落下幽灵状态 | 全部包裹 `SAVEPOINT <fn>_sp`，异常 `ROLLBACK TO SAVEPOINT` + `RELEASE` 后重抛；**8 条触发器故障注入测试**（`register_rule` 两场景、`rollback_rule`、`replay_decisions`、`rebuild_blacklist`、`create_incident`、`resolve_incident`、`backfill_decisions` 撞键）验证零残留且清障后重试成功 |
| 8 | **`replay_decisions` 重算的 `score` 被丢弃**：只写 `replayed_verdict` 与 `replayed_at`，无法审计新分数；初版结构 `decisions` 无 `replayed_score` 列 | 新增 `decisions.replayed_score INTEGER CHECK(... >= 0)` 列；重放时写入 `(replayed_verdict, replayed_score, replayed_at)`；文档列序（11 列）+ 测试逐列锁定，原 `score/verdict/rule_version` 不变 |
| 9 | **表结构无 `CHECK` 约束、无索引**：裸 SQL 可写入 `weight=0/101`、`threshold_cents=-1`、`version=0`、`status='PAUSED'`、`amount_cents=-1`、`score=-1`、`verdict='MAYBE'`、`rule_version=-1`、`replayed_verdict='MAYBE'`、`replayed_score=-5`、`status='CLOSED'`、`action='REOPENED'`、空 ID 等；`decisions(txn_id)` / `decisions(decided_at)` / `incident_actions(incident_id)` 无索引 | 全 9 表补齐 `CHECK` 与 3 个索引 `idx_decisions_txn` / `idx_decisions_decided_at` / `idx_incident_actions_incident`；测试用 `PRAGMA table_info`、`sqlite_master` + 28 条裸写违约束逐项锁定 |
| 10 | **`VERSION_DRIFT` 排除已重放决策的规则未文档化**：初版 instruction 只说「决策 `rule_version` 小于当前最大 ACTIVE 版本」，而实现与测试都要求 `replayed_verdict IS NOT NULL` 的决策不再计入——按初版题面实现的模型必挂 `test_replay_decisions_half_open_and_idempotent` | `instruction.md` §5.7 明确「`replayed_verdict IS NULL AND rule_version <` 当前最大 ACTIVE 版本」「已重放的决策不再计入」；§7 与示例 3 再次强调；测试锁定 |
| 11 | **`detail` 与 `BLOCK_STORM` key 未文档化**：`"version 5"`、`"no decision"`、`"multiple decisions"`、`"1<5"`、`"orphan"/"listed_at mismatch"/"expired"`、`"not cached"`、`key="block_storm"`、`"3/5"` 均不可从初版题面推断；`BLACKLIST_STALE` 同一条目同时满足多条件时的优先级（orphan → mismatch → expired）未定义 | 逐字写入 §5.7 表格（`key`/`detail`/优先级），并在 §9 示例 4–5 给出数值；测试逐条断言 |
| 12 | `is_blacklisted` 语义缺口：`now < synced_at`（负差值）按 `<= 86400` 判为有效未文档化；TTL 等号边界（恰好 86400 有效、86400.01 过期）仅隐含在实现 | §5.12、§8 边界表明确：`now - synced_at <= 86400` 含等号、负差值有效、严格 `>` 才 stale；测试覆盖等号两侧与负差值 |
| 13 | **`rollback_rule` 判定顺序未定义**：`to_version` 大于当前版本且不在历史中 → 初版实现抛 `VersionNotFound`（不是 `InvalidRollback`）；`to_version == current` 且历史存在 → `InvalidRollback`；`to_version <= 0` → `VersionNotFound`；`UnknownRule` 与 `to_version` 类型/`now` 的先后未说明 | §3 异常优先级表与 §5.9 写明 1→6 顺序（`rule_id` → `to_version` 类型 → `now` → `UnknownRule` → `VersionNotFound` → `InvalidRollback`）；测试逐组合锁定 |
| 14 | 状态迁移未文档化：对 `QUARANTINED` 规则 `rollback_rule` 会复制历史并置 `status='ACTIVE'`（重新激活）；对已 `QUARANTINED` 规则再次 `quarantine_rule` 幂等并刷新 `updated_at`；`register_rule` 对隔离规则也重新激活并 `version+1` | §5.2、§5.8、§5.9 写明；新增 `test_quarantine_rule_flow_and_errors`、`test_register_rule_reactivates_quarantined_rule`、`test_rollback_rule_reactivates_quarantined_rule` |
| 15 | **风暴参数未校验**：`storm_window_sec <= 0`（负窗口把窗口拉到未来）、`NaN`；`storm_ratio > 1 / < 0 / NaN`；`storm_min = 0`/`True`/`1.0` 均静默进入计算；`blocks > 0` 守卫（占比 0.0 且零 BLOCK 不触发）未文档化 | 新增 `_require_storm_params`（窗口 > 0 有限、ratio ∈ [0,1] 有限、min ≥ 1 的 `int` 非 `bool`，否则 `ValueError`）与 `RATIO_EPS = 1e-9` 容差口径；§5.7/§8/§9 明确 `blocks >= 1` 与闭区间 `[now - window, now]`；`test_detect_incidents_parameter_validation` 覆盖 19 个非法值 |
| 16 | `backfill_decisions` 撞键失控：当 `'auto-' + txn_id` 已被其他交易占用时，裸 `sqlite3.IntegrityError` 抛出，且此前已插入的自动决策留在未提交事务里（之后任意 commit 落下部分补记） | 逐条预检 `decision_id` 撞键 → `DuplicateDecision`；`SAVEPOINT` 整批回滚（一条也不保留）；清障后重试成功；测试 `test_backfill_decisions_collision_rolls_back` |
| 17 | **`IntegrityError` 翻译过宽**：初版 `ingest_transaction`/`decide`/`create_incident` 用 `except sqlite3.IntegrityError: raise Duplicate*`——任何 `CHECK` 违例或触发器中止都被误报为「重复」，排障误导且掩盖数据损坏 | 改为写入前显式 `SELECT` 预检重复并抛对应 `Duplicate*`；写入块 `except Exception: ROLLBACK TO SAVEPOINT; RELEASE; raise` 原样重抛；故障注入测试验证得到的是 `sqlite3.IntegrityError`（非重复类异常） |
| 18 | 确定性未定义：`backfill_decisions` 返回顺序、`detect_incidents` 排序与各查询 `ORDER BY`、`replay_decisions` 处理顺序、`incident_actions` 顺序、返回 dict 键序均未写入题面 | §2.3 固定 6 类返回 dict 键序；§7 汇总 5 条 `ORDER BY ... ASC` 与 `(kind, key)` 排序；`validate_structure.py` 静态核对 5 条 `ORDER BY` 短语；测试 `list(out.keys())` 与顺序断言锁定 |
| 19 | 初版交付证据不足：仅 14 条测试、3 个变异体、`audit_record.json` 为 pending；无 `environment/`、`LICENSE`、`docs/{PROVENANCE,model-trial,anti-cheat-audit,dag}.md`、`docs/run-telemetry.jsonl`、`.github/workflows/ci.yml`、`README.md` AC 对照；`run.sh` 不写 `docs/test-results.txt`；`validate_structure.py` 只查 6 个键，不校 instruction 符号/反作弊/变异/遥测 | 扩充为 **73 条测试**（14 条包级 + 59 条行为/边界/对抗，autouse 禁网夹具）、**109 个语义变异体**全部被杀（`docs/mutation_report.json` 记录每个变异体失败用例）、**7 项反作弊审计**（`docs/anti-cheat-audit.md`）、洁净室模型试做（637 行 / 73 passed，`docs/model-trial.md`）、`environment/`、`LICENSE`、`docs/{PROVENANCE,model-trial,anti-cheat-audit,dag}.md`、`docs/run-telemetry.jsonl`、`.github/workflows/ci.yml`、README AC 1:1 对照全量补齐；`run.sh` 脱敏写 `docs/test-results.txt`；`validate_structure.py` 每次 gate 复核全部静态不变量 |

## 评测维度加固（新增覆盖）

- **边界值**：`weight` 1 / 100 接受，0 / 101 / -1 / `True` / `1.0` / `"5"` / `None` → `InvalidWeight`；`threshold_cents` 0 接受，-1 / `True` / `1.0` / `"1"` → `ValueError`；`amount_cents` 0 接受，-1 / `True` / `1.0` / `"1"` → `InvalidAmount`；`evaluate` 负数不抛（0 命中）；分数带 39→ALLOW、40→REVIEW、79→REVIEW、80→BLOCK；阈值等号命中、`threshold - 1` 不命中；黑名单 TTL 恰好 86400 有效、86400.01 过期；风暴 `total == storm_min`、`3/5 == 0.6`、`5/8` 触发、`3/6`、`4/7` 不触发；窗口闭区间两端计入、`4001.99` 与 `now + 0.01` 不计入；重放半开 `[from_ts, to_ts)` 与空区间/逆序区间全 0。
- **类型 / 浮点矩阵**：`bool`（`True`/`False`）对 `weight`/`threshold_cents`/`amount_cents`/`now`/`to_version`/风暴参数全部拒绝；`NaN`/`Inf`/`-Inf` 对 15 个入口的 `now` 型实参全部 `ValueError` 且零写入；空白 ID（`""`、`"   "`、`"\t\n"`、`" \u3000 "`）与非 `str`（`None`、`123`、`b"x"`）对 12 个 ID 位全部 `ValueError`；`" R1 "` 与 `"R1"` 原样存储且互不相等。
- **异常优先级**：`register_rule`（`rule_id` → `name` → `InvalidWeight` → `threshold` → `now`）、`decide`（`InvalidAmount` 先于 `DuplicateDecision`，空白 `decision_id` 先于 `InvalidAmount`）、`rollback_rule`（`to_version` 类型 → `now` → `UnknownRule` → `VersionNotFound` → `InvalidRollback`）逐项断言。
- **事务 / 幂等**：`init_db` 重复调用保留数据；`quarantine_rule` 幂等；`backfill_decisions` 两次调用第二次 `[]`；`rebuild_blacklist` 无变化不改版本、变化时 1→2→3→4→5 单调；`replay_decisions` 重复执行结果一致；8 条触发器 ABORT 回滚测试验证零残留与重试成功；失败调用后全表计数与行内容不变。
- **确定性**：参考解仅导入 `math, sqlite3, typing`；无时钟/随机/网络；无 f-string SQL；5 条 `ORDER BY ... ASC` 与 `findings.sort(key=(kind,key))` 固定；6 类返回 dict 键序固定；`incident_actions` 按 `action_id ASC`。
- **连接形态 / 只读**：`sqlite3.Row` 连接全流程可用；同文件双连接在 `commit()` 后互相可见；`evaluate`/`detect_incidents`/`is_blacklisted`/`recovery_report` 调用前后 `conn.total_changes` 不变且不留未提交事务。
- **反作弊 / 静态**：75 个夹具字面量（`fx_` 前缀）在参考解中 0 命中；凭证形态 0 命中；starter 为 192 字节 `NotImplementedError` 桩；空提交必失败（`run.sh` 第 2/7 步）。
