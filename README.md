# Harbor 任务环境 · #16978 反欺诈决策服务故障诊断与恢复：规则版本漂移检出、隔离回滚、决策重放、黑名单重建与事故闭环

- 类型：故障诊断与恢复 · 领域：风控反欺诈 · 难度：expert · 超长程（Ultra Long Horizon，估算 18h / 72h 窗口）
- 运行时：Python 3.12.16 + SQLite（标准库 `sqlite3` 单文件），**无网络、无第三方运行期依赖**
- 入口：`sh scripts/run.sh`（版本 → 结构校验 → 空提交必失败 → 参考解注入 → 变异测试 → 参考解 pytest -v → ruff → mypy）

## 目录（1:1 文件清单）

| 路径 | 说明 |
|---|---|
| `task.yaml` | Harbor 任务定义（id=16978、expert、harbor、grading：reference_must_pass / empty_must_fail / min_kill_rate 1.0） |
| `instruction.md` | 完整任务说明（30,033 字符：9 常量 / 11 异常 / 15 函数签名与返回键序、9 表 DDL + CHECK + 3 索引、各接口判定顺序 1→n、7 类发现的 detail 格式、排序与 tie-break、SAVEPOINT 原子性、边界速查表、8 个数值/状态示例、判分） |
| `milestones.json` | 6 个里程碑拆解、`depends_on` + 显式 `edges`（6 条）、每里程碑检查点/检查命令/估算分钟、遥测 8 字段与 `log_path` |
| `docs/dag.md` | 依赖图（Mermaid）+ 里程碑检查点表 + 遥测说明 |
| `environment/README.md` | 运行时/网络/依赖说明与复现步骤 |
| `environment/requirements-dev.txt` | 仅判分工具：`pytest>=8`、`ruff>=0.5`、`mypy>=1.10`、`PyYAML>=6.0` |
| `environment/check_env.py` | 运行时自检（Python ≥ 3.12、SQLite ≥ 3.35、关键文件与判分工具齐全） |
| `starter/app/{__init__,fraud_incident_recovery}.py` | 空提交骨架（192 字节 `NotImplementedError` 桩） |
| `solution/solve.sh` + `solution/app/{__init__,fraud_incident_recovery}.py` | 参考解注入脚本与完整参考实现（681 行） |
| `tests/test_outputs.py` | 判分测试（73 条：14 条包级检查 + 59 条行为/边界/对抗性用例，含禁网夹具与触发器故障注入） |
| `scripts/run.sh` | 一键 gates（`100755`），结果脱敏写入 `docs/test-results.txt` |
| `scripts/validate_structure.py` | 结构/DAG/遥测/审计/许可/变异/确定性/参数化 SQL/输入守卫/排序/夹具字面量静态校验 |
| `scripts/mutation_check.py` | 变异测试：109 个语义变异体全部被杀 → `docs/mutation_report.json` |
| `scripts/run_milestones.py` | 按拓扑序回放里程碑检查并写 `docs/run-telemetry.jsonl` |
| `docs/SOURCES.md` / `docs/PROVENANCE.md` / `LICENSE` | 来源与授权说明、可追溯与对抗性 QA 加固记录、授权全文 |
| `docs/audit_record.json` / `docs/model-trial.md` / `docs/anti-cheat-audit.md` | 模型试做（completed/passed）与反作弊审计（7 项 pass） |
| `docs/test-results.txt` / `docs/mutation_report.json` / `docs/run-telemetry.jsonl` | 实测产物（每次 gate 重新生成） |
| `.github/workflows/ci.yml` | GitHub Actions：Python 3.12 上跑 `check_env.py` + `sh scripts/run.sh` + 遥测回放 |
| `.gitignore` | 排除缓存、venv、试做目录（`.trial-*/`）、临时 DB |

## 复现（干净环境）

```sh
python3 -m venv .venv && . .venv/bin/activate
python -m pip install -r environment/requirements-dev.txt
python environment/check_env.py
sh scripts/run.sh
python3 scripts/run_milestones.py
```

退出码 0 且最后一行输出 `ALL GATES PASSED` 表示环境可稳定复现（`docs/test-results.txt` 保存已脱敏原样输出）。

## 实测结果（Python 3.12.16，见 `docs/test-results.txt`）

- 结构校验：`ok: true`（6 milestones / 6 dag_edges / acyclic / telemetry_rows 6 / mutants 109）
- 空提交：退出码非 0（starter 桩全部行为用例失败）
- 参考解：`73 passed`
- 变异测试：**109/109 killed，kill_rate 1.0**（`docs/mutation_report.json` 记录每个变异体的失败用例）
- `ruff`：`All checks passed!` · `mypy`：`Success: no issues found in 2 source files`
- 模型试做（洁净室，仅依据 `instruction.md` + `starter/`）：`73 passed`（637 行 / 24,082 字符，tokens 估算 in 7509 / out 6021，见 `docs/audit_record.json`）

## 验收标准（AC）1:1 对照

| # | 验收标准 | 交付物 / 机制 | 测试 / 证据 |
|---|---|---|---|
| 1 | 一个 Harbor 任务环境「风控反欺诈·故障诊断与恢复」：任务说明、环境、参考解、判分测试齐全，环境可稳定复现 | `task.yaml`、`instruction.md`、`environment/`、`solution/`、`tests/`、`scripts/run.sh`（100755） | `test_task_yaml_and_layout`、`test_environment_manifest`、`test_environment_self_check`、`test_instruction_documents_public_api`；`sh scripts/run.sh` 退出 0 |
| 2 | 参考解通过判分，空提交不通过 | `solution/solve.sh` 注入参考实现；starter 为 `NotImplementedError` 桩 | `scripts/run.sh` 第 2/7 步（空提交 exit 1）与第 5/7 步（参考解 73 passed） |
| 3 | 测试经变异测试验证并附结果 | `scripts/mutation_check.py` 109 个语义变异体 → `docs/mutation_report.json`（含每个变异体失败用例） | `test_mutation_report`（mutants 109, killed 109, kill_rate 1.0, invalid []） |
| 4 | 附里程碑拆解、依赖图、各里程碑检查点 | `milestones.json`（6 里程碑 + 6 条显式 `edges`）、`docs/dag.md`（Mermaid）、`docs/run-telemetry.jsonl`（6 行 8 字段） | `test_milestones_dag`、`test_telemetry_records`、`scripts/run_milestones.py` 6/6 exit 0 |
| 5 | 交付前完成一次模型试做与反作弊审计并附记录 | `docs/audit_record.json`、`docs/model-trial.md`、`docs/anti-cheat-audit.md` | `test_audit_record_schema`（completed/passed、tokens、7 项检查全 pass） |
| 6 | 附来源与授权说明 | `docs/SOURCES.md`、`docs/PROVENANCE.md`、`LICENSE` | `test_sources_license`（原创/AI 训练/授权/许可/不含任何真实生产数据；LICENSE 含 AI training/evaluation/modify/redistribute） |

## 任务实现摘要（参考解 · `app/fraud_incident_recovery.py`）

- **表结构**：9 表 `CREATE TABLE IF NOT EXISTS`（`rules`、`rule_versions`、`transactions`、`decisions`、`blacklist_source`、`blacklist_cache`、`incidents`、`incident_actions`、`meta`）+ 3 索引（`idx_decisions_txn`、`idx_decisions_decided_at`、`idx_incident_actions_incident`）；全表 `CHECK`（ID 去空白非空、`weight BETWEEN 1 AND 100`、`threshold_cents >= 0`、`amount_cents >= 0`、`score >= 0`、`verdict IN ('ALLOW','REVIEW','BLOCK')`、`rule_version >= 0`、`replayed_score >= 0`、状态枚举 `ACTIVE/QUARANTINED` 与 `OPEN/RESOLVED`、`action IN ('OPENED','RESOLVED')`）。`decisions` 含 `replayed_verdict / replayed_score / replayed_at`。
- **校验**：所有 ID `isinstance(str)` 且 `strip() != ""`（原样存储不裁剪）；所有时间戳有限数非 `bool`（拒 `NaN/Inf`）；`weight` 为 1..100 的 `int`（`bool` 拒绝 → `InvalidWeight`）；`threshold_cents` 非负 `int`；`amount_cents` 非负 `int`（→ `InvalidAmount`）；`to_version` `int` 非 `bool`；风暴参数 `storm_window_sec > 0`、`storm_ratio ∈ [0,1]`、`storm_min ≥ 1`。异常优先级逐函数写明。
- **评分**：`evaluate` 只读，Σ 命中 ACTIVE 规则（`amount_cents >= threshold_cents` 含等号）的 `weight`；`>=80 BLOCK`、`>=40 REVIEW`、否则 `ALLOW`；`rule_version` 取 ACTIVE 规则最大版本（无规则 0；隔离的 QUARANTINED 不计分不参与版本号）。
- **规则生命周期**：`register_rule` 首版 1、改版 +1 并写 `rule_versions`（首次也写）、重新激活 QUARANTINED；`quarantine_rule` 置 `QUARANTINED`（幂等，更新 `updated_at`）；`rollback_rule` 先查规则（`UnknownRule`）→ 历史（`VersionNotFound`）→ `to_version >= current`（`InvalidRollback`），把历史 `name/weight/threshold_cents` 复制为 `current + 1` 的 ACTIVE 版本并写历史。
- **决策与补记**：`ingest_transaction`/`decide` 重复预检（`DuplicateTransaction`/`DuplicateDecision`）；`decide` 不要求交易存在、不向 `transactions` 插行；`backfill_decisions` 按 `txn_id ASC` 为无决策交易生成 `'auto-' + txn_id`（`evaluate` 当前规则），撞键整批回滚抛 `DuplicateDecision`，重复调用 `[]`。
- **事故发现**：`detect_incidents` 返回 `{kind, key, detail}` 列表并按 `(kind, key)` 升序：`RULE_DRIFT`（`"version {v}"`，仅 ACTIVE）、`MISSING_DECISION`（`"no decision"`）、`DUPLICATE_DECISION`（`"multiple decisions"`）、`VERSION_DRIFT`（`replayed_verdict IS NULL AND rule_version < max ACTIVE version`，`"{rv}<{cur}"`）、`BLACKLIST_STALE`（orphan → listed_at mismatch → expired 优先级，TTL 86400 严格 `>`）、`BLACKLIST_MISSING`（`"not cached"`）、`BLOCK_STORM`（闭区间窗口 `[now-3600, now]`、`total >= 5`、`blocks >= 1`、`blocks + 1e-9 >= ratio * total`，key `block_storm`，`"{blocks}/{total}"`）。
- **重放与黑名单**：`replay_decisions` 半开 `[from_ts, to_ts)`、按 `decision_id ASC` 重算并写 `replayed_verdict / replayed_score / replayed_at`（原 `score/verdict/rule_version` 不变），返回 `total/changed/to_allow/to_review/to_block`，幂等；`rebuild_blacklist` 以源库为真值统计 `added/refreshed/removed` 并仅在变化时 `blacklist_version += 1`，返回键序固定；`is_blacklisted` TTL `<= 86400` 含等号（负差值视为有效）。
- **事故闭环**：`create_incident` 写 `OPEN` + `OPENED` 动作；`resolve_incident` 依 `UnknownIncident → IncidentStateError → UnresolvedFindings → RESOLVED + resolved_at + RESOLVED 动作`；`recovery_report` 返回 8 个计数（`findings = len(detect_incidents(conn, now))`）。
- **原子性**：所有写入函数以 `SAVEPOINT` 包裹，失败 `ROLLBACK TO SAVEPOINT` + `RELEASE` 后重抛（触发器 `RAISE(ABORT)` 故障注入逐函数验证零残留、清障后重试成功）。

## 已知范围与限制

- 本任务为离线环境（SQLite 单文件、无网络），不考核多进程写并发或分布式锁；并发安全依赖 SQLite 事务语义。
- 仅提供 Python 3.12 目标环境（CI 与本地均为 3.12.x）。
- `now` 由调用方传入，不校验单调递增；调用方须保证时间来源可信。
- 异常消息文本不计分（仅异常类型与状态判定）；`detect_incidents` 的 `detail` 文本与 `key` 格式是契约的一部分并被测试锁定。
- 模型试做由任务作者同系列模型在隔离目录 `.trial-16978/` 完成，非第三方盲测；token 数为字符数/4 估算。
