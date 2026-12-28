# 里程碑拆解与依赖图 · #16978 反欺诈决策服务故障诊断与恢复

## 依赖图（Mermaid）

```mermaid
graph TD
  M1["M1 环境与表结构骨架<br/>check_env.py + validate_structure.py"]
  M2["M2 规则登记、评分、交易与决策落库、补记<br/>pytest -k 'register_rule or evaluate or ingest or decide or backfill'"]
  M3["M3 七类事故发现、detail 格式、排序与边界<br/>pytest -k 'detect or drift or storm'"]
  M4["M4 规则隔离与回滚<br/>pytest -k 'quarantine or rollback'"]
  M5["M5 决策重放、黑名单重建与事故闭环<br/>pytest -k 'replay or blacklist or incident or report or end_to_end'"]
  M6["M6 判分测试、变异、审计与文档<br/>sh scripts/run.sh"]
  M1 --> M2
  M2 --> M3
  M3 --> M4
  M4 --> M5
  M4 --> M6
  M5 --> M6
```

## 里程碑与检查点

| 里程碑 | 依赖 | 检查点 | 检查命令 | 估算（分钟） |
|---|---|---|---|---|
| M1 环境与表结构骨架 | — | Python ≥ 3.12、SQLite ≥ 3.35、关键文件齐全；`validate_structure.py` 通过；9 表 DDL + CHECK + 3 索引、9 常量 / 11 异常 / 15 函数 | `python3 environment/check_env.py && python3 scripts/validate_structure.py` | 90 |
| M2 规则登记、评分、交易与决策落库、补记 | M1 | `weight` 1..100 与 `bool`/`NaN` 守卫、threshold 等号、score 39/40/79/80 等号、最大 ACTIVE 版本号、`Duplicate*` 与异常优先级、`backfill` 升序与撞键回滚、`SAVEPOINT` 原子性 | `python3 -m pytest tests/test_outputs.py -k 'register_rule or evaluate or ingest or decide or backfill' -q` | 90 |
| M3 七类事故发现、detail 格式、排序与边界 | M2 | RULE_DRIFT / MISSING_DECISION / DUPLICATE_DECISION / VERSION_DRIFT（已重放排除）/ BLACKLIST_STALE 三态优先级 / BLACKLIST_MISSING / BLOCK_STORM 占比与窗口等号边界、`(kind,key)` 升序、detail 逐字格式、风暴参数校验 | `python3 -m pytest tests/test_outputs.py -k 'detect or drift or storm' -q` | 90 |
| M4 规则隔离与回滚 | M3 | `UnknownRule`、`VersionNotFound`、`InvalidRollback`、`to_version` 类型、回滚生成 `current+1` 新版本并复制历史、旧版本保留、QUARANTINED 不参与评分且回滚可重新激活、触发器故障下原子回滚 | `python3 -m pytest tests/test_outputs.py -k 'quarantine or rollback' -q` | 90 |
| M5 决策重放、黑名单重建与事故闭环 | M4 | 重放半开区间与幂等、`replayed_verdict/replayed_score/replayed_at`、`changed/to_allow/to_review/to_block`、VERSION_DRIFT 消除、黑名单 `added/refreshed/removed/version` 单调、`is_blacklisted` TTL 等号、`UnresolvedFindings`/`IncidentStateError`、`recovery_report` 8 键、多步 SAVEPOINT 回滚 | `python3 -m pytest tests/test_outputs.py -k 'replay or blacklist or incident or report or end_to_end' -q` | 90 |
| M6 判分测试、变异、审计与文档 | M4, M5 | 空提交必失败、参考解 73 passed、109 个语义变异体全部被杀（kill_rate 1.0）、ruff/mypy 0、模型试做与反作弊审计 completed/passed、遥测 6/6 | `sh scripts/run.sh` | 150 |

依赖边（6 条）：M1→M2, M2→M3, M3→M4, M4→M5, M4→M6, M5→M6（与 `milestones.json` 的 `edges` 一致）。

## 遥测记录

`scripts/run_milestones.py` 按拓扑序回放每个里程碑的检查命令，并写出 `docs/run-telemetry.jsonl`；
每行包含 `milestone_id, timestamp, started_at, finished_at, wait_ms, tokens_in, tokens_out, agent_turns`
（另附 `check`, `exit_code`, `duration_ms`, `mode`）。回放为确定性 shell / pytest 工作，不调用 LLM，
因此 token 与 turn 计数为 0；`wait_ms` 记录检查前的外部等待（回放无等待，为 0）；
`started_at` / `finished_at` / `timestamp` 为真实 UTC 时间戳，`duration_ms` 为实测耗时。
