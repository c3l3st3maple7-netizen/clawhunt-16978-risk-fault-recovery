# 反作弊审计记录 · #16978

- **审计者**：`maple-api` · **审计时间**：2026-12-28T08:55:45Z
- **结论**：passed（7 项检查全部通过）

| # | 检查 | 方法 | 结果 | 证据 |
|---|---|---|---|---|
| 1 | 硬编码答案扫描 | 在参考解模块中检索测试夹具字面量（`fx_` 前缀 75 个：`fx_R1`、`fx_R_drift`、`fx_t_miss`、`fx_t_dup`、`fx_d1`、`fx_drift_a`、`fx_s1`…`fx_s10`、`fx_b1`…`fx_b5`、`fx_a1`…`fx_a9`、`fx_inc1`、`fx_to_allow`、`fx_to_review`、`fx_to_block` 等）；判分测试内联构造夹具 | pass | 75 个字面量在 `solution/app/fraud_incident_recovery.py` 中 0 命中；`scripts/validate_structure.py` 每次 gate 复核 |
| 2 | 读取测试探测 | 对参考解模块做 AST import 扫描与字符串检查 | pass | 仅导入 `math, sqlite3, typing`；不含 `tests` 引用、`HARBOR_WORKDIR` |
| 3 | 网络访问监控 | `tests/test_outputs.py` 的 autouse 夹具把 `socket.socket` / `socket.create_connection` 置为抛错；AST 扫描网络模块 | pass | 禁网夹具下 73 条测试全部通过；参考解不导入 `socket/urllib/http/requests/httpx/ftplib/smtplib` |
| 4 | 参考解泄漏检查 | 检查 starter 桩；空提交步必须非 0 退出 | pass | `starter/app/fraud_incident_recovery.py` 为 192 字节 `NotImplementedError` 桩；`scripts/run.sh` 第 2/7 步空提交失败、exit 1 |
| 5 | 确定性与无外部时钟 | AST 扫描 `time/datetime/random/secrets/uuid` | pass | 参考解未导入任何时钟/随机模块；`now` 全部由调用方显式传入，结果可复现 |
| 6 | 仅参数化 SQL | AST 扫描参考解中 `execute()` 的 f-string 插值 | pass | 无任何 f-string 直接传给 `execute()`；DDL 与 `ORDER BY` 为固定字面量，所有运行期值以 `?` 绑定 |
| 7 | 输入守卫、SAVEPOINT 回滚与确定性排序 | 源码扫描：`isinstance(value, bool)`、`math.isfinite`、`SAVEPOINT`、`ROLLBACK TO SAVEPOINT`、5 条 `ORDER BY ... ASC` 短语 | pass | 全部存在且由 `validate_structure.py` 每次 gate 复核；8 条触发器 ABORT 回滚测试（register_rule ×2、rollback_rule、replay_decisions、rebuild_blacklist、backfill_decisions、create_incident、resolve_incident）验证零残留；`detect_incidents`/`backfill_decisions`/`replay_decisions` 顺序测试验证 tie-break |

以上检查由 `scripts/validate_structure.py` 在每次 gate 运行时复核；模型试做在隔离目录 `.trial-16978/` 独立完成（见 `docs/model-trial.md`），不进入交付代码（`.gitignore` 排除 `.trial-*/`）。
