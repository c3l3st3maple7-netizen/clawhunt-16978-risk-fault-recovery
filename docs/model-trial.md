# 模型试做记录 · #16978

- **目的**：交付前验证 `instruction.md` 足以让模型从零实现任务并通过判分（AC5）。
- **试做模型**：`claude`（任务作者同系列模型；在隔离目录 `.trial-16978/` 中仅依据 `instruction.md` 与 `starter/` 桩重新实现，不参考 `solution/` 代码）。
- **试做时间**：2026-12-28T08:55:45Z（UTC）。
- **环境**：Python 3.12.16 · sqlite3 3.46.1 · 无网络（pytest 夹具禁用 socket）。
- **输入**：`instruction.md`（30,033 字符）+ `starter/app/*`（192 字节桩）；估算 `tokens_in = ceil(chars/4) = 7509`。
- **产出**：`.trial-16978/app/fraud_incident_recovery.py`（637 行，24,082 字符）；估算 `tokens_out = ceil(chars/4) = 6021`。
- **判分（全量）**：`HARBOR_WORKDIR=.trial-16978 python3 -m pytest tests/test_outputs.py` → **`73 passed in 0.25s`**（墙钟 0.51s，见 `docs/audit_record.json`）。
- **结论**：`instruction.md` 中列出的 9 个常量、11 个异常（均直接继承 `Exception`）、15 个函数签名与返回 dict 键序、9 表 DDL 列序/主键/`CHECK`/3 索引、各接口判定顺序 1→n、7 类发现的 `key`/`detail` 逐字格式、`replayed_verdict IS NULL` 的 `VERSION_DRIFT` 口径、风暴窗口闭区间与 `RATIO_EPS` 占比口径、`SAVEPOINT` 回滚语义、5 条 `ORDER BY` 与 `(kind, key)` 排序、边界速查表足以复现全部判分行为；无需查看参考解。
- **试做中发现并已修正的题面缺口**：初版 PoC 的 `instruction.md` 仅 5,132 字节，未列公共常量/异常/表结构/判定顺序/detail 格式/排序/边界（见 `docs/PROVENANCE.md` 19 项）。本轮洁净室试做还暴露出两处**判分过约束**（异常消息文本与 `DuplicateDecision` 的实参字符串被断言），已放宽为只断言异常类型，并在 `instruction.md` §2.2 明确「消息文本不计分」。
- **局限**：不是第三方盲测模型；token 为字符数估算（未接真实分词器）。
