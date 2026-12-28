"""Grading tests for Harbor task #16978 (风控反欺诈 · 故障诊断与恢复).

Covers the package-level acceptance criteria (AC1-AC6) and the full behavioural contract of
app/fraud_incident_recovery.py: rule registration and version history, weighted scoring,
transaction/decision persistence, backfill, seven incident finding kinds with detail formats
and deterministic ordering, quarantine/rollback, decision replay, blacklist rebuild, incident
closure, SAVEPOINT rollback under injected trigger failures, CHECK constraints, type guards
(bool/NaN/Inf/blank IDs) and connection isolation.
"""
from __future__ import annotations

import ast
import importlib
import json
import os
import socket
import sqlite3
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
import yaml

TASK_ROOT = Path(__file__).resolve().parents[1]
WORKDIR = Path(os.environ.get("HARBOR_WORKDIR", TASK_ROOT / "solution")).resolve()
if str(WORKDIR) not in sys.path:
    sys.path.insert(0, str(WORKDIR))

fr: Any = importlib.import_module("app.fraud_incident_recovery")

REQUIRED_FILES = (
    "task.yaml", "instruction.md", "milestones.json", "README.md", "pyproject.toml", "LICENSE",
    "starter/app/__init__.py", "starter/app/fraud_incident_recovery.py",
    "solution/solve.sh", "solution/app/__init__.py", "solution/app/fraud_incident_recovery.py",
    "tests/test_outputs.py", "scripts/run.sh", "scripts/validate_structure.py",
    "scripts/mutation_check.py", "scripts/run_milestones.py",
    "environment/README.md", "environment/requirements-dev.txt", "environment/check_env.py",
    "docs/SOURCES.md", "docs/PROVENANCE.md", "docs/audit_record.json", "docs/mutation_report.json",
    "docs/run-telemetry.jsonl", "docs/test-results.txt", "docs/dag.md",
    "docs/model-trial.md", "docs/anti-cheat-audit.md",
    ".github/workflows/ci.yml", ".gitignore",
)
TELEMETRY_FIELDS = ("milestone_id", "timestamp", "started_at", "finished_at",
                    "wait_ms", "tokens_in", "tokens_out", "agent_turns")
PUBLIC_SYMBOLS = (
    # constants
    "REVIEW_SCORE", "BLOCK_SCORE", "BLACKLIST_TTL_SEC", "DEFAULT_STORM_WINDOW_SEC",
    "DEFAULT_STORM_RATIO", "DEFAULT_STORM_MIN", "RATIO_EPS", "AUTO_DECISION_PREFIX",
    "BLACKLIST_VERSION_KEY",
    # exceptions
    "InvalidWeight", "DuplicateTransaction", "InvalidAmount", "DuplicateDecision", "UnknownRule",
    "VersionNotFound", "InvalidRollback", "DuplicateIncident", "UnknownIncident",
    "IncidentStateError", "UnresolvedFindings",
    # functions
    "init_db", "register_rule", "evaluate", "ingest_transaction", "decide", "backfill_decisions",
    "detect_incidents", "quarantine_rule", "rollback_rule", "replay_decisions",
    "rebuild_blacklist", "is_blacklisted", "create_incident", "resolve_incident", "recovery_report",
    # tables, indexes, columns
    "rules", "rule_versions", "transactions", "decisions", "blacklist_source", "blacklist_cache",
    "incidents", "incident_actions", "meta",
    "idx_decisions_txn", "idx_decisions_decided_at", "idx_incident_actions_incident",
    "rule_id", "name", "weight", "threshold_cents", "version", "status", "updated_at",
    "recorded_at", "txn_id", "account_id", "amount_cents", "created_at", "decision_id", "score",
    "verdict", "rule_version", "decided_at", "replayed_verdict", "replayed_score", "replayed_at",
    "listed_at", "reason", "synced_at", "source_listed_at", "incident_id", "opened_at",
    "resolved_at", "action_id", "action", "detail", "at", "k", "v",
    # finding kinds / literals / return keys
    "RULE_DRIFT", "MISSING_DECISION", "DUPLICATE_DECISION", "VERSION_DRIFT", "BLACKLIST_STALE",
    "BLACKLIST_MISSING", "BLOCK_STORM", "block_storm", "ACTIVE", "QUARANTINED", "ALLOW", "REVIEW",
    "BLOCK", "OPEN", "RESOLVED", "OPENED", "blacklist_version", "auto-",
    "no decision", "multiple decisions", "not cached", "orphan", "listed_at mismatch", "expired",
    "version {version}", "{rule_version}<{current_version}", "3/5",
    "total", "changed", "to_allow", "to_review", "to_block", "added", "refreshed", "removed",
    "rules_active", "rules_quarantined", "open_incidents", "blacklist_cache", "findings",
    "fraud_incident_recovery",
)
INSTRUCTION_PHRASES = (
    "Python 3.12", "HARBOR_WORKDIR", "SQLite", "sqlite3", "参数化", "幂等", "ORDER BY",
    "SAVEPOINT", "ROLLBACK TO SAVEPOINT", "NaN", "Inf", "bool", "strip()", "CHECK",
    "CREATE TABLE IF NOT EXISTS", "PRAGMA table_info", "math.isfinite", "isinstance(value, bool)",
    "replayed_verdict IS NULL", "replayed_score", "86400", "3600", "0.6", "1e-9", "80", "40",
    "InvalidWeight", "DuplicateTransaction", "InvalidAmount", "DuplicateDecision", "UnknownRule",
    "VersionNotFound", "InvalidRollback", "DuplicateIncident", "UnknownIncident",
    "IncidentStateError", "UnresolvedFindings",
)
FORBIDDEN_IMPORTS = {"socket", "urllib", "http", "requests", "httpx", "ftplib", "smtplib"}
NON_DETERMINISTIC_IMPORTS = {"time", "datetime", "random", "secrets", "uuid"}
FIXTURE_LITERALS = (
    "fx_R1", "fx_R2", "fx_R3", "fx_R4", "fx_R_drift",
    "fx_R_new", "fx_R_ok", "fx_R_q", "fx_a1", "fx_a2",
    "fx_a3", "fx_a4", "fx_a5", "fx_a9", "fx_acct_ws",
    "fx_allow", "fx_b1", "fx_b2", "fx_b3", "fx_b4",
    "fx_b5", "fx_block", "fx_d1", "fx_d1b", "fx_d2",
    "fx_d3", "fx_d_auto", "fx_d_dup", "fx_d_keep", "fx_drift_a",
    "fx_drift_b", "fx_drift_c", "fx_inc1", "fx_inc2", "fx_inc3",
    "fx_inc_new", "fx_keep", "fx_review", "fx_rule_ws", "fx_s1",
    "fx_s10", "fx_s2", "fx_s3", "fx_s4", "fx_s5",
    "fx_s6", "fx_s7", "fx_s8", "fx_s9", "fx_t0",
    "fx_t05", "fx_t06", "fx_t07", "fx_t08", "fx_t09",
    "fx_t1", "fx_t10", "fx_t2", "fx_t3", "fx_t4",
    "fx_t_a", "fx_t_b", "fx_t_c", "fx_t_c1", "fx_t_c2",
    "fx_t_dup", "fx_t_dup1", "fx_t_dup2", "fx_t_miss", "fx_t_other",
    "fx_t_r", "fx_t_ws", "fx_to_allow", "fx_to_block", "fx_to_review",
)
GATE_RUN = os.environ.get("HARBOR_GATE_RUN") == "1"
BOOTSTRAP = os.environ.get("HARBOR_TELEMETRY_BOOTSTRAP") == "1"
MUTATION_RUN = os.environ.get("HARBOR_MUTATION_RUN") == "1"

SOLUTION_ORDER_PHRASES = (
    "ORDER BY r.rule_id ASC",
    "ORDER BY t.txn_id ASC",
    "ORDER BY txn_id ASC",
    "ORDER BY decision_id ASC",
    "ORDER BY account_id ASC",
)


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def blocked(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("network is disabled for this Harbor task")

    monkeypatch.setattr(socket, "socket", blocked)
    monkeypatch.setattr(socket, "create_connection", blocked)


def _db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    fr.init_db(conn)
    return conn


def _kinds(findings: list[dict[str, str]]) -> list[tuple[str, str]]:
    return [(f["kind"], f["key"]) for f in findings]


def _count(conn: sqlite3.Connection, table: str) -> int:
    return int(conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])


def _columns(conn: sqlite3.Connection, table: str) -> list[str]:
    return [str(r[1]) for r in conn.execute(f"PRAGMA table_info({table})").fetchall()]


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module.split(".")[0])
    return names


# -- package-level checks (AC1 / AC3 / AC4 / AC5 / AC6) ----------------------
def test_task_yaml_and_layout() -> None:
    meta = yaml.safe_load((TASK_ROOT / "task.yaml").read_text(encoding="utf-8"))
    assert meta["format"] == "harbor"
    assert str(meta["id"]) == "16978"
    assert meta["grading"]["reference_must_pass"] is True
    assert meta["grading"]["empty_must_fail"] is True
    assert float(meta["grading"]["min_kill_rate"]) == 1.0
    for rel in REQUIRED_FILES:
        if (GATE_RUN or BOOTSTRAP) and rel in ("docs/test-results.txt", "docs/mutation_report.json",
                                               "docs/run-telemetry.jsonl"):
            continue
        assert (TASK_ROOT / rel).exists(), rel
    assert (os.stat(TASK_ROOT / "scripts" / "run.sh").st_mode & 0o777) == 0o755
    assert os.access(TASK_ROOT / "solution" / "solve.sh", os.X_OK)
    assert len((TASK_ROOT / "instruction.md").read_text(encoding="utf-8")) >= 8000
    assert (TASK_ROOT / "environment" / "README.md").read_text(encoding="utf-8").strip()


def test_milestones_dag() -> None:
    ms = json.loads((TASK_ROOT / "milestones.json").read_text(encoding="utf-8"))
    nodes = {n["id"]: n for n in ms["milestones"]}
    assert len(nodes) >= 5
    assert {"M1", "M6"} <= set(nodes)
    for node in nodes.values():
        assert node["checkpoint"] and node["check"]
        assert all(dep in nodes for dep in node["depends_on"])
    derived_edges = {(dep, k) for k, v in nodes.items() for dep in v["depends_on"]}
    explicit_edges = {(e["from"], e["to"]) for e in ms["edges"]}
    assert explicit_edges == derived_edges, "edges must match depends_on"
    indeg = {k: len(v["depends_on"]) for k, v in nodes.items()}
    children: dict[str, list[str]] = {k: [] for k in nodes}
    for k, v in nodes.items():
        for dep in v["depends_on"]:
            children[dep].append(k)
    stack = [k for k, d in indeg.items() if d == 0]
    visited = 0
    while stack:
        cur = stack.pop()
        visited += 1
        for nxt in children[cur]:
            indeg[nxt] -= 1
            if indeg[nxt] == 0:
                stack.append(nxt)
    assert visited == len(nodes)
    fields = " ".join(ms["telemetry"]["fields"]).lower()
    for need in ("milestone_id", "timestamp", "started_at", "finished_at", "wait_ms", "token"):
        assert need in fields, need
    assert ms["telemetry"]["log_path"] == "docs/run-telemetry.jsonl"


def test_telemetry_records() -> None:
    if MUTATION_RUN:
        return
    ms = json.loads((TASK_ROOT / "milestones.json").read_text(encoding="utf-8"))
    telemetry_path = TASK_ROOT / "docs" / "run-telemetry.jsonl"
    if (GATE_RUN or BOOTSTRAP) and not telemetry_path.exists():
        return
    lines = [json.loads(line) for line in telemetry_path.read_text(encoding="utf-8").splitlines()
             if line.strip()]
    ids = {m["id"] for m in ms["milestones"]}
    if not GATE_RUN and not BOOTSTRAP:
        assert len(lines) == len(ids)
        assert {row["milestone_id"] for row in lines} == ids
    for row in lines:
        for field in TELEMETRY_FIELDS:
            assert field in row, field
        for field in ("tokens_in", "tokens_out", "agent_turns"):
            assert isinstance(row[field], int) and row[field] >= 0
        assert isinstance(row["wait_ms"], int) and row["wait_ms"] >= 0
        assert datetime.fromisoformat(str(row["started_at"]).replace("Z", "+00:00"))
        assert datetime.fromisoformat(str(row["finished_at"]).replace("Z", "+00:00"))
        assert datetime.fromisoformat(str(row["timestamp"]).replace("Z", "+00:00"))
        assert isinstance(row.get("exit_code"), int)


def test_mutation_report() -> None:
    if MUTATION_RUN:
        return
    report = json.loads((TASK_ROOT / "docs" / "mutation_report.json").read_text(encoding="utf-8"))
    assert report["task_id"] == "16978"
    assert report["mutants"] >= 15
    assert report["killed"] == report["mutants"] and report["kill_rate"] == 1.0
    assert report.get("invalid") == []
    assert all(r["status"] == "killed" for r in report["results"])
    assert len({r["label"] for r in report["results"]}) == report["mutants"]
    assert all(r.get("description") and r.get("module") for r in report["results"])
    assert all(r.get("failed_tests") for r in report["results"])
    assert report.get("python", "").startswith("3.12")


def test_audit_record_schema() -> None:
    audit = json.loads((TASK_ROOT / "docs" / "audit_record.json").read_text(encoding="utf-8"))
    assert audit["task_id"] == "16978"
    trial = audit["model_trial"]
    assert trial["status"] == "completed"
    assert trial["result"] == "passed"
    assert trial["run_at"]
    assert trial["duration_sec"] > 0
    assert trial["tokens_in"] > 0 and trial["tokens_out"] > 0
    assert "passed" in trial["pytest"]
    assert trial.get("notes")
    anti = audit["anti_cheat"]
    assert anti["status"] == "passed"
    assert len(anti["checks"]) >= 5
    assert all(c["result"] == "pass" and c["method"] for c in anti["checks"])


def test_sources_license() -> None:
    text = (TASK_ROOT / "docs" / "SOURCES.md").read_text(encoding="utf-8")
    for kw in ("原创", "AI 训练", "授权", "许可", "不含任何真实生产数据"):
        assert kw in text, kw
    lic = (TASK_ROOT / "LICENSE").read_text(encoding="utf-8")
    for kw in ("AI", "training", "evaluation", "modify", "redistribute"):
        assert kw.lower() in lic.lower(), kw
    prov = (TASK_ROOT / "docs" / "PROVENANCE.md").read_text(encoding="utf-8")
    assert "16978" in prov and "原创" in prov


def test_instruction_documents_public_api() -> None:
    text = (TASK_ROOT / "instruction.md").read_text(encoding="utf-8")
    assert len(text) >= 8000
    for sym in PUBLIC_SYMBOLS:
        assert sym in text, sym
    for phrase in INSTRUCTION_PHRASES:
        assert phrase in text, phrase


def test_environment_manifest() -> None:
    readme = (TASK_ROOT / "environment" / "README.md").read_text(encoding="utf-8")
    req = (TASK_ROOT / "environment" / "requirements-dev.txt").read_text(encoding="utf-8")
    for kw in ("3.12", "无网络", "no network"):
        assert kw in readme, kw
    for pkg in ("pytest", "ruff", "mypy", "PyYAML"):
        assert pkg.lower() in req.lower(), pkg
    ci = (TASK_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "scripts/run.sh" in ci and "3.12" in ci and "run_milestones.py" in ci


def test_environment_self_check() -> None:
    proc = subprocess.run([sys.executable, "environment/check_env.py"], cwd=TASK_ROOT,
                          capture_output=True, text=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    info = json.loads(proc.stdout.strip().splitlines()[-1])
    assert info["ok"] is True
    assert info["python"].startswith("3.12")


def test_readme_documents_delivery() -> None:
    readme = (TASK_ROOT / "README.md").read_text(encoding="utf-8")
    assert "16978" in readme
    for n in range(1, 7):
        assert f"| {n} |" in readme, f"AC row {n} missing"
    assert "ALL GATES PASSED" in readme


def test_no_network_dependencies() -> None:
    modules = [p for p in (WORKDIR / "app").glob("*.py") if p.name != "__init__.py"]
    assert len(modules) >= 1
    for mod in modules:
        imports = _imports(mod)
        assert not imports & FORBIDDEN_IMPORTS, mod.name
        assert not imports & NON_DETERMINISTIC_IMPORTS, mod.name
        text = mod.read_text(encoding="utf-8")
        assert "HARBOR_WORKDIR" not in text, mod.name
        assert "import test" not in text, mod.name


def test_starter_is_stub() -> None:
    stub = (TASK_ROOT / "starter" / "app" / "fraud_incident_recovery.py").read_text(encoding="utf-8")
    assert "NotImplementedError" in stub and len(stub) < 600
    for sym in ("def register_rule", "def detect_incidents", "class InvalidWeight"):
        assert sym not in stub, sym


def test_test_results_artifact() -> None:
    if GATE_RUN or BOOTSTRAP or MUTATION_RUN:
        return
    text = (TASK_ROOT / "docs" / "test-results.txt").read_text(encoding="utf-8")
    assert "ALL GATES PASSED" in text
    assert "passed" in text
    assert "/workspace" not in text and "bounty-work" not in text
    assert "FAIL:" not in text


def test_reference_module_safety() -> None:
    path = TASK_ROOT / "solution" / "app" / "fraud_incident_recovery.py"
    text = path.read_text(encoding="utf-8")
    for literal in FIXTURE_LITERALS:
        assert literal not in text, literal
    for marker in ("ghp_", "github_pat_", "AKIA", "-----BEGIN", "PRIVATE KEY"):
        assert marker not in text, marker
    assert "isinstance(value, bool)" in text
    assert "math.isfinite" in text
    assert "ROLLBACK TO SAVEPOINT" in text
    assert "SAVEPOINT" in text
    assert "?" in text
    for phrase in SOLUTION_ORDER_PHRASES:
        assert phrase in text, phrase
    tree = ast.parse(text)
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr == "execute" and node.args
                and isinstance(node.args[0], ast.JoinedStr)):
            raise AssertionError("solution interpolates an f-string into SQL")


# -- constants, exceptions, public surface -----------------------------------
def test_public_constants_and_surface() -> None:
    assert fr.REVIEW_SCORE == 40 and type(fr.REVIEW_SCORE) is int
    assert fr.BLOCK_SCORE == 80 and type(fr.BLOCK_SCORE) is int
    assert fr.BLACKLIST_TTL_SEC == 86400.0 and isinstance(fr.BLACKLIST_TTL_SEC, float)
    assert fr.DEFAULT_STORM_WINDOW_SEC == 3600.0 and isinstance(fr.DEFAULT_STORM_WINDOW_SEC, float)
    assert fr.DEFAULT_STORM_RATIO == 0.6 and isinstance(fr.DEFAULT_STORM_RATIO, float)
    assert fr.DEFAULT_STORM_MIN == 5 and type(fr.DEFAULT_STORM_MIN) is int
    assert fr.RATIO_EPS == 1e-9 and isinstance(fr.RATIO_EPS, float)
    assert fr.AUTO_DECISION_PREFIX == "auto-"
    assert fr.BLACKLIST_VERSION_KEY == "blacklist_version"
    for exc in (fr.InvalidWeight, fr.DuplicateTransaction, fr.InvalidAmount, fr.DuplicateDecision,
                fr.UnknownRule, fr.VersionNotFound, fr.InvalidRollback, fr.DuplicateIncident,
                fr.UnknownIncident, fr.IncidentStateError, fr.UnresolvedFindings):
        assert issubclass(exc, Exception)
        assert exc.__bases__ == (Exception,)
    assert not issubclass(fr.InvalidWeight, ValueError)
    assert not issubclass(fr.InvalidAmount, ValueError)
    for fn in ("init_db", "register_rule", "evaluate", "ingest_transaction", "decide",
               "backfill_decisions", "detect_incidents", "quarantine_rule", "rollback_rule",
               "replay_decisions", "rebuild_blacklist", "is_blacklisted", "create_incident",
               "resolve_incident", "recovery_report"):
        assert callable(getattr(fr, fn)), fn


# -- schema / init_db --------------------------------------------------------
EXPECTED_COLUMNS = {
    "rules": ["rule_id", "name", "weight", "threshold_cents", "version", "status", "updated_at"],
    "rule_versions": ["rule_id", "version", "name", "weight", "threshold_cents", "recorded_at"],
    "transactions": ["txn_id", "account_id", "amount_cents", "created_at"],
    "decisions": ["decision_id", "txn_id", "account_id", "amount_cents", "score", "verdict",
                  "rule_version", "decided_at", "replayed_verdict", "replayed_score", "replayed_at"],
    "blacklist_source": ["account_id", "listed_at", "reason"],
    "blacklist_cache": ["account_id", "synced_at", "source_listed_at"],
    "incidents": ["incident_id", "opened_at", "resolved_at", "status"],
    "incident_actions": ["action_id", "incident_id", "action", "detail", "at"],
    "meta": ["k", "v"],
}


def test_init_db_creates_tables_columns_indexes() -> None:
    conn = sqlite3.connect(":memory:")
    fr.init_db(conn)
    tables = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert set(EXPECTED_COLUMNS) <= tables
    for table, cols in EXPECTED_COLUMNS.items():
        assert _columns(conn, table) == cols, table
    indexes = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'index'")}
    assert {"idx_decisions_txn", "idx_decisions_decided_at", "idx_incident_actions_incident"} <= indexes
    assert _count(conn, "meta") == 0


def test_init_db_idempotent_preserves_data() -> None:
    conn = sqlite3.connect(":memory:")
    fr.init_db(conn)
    fr.init_db(conn)
    fr.register_rule(conn, "fx_R1", "amount-10k", 30, 10000, 0.0)
    fr.ingest_transaction(conn, "fx_t1", "fx_a1", 20000, 0.0)
    decision = fr.decide(conn, "fx_d1", "fx_t1", "fx_a1", 20000, 10.0)
    fr.create_incident(conn, "fx_inc1", 20.0)
    for _ in range(3):
        fr.init_db(conn)
    assert decision == {"decision_id": "fx_d1", "score": 30, "verdict": "ALLOW", "rule_version": 1}
    assert _count(conn, "rules") == 1 and _count(conn, "rule_versions") == 1
    assert _count(conn, "transactions") == 1 and _count(conn, "decisions") == 1
    assert _count(conn, "incidents") == 1 and _count(conn, "incident_actions") == 1
    assert conn.execute("SELECT status FROM rules WHERE rule_id = 'fx_R1'").fetchone()[0] == "ACTIVE"
    assert conn.execute("SELECT verdict FROM decisions WHERE decision_id = 'fx_d1'").fetchone()[0] == "ALLOW"


def test_schema_check_constraints_reject_bad_raw_rows() -> None:
    conn = _db()
    bad = [
        ("INSERT INTO rules (rule_id, name, weight, threshold_cents, version) VALUES (?, 'n', 0, 100, 1)", ("fx_b1",)),
        ("INSERT INTO rules (rule_id, name, weight, threshold_cents, version) VALUES (?, 'n', 101, 100, 1)", ("fx_b2",)),
        ("INSERT INTO rules (rule_id, name, weight, threshold_cents, version) VALUES (?, 'n', 10, -1, 1)", ("fx_b3",)),
        ("INSERT INTO rules (rule_id, name, weight, threshold_cents, version) VALUES (?, 'n', 10, 100, 0)", ("fx_b4",)),
        ("INSERT INTO rules (rule_id, name, weight, threshold_cents, version) VALUES (?, 'n', 10, 100, 1)", ("   ",)),
        ("INSERT INTO rules (rule_id, name, weight, threshold_cents, version) VALUES (?, '  ', 10, 100, 1)", ("fx_b5",)),
        ("INSERT INTO rules (rule_id, name, weight, threshold_cents, version, status) VALUES (?, 'n', 10, 100, 1, 'PAUSED')", ("fx_R_q",)),
        ("INSERT INTO rule_versions (rule_id, version, name, weight, threshold_cents, recorded_at) VALUES (?, 1, 'n', 0, 100, 0.0)", ("fx_R1",)),
        ("INSERT INTO rule_versions (rule_id, version, name, weight, threshold_cents, recorded_at) VALUES (?, 0, 'n', 10, 100, 0.0)", ("fx_R1",)),
        ("INSERT INTO rule_versions (rule_id, version, name, weight, threshold_cents, recorded_at) VALUES ('  ', 1, 'n', 10, 100, 0.0)", ()),
        ("INSERT INTO transactions (txn_id, account_id, amount_cents, created_at) VALUES (?, 'a', -1, 0.0)", ("fx_t1",)),
        ("INSERT INTO transactions (txn_id, account_id, amount_cents, created_at) VALUES (?, 'a', 10, 0.0)", ("",)),
        ("INSERT INTO transactions (txn_id, account_id, amount_cents, created_at) VALUES (?, '  ', 10, 0.0)", ("fx_t2",)),
        ("INSERT INTO transactions (txn_id, account_id, amount_cents, created_at) VALUES ('fx_t3', 'a', 10, NULL)", ()),
        ("INSERT INTO decisions (decision_id, txn_id, account_id, amount_cents, score, verdict, rule_version, decided_at) VALUES (?, 't', 'a', -1, 0, 'ALLOW', 1, 0.0)", ("fx_d1",)),
        ("INSERT INTO decisions (decision_id, txn_id, account_id, amount_cents, score, verdict, rule_version, decided_at) VALUES (?, 't', 'a', 10, -1, 'ALLOW', 1, 0.0)", ("fx_d1",)),
        ("INSERT INTO decisions (decision_id, txn_id, account_id, amount_cents, score, verdict, rule_version, decided_at) VALUES (?, 't', 'a', 10, 0, 'MAYBE', 1, 0.0)", ("fx_d1",)),
        ("INSERT INTO decisions (decision_id, txn_id, account_id, amount_cents, score, verdict, rule_version, decided_at) VALUES (?, 't', 'a', 10, 0, 'ALLOW', -1, 0.0)", ("fx_d1",)),
        ("INSERT INTO decisions (decision_id, txn_id, account_id, amount_cents, score, verdict, rule_version, decided_at, replayed_verdict) VALUES (?, 't', 'a', 10, 0, 'ALLOW', 1, 0.0, 'MAYBE')", ("fx_d1",)),
        ("INSERT INTO decisions (decision_id, txn_id, account_id, amount_cents, score, verdict, rule_version, decided_at, replayed_score) VALUES (?, 't', 'a', 10, 0, 'ALLOW', 1, 0.0, -5)", ("fx_d1",)),
        ("INSERT INTO decisions (decision_id, txn_id, account_id, amount_cents, score, verdict, rule_version, decided_at) VALUES (?, 't', 'a', 10, 0, 'ALLOW', 1, 0.0)", ("  ",)),
        ("INSERT INTO blacklist_source (account_id, listed_at) VALUES ('  ', 1.0)", ()),
        ("INSERT INTO blacklist_cache (account_id, synced_at, source_listed_at) VALUES ('  ', 1.0, 1.0)", ()),
        ("INSERT INTO blacklist_cache (account_id, synced_at, source_listed_at) VALUES ('fx_a1', 1.0, NULL)", ()),
        ("INSERT INTO incidents (incident_id, opened_at, status) VALUES (?, 1.0, 'CLOSED')", ("fx_inc1",)),
        ("INSERT INTO incidents (incident_id, opened_at, status) VALUES ('  ', 1.0, 'OPEN')", ()),
        ("INSERT INTO incident_actions (incident_id, action, detail, at) VALUES ('fx_inc1', 'REOPENED', '', 1.0)", ()),
        ("INSERT INTO incident_actions (incident_id, action, detail, at) VALUES ('  ', 'OPENED', '', 1.0)", ()),
    ]
    for sql, params in bad:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(sql, params)
    conn.rollback()
    assert _count(conn, "rules") == 0 and _count(conn, "decisions") == 0
    assert _count(conn, "incidents") == 0 and _count(conn, "incident_actions") == 0


def test_schema_check_constraints_accept_boundary_rows() -> None:
    conn = _db()
    conn.execute("INSERT INTO rules (rule_id, name, weight, threshold_cents, version, status) "
                 "VALUES ('fx_R1', 'n', 1, 0, 1, 'ACTIVE')")
    conn.execute("INSERT INTO rules (rule_id, name, weight, threshold_cents, version, status) "
                 "VALUES ('fx_R2', 'n', 100, 999999, 7, 'QUARANTINED')")
    conn.execute("INSERT INTO rule_versions (rule_id, version, name, weight, threshold_cents, recorded_at) "
                 "VALUES ('fx_R1', 1, 'n', 1, 0, 0.0)")
    conn.execute("INSERT INTO transactions (txn_id, account_id, amount_cents, created_at) "
                 "VALUES ('fx_t1', 'fx_a1', 0, 0.0)")
    conn.execute("INSERT INTO decisions (decision_id, txn_id, account_id, amount_cents, score, verdict, "
                 "rule_version, decided_at, replayed_verdict, replayed_score, replayed_at) "
                 "VALUES ('fx_d1', 'fx_t1', 'fx_a1', 0, 0, 'ALLOW', 0, 0.0, 'BLOCK', 0, 1.0)")
    conn.execute("INSERT INTO blacklist_source (account_id, listed_at, reason) VALUES ('fx_a1', 0.0, '')")
    conn.execute("INSERT INTO blacklist_cache (account_id, synced_at, source_listed_at) "
                 "VALUES ('fx_a1', 0.0, 0.0)")
    conn.execute("INSERT INTO incidents (incident_id, opened_at, resolved_at, status) "
                 "VALUES ('fx_inc1', 0.0, NULL, 'OPEN')")
    conn.execute("INSERT INTO incidents (incident_id, opened_at, resolved_at, status) "
                 "VALUES ('fx_inc2', 0.0, 5.0, 'RESOLVED')")
    conn.execute("INSERT INTO incident_actions (incident_id, action, detail, at) "
                 "VALUES ('fx_inc1', 'RESOLVED', '', 0.0)")
    conn.execute("INSERT INTO meta (k, v) VALUES ('blacklist_version', '0')")
    conn.commit()
    assert _count(conn, "rules") == 2 and _count(conn, "decisions") == 1


def test_row_factory_connection_supported() -> None:
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    fr.init_db(conn)
    assert fr.register_rule(conn, "fx_R1", "amount-10k", 30, 10000, 0.0) == 1
    assert fr.evaluate(conn, 10000) == (30, "ALLOW", 1)
    fr.ingest_transaction(conn, "fx_t1", "fx_a1", 20000, 0.0)
    out = fr.decide(conn, "fx_d1", "fx_t1", "fx_a1", 20000, 10.0)
    assert out["verdict"] == "ALLOW"
    assert fr.backfill_decisions(conn, 11.0) == []
    assert fr.detect_incidents(conn, 12.0) == []
    fr.register_rule(conn, "fx_R1", "amount-10k-v2", 60, 10000, 13.0)
    rep = fr.replay_decisions(conn, 0.0, 100.0, 14.0)
    assert rep == {"total": 1, "changed": 1, "to_allow": 0, "to_review": 1, "to_block": 0}
    conn.execute("INSERT INTO blacklist_source (account_id, listed_at) VALUES ('fx_a1', 1.0)")
    conn.commit()
    assert fr.rebuild_blacklist(conn, 15.0)["added"] == 1
    assert fr.is_blacklisted(conn, "fx_a1", 15.0) is True
    fr.create_incident(conn, "fx_inc1", 16.0)
    assert fr.recovery_report(conn, 17.0)["decisions"] == 1


# -- validation matrix -------------------------------------------------------
def test_type_guards_bool_rejected() -> None:
    conn = _db()
    with pytest.raises(fr.InvalidWeight):
        fr.register_rule(conn, "fx_R1", "n", True, 100, 0.0)
    with pytest.raises(fr.InvalidWeight):
        fr.register_rule(conn, "fx_R1", "n", False, 100, 0.0)
    with pytest.raises(ValueError):
        fr.register_rule(conn, "fx_R1", "n", 10, True, 0.0)
    with pytest.raises(ValueError):
        fr.register_rule(conn, "fx_R1", "n", 10, 100, True)
    with pytest.raises(fr.InvalidAmount):
        fr.ingest_transaction(conn, "fx_t1", "fx_a1", True, 0.0)
    with pytest.raises(ValueError):
        fr.ingest_transaction(conn, "fx_t1", "fx_a1", 10, False)
    with pytest.raises(fr.InvalidAmount):
        fr.decide(conn, "fx_d1", "fx_t1", "fx_a1", True, 0.0)
    with pytest.raises(ValueError):
        fr.decide(conn, "fx_d1", "fx_t1", "fx_a1", 10, True)
    with pytest.raises(ValueError):
        fr.evaluate(conn, True)
    with pytest.raises(ValueError):
        fr.detect_incidents(conn, 100.0, storm_window_sec=True)
    with pytest.raises(ValueError):
        fr.detect_incidents(conn, 100.0, storm_ratio=True)
    with pytest.raises(ValueError):
        fr.detect_incidents(conn, 100.0, storm_min=True)
    with pytest.raises(ValueError):
        fr.is_blacklisted(conn, "fx_a1", True)
    assert fr.register_rule(conn, "fx_R1", "n", 30, 10000, 0.0) == 1
    with pytest.raises(ValueError):
        fr.rollback_rule(conn, "fx_R1", True, 1.0)
    assert _count(conn, "rules") == 1 and _count(conn, "rule_versions") == 1
    assert _count(conn, "transactions") == 0 and _count(conn, "decisions") == 0


def test_nan_inf_rejected() -> None:
    conn = _db()
    fr.register_rule(conn, "fx_R1", "n", 30, 10000, 0.0)
    bad_values: list[Any] = [float("nan"), float("inf"), float("-inf")]
    for bad in bad_values:
        with pytest.raises(ValueError):
            fr.register_rule(conn, "fx_R2", "n", 10, 100, bad)
        with pytest.raises(ValueError):
            fr.ingest_transaction(conn, "fx_t1", "fx_a1", 100, bad)
        with pytest.raises(ValueError):
            fr.decide(conn, "fx_d1", "fx_t1", "fx_a1", 100, bad)
        with pytest.raises(ValueError):
            fr.detect_incidents(conn, bad)
        with pytest.raises(ValueError):
            fr.quarantine_rule(conn, "fx_R1", bad)
        with pytest.raises(ValueError):
            fr.rollback_rule(conn, "fx_R1", 1, bad)
        with pytest.raises(ValueError):
            fr.replay_decisions(conn, bad, 10.0, 0.0)
        with pytest.raises(ValueError):
            fr.replay_decisions(conn, 0.0, bad, 0.0)
        with pytest.raises(ValueError):
            fr.replay_decisions(conn, 0.0, 10.0, bad)
        with pytest.raises(ValueError):
            fr.rebuild_blacklist(conn, bad)
        with pytest.raises(ValueError):
            fr.is_blacklisted(conn, "fx_a1", bad)
        with pytest.raises(ValueError):
            fr.create_incident(conn, "fx_inc1", bad)
        with pytest.raises(ValueError):
            fr.resolve_incident(conn, "fx_inc1", bad)
        with pytest.raises(ValueError):
            fr.recovery_report(conn, bad)
    for bad in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ValueError):
            fr.detect_incidents(conn, 100.0, storm_window_sec=bad)
    with pytest.raises(ValueError):
        fr.detect_incidents(conn, 100.0, storm_ratio=float("nan"))
    assert _count(conn, "rules") == 1 and _count(conn, "incidents") == 0
    assert _count(conn, "transactions") == 0 and _count(conn, "decisions") == 0


def test_id_validation_blank_and_non_str() -> None:
    conn = _db()
    fr.register_rule(conn, "fx_R1", "n", 30, 10000, 0.0)
    blanks: list[Any] = ["", "   ", "\t\n", " \u3000 ", None, 123, b"x"]
    for bad in blanks:
        with pytest.raises(ValueError):
            fr.register_rule(conn, bad, "n", 10, 100, 0.0)
        with pytest.raises(ValueError):
            fr.register_rule(conn, "fx_R_new", bad, 10, 100, 0.0)
        with pytest.raises(ValueError):
            fr.ingest_transaction(conn, bad, "fx_a1", 100, 0.0)
        with pytest.raises(ValueError):
            fr.ingest_transaction(conn, "fx_t1", bad, 100, 0.0)
        with pytest.raises(ValueError):
            fr.decide(conn, bad, "fx_t1", "fx_a1", 100, 0.0)
        with pytest.raises(ValueError):
            fr.decide(conn, "fx_d1", bad, "fx_a1", 100, 0.0)
        with pytest.raises(ValueError):
            fr.decide(conn, "fx_d1", "fx_t1", bad, 100, 0.0)
        with pytest.raises(ValueError):
            fr.quarantine_rule(conn, bad, 1.0)
        with pytest.raises(ValueError):
            fr.rollback_rule(conn, bad, 1, 1.0)
        with pytest.raises(ValueError):
            fr.is_blacklisted(conn, bad, 1.0)
        with pytest.raises(ValueError):
            fr.create_incident(conn, bad, 1.0)
        with pytest.raises(ValueError):
            fr.resolve_incident(conn, bad, 1.0)
    assert _count(conn, "rules") == 1 and _count(conn, "transactions") == 0
    assert _count(conn, "incidents") == 0


def test_ids_preserved_verbatim() -> None:
    conn = _db()
    assert fr.register_rule(conn, " fx_rule_ws ", "n", 10, 100, 0.0) == 1
    assert fr.register_rule(conn, "fx_rule_ws", "n", 10, 100, 0.0) == 1
    assert fr.register_rule(conn, " fx_rule_ws ", "n", 20, 100, 1.0) == 2
    rows = conn.execute("SELECT rule_id, version, weight FROM rules ORDER BY rule_id").fetchall()
    assert [tuple(r) for r in rows] == [(" fx_rule_ws ", 2, 20), ("fx_rule_ws", 1, 10)]
    fr.ingest_transaction(conn, " fx_t_ws ", " fx_acct_ws ", 100, 0.0)
    fr.ingest_transaction(conn, "fx_t_ws", "fx_acct_ws", 100, 0.0)
    assert _count(conn, "transactions") == 2
    assert conn.execute("SELECT account_id FROM transactions WHERE txn_id = ' fx_t_ws '").fetchone()[0] == " fx_acct_ws "


def test_register_rule_validation_precedence() -> None:
    conn = _db()
    with pytest.raises(ValueError) as exc_info:
        fr.register_rule(conn, "", "n", 0, -1, float("nan"))
    assert not isinstance(exc_info.value, fr.InvalidWeight)
    with pytest.raises(ValueError) as exc_info:
        fr.register_rule(conn, "fx_R1", "  ", 0, -1, float("nan"))
    assert not isinstance(exc_info.value, fr.InvalidWeight)
    with pytest.raises(fr.InvalidWeight):
        fr.register_rule(conn, "fx_R1", "n", 0, -1, float("nan"))
    with pytest.raises(fr.InvalidWeight):
        fr.register_rule(conn, "fx_R1", "n", 101, float("nan"), float("nan"))
    with pytest.raises(ValueError):
        fr.register_rule(conn, "fx_R1", "n", 10, -1, float("nan"))
    assert _count(conn, "rules") == 0 and _count(conn, "rule_versions") == 0


def test_weight_threshold_amount_type_boundaries() -> None:
    conn = _db()
    assert fr.register_rule(conn, "fx_R1", "w1", 1, 0, 0.0) == 1
    assert fr.register_rule(conn, "fx_R2", "w100", 100, 0, 0.0) == 1
    for bad_weight in (0, 101, -1, True, False, 1.0, "5", None):
        with pytest.raises(fr.InvalidWeight):
            fr.register_rule(conn, "fx_R3", "n", bad_weight, 100, 0.0)
    for bad_threshold in (-1, True, 1.0, "1", None):
        with pytest.raises(ValueError):
            fr.register_rule(conn, "fx_R3", "n", 10, bad_threshold, 0.0)
    for bad_amount in (-1, True, 1.0, "1", None):
        with pytest.raises(fr.InvalidAmount):
            fr.ingest_transaction(conn, "fx_t1", "fx_a1", bad_amount, 0.0)
        with pytest.raises(fr.InvalidAmount):
            fr.decide(conn, "fx_d1", "fx_t1", "fx_a1", bad_amount, 0.0)
    for bad_amount in (True, 1.0, "1", None):
        with pytest.raises(ValueError):
            fr.evaluate(conn, bad_amount)
    assert fr.evaluate(conn, 0) == (101, "BLOCK", 1)
    assert fr.evaluate(conn, -5) == (0, "ALLOW", 1)
    empty = _db()
    assert fr.evaluate(empty, -5) == (0, "ALLOW", 0)
    assert fr.evaluate(empty, 100) == (0, "ALLOW", 0)
    assert _count(conn, "rules") == 2


def test_failed_calls_leave_no_writes() -> None:
    conn = _db()
    fr.register_rule(conn, "fx_R1", "v1", 30, 10000, 0.0)
    fr.ingest_transaction(conn, "fx_t1", "fx_a1", 20000, 0.0)
    fr.ingest_transaction(conn, "fx_t2", "fx_a1", 5000, 1.0)
    fr.decide(conn, "fx_d1", "fx_t1", "fx_a1", 20000, 10.0)
    fr.create_incident(conn, "fx_inc1", 20.0)
    snap = {t: _count(conn, t) for t in EXPECTED_COLUMNS}
    with pytest.raises(fr.InvalidWeight):
        fr.register_rule(conn, "fx_R1", "bad", 0, 10000, 30.0)
    with pytest.raises(ValueError):
        fr.register_rule(conn, "fx_R1", "bad", 30, -1, 30.0)
    with pytest.raises(fr.InvalidAmount):
        fr.ingest_transaction(conn, "fx_t2", "fx_a1", -1, 30.0)
    with pytest.raises(fr.DuplicateTransaction):
        fr.ingest_transaction(conn, "fx_t1", "fx_a1", 100, 30.0)
    with pytest.raises(fr.DuplicateDecision):
        fr.decide(conn, "fx_d1", "fx_t1", "fx_a1", 100, 30.0)
    with pytest.raises(fr.UnknownRule):
        fr.quarantine_rule(conn, "fx_R_q", 30.0)
    with pytest.raises(fr.VersionNotFound):
        fr.rollback_rule(conn, "fx_R1", 9, 30.0)
    with pytest.raises(fr.InvalidRollback):
        fr.rollback_rule(conn, "fx_R1", 1, 30.0)
    with pytest.raises(fr.DuplicateIncident):
        fr.create_incident(conn, "fx_inc1", 30.0)
    with pytest.raises(fr.UnknownIncident):
        fr.resolve_incident(conn, "fx_inc_new", 30.0)
    with pytest.raises(fr.UnresolvedFindings):
        fr.resolve_incident(conn, "fx_inc1", 30.0)
    assert {t: _count(conn, t) for t in EXPECTED_COLUMNS} == snap
    row = conn.execute("SELECT name, weight, version, status, updated_at FROM rules WHERE rule_id = 'fx_R1'").fetchone()
    assert tuple(row) == ("v1", 30, 1, "ACTIVE", 0.0)
    inc = conn.execute("SELECT status, resolved_at FROM incidents WHERE incident_id = 'fx_inc1'").fetchone()
    assert tuple(inc) == ("OPEN", None)


# -- register_rule / evaluate ------------------------------------------------
def test_register_rule_first_and_update_versions() -> None:
    conn = _db()
    assert fr.register_rule(conn, "fx_R1", "amount-10k", 30, 10000, 0.5) == 1
    assert fr.register_rule(conn, "fx_R1", "amount-10k-v2", 40, 9000, 1.5) == 2
    assert fr.register_rule(conn, "fx_R1", "amount-10k-v3", 50, 8000, 2.5) == 3
    row = conn.execute(
        "SELECT name, weight, threshold_cents, version, status, updated_at FROM rules WHERE rule_id = 'fx_R1'"
    ).fetchone()
    assert tuple(row) == ("amount-10k-v3", 50, 8000, 3, "ACTIVE", 2.5)
    vers = conn.execute(
        "SELECT version, name, weight, threshold_cents, recorded_at FROM rule_versions "
        "WHERE rule_id = 'fx_R1' ORDER BY version"
    ).fetchall()
    assert [tuple(v) for v in vers] == [
        (1, "amount-10k", 30, 10000, 0.5),
        (2, "amount-10k-v2", 40, 9000, 1.5),
        (3, "amount-10k-v3", 50, 8000, 2.5),
    ]


def test_register_rule_reactivates_quarantined_rule() -> None:
    conn = _db()
    assert fr.register_rule(conn, "fx_R1", "v1", 30, 10000, 0.0) == 1
    fr.quarantine_rule(conn, "fx_R1", 1.0)
    assert conn.execute("SELECT status FROM rules WHERE rule_id = 'fx_R1'").fetchone()[0] == "QUARANTINED"
    assert fr.register_rule(conn, "fx_R1", "v2", 40, 5000, 2.0) == 2
    assert conn.execute("SELECT status, version FROM rules WHERE rule_id = 'fx_R1'").fetchone()[:] == (
        "ACTIVE", 2)
    assert fr.evaluate(conn, 5000) == (40, "REVIEW", 2)
    assert _count(conn, "rule_versions") == 2


def test_evaluate_threshold_inclusive_and_verdict_bands() -> None:
    conn = _db()
    fr.register_rule(conn, "fx_R1", "a", 39, 100, 0.0)
    fr.register_rule(conn, "fx_R2", "b", 1, 200, 0.0)
    fr.register_rule(conn, "fx_R3", "c", 39, 300, 0.0)
    fr.register_rule(conn, "fx_R4", "d", 1, 400, 0.0)
    assert fr.evaluate(conn, 99) == (0, "ALLOW", 1)
    assert fr.evaluate(conn, 100) == (39, "ALLOW", 1)     # 39 < 40
    assert fr.evaluate(conn, 199) == (39, "ALLOW", 1)     # 199 < 200
    assert fr.evaluate(conn, 200) == (40, "REVIEW", 1)    # exact 40 -> REVIEW
    assert fr.evaluate(conn, 299) == (40, "REVIEW", 1)
    assert fr.evaluate(conn, 300) == (79, "REVIEW", 1)    # 79 < 80
    assert fr.evaluate(conn, 399) == (79, "REVIEW", 1)
    assert fr.evaluate(conn, 400) == (80, "BLOCK", 1)     # exact 80 -> BLOCK
    assert fr.evaluate(conn, 10**9) == (80, "BLOCK", 1)


def test_evaluate_version_is_max_active_version() -> None:
    conn = _db()
    fr.register_rule(conn, "fx_R1", "a", 10, 100, 0.0)
    fr.register_rule(conn, "fx_R1", "a2", 10, 100, 1.0)   # R1 v2
    fr.register_rule(conn, "fx_R2", "b", 10, 100, 0.0)    # R2 v1
    fr.register_rule(conn, "fx_R3", "c", 10, 100, 0.0)
    fr.register_rule(conn, "fx_R3", "c2", 10, 100, 1.0)   # R3 v2
    assert fr.evaluate(conn, 100) == (30, "ALLOW", 2)
    fr.quarantine_rule(conn, "fx_R1", 2.0)
    assert fr.evaluate(conn, 100) == (20, "ALLOW", 2)     # R3 still v2
    fr.quarantine_rule(conn, "fx_R3", 3.0)
    assert fr.evaluate(conn, 100) == (10, "ALLOW", 1)     # only R2 v1 remains
    fr.quarantine_rule(conn, "fx_R2", 4.0)
    assert fr.evaluate(conn, 100) == (0, "ALLOW", 0)


# -- transactions / decide / backfill ---------------------------------------
def test_ingest_transaction_and_duplicates() -> None:
    conn = _db()
    assert fr.ingest_transaction(conn, "fx_t1", "fx_a1", 0, 5) is None
    row = conn.execute(
        "SELECT txn_id, account_id, amount_cents, created_at FROM transactions WHERE txn_id = 'fx_t1'"
    ).fetchone()
    assert tuple(row) == ("fx_t1", "fx_a1", 0, 5.0)
    assert isinstance(row[3], float)
    fr.ingest_transaction(conn, "fx_t2", "fx_a1", 12345, 6.5)
    with pytest.raises(fr.DuplicateTransaction):
        fr.ingest_transaction(conn, "fx_t1", "fx_a1", 999, 7.0)
    assert _count(conn, "transactions") == 2
    assert conn.execute("SELECT amount_cents FROM transactions WHERE txn_id = 'fx_t1'").fetchone()[0] == 0


def test_decide_returns_dict_and_persists() -> None:
    conn = _db()
    fr.register_rule(conn, "fx_R1", "amount-10k", 30, 10000, 0.0)
    fr.register_rule(conn, "fx_R2", "amount-50k", 30, 50000, 0.0)
    out = fr.decide(conn, "fx_d1", "fx_t1", "fx_a1", 50000, 10.0)
    assert out == {"decision_id": "fx_d1", "score": 60, "verdict": "REVIEW", "rule_version": 1}
    assert list(out.keys()) == ["decision_id", "score", "verdict", "rule_version"]
    row = conn.execute(
        "SELECT decision_id, txn_id, account_id, amount_cents, score, verdict, rule_version, "
        "decided_at, replayed_verdict, replayed_score, replayed_at FROM decisions WHERE decision_id = 'fx_d1'"
    ).fetchone()
    assert tuple(row) == ("fx_d1", "fx_t1", "fx_a1", 50000, 60, "REVIEW", 1, 10.0, None, None, None)
    assert _count(conn, "transactions") == 0  # decide never inserts a transaction row
    assert fr.detect_incidents(conn, 20.0) == []  # no MISSING_DECISION for unknown txn ids


def test_decide_duplicate_and_validation_order() -> None:
    conn = _db()
    fr.decide(conn, "fx_d1", "fx_t1", "fx_a1", 20000, 10.0)
    with pytest.raises(fr.DuplicateDecision):
        fr.decide(conn, "fx_d1", "fx_t1", "fx_a1", 20000, 11.0)
    with pytest.raises(fr.InvalidAmount):
        fr.decide(conn, "fx_d1", "fx_t1", "fx_a1", -1, 11.0)       # amount before duplicate
    with pytest.raises(ValueError) as exc_info:
        fr.decide(conn, "  ", "fx_t1", "fx_a1", -1, 11.0)           # id before amount
    assert not isinstance(exc_info.value, fr.InvalidAmount)
    with pytest.raises(ValueError):
        fr.decide(conn, "fx_d2", "fx_t1", "fx_a1", 100, float("nan"))
    assert _count(conn, "decisions") == 1
    row = conn.execute("SELECT score, verdict, rule_version, decided_at FROM decisions WHERE decision_id = 'fx_d1'").fetchone()
    assert tuple(row) == (0, "ALLOW", 0, 10.0)


def test_backfill_decisions_order_and_idempotency() -> None:
    conn = _db()
    fr.register_rule(conn, "fx_R1", "amount-10k", 30, 10000, 0.0)
    fr.ingest_transaction(conn, "fx_t_b", "fx_a1", 20000, 0.0)
    fr.ingest_transaction(conn, "fx_t_a", "fx_a1", 5000, 0.0)
    fr.ingest_transaction(conn, "fx_t_c", "fx_a2", 60000, 0.0)
    fr.decide(conn, "fx_d_keep", "fx_t_b", "fx_a1", 20000, 5.0)
    created = fr.backfill_decisions(conn, 30.0)
    assert created == ["auto-fx_t_a", "auto-fx_t_c"]
    row = conn.execute(
        "SELECT txn_id, account_id, amount_cents, score, verdict, rule_version, decided_at "
        "FROM decisions WHERE decision_id = 'auto-fx_t_c'"
    ).fetchone()
    assert tuple(row) == ("fx_t_c", "fx_a2", 60000, 30, "ALLOW", 1, 30.0)
    row_a = conn.execute(
        "SELECT score, verdict, rule_version FROM decisions WHERE decision_id = 'auto-fx_t_a'"
    ).fetchone()
    assert tuple(row_a) == (0, "ALLOW", 1)
    assert fr.backfill_decisions(conn, 31.0) == []
    assert _count(conn, "decisions") == 3
    kept = conn.execute("SELECT decided_at FROM decisions WHERE decision_id = 'fx_d_keep'").fetchone()[0]
    assert kept == 5.0
    empty = _db()
    assert fr.backfill_decisions(empty, 0.0) == []


def test_backfill_decisions_collision_rolls_back() -> None:
    conn = _db()
    fr.ingest_transaction(conn, "fx_t_c1", "fx_a1", 100, 0.0)
    fr.ingest_transaction(conn, "fx_t_c2", "fx_a1", 100, 0.0)
    fr.decide(conn, "auto-fx_t_c2", "fx_t_other", "fx_a1", 100, 1.0)
    with pytest.raises(fr.DuplicateDecision):
        fr.backfill_decisions(conn, 2.0)
    assert _count(conn, "decisions") == 1
    assert conn.execute("SELECT COUNT(*) FROM decisions WHERE txn_id = 'fx_t_c1'").fetchone()[0] == 0
    conn.execute("DELETE FROM decisions WHERE decision_id = 'auto-fx_t_c2'")
    conn.commit()
    assert fr.backfill_decisions(conn, 3.0) == ["auto-fx_t_c1", "auto-fx_t_c2"]


def test_backfill_decisions_uses_current_rules() -> None:
    conn = _db()
    fr.register_rule(conn, "fx_R1", "v1", 30, 10000, 0.0)
    fr.register_rule(conn, "fx_R1", "v2", 50, 50000, 1.0)
    fr.ingest_transaction(conn, "fx_t_r", "fx_a1", 60000, 0.0)
    assert fr.backfill_decisions(conn, 2.0) == ["auto-fx_t_r"]
    row = conn.execute(
        "SELECT score, verdict, rule_version FROM decisions WHERE decision_id = 'auto-fx_t_r'"
    ).fetchone()
    assert tuple(row) == (50, "REVIEW", 2)


# -- detect_incidents --------------------------------------------------------
def test_detect_rule_drift_only_active() -> None:
    conn = _db()
    fr.register_rule(conn, "fx_R_ok", "ok", 30, 10000, 0.0)
    fr.register_rule(conn, "fx_R_drift", "drift", 30, 10000, 0.0)
    fr.register_rule(conn, "fx_R_q", "q", 30, 10000, 0.0)
    conn.execute("UPDATE rules SET version = 5 WHERE rule_id = 'fx_R_drift'")  # v5 has no history row
    conn.execute("UPDATE rules SET version = 7, status = 'QUARANTINED' WHERE rule_id = 'fx_R_q'")
    conn.commit()
    findings = fr.detect_incidents(conn, now=100.0)
    assert _kinds(findings) == [("RULE_DRIFT", "fx_R_drift")]
    assert findings[0]["detail"] == "version 5"
    assert list(findings[0].keys()) == ["kind", "key", "detail"]


def test_detect_missing_and_duplicate_decisions() -> None:
    conn = _db()
    fr.register_rule(conn, "fx_R1", "r", 30, 10000, 0.0)
    fr.ingest_transaction(conn, "fx_t_dup", "fx_a1", 20000, 0.0)
    fr.ingest_transaction(conn, "fx_t_miss", "fx_a1", 20000, 0.0)
    fr.decide(conn, "fx_d1", "fx_t_dup", "fx_a1", 20000, 10.0)
    conn.execute(
        "INSERT INTO decisions (decision_id, txn_id, account_id, amount_cents, score, verdict, "
        "rule_version, decided_at) VALUES ('fx_d1b', 'fx_t_dup', 'fx_a1', 20000, 30, 'ALLOW', 1, 11.0)"
    )
    conn.commit()
    findings = fr.detect_incidents(conn, now=100.0)
    assert _kinds(findings) == [
        ("DUPLICATE_DECISION", "fx_t_dup"),
        ("MISSING_DECISION", "fx_t_miss"),
    ]
    assert findings[0]["detail"] == "multiple decisions"
    assert findings[1]["detail"] == "no decision"


def test_detect_version_drift_semantics() -> None:
    conn = _db()
    fr.register_rule(conn, "fx_R1", "v1", 30, 10000, 0.0)
    fr.decide(conn, "fx_drift_a", "fx_t1", "fx_a1", 20000, 10.0)   # rule_version 1
    fr.decide(conn, "fx_drift_b", "fx_t2", "fx_a1", 20000, 11.0)   # rule_version 1
    fr.register_rule(conn, "fx_R1", "v2", 40, 10000, 12.0)          # max active version 2
    fr.decide(conn, "fx_drift_c", "fx_t3", "fx_a1", 20000, 13.0)   # rule_version 2
    conn.execute(
        "INSERT INTO decisions (decision_id, txn_id, account_id, amount_cents, score, verdict, "
        "rule_version, decided_at) VALUES ('fx_d_auto', 'fx_t4', 'fx_a1', 20000, 0, 'ALLOW', 9, 14.0)"
    )
    conn.commit()
    findings = fr.detect_incidents(conn, now=100.0)
    assert _kinds(findings) == [("VERSION_DRIFT", "fx_drift_a"), ("VERSION_DRIFT", "fx_drift_b")]
    assert findings[0]["detail"] == "1<2"
    fr.replay_decisions(conn, 0.0, 12.0, 20.0)  # replays fx_drift_a and fx_drift_b
    assert [f for f in fr.detect_incidents(conn, now=100.0) if f["kind"] == "VERSION_DRIFT"] == []
    fr.quarantine_rule(conn, "fx_R1", 30.0)
    assert fr.detect_incidents(conn, now=100.0) == []


def test_detect_blacklist_stale_priority_and_missing() -> None:
    conn = _db()
    now = 1_000_000.0
    sources = [("fx_a1", 5.0), ("fx_a2", 6.0), ("fx_a4", 7.0)]
    conn.executemany("INSERT INTO blacklist_source (account_id, listed_at) VALUES (?, ?)", sources)
    cache = [
        ("fx_a2", now - 90000.0, 6.0),   # expired
        ("fx_a3", now - 10.0, 1.0),      # orphan
        ("fx_a4", now - 10.0, 9.0),      # listed_at mismatch
        ("fx_a5", now - 90000.0, 2.0),   # orphan + expired -> orphan wins
    ]
    conn.executemany(
        "INSERT INTO blacklist_cache (account_id, synced_at, source_listed_at) VALUES (?, ?, ?)", cache
    )
    conn.commit()
    findings = fr.detect_incidents(conn, now=now)
    assert _kinds(findings) == [
        ("BLACKLIST_MISSING", "fx_a1"),
        ("BLACKLIST_STALE", "fx_a2"),
        ("BLACKLIST_STALE", "fx_a3"),
        ("BLACKLIST_STALE", "fx_a4"),
        ("BLACKLIST_STALE", "fx_a5"),
    ]
    details = [f["detail"] for f in findings]
    assert details == ["not cached", "expired", "orphan", "listed_at mismatch", "orphan"]
    # mismatch + expired on same row: mismatch wins
    conn.execute("UPDATE blacklist_cache SET synced_at = ?, source_listed_at = 99.0 WHERE account_id = 'fx_a2'",
                 (now - 90000.0,))
    conn.commit()
    stale = [f for f in fr.detect_incidents(conn, now=now) if f["key"] == "fx_a2"]
    assert stale[0]["detail"] == "listed_at mismatch"


def test_detect_blacklist_ttl_boundary() -> None:
    conn = _db()
    now = 500_000.0
    conn.execute("INSERT INTO blacklist_source (account_id, listed_at) VALUES ('fx_a1', 5.0)")
    conn.execute("INSERT INTO blacklist_cache (account_id, synced_at, source_listed_at) VALUES ('fx_a1', ?, 5.0)",
                 (now,))
    conn.commit()
    assert fr.detect_incidents(conn, now=now + 86400.0) == []          # exactly 86400: not stale
    stale = fr.detect_incidents(conn, now=now + 86400.01)
    assert _kinds(stale) == [("BLACKLIST_STALE", "fx_a1")]
    assert stale[0]["detail"] == "expired"
    assert fr.is_blacklisted(conn, "fx_a1", now + 86400.0) is True
    assert fr.is_blacklisted(conn, "fx_a1", now + 86400.01) is False


def test_detect_block_storm_ratio_and_min_boundary() -> None:
    conn = _db()
    fr.register_rule(conn, "fx_R1", "10k", 30, 10000, 0.0)
    fr.register_rule(conn, "fx_R2", "50k", 30, 50000, 0.0)
    fr.register_rule(conn, "fx_R3", "100k", 30, 100000, 0.0)
    now = 10000.0
    # 3 BLOCK + 2 REVIEW in window -> 3/5 == 0.6 -> storm
    amounts = [100000, 100000, 100000, 50000, 50000]
    for i, amt in enumerate(amounts):
        fr.decide(conn, f"fx_s{i + 1}", f"fx_t0{i}", "fx_a1", amt, now - 100.0 + i)
    storm = [f for f in fr.detect_incidents(conn, now=now) if f["kind"] == "BLOCK_STORM"]
    assert len(storm) == 1
    assert storm[0]["key"] == "block_storm" and storm[0]["detail"] == "3/5"
    # ratio just above 0.6 -> no storm
    assert [f for f in fr.detect_incidents(conn, now=now, storm_ratio=0.61) if f["kind"] == "BLOCK_STORM"] == []
    # min 6 with only 5 decisions -> no storm
    assert [f for f in fr.detect_incidents(conn, now=now, storm_min=6) if f["kind"] == "BLOCK_STORM"] == []
    # min 5 with custom ratio 0.5 -> storm
    assert len([f for f in fr.detect_incidents(conn, now=now, storm_ratio=0.5, storm_min=5)
                if f["kind"] == "BLOCK_STORM"]) == 1
    # delete one BLOCK -> 2/4 = 0.5 with total 4 < 5 -> no storm
    conn.execute("DELETE FROM decisions WHERE decision_id = 'fx_s1'")
    conn.commit()
    assert [f for f in fr.detect_incidents(conn, now=now) if f["kind"] == "BLOCK_STORM"] == []
    # 3 BLOCK + 3 REVIEW -> 3/6 = 0.5 -> no storm
    conn.execute("DELETE FROM decisions")
    conn.commit()
    for i, amt in enumerate([100000, 100000, 100000, 50000, 50000, 50000]):
        fr.decide(conn, f"fx_s{i + 1}", f"fx_t0{i}", "fx_a1", amt, now - 50.0 + i)
    assert [f for f in fr.detect_incidents(conn, now=now) if f["kind"] == "BLOCK_STORM"] == []
    # 5 BLOCK + 3 REVIEW -> 5/8 = 0.625 -> storm
    fr.decide(conn, "fx_s8", "fx_t08", "fx_a1", 100000, now - 10.0)
    fr.decide(conn, "fx_s9", "fx_t09", "fx_a1", 100000, now - 9.0)
    storm2 = [f for f in fr.detect_incidents(conn, now=now) if f["kind"] == "BLOCK_STORM"]
    assert len(storm2) == 1 and storm2[0]["detail"] == "5/8"
    # ratio 0.0 with zero BLOCK rows -> blocks >= 1 guard -> no storm
    conn.execute("DELETE FROM decisions")
    conn.commit()
    for i in range(5):
        fr.decide(conn, f"fx_allow{i}", f"fx_tallow{i}", "fx_a1", 1000, now - 5.0 + i)
    assert [f for f in fr.detect_incidents(conn, now=now, storm_ratio=0.0) if f["kind"] == "BLOCK_STORM"] == []


def test_detect_block_storm_window_inclusive_boundaries() -> None:
    conn = _db()
    fr.register_rule(conn, "fx_R1", "block", 80, 10000, 0.0)
    now = 10000.0
    # 4 BLOCK just outside the window (now - 3600 - eps) -> ignored
    for i in range(4):
        fr.decide(conn, f"fx_s{i + 1}", f"fx_t0{i}", "fx_a1", 20000, now - 3600.01 - i)
    # 1 BLOCK exactly at now - 3600.0 -> included, total 1 -> no storm yet
    fr.decide(conn, "fx_s5", "fx_t05", "fx_a1", 20000, now - 3600.0)
    assert [f for f in fr.detect_incidents(conn, now=now) if f["kind"] == "BLOCK_STORM"] == []
    # add 3 more inside + 1 exactly at now -> 5 in window -> storm 5/5
    fr.decide(conn, "fx_s6", "fx_t06", "fx_a1", 20000, now - 100.0)
    fr.decide(conn, "fx_s7", "fx_t07", "fx_a1", 20000, now - 1.0)
    fr.decide(conn, "fx_s8", "fx_t08", "fx_a1", 20000, now)
    assert [f for f in fr.detect_incidents(conn, now=now) if f["kind"] == "BLOCK_STORM"] == []
    fr.decide(conn, "fx_s9", "fx_t09", "fx_a1", 20000, now)
    storm = [f for f in fr.detect_incidents(conn, now=now) if f["kind"] == "BLOCK_STORM"]
    assert len(storm) == 1 and storm[0]["detail"] == "5/5"
    # a decision after `now` is outside the window
    fr.decide(conn, "fx_s10", "fx_t10", "fx_a1", 20000, now + 0.01)
    storm2 = [f for f in fr.detect_incidents(conn, now=now) if f["kind"] == "BLOCK_STORM"]
    assert len(storm2) == 1 and storm2[0]["detail"] == "5/5"


def test_detect_incidents_sorted_by_kind_key() -> None:
    conn = _db()
    fr.register_rule(conn, "fx_R1", "drift", 30, 10000, 0.0)
    fr.register_rule(conn, "fx_R2", "ok", 30, 10000, 0.0)
    fr.register_rule(conn, "fx_R3", "block", 80, 100000, 0.0)
    fr.ingest_transaction(conn, "fx_t_miss", "fx_a1", 1000, 0.0)
    fr.ingest_transaction(conn, "fx_t_dup", "fx_a1", 20000, 0.0)
    fr.decide(conn, "fx_d1", "fx_t_dup", "fx_a1", 20000, 10.0)
    conn.execute(
        "INSERT INTO decisions (decision_id, txn_id, account_id, amount_cents, score, verdict, "
        "rule_version, decided_at) VALUES ('fx_d1b', 'fx_t_dup', 'fx_a1', 20000, 60, 'REVIEW', 1, 11.0)"
    )
    conn.execute("UPDATE rules SET version = 5 WHERE rule_id = 'fx_R1'")  # drift; max active version 5
    conn.execute("INSERT INTO blacklist_source (account_id, listed_at) VALUES ('fx_b1', 1.0)")
    conn.execute("INSERT INTO blacklist_source (account_id, listed_at) VALUES ('fx_b2', 1.0)")
    conn.execute("INSERT INTO blacklist_cache (account_id, synced_at, source_listed_at) VALUES ('fx_b2', -80000.0, 1.0)")
    conn.commit()
    now = 10000.0
    for i in range(3):
        fr.decide(conn, f"fx_s{i + 1}", f"fx_ts{i}", "fx_a1", 100000, now - 50.0 + i)
    for i in range(2):
        fr.decide(conn, f"fx_s{i + 4}", f"fx_ts{i + 3}", "fx_a1", 20000, now - 40.0 + i)
    findings = fr.detect_incidents(conn, now=now)
    assert _kinds(findings) == [
        ("BLACKLIST_MISSING", "fx_b1"),
        ("BLACKLIST_STALE", "fx_b2"),
        ("BLOCK_STORM", "block_storm"),
        ("DUPLICATE_DECISION", "fx_t_dup"),
        ("MISSING_DECISION", "fx_t_miss"),
        ("RULE_DRIFT", "fx_R1"),
        ("VERSION_DRIFT", "fx_d1"),
        ("VERSION_DRIFT", "fx_d1b"),
    ]
    for finding in findings:
        assert list(finding.keys()) == ["kind", "key", "detail"]
        assert all(isinstance(v, str) for v in finding.values())
    by_key = {(f["kind"], f["key"]): f["detail"] for f in findings}
    assert by_key[("RULE_DRIFT", "fx_R1")] == "version 5"
    assert by_key[("VERSION_DRIFT", "fx_d1")] == "1<5"
    assert by_key[("BLOCK_STORM", "block_storm")] == "3/5"
    assert by_key[("BLACKLIST_MISSING", "fx_b1")] == "not cached"
    assert by_key[("BLACKLIST_STALE", "fx_b2")] == "expired"


def test_detect_incidents_parameter_validation() -> None:
    conn = _db()
    assert fr.detect_incidents(conn, 100.0, storm_window_sec=60, storm_ratio=0.5, storm_min=2) == []
    assert fr.detect_incidents(conn, 100.0, storm_ratio=1.0, storm_min=1, storm_window_sec=1) == []
    assert fr.detect_incidents(conn, 100.0, storm_ratio=0.0) == []
    for bad_window in (0, -1, -0.5, True, float("nan"), float("inf"), "3600", None):
        with pytest.raises(ValueError):
            fr.detect_incidents(conn, 100.0, storm_window_sec=bad_window)
    for bad_ratio in (-0.01, 1.01, True, float("nan"), float("inf"), "0.6", None):
        with pytest.raises(ValueError):
            fr.detect_incidents(conn, 100.0, storm_ratio=bad_ratio)
    for bad_min in (0, -1, True, 1.0, "5", None):
        with pytest.raises(ValueError):
            fr.detect_incidents(conn, 100.0, storm_min=bad_min)


# -- quarantine / rollback ---------------------------------------------------
def test_quarantine_rule_flow_and_errors() -> None:
    conn = _db()
    with pytest.raises(fr.UnknownRule):
        fr.quarantine_rule(conn, "fx_R_q", 1.0)
    assert fr.register_rule(conn, "fx_R1", "v1", 30, 10000, 0.0) == 1
    assert fr.quarantine_rule(conn, "fx_R1", 2.5) is None
    row = conn.execute("SELECT status, updated_at, version FROM rules WHERE rule_id = 'fx_R1'").fetchone()
    assert tuple(row) == ("QUARANTINED", 2.5, 1)
    assert _count(conn, "rule_versions") == 1
    assert fr.evaluate(conn, 10000) == (0, "ALLOW", 0)
    # idempotent second quarantine updates updated_at, does not raise
    fr.quarantine_rule(conn, "fx_R1", 3.5)
    row = conn.execute("SELECT status, updated_at FROM rules WHERE rule_id = 'fx_R1'").fetchone()
    assert tuple(row) == ("QUARANTINED", 3.5)
    assert _count(conn, "incident_actions") == 0


def test_rollback_rule_flow() -> None:
    conn = _db()
    assert fr.register_rule(conn, "fx_R1", "v1", 30, 10000, 0.0) == 1
    assert fr.register_rule(conn, "fx_R1", "v2", 70, 10000, 1.0) == 2
    assert fr.rollback_rule(conn, "fx_R1", 1, 2.0) == 3
    row = conn.execute(
        "SELECT name, weight, threshold_cents, version, status, updated_at FROM rules WHERE rule_id = 'fx_R1'"
    ).fetchone()
    assert tuple(row) == ("v1", 30, 10000, 3, "ACTIVE", 2.0)
    vers = conn.execute(
        "SELECT version, name, weight, threshold_cents, recorded_at FROM rule_versions "
        "WHERE rule_id = 'fx_R1' ORDER BY version"
    ).fetchall()
    assert [tuple(v) for v in vers] == [
        (1, "v1", 30, 10000, 0.0),
        (2, "v2", 70, 10000, 1.0),
        (3, "v1", 30, 10000, 2.0),
    ]
    assert fr.evaluate(conn, 10000) == (30, "ALLOW", 3)


def test_rollback_rule_errors_and_precedence() -> None:
    conn = _db()
    assert fr.register_rule(conn, "fx_R1", "v1", 30, 10000, 0.0) == 1
    assert fr.register_rule(conn, "fx_R1", "v2", 70, 10000, 1.0) == 2
    with pytest.raises(fr.UnknownRule):
        fr.rollback_rule(conn, "fx_R_q", 1, 2.0)
    with pytest.raises(ValueError):
        fr.rollback_rule(conn, "fx_R_q", "1", 2.0)   # to_version type check before UnknownRule
    with pytest.raises(fr.UnknownRule):
        fr.rollback_rule(conn, "fx_R_q", 9, 2.0)
    with pytest.raises(ValueError):
        fr.rollback_rule(conn, "fx_R_q", 1, float("nan"))  # now before UnknownRule
    with pytest.raises(fr.VersionNotFound):
        fr.rollback_rule(conn, "fx_R1", 9, 2.0)      # > current but not in history
    with pytest.raises(fr.VersionNotFound):
        fr.rollback_rule(conn, "fx_R1", 0, 2.0)
    with pytest.raises(fr.VersionNotFound):
        fr.rollback_rule(conn, "fx_R1", -1, 2.0)
    with pytest.raises(fr.InvalidRollback):
        fr.rollback_rule(conn, "fx_R1", 2, 2.0)      # == current
    for bad_version in (True, False, 1.0, "1", None):
        with pytest.raises(ValueError):
            fr.rollback_rule(conn, "fx_R1", bad_version, 2.0)
    row = conn.execute("SELECT name, weight, version FROM rules WHERE rule_id = 'fx_R1'").fetchone()
    assert tuple(row) == ("v2", 70, 2)
    assert _count(conn, "rule_versions") == 2


def test_rollback_rule_reactivates_quarantined_rule() -> None:
    conn = _db()
    fr.register_rule(conn, "fx_R1", "v1", 30, 10000, 0.0)
    fr.register_rule(conn, "fx_R1", "v2", 70, 10000, 1.0)
    fr.quarantine_rule(conn, "fx_R1", 3.0)
    assert fr.evaluate(conn, 10000) == (0, "ALLOW", 0)
    assert fr.rollback_rule(conn, "fx_R1", 1, 4.0) == 3
    row = conn.execute("SELECT status, version, weight FROM rules WHERE rule_id = 'fx_R1'").fetchone()
    assert tuple(row) == ("ACTIVE", 3, 30)
    assert fr.evaluate(conn, 10000) == (30, "ALLOW", 3)


def test_rollback_then_drift_semantics() -> None:
    conn = _db()
    fr.register_rule(conn, "fx_R1", "v1", 30, 10000, 0.0)
    fr.decide(conn, "fx_d1", "fx_t1", "fx_a1", 20000, 10.0)   # rule_version 1
    assert fr.detect_incidents(conn, 20.0) == []
    fr.register_rule(conn, "fx_R1", "v2", 70, 10000, 15.0)     # v2 -> d1 is drifted
    drift = [f for f in fr.detect_incidents(conn, 20.0) if f["kind"] == "VERSION_DRIFT"]
    assert _kinds(drift) == [("VERSION_DRIFT", "fx_d1")] and drift[0]["detail"] == "1<2"
    assert fr.rollback_rule(conn, "fx_R1", 1, 25.0) == 3      # new v3 -> d1 still drifted vs 3
    drift = [f for f in fr.detect_incidents(conn, 30.0) if f["kind"] == "VERSION_DRIFT"]
    assert _kinds(drift) == [("VERSION_DRIFT", "fx_d1")] and drift[0]["detail"] == "1<3"
    assert fr.evaluate(conn, 10000) == (30, "ALLOW", 3)
    assert _kinds(fr.detect_incidents(conn, 30.0)) == [("VERSION_DRIFT", "fx_d1")]


# -- replay ------------------------------------------------------------------
def test_replay_decisions_half_open_boundaries() -> None:
    conn = _db()
    fr.register_rule(conn, "fx_R1", "v1", 30, 10000, 0.0)
    fr.decide(conn, "fx_d1", "fx_t1", "fx_a1", 20000, 10.0)
    fr.decide(conn, "fx_d2", "fx_t2", "fx_a1", 20000, 20.0)
    fr.decide(conn, "fx_d3", "fx_t3", "fx_a1", 20000, 30.0)
    fr.register_rule(conn, "fx_R1", "v2", 60, 10000, 40.0)
    zeros = {"total": 0, "changed": 0, "to_allow": 0, "to_review": 0, "to_block": 0}
    assert fr.replay_decisions(conn, 0.0, 10.0, 50.0) == zeros      # t=10 excluded (half-open)
    rep = fr.replay_decisions(conn, 20.0, 30.0, 50.0)               # only d2 (t=20 in, t=30 out)
    assert rep == {"total": 1, "changed": 1, "to_allow": 0, "to_review": 1, "to_block": 0}
    rows = conn.execute(
        "SELECT decision_id, replayed_verdict, replayed_at FROM decisions ORDER BY decision_id"
    ).fetchall()
    assert [tuple(r) for r in rows] == [("fx_d1", None, None), ("fx_d2", "REVIEW", 50.0), ("fx_d3", None, None)]
    assert fr.replay_decisions(conn, 30.0, 30.0, 50.0) == zeros     # empty range
    assert fr.replay_decisions(conn, 35.0, 10.0, 50.0) == zeros     # from > to
    replayed_50 = conn.execute("SELECT replayed_at FROM decisions WHERE decision_id = 'fx_d2'").fetchone()[0]
    assert replayed_50 == 50.0


def test_replay_decisions_counts_and_columns() -> None:
    conn = _db()
    fr.register_rule(conn, "fx_R_q", "g", 50, 5000, 0.0)
    fr.decide(conn, "fx_to_allow", "fx_t1", "fx_a1", 5000, 0.5)      # 50 REVIEW
    fr.quarantine_rule(conn, "fx_R_q", 1.0)
    fr.register_rule(conn, "fx_R1", "a", 30, 10000, 1.0)
    fr.decide(conn, "fx_to_review", "fx_t2", "fx_a1", 20000, 1.5)    # 30 ALLOW
    fr.decide(conn, "fx_to_block", "fx_t3", "fx_a1", 60000, 2.0)     # 30 ALLOW
    fr.register_rule(conn, "fx_R2", "e", 10, 10000, 2.5)
    fr.register_rule(conn, "fx_R3", "c", 60, 60000, 2.5)
    fr.decide(conn, "fx_keep", "fx_t4", "fx_a1", 100000, 3.0)        # 100 BLOCK
    rep = fr.replay_decisions(conn, 0.0, 10.0, 99.0)
    assert list(rep.keys()) == ["total", "changed", "to_allow", "to_review", "to_block"]
    assert rep == {"total": 4, "changed": 3, "to_allow": 1, "to_review": 1, "to_block": 1}
    row = conn.execute(
        "SELECT score, verdict, rule_version, decided_at, replayed_verdict, replayed_score, replayed_at "
        "FROM decisions WHERE decision_id = 'fx_to_block'"
    ).fetchone()
    assert tuple(row) == (30, "ALLOW", 1, 2.0, "BLOCK", 100, 99.0)
    keep = conn.execute(
        "SELECT verdict, replayed_verdict, replayed_score FROM decisions WHERE decision_id = 'fx_keep'"
    ).fetchone()
    assert tuple(keep) == ("BLOCK", "BLOCK", 100)
    allow = conn.execute(
        "SELECT replayed_verdict, replayed_score FROM decisions WHERE decision_id = 'fx_to_allow'"
    ).fetchone()
    assert tuple(allow) == ("ALLOW", 0)
    review = conn.execute(
        "SELECT replayed_verdict, replayed_score FROM decisions WHERE decision_id = 'fx_to_review'"
    ).fetchone()
    assert tuple(review) == ("REVIEW", 40)


def test_replay_decisions_idempotent() -> None:
    conn = _db()
    fr.register_rule(conn, "fx_R1", "v1", 30, 10000, 0.0)
    fr.decide(conn, "fx_d1", "fx_t1", "fx_a1", 20000, 10.0)
    fr.register_rule(conn, "fx_R1", "v2", 60, 10000, 12.0)
    first = fr.replay_decisions(conn, 0.0, 20.0, 50.0)
    second = fr.replay_decisions(conn, 0.0, 20.0, 60.0)
    assert first == second == {"total": 1, "changed": 1, "to_allow": 0, "to_review": 1, "to_block": 0}
    row = conn.execute(
        "SELECT score, verdict, rule_version, decided_at, replayed_verdict, replayed_score, replayed_at "
        "FROM decisions WHERE decision_id = 'fx_d1'"
    ).fetchone()
    assert tuple(row) == (30, "ALLOW", 1, 10.0, "REVIEW", 60, 60.0)


def test_replay_clears_version_drift() -> None:
    conn = _db()
    fr.register_rule(conn, "fx_R1", "v1", 30, 10000, 0.0)
    fr.decide(conn, "fx_d1", "fx_t1", "fx_a1", 20000, 10.0)
    fr.register_rule(conn, "fx_R1", "v2", 60, 10000, 15.0)
    fr.decide(conn, "fx_d2", "fx_t2", "fx_a1", 20000, 20.0)
    drift = [f for f in fr.detect_incidents(conn, 25.0) if f["kind"] == "VERSION_DRIFT"]
    assert _kinds(drift) == [("VERSION_DRIFT", "fx_d1")]
    assert fr.replay_decisions(conn, 0.0, 15.0, 30.0) == {
        "total": 1, "changed": 1, "to_allow": 0, "to_review": 1, "to_block": 0}
    assert [f for f in fr.detect_incidents(conn, 35.0) if f["kind"] == "VERSION_DRIFT"] == []
    assert fr.replay_decisions(conn, 15.0, 30.0, 40.0) == {
        "total": 1, "changed": 0, "to_allow": 0, "to_review": 0, "to_block": 0}
    assert [f for f in fr.detect_incidents(conn, 45.0) if f["kind"] == "VERSION_DRIFT"] == []


def test_replay_ts_validation() -> None:
    conn = _db()
    fr.decide(conn, "fx_d1", "fx_t1", "fx_a1", 100, 10.0)
    for bad in (float("nan"), float("inf"), float("-inf"), True, "0", None):
        with pytest.raises(ValueError):
            fr.replay_decisions(conn, bad, 10.0, 0.0)
        with pytest.raises(ValueError):
            fr.replay_decisions(conn, 0.0, bad, 0.0)
        with pytest.raises(ValueError):
            fr.replay_decisions(conn, 0.0, 10.0, bad)
    rv = conn.execute("SELECT replayed_verdict FROM decisions WHERE decision_id = 'fx_d1'").fetchone()[0]
    assert rv is None


# -- blacklist ---------------------------------------------------------------
def test_rebuild_blacklist_counts_and_version() -> None:
    conn = _db()
    now = 1_000_000.0
    sources = [("fx_a1", 5.0), ("fx_a2", 6.0), ("fx_a4", 7.0)]
    conn.executemany("INSERT INTO blacklist_source (account_id, listed_at) VALUES (?, ?)", sources)
    cache = [
        ("fx_a2", now - 90000.0, 6.0),   # expired -> refreshed
        ("fx_a3", now - 10.0, 1.0),      # orphan -> removed
        ("fx_a4", now - 10.0, 9.0),      # listed_at mismatch -> refreshed
    ]
    conn.executemany(
        "INSERT INTO blacklist_cache (account_id, synced_at, source_listed_at) VALUES (?, ?, ?)", cache
    )
    conn.commit()
    rep = fr.rebuild_blacklist(conn, now)
    assert list(rep.keys()) == ["added", "refreshed", "removed", "version"]
    assert rep == {"added": 1, "refreshed": 2, "removed": 1, "version": 1}
    assert fr.is_blacklisted(conn, "fx_a1", now) is True
    assert fr.is_blacklisted(conn, "fx_a4", now) is True
    assert fr.is_blacklisted(conn, "fx_a3", now) is False
    rows = conn.execute(
        "SELECT account_id, synced_at, source_listed_at FROM blacklist_cache ORDER BY account_id"
    ).fetchall()
    assert [tuple(r) for r in rows] == [("fx_a1", now, 5.0), ("fx_a2", now, 6.0), ("fx_a4", now, 7.0)]
    assert conn.execute("SELECT v FROM meta WHERE k = 'blacklist_version'").fetchone()[0] == "1"
    again = fr.rebuild_blacklist(conn, now)
    assert again == {"added": 0, "refreshed": 0, "removed": 0, "version": 1}
    assert fr.detect_incidents(conn, now=now) == []


def test_rebuild_blacklist_idempotent_and_empty() -> None:
    conn = _db()
    assert fr.rebuild_blacklist(conn, 100.0) == {"added": 0, "refreshed": 0, "removed": 0, "version": 0}
    assert _count(conn, "meta") == 0
    conn.execute("INSERT INTO blacklist_source (account_id, listed_at) VALUES ('fx_a1', 5.0)")
    conn.commit()
    assert fr.rebuild_blacklist(conn, 100.0) == {"added": 1, "refreshed": 0, "removed": 0, "version": 1}
    assert fr.rebuild_blacklist(conn, 100.0)["version"] == 1
    conn.execute("INSERT INTO blacklist_source (account_id, listed_at) VALUES ('fx_a2', 6.0)")
    conn.commit()
    assert fr.rebuild_blacklist(conn, 110.0) == {"added": 1, "refreshed": 0, "removed": 0, "version": 2}
    conn.execute("DELETE FROM blacklist_source WHERE account_id = 'fx_a1'")
    conn.commit()
    assert fr.rebuild_blacklist(conn, 120.0) == {"added": 0, "refreshed": 0, "removed": 1, "version": 3}
    conn.execute("UPDATE blacklist_source SET listed_at = 8.0 WHERE account_id = 'fx_a2'")
    conn.commit()
    assert fr.rebuild_blacklist(conn, 130.0) == {"added": 0, "refreshed": 1, "removed": 0, "version": 4}
    # TTL expiry: synced_at = 130.0, now = 130.0 + 86401 -> refreshed
    assert fr.rebuild_blacklist(conn, 130.0 + 86401.0) == {
        "added": 0, "refreshed": 1, "removed": 0, "version": 5}
    assert fr.rebuild_blacklist(conn, 130.0 + 86401.0)["version"] == 5


def test_is_blacklisted_ttl_and_validation() -> None:
    conn = _db()
    assert fr.is_blacklisted(conn, "fx_a1", 100.0) is False
    conn.execute("INSERT INTO blacklist_cache (account_id, synced_at, source_listed_at) VALUES ('fx_a1', 1000.0, 1.0)")
    conn.commit()
    assert fr.is_blacklisted(conn, "fx_a1", 1000.0) is True
    assert fr.is_blacklisted(conn, "fx_a1", 1000.0 + 86400.0) is True
    assert fr.is_blacklisted(conn, "fx_a1", 1000.0 + 86400.01) is False
    assert fr.is_blacklisted(conn, "fx_a1", 500.0) is True       # now < synced_at -> negative age
    with pytest.raises(ValueError):
        fr.is_blacklisted(conn, "  ", 1000.0)
    with pytest.raises(ValueError):
        fr.is_blacklisted(conn, "fx_a1", float("nan"))


def test_rebuild_detect_roundtrip() -> None:
    conn = _db()
    now = 2000.0
    conn.execute("INSERT INTO blacklist_source (account_id, listed_at) VALUES ('fx_a1', 1.0)")
    conn.execute("INSERT INTO blacklist_cache (account_id, synced_at, source_listed_at) VALUES ('fx_a9', ?, 1.0)",
                 (now - 5.0,))
    conn.commit()
    before = fr.detect_incidents(conn, now=now)
    assert _kinds(before) == [("BLACKLIST_MISSING", "fx_a1"), ("BLACKLIST_STALE", "fx_a9")]
    fr.rebuild_blacklist(conn, now)
    assert [f for f in fr.detect_incidents(conn, now=now) if f["kind"].startswith("BLACKLIST")] == []
    assert [f for f in fr.detect_incidents(conn, now=now + 86400.01) if f["kind"] == "BLACKLIST_STALE"] == [
        {"kind": "BLACKLIST_STALE", "key": "fx_a1", "detail": "expired"}]


# -- incidents / report ------------------------------------------------------
def test_create_incident_and_duplicate() -> None:
    conn = _db()
    assert fr.create_incident(conn, "fx_inc1", 20.0) is None
    row = conn.execute(
        "SELECT incident_id, opened_at, resolved_at, status FROM incidents WHERE incident_id = 'fx_inc1'"
    ).fetchone()
    assert tuple(row) == ("fx_inc1", 20.0, None, "OPEN")
    act = conn.execute(
        "SELECT incident_id, action, detail, at FROM incident_actions ORDER BY action_id"
    ).fetchall()
    assert [tuple(a) for a in act] == [("fx_inc1", "OPENED", "", 20.0)]
    with pytest.raises(fr.DuplicateIncident):
        fr.create_incident(conn, "fx_inc1", 21.0)
    assert _count(conn, "incidents") == 1 and _count(conn, "incident_actions") == 1


def test_resolve_incident_state_machine() -> None:
    conn = _db()
    fr.ingest_transaction(conn, "fx_t1", "fx_a1", 100, 0.0)
    fr.create_incident(conn, "fx_inc1", 20.0)
    with pytest.raises(fr.UnresolvedFindings):
        fr.resolve_incident(conn, "fx_inc1", 22.0)
    row = conn.execute("SELECT status, resolved_at FROM incidents WHERE incident_id = 'fx_inc1'").fetchone()
    assert tuple(row) == ("OPEN", None)
    assert _count(conn, "incident_actions") == 1
    assert fr.backfill_decisions(conn, 30.0) == ["auto-fx_t1"]
    fr.resolve_incident(conn, "fx_inc1", 40.0)
    row = conn.execute("SELECT status, resolved_at FROM incidents WHERE incident_id = 'fx_inc1'").fetchone()
    assert tuple(row) == ("RESOLVED", 40.0)
    actions = conn.execute(
        "SELECT action, detail, at FROM incident_actions WHERE incident_id = 'fx_inc1' ORDER BY action_id"
    ).fetchall()
    assert [tuple(a) for a in actions] == [("OPENED", "", 20.0), ("RESOLVED", "", 40.0)]
    with pytest.raises(fr.IncidentStateError):
        fr.resolve_incident(conn, "fx_inc1", 41.0)
    with pytest.raises(fr.UnknownIncident):
        fr.resolve_incident(conn, "fx_inc_new", 41.0)
    assert fr.detect_incidents(conn, 41.0) == []


def test_resolve_incident_default_storm_blocks() -> None:
    conn = _db()
    fr.register_rule(conn, "fx_R1", "block", 80, 10000, 0.0)
    for i in range(5):
        fr.decide(conn, f"fx_s{i + 1}", f"fx_t0{i}", "fx_a1", 20000, 9000.0 + i)
    fr.create_incident(conn, "fx_inc1", 9500.0)
    with pytest.raises(fr.UnresolvedFindings):
        fr.resolve_incident(conn, "fx_inc1", 10000.0)
    row = conn.execute("SELECT status, resolved_at FROM incidents WHERE incident_id = 'fx_inc1'").fetchone()
    assert tuple(row) == ("OPEN", None)
    # once the storm window has slid past every decision, resolution succeeds
    fr.resolve_incident(conn, "fx_inc1", 10000.0 + 3601.0)
    row = conn.execute("SELECT status, resolved_at FROM incidents WHERE incident_id = 'fx_inc1'").fetchone()
    assert tuple(row) == ("RESOLVED", 13601.0)


def test_recovery_report_counts() -> None:
    conn = _db()
    empty = fr.recovery_report(conn, 1.0)
    assert list(empty.keys()) == ["rules_active", "rules_quarantined", "transactions", "decisions",
                                  "open_incidents", "blacklist_cache", "blacklist_version", "findings"]
    assert all(v == 0 for v in empty.values()) and all(isinstance(v, int) for v in empty.values())
    fr.register_rule(conn, "fx_R1", "a", 30, 10000, 0.0)
    fr.register_rule(conn, "fx_R2", "b", 30, 10000, 0.0)
    fr.quarantine_rule(conn, "fx_R2", 1.0)
    fr.ingest_transaction(conn, "fx_t1", "fx_a1", 20000, 0.0)
    fr.ingest_transaction(conn, "fx_t2", "fx_a1", 20000, 0.0)
    fr.ingest_transaction(conn, "fx_t3", "fx_a1", 20000, 0.0)
    fr.decide(conn, "fx_d1", "fx_t1", "fx_a1", 20000, 2.0)
    fr.create_incident(conn, "fx_inc1", 3.0)
    fr.create_incident(conn, "fx_inc2", 4.0)
    fr.backfill_decisions(conn, 4.5)
    fr.resolve_incident(conn, "fx_inc2", 5.0)
    conn.execute("INSERT INTO blacklist_source (account_id, listed_at) VALUES ('fx_a1', 1.0)")
    conn.commit()
    fr.rebuild_blacklist(conn, 7.0)
    fr.ingest_transaction(conn, "fx_t4", "fx_a1", 20000, 8.0)   # new missing decision finding
    rep = fr.recovery_report(conn, 10.0)
    assert rep == {
        "rules_active": 1, "rules_quarantined": 1, "transactions": 4, "decisions": 3,
        "open_incidents": 1, "blacklist_cache": 1, "blacklist_version": 1, "findings": 1,
    }
    assert rep["findings"] == len(fr.detect_incidents(conn, 10.0))


# -- SAVEPOINT rollback under injected trigger failures ---------------------
def test_register_rule_atomic_on_rule_versions_failure() -> None:
    conn = _db()
    assert fr.register_rule(conn, "fx_R1", "v1", 30, 10000, 0.0) == 1
    conn.execute(
        "CREATE TRIGGER trg_block_rv BEFORE INSERT ON rule_versions WHEN NEW.version = 2 "
        "BEGIN SELECT RAISE(ABORT, 'injected'); END"
    )
    conn.commit()
    with pytest.raises(sqlite3.IntegrityError):
        fr.register_rule(conn, "fx_R1", "v2", 50, 20000, 5.0)
    row = conn.execute("SELECT name, weight, threshold_cents, version, updated_at FROM rules WHERE rule_id = 'fx_R1'").fetchone()
    assert tuple(row) == ("v1", 30, 10000, 1, 0.0)
    assert _count(conn, "rule_versions") == 1
    conn.execute(
        "CREATE TRIGGER trg_block_new BEFORE INSERT ON rule_versions WHEN NEW.rule_id = 'fx_R_new' "
        "BEGIN SELECT RAISE(ABORT, 'injected'); END"
    )
    conn.commit()
    with pytest.raises(sqlite3.IntegrityError):
        fr.register_rule(conn, "fx_R_new", "n", 10, 100, 6.0)
    assert conn.execute("SELECT COUNT(*) FROM rules WHERE rule_id = 'fx_R_new'").fetchone()[0] == 0
    conn.execute("DROP TRIGGER trg_block_rv")
    conn.execute("DROP TRIGGER trg_block_new")
    conn.commit()
    assert fr.register_rule(conn, "fx_R1", "v2", 50, 20000, 7.0) == 2
    row = conn.execute("SELECT name, weight, version FROM rules WHERE rule_id = 'fx_R1'").fetchone()
    assert tuple(row) == ("v2", 50, 2)
    assert fr.register_rule(conn, "fx_R_new", "n", 10, 100, 8.0) == 1


def test_rollback_rule_atomic_on_rule_versions_failure() -> None:
    conn = _db()
    fr.register_rule(conn, "fx_R1", "v1", 30, 10000, 0.0)
    fr.register_rule(conn, "fx_R1", "v2", 70, 10000, 1.0)
    conn.execute(
        "CREATE TRIGGER trg_block_rb BEFORE INSERT ON rule_versions WHEN NEW.version = 3 "
        "BEGIN SELECT RAISE(ABORT, 'injected'); END"
    )
    conn.commit()
    with pytest.raises(sqlite3.IntegrityError):
        fr.rollback_rule(conn, "fx_R1", 1, 5.0)
    row = conn.execute("SELECT name, weight, version, updated_at FROM rules WHERE rule_id = 'fx_R1'").fetchone()
    assert tuple(row) == ("v2", 70, 2, 1.0)
    assert _count(conn, "rule_versions") == 2
    conn.execute("DROP TRIGGER trg_block_rb")
    conn.commit()
    assert fr.rollback_rule(conn, "fx_R1", 1, 6.0) == 3
    assert fr.evaluate(conn, 10000) == (30, "ALLOW", 3)


def test_replay_decisions_atomic_on_update_failure() -> None:
    conn = _db()
    fr.register_rule(conn, "fx_R1", "v1", 30, 10000, 0.0)
    fr.decide(conn, "fx_d1", "fx_t1", "fx_a1", 20000, 10.0)
    fr.decide(conn, "fx_d2", "fx_t2", "fx_a1", 20000, 20.0)
    fr.decide(conn, "fx_d3", "fx_t3", "fx_a1", 20000, 30.0)
    fr.register_rule(conn, "fx_R1", "v2", 60, 10000, 40.0)
    conn.execute(
        "CREATE TRIGGER trg_block_replay BEFORE UPDATE OF replayed_verdict ON decisions "
        "WHEN OLD.decision_id = 'fx_d2' BEGIN SELECT RAISE(ABORT, 'injected'); END"
    )
    conn.commit()
    with pytest.raises(sqlite3.IntegrityError):
        fr.replay_decisions(conn, 0.0, 100.0, 50.0)
    rows = conn.execute(
        "SELECT decision_id, replayed_verdict, replayed_score, replayed_at FROM decisions ORDER BY decision_id"
    ).fetchall()
    assert [tuple(r) for r in rows] == [
        ("fx_d1", None, None, None),
        ("fx_d2", None, None, None),
        ("fx_d3", None, None, None),
    ]
    conn.execute("DROP TRIGGER trg_block_replay")
    conn.commit()
    assert fr.replay_decisions(conn, 0.0, 100.0, 60.0) == {
        "total": 3, "changed": 3, "to_allow": 0, "to_review": 3, "to_block": 0}
    assert conn.execute("SELECT replayed_at FROM decisions WHERE decision_id = 'fx_d1'").fetchone()[0] == 60.0


def test_rebuild_blacklist_atomic_on_meta_failure() -> None:
    conn = _db()
    conn.execute("INSERT INTO blacklist_source (account_id, listed_at) VALUES ('fx_a1', 5.0)")
    conn.execute("INSERT INTO blacklist_cache (account_id, synced_at, source_listed_at) VALUES ('fx_a2', 10.0, 1.0)")
    conn.execute(
        "CREATE TRIGGER trg_block_meta BEFORE INSERT ON meta BEGIN SELECT RAISE(ABORT, 'injected'); END"
    )
    conn.commit()
    with pytest.raises(sqlite3.IntegrityError):
        fr.rebuild_blacklist(conn, 100.0)
    rows = conn.execute("SELECT account_id, synced_at, source_listed_at FROM blacklist_cache").fetchall()
    assert [tuple(r) for r in rows] == [("fx_a2", 10.0, 1.0)]
    assert _count(conn, "meta") == 0
    conn.execute("DROP TRIGGER trg_block_meta")
    conn.commit()
    assert fr.rebuild_blacklist(conn, 100.0) == {"added": 1, "refreshed": 0, "removed": 1, "version": 1}


def test_create_incident_atomic_on_action_failure() -> None:
    conn = _db()
    conn.execute(
        "CREATE TRIGGER trg_block_open BEFORE INSERT ON incident_actions WHEN NEW.action = 'OPENED' "
        "BEGIN SELECT RAISE(ABORT, 'injected'); END"
    )
    conn.commit()
    with pytest.raises(sqlite3.IntegrityError):
        fr.create_incident(conn, "fx_inc1", 20.0)
    assert _count(conn, "incidents") == 0
    assert _count(conn, "incident_actions") == 0
    conn.execute("DROP TRIGGER trg_block_open")
    conn.commit()
    fr.create_incident(conn, "fx_inc1", 21.0)
    assert _count(conn, "incidents") == 1 and _count(conn, "incident_actions") == 1


def test_resolve_incident_atomic_on_action_failure() -> None:
    conn = _db()
    fr.create_incident(conn, "fx_inc1", 20.0)
    conn.execute(
        "CREATE TRIGGER trg_block_resolve BEFORE INSERT ON incident_actions WHEN NEW.action = 'RESOLVED' "
        "BEGIN SELECT RAISE(ABORT, 'injected'); END"
    )
    conn.commit()
    with pytest.raises(sqlite3.IntegrityError):
        fr.resolve_incident(conn, "fx_inc1", 30.0)
    row = conn.execute("SELECT status, resolved_at FROM incidents WHERE incident_id = 'fx_inc1'").fetchone()
    assert tuple(row) == ("OPEN", None)
    assert _count(conn, "incident_actions") == 1
    conn.execute("DROP TRIGGER trg_block_resolve")
    conn.commit()
    fr.resolve_incident(conn, "fx_inc1", 31.0)
    row = conn.execute("SELECT status, resolved_at FROM incidents WHERE incident_id = 'fx_inc1'").fetchone()
    assert tuple(row) == ("RESOLVED", 31.0)
    assert _count(conn, "incident_actions") == 2


# -- connection / read-only / end-to-end -------------------------------------
def test_isolated_file_connections(tmp_path: Path) -> None:
    path = tmp_path / "fraud.sqlite3"
    conn1 = sqlite3.connect(path)
    conn2 = sqlite3.connect(path)
    try:
        fr.init_db(conn1)
        fr.register_rule(conn1, "fx_R1", "r", 30, 10000, 0.0)
        fr.ingest_transaction(conn1, "fx_t1", "fx_a1", 20000, 0.0)
        fr.decide(conn1, "fx_d1", "fx_t1", "fx_a1", 20000, 10.0)
        assert fr.evaluate(conn2, 20000) == (30, "ALLOW", 1)
        assert _count(conn2, "decisions") == 1
        fr.register_rule(conn2, "fx_R1", "r2", 60, 10000, 20.0)
        assert fr.evaluate(conn1, 20000) == (60, "REVIEW", 2)
        with pytest.raises(fr.DuplicateDecision):
            fr.decide(conn2, "fx_d1", "fx_t1", "fx_a1", 20000, 30.0)
        assert _count(conn1, "decisions") == 1
        assert fr.detect_incidents(conn1, 30.0)[0]["kind"] == "VERSION_DRIFT"
    finally:
        conn1.close()
        conn2.close()


def test_readonly_functions_do_not_write() -> None:
    conn = _db()
    fr.register_rule(conn, "fx_R1", "r", 30, 10000, 0.0)
    fr.ingest_transaction(conn, "fx_t1", "fx_a1", 20000, 0.0)
    conn.execute("INSERT INTO blacklist_source (account_id, listed_at) VALUES ('fx_a1', 1.0)")
    conn.commit()
    before = conn.total_changes
    fr.evaluate(conn, 20000)
    fr.detect_incidents(conn, 100.0)
    fr.is_blacklisted(conn, "fx_a1", 100.0)
    fr.recovery_report(conn, 100.0)
    assert conn.total_changes == before
    assert conn.in_transaction is False


def test_end_to_end_recovery_clears_all_findings() -> None:
    conn = _db()
    fr.register_rule(conn, "fx_R1", "amount-10k", 30, 10000, 0.0)
    fr.ingest_transaction(conn, "fx_t1", "fx_a1", 20000, 0.0)
    fr.ingest_transaction(conn, "fx_t2", "fx_a1", 20000, 0.0)
    fr.ingest_transaction(conn, "fx_t3", "fx_a1", 60000, 0.0)
    fr.decide(conn, "fx_d1", "fx_t1", "fx_a1", 20000, 10.0)
    conn.execute(
        "INSERT INTO decisions (decision_id, txn_id, account_id, amount_cents, score, verdict, "
        "rule_version, decided_at) VALUES ('fx_d_dup', 'fx_t1', 'fx_a1', 20000, 30, 'ALLOW', 1, 11.0)"
    )
    conn.execute("UPDATE rules SET version = 2, weight = 60 WHERE rule_id = 'fx_R1'")  # drifted, no v2 history
    conn.execute("INSERT INTO blacklist_source (account_id, listed_at) VALUES ('fx_a1', 3.0)")
    conn.execute("INSERT INTO blacklist_cache (account_id, synced_at, source_listed_at) VALUES ('fx_a9', 10.0, 1.0)")
    conn.commit()
    kinds = {f["kind"] for f in fr.detect_incidents(conn, now=100.0)}
    assert kinds == {"RULE_DRIFT", "VERSION_DRIFT", "MISSING_DECISION", "DUPLICATE_DECISION",
                     "BLACKLIST_MISSING", "BLACKLIST_STALE"}
    fr.create_incident(conn, "fx_inc1", 100.0)
    with pytest.raises(fr.UnresolvedFindings):
        fr.resolve_incident(conn, "fx_inc1", 101.0)
    fr.quarantine_rule(conn, "fx_R1", 110.0)
    fr.rebuild_blacklist(conn, 111.0)
    assert fr.backfill_decisions(conn, 112.0) == ["auto-fx_t2", "auto-fx_t3"]
    conn.execute("DELETE FROM decisions WHERE decision_id = 'fx_d_dup'")
    conn.commit()
    assert fr.detect_incidents(conn, now=113.0) == []
    fr.resolve_incident(conn, "fx_inc1", 113.0)
    rep = fr.recovery_report(conn, 114.0)
    assert rep == {
        "rules_active": 0, "rules_quarantined": 1, "transactions": 3, "decisions": 3,
        "open_incidents": 0, "blacklist_cache": 1, "blacklist_version": 1, "findings": 0,
    }
    actions = conn.execute(
        "SELECT action FROM incident_actions WHERE incident_id = 'fx_inc1' ORDER BY action_id"
    ).fetchall()
    assert [r[0] for r in actions] == ["OPENED", "RESOLVED"]
