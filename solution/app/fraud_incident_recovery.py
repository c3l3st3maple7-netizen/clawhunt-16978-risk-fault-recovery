"""Reference solution for Harbor task #16978 (风控反欺诈 · 故障诊断与恢复).

Fraud decision engine incident diagnosis and recovery: rule drift detection, quarantine and
rollback, decision replay, blacklist rebuild, backfill and incident closure on SQLite.

Deterministic: no clock, no randomness, no network. Every timestamp is supplied by the caller.
"""
from __future__ import annotations

import math
import sqlite3
from typing import Any

REVIEW_SCORE = 40
BLOCK_SCORE = 80
BLACKLIST_TTL_SEC = 86400.0
DEFAULT_STORM_WINDOW_SEC = 3600.0
DEFAULT_STORM_RATIO = 0.6
DEFAULT_STORM_MIN = 5
RATIO_EPS = 1e-9
AUTO_DECISION_PREFIX = "auto-"
BLACKLIST_VERSION_KEY = "blacklist_version"

STATUS_ACTIVE = "ACTIVE"
STATUS_QUARANTINED = "QUARANTINED"
VERDICT_ALLOW = "ALLOW"
VERDICT_REVIEW = "REVIEW"
VERDICT_BLOCK = "BLOCK"
INCIDENT_OPEN = "OPEN"
INCIDENT_RESOLVED = "RESOLVED"
ACTION_OPENED = "OPENED"
ACTION_RESOLVED = "RESOLVED"

INDEX_DECISIONS_TXN = "idx_decisions_txn"
INDEX_DECISIONS_DECIDED_AT = "idx_decisions_decided_at"
INDEX_INCIDENT_ACTIONS_INCIDENT = "idx_incident_actions_incident"


class InvalidWeight(Exception):
    """weight is outside the integer range 1..100 (bool is not an int)."""


class DuplicateTransaction(Exception):
    """txn_id already exists in transactions."""


class InvalidAmount(Exception):
    """amount_cents is not a non-negative int (bool is not an int)."""


class DuplicateDecision(Exception):
    """decision_id already exists in decisions (or a generated id collides)."""


class UnknownRule(Exception):
    """rule_id is not present in rules."""


class VersionNotFound(Exception):
    """to_version is not present for this rule in rule_versions."""


class InvalidRollback(Exception):
    """to_version is not strictly older than the rule's current version."""


class DuplicateIncident(Exception):
    """incident_id already exists in incidents."""


class UnknownIncident(Exception):
    """incident_id is not present in incidents."""


class IncidentStateError(Exception):
    """incident is not in OPEN state."""


class UnresolvedFindings(Exception):
    """detect_incidents still reports findings, so the incident cannot be resolved."""


SCHEMA = """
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
"""

INDEX_STATEMENTS = {
    INDEX_DECISIONS_TXN: "CREATE INDEX IF NOT EXISTS idx_decisions_txn ON decisions(txn_id)",
    INDEX_DECISIONS_DECIDED_AT: "CREATE INDEX IF NOT EXISTS idx_decisions_decided_at ON decisions(decided_at)",
    INDEX_INCIDENT_ACTIONS_INCIDENT: (
        "CREATE INDEX IF NOT EXISTS idx_incident_actions_incident ON incident_actions(incident_id)"
    ),
}


def _require_id(value: Any, label: str) -> str:
    if not isinstance(value, str) or value.strip() == "":
        raise ValueError(f"{label} must be a non-empty string")
    return value


def _require_finite(value: Any, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{label} must be a finite number")
    number = float(value)
    if not math.isfinite(number):
        raise ValueError(f"{label} must be a finite number")
    return number


def _require_weight(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1 or value > 100:
        raise InvalidWeight(str(value))
    return value


def _require_threshold(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError("threshold_cents must be a non-negative integer")
    return value


def _require_amount(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise InvalidAmount(str(value))
    return value


def _require_storm_params(storm_window_sec: Any, storm_ratio: Any, storm_min: Any) -> tuple[float, float, int]:
    window = _require_finite(storm_window_sec, "storm_window_sec")
    if window <= 0:
        raise ValueError("storm_window_sec must be > 0")
    ratio = _require_finite(storm_ratio, "storm_ratio")
    if ratio < 0.0 or ratio > 1.0:
        raise ValueError("storm_ratio must be in [0, 1]")
    if isinstance(storm_min, bool) or not isinstance(storm_min, int) or storm_min < 1:
        raise ValueError("storm_min must be an integer >= 1")
    return window, ratio, storm_min


def init_db(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)
    conn.commit()


def register_rule(
    conn: sqlite3.Connection, rule_id: str, name: str, weight: int, threshold_cents: int, now: float
) -> int:
    rule_id = _require_id(rule_id, "rule_id")
    name = _require_id(name, "name")
    weight = _require_weight(weight)
    threshold_cents = _require_threshold(threshold_cents)
    now = _require_finite(now, "now")
    row = conn.execute("SELECT version FROM rules WHERE rule_id = ?", (rule_id,)).fetchone()
    version = 1 if row is None else int(row[0]) + 1
    conn.execute("SAVEPOINT register_rule_sp")
    try:
        if row is None:
            conn.execute(
                "INSERT INTO rules (rule_id, name, weight, threshold_cents, version, status, updated_at) "
                "VALUES (?, ?, ?, ?, ?, 'ACTIVE', ?)",
                (rule_id, name, weight, threshold_cents, version, now),
            )
        else:
            conn.execute(
                "UPDATE rules SET name = ?, weight = ?, threshold_cents = ?, version = ?, status = 'ACTIVE', "
                "updated_at = ? WHERE rule_id = ?",
                (name, weight, threshold_cents, version, now, rule_id),
            )
        conn.execute(
            "INSERT INTO rule_versions (rule_id, version, name, weight, threshold_cents, recorded_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (rule_id, version, name, weight, threshold_cents, now),
        )
    except Exception:
        conn.execute("ROLLBACK TO SAVEPOINT register_rule_sp")
        conn.execute("RELEASE SAVEPOINT register_rule_sp")
        raise
    conn.execute("RELEASE SAVEPOINT register_rule_sp")
    conn.commit()
    return version


def evaluate(conn: sqlite3.Connection, amount_cents: int) -> tuple[int, str, int]:
    if isinstance(amount_cents, bool) or not isinstance(amount_cents, int):
        raise ValueError("amount_cents must be an integer")
    rows = conn.execute(
        "SELECT weight, threshold_cents, version FROM rules WHERE status = 'ACTIVE'"
    ).fetchall()
    score = 0
    max_version = 0
    for row in rows:
        weight = int(row[0])
        threshold_cents = int(row[1])
        version = int(row[2])
        if amount_cents >= threshold_cents:
            score += weight
        if version > max_version:
            max_version = version
    if score >= BLOCK_SCORE:
        verdict = VERDICT_BLOCK
    elif score >= REVIEW_SCORE:
        verdict = VERDICT_REVIEW
    else:
        verdict = VERDICT_ALLOW
    return score, verdict, max_version


def ingest_transaction(
    conn: sqlite3.Connection, txn_id: str, account_id: str, amount_cents: int, now: float
) -> None:
    txn_id = _require_id(txn_id, "txn_id")
    account_id = _require_id(account_id, "account_id")
    amount_cents = _require_amount(amount_cents)
    now = _require_finite(now, "now")
    if conn.execute("SELECT 1 FROM transactions WHERE txn_id = ?", (txn_id,)).fetchone() is not None:
        raise DuplicateTransaction(txn_id)
    conn.execute("SAVEPOINT ingest_transaction_sp")
    try:
        conn.execute(
            "INSERT INTO transactions (txn_id, account_id, amount_cents, created_at) VALUES (?, ?, ?, ?)",
            (txn_id, account_id, amount_cents, now),
        )
    except Exception:
        conn.execute("ROLLBACK TO SAVEPOINT ingest_transaction_sp")
        conn.execute("RELEASE SAVEPOINT ingest_transaction_sp")
        raise
    conn.execute("RELEASE SAVEPOINT ingest_transaction_sp")
    conn.commit()


def decide(
    conn: sqlite3.Connection,
    decision_id: str,
    txn_id: str,
    account_id: str,
    amount_cents: int,
    now: float,
) -> dict[str, Any]:
    decision_id = _require_id(decision_id, "decision_id")
    txn_id = _require_id(txn_id, "txn_id")
    account_id = _require_id(account_id, "account_id")
    amount_cents = _require_amount(amount_cents)
    now = _require_finite(now, "now")
    if conn.execute("SELECT 1 FROM decisions WHERE decision_id = ?", (decision_id,)).fetchone() is not None:
        raise DuplicateDecision(decision_id)
    score, verdict, rule_version = evaluate(conn, amount_cents)
    conn.execute("SAVEPOINT decide_sp")
    try:
        conn.execute(
            "INSERT INTO decisions (decision_id, txn_id, account_id, amount_cents, score, verdict, "
            "rule_version, decided_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (decision_id, txn_id, account_id, amount_cents, score, verdict, rule_version, now),
        )
    except Exception:
        conn.execute("ROLLBACK TO SAVEPOINT decide_sp")
        conn.execute("RELEASE SAVEPOINT decide_sp")
        raise
    conn.execute("RELEASE SAVEPOINT decide_sp")
    conn.commit()
    return {
        "decision_id": decision_id,
        "score": score,
        "verdict": verdict,
        "rule_version": rule_version,
    }


def backfill_decisions(conn: sqlite3.Connection, now: float) -> list[str]:
    now = _require_finite(now, "now")
    rows = conn.execute(
        "SELECT t.txn_id, t.account_id, t.amount_cents FROM transactions t WHERE NOT EXISTS "
        "(SELECT 1 FROM decisions d WHERE d.txn_id = t.txn_id) ORDER BY t.txn_id ASC"
    ).fetchall()
    created: list[str] = []
    conn.execute("SAVEPOINT backfill_decisions_sp")
    try:
        for row in rows:
            txn_id = str(row[0])
            account_id = str(row[1])
            amount_cents = int(row[2])
            decision_id = f"{AUTO_DECISION_PREFIX}{txn_id}"
            if conn.execute("SELECT 1 FROM decisions WHERE decision_id = ?", (decision_id,)).fetchone() is not None:
                raise DuplicateDecision(decision_id)
            score, verdict, rule_version = evaluate(conn, amount_cents)
            conn.execute(
                "INSERT INTO decisions (decision_id, txn_id, account_id, amount_cents, score, verdict, "
                "rule_version, decided_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (decision_id, txn_id, account_id, amount_cents, score, verdict, rule_version, now),
            )
            created.append(decision_id)
    except Exception:
        conn.execute("ROLLBACK TO SAVEPOINT backfill_decisions_sp")
        conn.execute("RELEASE SAVEPOINT backfill_decisions_sp")
        raise
    conn.execute("RELEASE SAVEPOINT backfill_decisions_sp")
    conn.commit()
    return created


def detect_incidents(
    conn: sqlite3.Connection,
    now: float,
    storm_window_sec: float = DEFAULT_STORM_WINDOW_SEC,
    storm_ratio: float = DEFAULT_STORM_RATIO,
    storm_min: int = DEFAULT_STORM_MIN,
) -> list[dict[str, str]]:
    now = _require_finite(now, "now")
    window_sec, ratio, minimum = _require_storm_params(storm_window_sec, storm_ratio, storm_min)
    findings: list[dict[str, str]] = []

    for rule_id, version in conn.execute(
        "SELECT r.rule_id, r.version FROM rules r WHERE r.status = 'ACTIVE' AND NOT EXISTS "
        "(SELECT 1 FROM rule_versions v WHERE v.rule_id = r.rule_id AND v.version = r.version) "
        "ORDER BY r.rule_id ASC"
    ).fetchall():
        findings.append({"kind": "RULE_DRIFT", "key": str(rule_id), "detail": f"version {int(version)}"})

    for (txn_id,) in conn.execute(
        "SELECT t.txn_id FROM transactions t WHERE NOT EXISTS "
        "(SELECT 1 FROM decisions d WHERE d.txn_id = t.txn_id) ORDER BY t.txn_id ASC"
    ).fetchall():
        findings.append({"kind": "MISSING_DECISION", "key": str(txn_id), "detail": "no decision"})

    for (txn_id,) in conn.execute(
        "SELECT txn_id FROM decisions GROUP BY txn_id HAVING COUNT(*) > 1 ORDER BY txn_id ASC"
    ).fetchall():
        findings.append({"kind": "DUPLICATE_DECISION", "key": str(txn_id), "detail": "multiple decisions"})

    cur_row = conn.execute(
        "SELECT COALESCE(MAX(version), 0) FROM rules WHERE status = 'ACTIVE'"
    ).fetchone()
    current_version = int(cur_row[0])
    for decision_id, rule_version in conn.execute(
        "SELECT decision_id, rule_version FROM decisions WHERE replayed_verdict IS NULL AND rule_version < ? "
        "ORDER BY decision_id ASC",
        (current_version,),
    ).fetchall():
        findings.append({
            "kind": "VERSION_DRIFT",
            "key": str(decision_id),
            "detail": f"{int(rule_version)}<{current_version}",
        })

    src = {
        str(a): float(ts)
        for a, ts in conn.execute("SELECT account_id, listed_at FROM blacklist_source ORDER BY account_id ASC")
    }
    cache = {
        str(a): (float(synced), float(listed))
        for a, synced, listed in conn.execute(
            "SELECT account_id, synced_at, source_listed_at FROM blacklist_cache ORDER BY account_id ASC"
        )
    }
    for account_id in sorted(cache):
        synced_at, listed_at = cache[account_id]
        if account_id not in src:
            findings.append({"kind": "BLACKLIST_STALE", "key": account_id, "detail": "orphan"})
        elif src[account_id] != listed_at:
            findings.append({"kind": "BLACKLIST_STALE", "key": account_id, "detail": "listed_at mismatch"})
        elif now - synced_at > BLACKLIST_TTL_SEC:
            findings.append({"kind": "BLACKLIST_STALE", "key": account_id, "detail": "expired"})
    for account_id in sorted(src):
        if account_id not in cache:
            findings.append({"kind": "BLACKLIST_MISSING", "key": account_id, "detail": "not cached"})

    window_start = now - window_sec
    row = conn.execute(
        "SELECT COUNT(*), COALESCE(SUM(CASE WHEN verdict = 'BLOCK' THEN 1 ELSE 0 END), 0) "
        "FROM decisions WHERE decided_at >= ? AND decided_at <= ?",
        (window_start, now),
    ).fetchone()
    total = int(row[0])
    blocks = int(row[1])
    if total >= minimum and blocks > 0 and blocks + RATIO_EPS >= ratio * total:
        findings.append({"kind": "BLOCK_STORM", "key": "block_storm", "detail": f"{blocks}/{total}"})

    findings.sort(key=lambda f: (f["kind"], f["key"]))
    return findings


def quarantine_rule(conn: sqlite3.Connection, rule_id: str, now: float) -> None:
    rule_id = _require_id(rule_id, "rule_id")
    now = _require_finite(now, "now")
    row = conn.execute("SELECT status FROM rules WHERE rule_id = ?", (rule_id,)).fetchone()
    if row is None:
        raise UnknownRule(rule_id)
    conn.execute(
        "UPDATE rules SET status = 'QUARANTINED', updated_at = ? WHERE rule_id = ?", (now, rule_id)
    )
    conn.commit()


def rollback_rule(conn: sqlite3.Connection, rule_id: str, to_version: int, now: float) -> int:
    rule_id = _require_id(rule_id, "rule_id")
    if isinstance(to_version, bool) or not isinstance(to_version, int):
        raise ValueError("to_version must be an integer")
    now = _require_finite(now, "now")
    rule = conn.execute("SELECT version FROM rules WHERE rule_id = ?", (rule_id,)).fetchone()
    if rule is None:
        raise UnknownRule(rule_id)
    current = int(rule[0])
    hist = conn.execute(
        "SELECT name, weight, threshold_cents FROM rule_versions WHERE rule_id = ? AND version = ?",
        (rule_id, to_version),
    ).fetchone()
    if hist is None:
        raise VersionNotFound(f"{rule_id}@{to_version}")
    if to_version >= current:
        raise InvalidRollback(f"{to_version} >= {current}")
    new_version = current + 1
    conn.execute("SAVEPOINT rollback_rule_sp")
    try:
        conn.execute(
            "UPDATE rules SET name = ?, weight = ?, threshold_cents = ?, version = ?, status = 'ACTIVE', "
            "updated_at = ? WHERE rule_id = ?",
            (hist[0], int(hist[1]), int(hist[2]), new_version, now, rule_id),
        )
        conn.execute(
            "INSERT INTO rule_versions (rule_id, version, name, weight, threshold_cents, recorded_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (rule_id, new_version, hist[0], int(hist[1]), int(hist[2]), now),
        )
    except Exception:
        conn.execute("ROLLBACK TO SAVEPOINT rollback_rule_sp")
        conn.execute("RELEASE SAVEPOINT rollback_rule_sp")
        raise
    conn.execute("RELEASE SAVEPOINT rollback_rule_sp")
    conn.commit()
    return new_version


def replay_decisions(conn: sqlite3.Connection, from_ts: float, to_ts: float, now: float) -> dict[str, int]:
    from_ts = _require_finite(from_ts, "from_ts")
    to_ts = _require_finite(to_ts, "to_ts")
    now = _require_finite(now, "now")
    rows = conn.execute(
        "SELECT decision_id, amount_cents, verdict FROM decisions WHERE decided_at >= ? AND decided_at < ? "
        "ORDER BY decision_id ASC",
        (from_ts, to_ts),
    ).fetchall()
    changed = 0
    to_allow = 0
    to_review = 0
    to_block = 0
    conn.execute("SAVEPOINT replay_decisions_sp")
    try:
        for row in rows:
            decision_id = str(row[0])
            amount_cents = int(row[1])
            verdict = str(row[2])
            new_score, new_verdict, _version = evaluate(conn, amount_cents)
            conn.execute(
                "UPDATE decisions SET replayed_verdict = ?, replayed_score = ?, replayed_at = ? "
                "WHERE decision_id = ?",
                (new_verdict, new_score, now, decision_id),
            )
            if new_verdict != verdict:
                changed += 1
                if new_verdict == VERDICT_ALLOW:
                    to_allow += 1
                elif new_verdict == VERDICT_REVIEW:
                    to_review += 1
                else:
                    to_block += 1
    except Exception:
        conn.execute("ROLLBACK TO SAVEPOINT replay_decisions_sp")
        conn.execute("RELEASE SAVEPOINT replay_decisions_sp")
        raise
    conn.execute("RELEASE SAVEPOINT replay_decisions_sp")
    conn.commit()
    return {
        "total": len(rows),
        "changed": changed,
        "to_allow": to_allow,
        "to_review": to_review,
        "to_block": to_block,
    }


def rebuild_blacklist(conn: sqlite3.Connection, now: float) -> dict[str, int]:
    now = _require_finite(now, "now")
    src = {
        str(a): float(ts)
        for a, ts in conn.execute("SELECT account_id, listed_at FROM blacklist_source ORDER BY account_id ASC")
    }
    cache = {
        str(a): (float(synced), float(listed))
        for a, synced, listed in conn.execute(
            "SELECT account_id, synced_at, source_listed_at FROM blacklist_cache ORDER BY account_id ASC"
        )
    }
    added = sorted(a for a in src if a not in cache)
    refreshed = sorted(
        a for a in src if a in cache and (cache[a][1] != src[a] or now - cache[a][0] > BLACKLIST_TTL_SEC)
    )
    removed = sorted(a for a in cache if a not in src)
    conn.execute("SAVEPOINT rebuild_blacklist_sp")
    try:
        for a in added:
            conn.execute(
                "INSERT INTO blacklist_cache (account_id, synced_at, source_listed_at) VALUES (?, ?, ?)",
                (a, now, src[a]),
            )
        for a in refreshed:
            conn.execute(
                "UPDATE blacklist_cache SET synced_at = ?, source_listed_at = ? WHERE account_id = ?",
                (now, src[a], a),
            )
        for a in removed:
            conn.execute("DELETE FROM blacklist_cache WHERE account_id = ?", (a,))
        row = conn.execute("SELECT v FROM meta WHERE k = ?", (BLACKLIST_VERSION_KEY,)).fetchone()
        version = int(row[0]) if row is not None else 0
        if added or refreshed or removed:
            version += 1
            conn.execute(
                "INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                (BLACKLIST_VERSION_KEY, str(version)),
            )
    except Exception:
        conn.execute("ROLLBACK TO SAVEPOINT rebuild_blacklist_sp")
        conn.execute("RELEASE SAVEPOINT rebuild_blacklist_sp")
        raise
    conn.execute("RELEASE SAVEPOINT rebuild_blacklist_sp")
    conn.commit()
    return {"added": len(added), "refreshed": len(refreshed), "removed": len(removed), "version": version}


def is_blacklisted(conn: sqlite3.Connection, account_id: str, now: float) -> bool:
    account_id = _require_id(account_id, "account_id")
    now = _require_finite(now, "now")
    row = conn.execute(
        "SELECT synced_at FROM blacklist_cache WHERE account_id = ?", (account_id,)
    ).fetchone()
    if row is None:
        return False
    return now - float(row[0]) <= BLACKLIST_TTL_SEC


def create_incident(conn: sqlite3.Connection, incident_id: str, now: float) -> None:
    incident_id = _require_id(incident_id, "incident_id")
    now = _require_finite(now, "now")
    if conn.execute("SELECT 1 FROM incidents WHERE incident_id = ?", (incident_id,)).fetchone() is not None:
        raise DuplicateIncident(incident_id)
    conn.execute("SAVEPOINT create_incident_sp")
    try:
        conn.execute(
            "INSERT INTO incidents (incident_id, opened_at, resolved_at, status) VALUES (?, ?, NULL, 'OPEN')",
            (incident_id, now),
        )
        conn.execute(
            "INSERT INTO incident_actions (incident_id, action, detail, at) VALUES (?, 'OPENED', '', ?)",
            (incident_id, now),
        )
    except Exception:
        conn.execute("ROLLBACK TO SAVEPOINT create_incident_sp")
        conn.execute("RELEASE SAVEPOINT create_incident_sp")
        raise
    conn.execute("RELEASE SAVEPOINT create_incident_sp")
    conn.commit()


def resolve_incident(conn: sqlite3.Connection, incident_id: str, now: float) -> None:
    incident_id = _require_id(incident_id, "incident_id")
    now = _require_finite(now, "now")
    row = conn.execute("SELECT status FROM incidents WHERE incident_id = ?", (incident_id,)).fetchone()
    if row is None:
        raise UnknownIncident(incident_id)
    if str(row[0]) != INCIDENT_OPEN:
        raise IncidentStateError(f"incident {incident_id} is {row[0]}")
    findings = detect_incidents(conn, now)
    if findings:
        raise UnresolvedFindings(
            f"{len(findings)} finding(s) remain; first={findings[0]['kind']}:{findings[0]['key']}"
        )
    conn.execute("SAVEPOINT resolve_incident_sp")
    try:
        conn.execute(
            "UPDATE incidents SET status = 'RESOLVED', resolved_at = ? WHERE incident_id = ?",
            (now, incident_id),
        )
        conn.execute(
            "INSERT INTO incident_actions (incident_id, action, detail, at) VALUES (?, 'RESOLVED', '', ?)",
            (incident_id, now),
        )
    except Exception:
        conn.execute("ROLLBACK TO SAVEPOINT resolve_incident_sp")
        conn.execute("RELEASE SAVEPOINT resolve_incident_sp")
        raise
    conn.execute("RELEASE SAVEPOINT resolve_incident_sp")
    conn.commit()


def recovery_report(conn: sqlite3.Connection, now: float) -> dict[str, int]:
    now = _require_finite(now, "now")
    active = int(conn.execute("SELECT COUNT(*) FROM rules WHERE status = 'ACTIVE'").fetchone()[0])
    quarantined = int(conn.execute("SELECT COUNT(*) FROM rules WHERE status = 'QUARANTINED'").fetchone()[0])
    txns = int(conn.execute("SELECT COUNT(*) FROM transactions").fetchone()[0])
    decisions = int(conn.execute("SELECT COUNT(*) FROM decisions").fetchone()[0])
    open_inc = int(conn.execute("SELECT COUNT(*) FROM incidents WHERE status = 'OPEN'").fetchone()[0])
    cache_rows = int(conn.execute("SELECT COUNT(*) FROM blacklist_cache").fetchone()[0])
    ver_row = conn.execute("SELECT v FROM meta WHERE k = ?", (BLACKLIST_VERSION_KEY,)).fetchone()
    version = int(ver_row[0]) if ver_row is not None else 0
    findings = len(detect_incidents(conn, now))
    return {
        "rules_active": active,
        "rules_quarantined": quarantined,
        "transactions": txns,
        "decisions": decisions,
        "open_incidents": open_inc,
        "blacklist_cache": cache_rows,
        "blacklist_version": version,
        "findings": findings,
    }
