#!/usr/bin/env python3
"""Mutation testing for #16978: apply semantic mutants to the reference module and require every one killed.

Each mutant is a single exact substring replacement in app/fraud_incident_recovery.py. The mutant is run
against the grading tests in a temporary copy (HARBOR_MUTATION_RUN=1 skips report-artifact checks so only
behavioural tests can kill it). Results go to docs/mutation_report.json with the failing test names
recorded for every killed mutant.
"""
from __future__ import annotations

import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

TASK_ROOT = Path(__file__).resolve().parents[1]
MODULE = "app/fraud_incident_recovery.py"
FAILED_RE = re.compile(r"FAILED\s+tests/test_outputs\.py::(\w+)")

MUTANTS: list[tuple[str, str, str, str]] = [
    # -- constants -----------------------------------------------------------
    ("review_score_wrong", "REVIEW_SCORE 40 -> 41",
     "REVIEW_SCORE = 40\n", "REVIEW_SCORE = 41\n"),
    ("block_score_wrong", "BLOCK_SCORE 80 -> 81",
     "BLOCK_SCORE = 80\n", "BLOCK_SCORE = 81\n"),
    ("blacklist_ttl_wrong", "BLACKLIST_TTL_SEC 86400.0 -> 86399.0",
     "BLACKLIST_TTL_SEC = 86400.0", "BLACKLIST_TTL_SEC = 86399.0"),
    ("storm_window_default_wrong", "DEFAULT_STORM_WINDOW_SEC 3600.0 -> 3500.0",
     "DEFAULT_STORM_WINDOW_SEC = 3600.0", "DEFAULT_STORM_WINDOW_SEC = 3500.0"),
    ("storm_ratio_default_wrong", "DEFAULT_STORM_RATIO 0.6 -> 0.61",
     "DEFAULT_STORM_RATIO = 0.6", "DEFAULT_STORM_RATIO = 0.61"),
    ("storm_min_default_wrong", "DEFAULT_STORM_MIN 5 -> 6",
     "DEFAULT_STORM_MIN = 5", "DEFAULT_STORM_MIN = 6"),
    ("ratio_eps_wrong", "RATIO_EPS 1e-9 -> -0.01 (exact 3/5 boundary rejected)",
     "RATIO_EPS = 1e-9", "RATIO_EPS = -0.01"),
    ("auto_prefix_wrong", "AUTO_DECISION_PREFIX 'auto-' -> 'auto_'",
     'AUTO_DECISION_PREFIX = "auto-"', 'AUTO_DECISION_PREFIX = "auto_"'),
    ("version_key_wrong", "BLACKLIST_VERSION_KEY renamed",
     'BLACKLIST_VERSION_KEY = "blacklist_version"', 'BLACKLIST_VERSION_KEY = "bl_version"'),
    # -- input guards --------------------------------------------------------
    ("id_whitespace_accepted", "_require_id accepts blank strings",
     '    if not isinstance(value, str) or value.strip() == "":',
     '    if not isinstance(value, str) or value == "":'),
    ("id_nonstr_accepted", "_require_id does not reject non-str values",
     '    if not isinstance(value, str) or value.strip() == "":',
     '    if isinstance(value, str) and value.strip() == "":'),
    ("now_bool_accepted", "_require_finite accepts bool",
     '    if isinstance(value, bool) or not isinstance(value, (int, float)):\n'
     '        raise ValueError(f"{label} must be a finite number")',
     '    if not isinstance(value, (int, float)):\n'
     '        raise ValueError(f"{label} must be a finite number")'),
    ("now_nan_accepted", "_require_finite accepts NaN/Inf",
     '    if not math.isfinite(number):\n'
     '        raise ValueError(f"{label} must be a finite number")\n'
     '    return number',
     '    return number'),
    ("weight_bool_accepted", "_require_weight accepts bool",
     "    if isinstance(value, bool) or not isinstance(value, int) or value < 1 or value > 100:",
     "    if not isinstance(value, int) or value < 1 or value > 100:"),
    ("weight_zero_allowed", "_require_weight accepts 0",
     "    if isinstance(value, bool) or not isinstance(value, int) or value < 1 or value > 100:",
     "    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > 100:"),
    ("weight_upper_off", "_require_weight accepts 101",
     "    if isinstance(value, bool) or not isinstance(value, int) or value < 1 or value > 100:",
     "    if isinstance(value, bool) or not isinstance(value, int) or value < 1 or value > 101:"),
    ("threshold_bool_accepted", "_require_threshold accepts bool",
     '    if isinstance(value, bool) or not isinstance(value, int) or value < 0:\n'
     '        raise ValueError("threshold_cents must be a non-negative integer")',
     '    if not isinstance(value, int) or value < 0:\n'
     '        raise ValueError("threshold_cents must be a non-negative integer")'),
    ("threshold_negative_allowed", "_require_threshold accepts -1",
     '    if isinstance(value, bool) or not isinstance(value, int) or value < 0:\n'
     '        raise ValueError("threshold_cents must be a non-negative integer")',
     '    if isinstance(value, bool) or not isinstance(value, int) or value < -1:\n'
     '        raise ValueError("threshold_cents must be a non-negative integer")'),
    ("amount_bool_accepted", "_require_amount accepts bool",
     "    if isinstance(value, bool) or not isinstance(value, int) or value < 0:\n"
     "        raise InvalidAmount(str(value))",
     "    if not isinstance(value, int) or value < 0:\n"
     "        raise InvalidAmount(str(value))"),
    ("amount_negative_allowed", "_require_amount accepts -1",
     "    if isinstance(value, bool) or not isinstance(value, int) or value < 0:\n"
     "        raise InvalidAmount(str(value))",
     "    if isinstance(value, bool) or not isinstance(value, int) or value < -1:\n"
     "        raise InvalidAmount(str(value))"),
    ("storm_window_zero_allowed", "storm_window_sec 0 accepted",
     '    if window <= 0:\n        raise ValueError("storm_window_sec must be > 0")',
     '    if window < 0:\n        raise ValueError("storm_window_sec must be > 0")'),
    ("storm_ratio_range_off", "storm_ratio 1.01 accepted",
     "    if ratio < 0.0 or ratio > 1.0:",
     "    if ratio < 0.0 or ratio > 2.0:"),
    ("storm_min_bool_accepted", "storm_min bool accepted",
     "    if isinstance(storm_min, bool) or not isinstance(storm_min, int) or storm_min < 1:",
     "    if not isinstance(storm_min, int) or storm_min < 1:"),
    ("storm_min_zero_allowed", "storm_min 0 accepted",
     "    if isinstance(storm_min, bool) or not isinstance(storm_min, int) or storm_min < 1:",
     "    if isinstance(storm_min, bool) or not isinstance(storm_min, int) or storm_min < 0:"),
    # -- register_rule -------------------------------------------------------
    ("register_first_version_zero", "first rule version starts at 0",
     "    version = 1 if row is None else int(row[0]) + 1",
     "    version = 0 if row is None else int(row[0]) + 1"),
    ("register_version_not_incremented", "re-register reuses the current version",
     "    version = 1 if row is None else int(row[0]) + 1",
     "    version = 1 if row is None else int(row[0])"),
    ("register_no_reactivate", "re-register keeps QUARANTINED instead of ACTIVE",
     '                "UPDATE rules SET name = ?, weight = ?, threshold_cents = ?, version = ?, status = \'ACTIVE\', "\n'
     '                "updated_at = ? WHERE rule_id = ?",',
     '                "UPDATE rules SET name = ?, weight = ?, threshold_cents = ?, version = ?, status = \'QUARANTINED\', "\n'
     '                "updated_at = ? WHERE rule_id = ?",'),
    ("register_recorded_at_wrong", "rule_versions.recorded_at written as now + 1",
     "            (rule_id, version, name, weight, threshold_cents, now),",
     "            (rule_id, version, name, weight, threshold_cents, now + 1.0),"),
    ("register_rollback_removed", "register_rule does not ROLLBACK TO SAVEPOINT on failure",
     '    except Exception:\n'
     '        conn.execute("ROLLBACK TO SAVEPOINT register_rule_sp")\n'
     '        conn.execute("RELEASE SAVEPOINT register_rule_sp")\n'
     '        raise',
     '    except Exception:\n'
     '        conn.execute("RELEASE SAVEPOINT register_rule_sp")\n'
     '        raise'),
    # -- evaluate ------------------------------------------------------------
    ("evaluate_threshold_strict", "threshold comparison drops equality",
     "        if amount_cents >= threshold_cents:\n            score += weight",
     "        if amount_cents > threshold_cents:\n            score += weight"),
    ("evaluate_review_strict", "REVIEW boundary uses > instead of >=",
     "    elif score >= REVIEW_SCORE:", "    elif score > REVIEW_SCORE:"),
    ("evaluate_block_strict", "BLOCK boundary uses > instead of >=",
     "    if score >= BLOCK_SCORE:", "    if score > BLOCK_SCORE:"),
    ("evaluate_version_always_zero", "rule_version always reported as 0",
     "    return score, verdict, max_version", "    return score, verdict, 0"),
    ("evaluate_ignores_status", "evaluate scores QUARANTINED rules too",
     '        "SELECT weight, threshold_cents, version FROM rules WHERE status = \'ACTIVE\'"',
     '        "SELECT weight, threshold_cents, version FROM rules WHERE 1 = 1"'),
    ("evaluate_bool_accepted", "evaluate accepts bool amount",
     '    if isinstance(amount_cents, bool) or not isinstance(amount_cents, int):\n'
     '        raise ValueError("amount_cents must be an integer")',
     '    if not isinstance(amount_cents, int):\n'
     '        raise ValueError("amount_cents must be an integer")'),
    ("evaluate_negative_raises", "evaluate raises InvalidAmount for negative amounts",
     '        raise ValueError("amount_cents must be an integer")',
     '        raise ValueError("amount_cents must be an integer")\n'
     '    if amount_cents < 0:\n'
     '        raise InvalidAmount(str(amount_cents))'),
    # -- ingest_transaction / decide / backfill ------------------------------
    ("ingest_duplicate_unchecked", "ingest_transaction skips duplicate pre-check",
     '    if conn.execute("SELECT 1 FROM transactions WHERE txn_id = ?", (txn_id,)).fetchone() is not None:\n'
     '        raise DuplicateTransaction(txn_id)',
     '    if False:\n        raise DuplicateTransaction(txn_id)'),
    ("decide_duplicate_unchecked", "decide skips duplicate pre-check",
     '    if conn.execute("SELECT 1 FROM decisions WHERE decision_id = ?", (decision_id,)).fetchone() is not None:\n'
     '        raise DuplicateDecision(decision_id)',
     '    if False:\n        raise DuplicateDecision(decision_id)'),
    ("decide_score_zeroed", "decide stores score 0",
     '    score, verdict, rule_version = evaluate(conn, amount_cents)\n'
     '    conn.execute("SAVEPOINT decide_sp")',
     '    score, verdict, rule_version = evaluate(conn, amount_cents)\n'
     '    score = 0\n'
     '    conn.execute("SAVEPOINT decide_sp")'),
    ("decide_return_key_order", "decide return dict swaps decision_id/score keys",
     '        "decision_id": decision_id,\n        "score": score,',
     '        "score": score,\n        "decision_id": decision_id,'),
    ("backfill_order_desc", "backfill_decisions orders txn_id DESC",
     '        "SELECT t.txn_id, t.account_id, t.amount_cents FROM transactions t WHERE NOT EXISTS "\n'
     '        "(SELECT 1 FROM decisions d WHERE d.txn_id = t.txn_id) ORDER BY t.txn_id ASC"',
     '        "SELECT t.txn_id, t.account_id, t.amount_cents FROM transactions t WHERE NOT EXISTS "\n'
     '        "(SELECT 1 FROM decisions d WHERE d.txn_id = t.txn_id) ORDER BY t.txn_id DESC"'),
    ("backfill_prefix_wrong", "backfill decision id prefix 'auto:'",
     '            decision_id = f"{AUTO_DECISION_PREFIX}{txn_id}"',
     '            decision_id = f"auto:{txn_id}"'),
    ("backfill_collision_unchecked", "backfill skips the decision_id collision pre-check",
     '            if conn.execute("SELECT 1 FROM decisions WHERE decision_id = ?", (decision_id,)).fetchone() is not None:\n'
     '                raise DuplicateDecision(decision_id)',
     '            if False:\n                raise DuplicateDecision(decision_id)'),
    ("backfill_decided_at_wrong", "backfill stores decided_at = now + 1",
     "                (decision_id, txn_id, account_id, amount_cents, score, verdict, rule_version, now),",
     "                (decision_id, txn_id, account_id, amount_cents, score, verdict, rule_version, now + 1.0),"),
    ("backfill_rollback_removed", "backfill_decisions does not ROLLBACK TO SAVEPOINT on failure",
     '    except Exception:\n'
     '        conn.execute("ROLLBACK TO SAVEPOINT backfill_decisions_sp")\n'
     '        conn.execute("RELEASE SAVEPOINT backfill_decisions_sp")\n'
     '        raise',
     '    except Exception:\n'
     '        conn.execute("RELEASE SAVEPOINT backfill_decisions_sp")\n'
     '        raise'),
    # -- detect_incidents ----------------------------------------------------
    ("rule_drift_includes_quarantined", "RULE_DRIFT also scans QUARANTINED rules",
     '"SELECT r.rule_id, r.version FROM rules r WHERE r.status = \'ACTIVE\' AND NOT EXISTS "',
     '"SELECT r.rule_id, r.version FROM rules r WHERE NOT EXISTS "'),
    ("rule_drift_detail_wrong", "RULE_DRIFT detail format changed",
     'findings.append({"kind": "RULE_DRIFT", "key": str(rule_id), "detail": f"version {int(version)}"})',
     'findings.append({"kind": "RULE_DRIFT", "key": str(rule_id), "detail": f"v{int(version)}"})'),
    ("missing_detail_wrong", "MISSING_DECISION detail format changed",
     '"detail": "no decision"', '"detail": "missing"'),
    ("duplicate_detail_wrong", "DUPLICATE_DECISION detail format changed",
     '"detail": "multiple decisions"', '"detail": "duplicate"'),
    ("duplicate_having_gt2", "DUPLICATE_DECISION only when COUNT(*) > 2",
     "HAVING COUNT(*) > 1 ORDER BY txn_id ASC", "HAVING COUNT(*) > 2 ORDER BY txn_id ASC"),
    ("version_drift_includes_replayed", "VERSION_DRIFT does not exclude replayed decisions",
     '"SELECT decision_id, rule_version FROM decisions WHERE replayed_verdict IS NULL AND rule_version < ? "',
     '"SELECT decision_id, rule_version FROM decisions WHERE rule_version < ? "'),
    ("version_drift_le", "VERSION_DRIFT uses <= instead of <",
     '"SELECT decision_id, rule_version FROM decisions WHERE replayed_verdict IS NULL AND rule_version < ? "',
     '"SELECT decision_id, rule_version FROM decisions WHERE replayed_verdict IS NULL AND rule_version <= ? "'),
    ("version_drift_detail_wrong", "VERSION_DRIFT detail format changed",
     '"detail": f"{int(rule_version)}<{current_version}",',
     '"detail": f"{int(rule_version)}->{current_version}",'),
    ("blacklist_mismatch_unreported", "BLACKLIST_STALE ignores listed_at mismatch",
     "        elif src[account_id] != listed_at:", "        elif False:"),
    ("blacklist_ttl_ge", "BLACKLIST_STALE TTL boundary uses >= instead of >",
     "        elif now - synced_at > BLACKLIST_TTL_SEC:", "        elif now - synced_at >= BLACKLIST_TTL_SEC:"),
    ("blacklist_orphan_detail_wrong", "BLACKLIST_STALE orphan detail changed",
     'findings.append({"kind": "BLACKLIST_STALE", "key": account_id, "detail": "orphan"})',
     'findings.append({"kind": "BLACKLIST_STALE", "key": account_id, "detail": "stale"})'),
    ("blacklist_missing_detail_wrong", "BLACKLIST_MISSING detail changed",
     '"detail": "not cached"', '"detail": "missing"'),
    ("storm_min_strict", "BLOCK_STORM needs total > storm_min",
     "    if total >= minimum and blocks > 0 and blocks + RATIO_EPS >= ratio * total:",
     "    if total > minimum and blocks > 0 and blocks + RATIO_EPS >= ratio * total:"),
    ("storm_ratio_strict", "BLOCK_STORM ratio boundary is strict (equality rejected)",
     "    if total >= minimum and blocks > 0 and blocks + RATIO_EPS >= ratio * total:",
     "    if total >= minimum and blocks > 0 and blocks > ratio * total:"),
    ("storm_blocks_guard_removed", "BLOCK_STORM triggers with zero BLOCK rows when ratio 0",
     "    if total >= minimum and blocks > 0 and blocks + RATIO_EPS >= ratio * total:",
     "    if total >= minimum and blocks + RATIO_EPS >= ratio * total:"),
    ("storm_window_upper_strict", "BLOCK_STORM window excludes decided_at == now",
     '"FROM decisions WHERE decided_at >= ? AND decided_at <= ?"',
     '"FROM decisions WHERE decided_at >= ? AND decided_at < ?"'),
    ("storm_window_offset", "BLOCK_STORM window starts 0.01s earlier",
     "    window_start = now - window_sec", "    window_start = now - window_sec - 0.01"),
    ("storm_key_wrong", "BLOCK_STORM key changed",
     '"key": "block_storm"', '"key": "storm"'),
    ("storm_detail_wrong", "BLOCK_STORM detail format changed",
     '"detail": f"{blocks}/{total}"', '"detail": f"{blocks} of {total}"'),
    ("findings_sort_reversed", "detect_incidents sorts (kind, key) descending",
     '    findings.sort(key=lambda f: (f["kind"], f["key"]))',
     '    findings.sort(key=lambda f: (f["kind"], f["key"]), reverse=True)'),
    # -- quarantine / rollback ----------------------------------------------
    ("quarantine_status_active", "quarantine_rule leaves status ACTIVE",
     '"UPDATE rules SET status = \'QUARANTINED\', updated_at = ? WHERE rule_id = ?"',
     '"UPDATE rules SET status = \'ACTIVE\', updated_at = ? WHERE rule_id = ?"'),
    ("quarantine_unknown_unchecked", "quarantine_rule does not raise UnknownRule",
     '    row = conn.execute("SELECT status FROM rules WHERE rule_id = ?", (rule_id,)).fetchone()\n'
     '    if row is None:\n'
     '        raise UnknownRule(rule_id)',
     '    row = conn.execute("SELECT status FROM rules WHERE rule_id = ?", (rule_id,)).fetchone()\n'
     '    if False:\n'
     '        raise UnknownRule(rule_id)'),
    ("rollback_unknown_wrong_exception", "rollback_rule raises VersionNotFound for unknown rule",
     '    rule = conn.execute("SELECT version FROM rules WHERE rule_id = ?", (rule_id,)).fetchone()\n'
     '    if rule is None:\n'
     '        raise UnknownRule(rule_id)',
     '    rule = conn.execute("SELECT version FROM rules WHERE rule_id = ?", (rule_id,)).fetchone()\n'
     '    if rule is None:\n'
     '        raise VersionNotFound(rule_id)'),
    ("rollback_version_not_found_wrong_exception", "rollback_rule raises InvalidRollback for missing history",
     '    if hist is None:\n        raise VersionNotFound(f"{rule_id}@{to_version}")',
     '    if hist is None:\n        raise InvalidRollback(f"{rule_id}@{to_version}")'),
    ("rollback_invalid_strict", "rollback_rule allows to_version == current",
     "    if to_version >= current:", "    if to_version > current:"),
    ("rollback_new_version_wrong", "rollback_rule does not increment the version",
     '    new_version = current + 1\n    conn.execute("SAVEPOINT rollback_rule_sp")',
     '    new_version = current\n    conn.execute("SAVEPOINT rollback_rule_sp")'),
    ("rollback_history_version_wrong", "rollback_rule records history under to_version",
     "            (rule_id, new_version, hist[0], int(hist[1]), int(hist[2]), now),",
     "            (rule_id, to_version, hist[0], int(hist[1]), int(hist[2]), now),"),
    ("rollback_threshold_copied_wrong", "rollback_rule copies threshold + 1",
     "            (hist[0], int(hist[1]), int(hist[2]), new_version, now, rule_id),",
     "            (hist[0], int(hist[1]), int(hist[2]) + 1, new_version, now, rule_id),"),
    ("rollback_stays_quarantined", "rollback_rule leaves status QUARANTINED",
     '            "UPDATE rules SET name = ?, weight = ?, threshold_cents = ?, version = ?, status = \'ACTIVE\', "\n'
     '            "updated_at = ? WHERE rule_id = ?",\n'
     '            (hist[0], int(hist[1]), int(hist[2]), new_version, now, rule_id),',
     '            "UPDATE rules SET name = ?, weight = ?, threshold_cents = ?, version = ?, status = \'QUARANTINED\', "\n'
     '            "updated_at = ? WHERE rule_id = ?",\n'
     '            (hist[0], int(hist[1]), int(hist[2]), new_version, now, rule_id),'),
    ("rollback_rollback_removed", "rollback_rule does not ROLLBACK TO SAVEPOINT on failure",
     '    except Exception:\n'
     '        conn.execute("ROLLBACK TO SAVEPOINT rollback_rule_sp")\n'
     '        conn.execute("RELEASE SAVEPOINT rollback_rule_sp")\n'
     '        raise',
     '    except Exception:\n'
     '        conn.execute("RELEASE SAVEPOINT rollback_rule_sp")\n'
     '        raise'),
    # -- replay_decisions ----------------------------------------------------
    ("replay_range_inclusive_upper", "replay range includes decided_at == to_ts",
     '"SELECT decision_id, amount_cents, verdict FROM decisions WHERE decided_at >= ? AND decided_at < ? "',
     '"SELECT decision_id, amount_cents, verdict FROM decisions WHERE decided_at >= ? AND decided_at <= ? "'),
    ("replay_changed_inverted", "changed counts unchanged decisions",
     "            if new_verdict != verdict:\n                changed += 1",
     "            if new_verdict == verdict:\n                changed += 1"),
    ("replay_to_allow_counts_block", "to_allow counter increments to_block",
     "                if new_verdict == VERDICT_ALLOW:\n                    to_allow += 1",
     "                if new_verdict == VERDICT_ALLOW:\n                    to_block += 1"),
    ("replay_score_not_written", "replayed_score keeps the original score",
     '"UPDATE decisions SET replayed_verdict = ?, replayed_score = ?, replayed_at = ? "',
     '"UPDATE decisions SET replayed_verdict = ?, replayed_score = score, replayed_at = ? "'),
    ("replay_overwrites_verdict", "replay overwrites verdict instead of replayed_verdict",
     '"UPDATE decisions SET replayed_verdict = ?, replayed_score = ?, replayed_at = ? "',
     '"UPDATE decisions SET verdict = ?, replayed_score = ?, replayed_at = ? "'),
    ("replay_total_wrong", "total reports changed instead of len(rows)",
     '        "total": len(rows),', '        "total": changed,'),
    ("replay_from_ts_unvalidated", "replay_decisions does not validate from_ts",
     '    from_ts = _require_finite(from_ts, "from_ts")', "    from_ts = float(from_ts)"),
    ("replay_rollback_removed", "replay_decisions does not ROLLBACK TO SAVEPOINT on failure",
     '    except Exception:\n'
     '        conn.execute("ROLLBACK TO SAVEPOINT replay_decisions_sp")\n'
     '        conn.execute("RELEASE SAVEPOINT replay_decisions_sp")\n'
     '        raise',
     '    except Exception:\n'
     '        conn.execute("RELEASE SAVEPOINT replay_decisions_sp")\n'
     '        raise'),
    # -- rebuild_blacklist / is_blacklisted ----------------------------------
    ("rebuild_refresh_ignores_mismatch", "refreshed ignores listed_at mismatch",
     "        a for a in src if a in cache and (cache[a][1] != src[a] or now - cache[a][0] > BLACKLIST_TTL_SEC)",
     "        a for a in src if a in cache and (False or now - cache[a][0] > BLACKLIST_TTL_SEC)"),
    ("rebuild_refresh_ignores_ttl", "refreshed ignores TTL expiry",
     "        a for a in src if a in cache and (cache[a][1] != src[a] or now - cache[a][0] > BLACKLIST_TTL_SEC)",
     "        a for a in src if a in cache and (cache[a][1] != src[a] or False)"),
    ("rebuild_added_wrong", "added selects entries already cached",
     "    added = sorted(a for a in src if a not in cache)",
     "    added = sorted(a for a in src if a in cache)"),
    ("rebuild_removed_empty", "removed is always empty",
     "    removed = sorted(a for a in cache if a not in src)", "    removed: list[str] = []"),
    ("rebuild_version_not_bumped", "version never increments",
     "        if added or refreshed or removed:\n            version += 1",
     "        if added or refreshed or removed:\n            version += 0"),
    ("rebuild_version_always_bumped", "version increments even without changes",
     "        if added or refreshed or removed:\n            version += 1",
     "        if True:\n            version += 1"),
    ("rebuild_meta_upsert_ignored", "meta row is never updated after first insert",
     '"INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v"',
     '"INSERT OR IGNORE INTO meta (k, v) VALUES (?, ?)"'),
    ("rebuild_rollback_removed", "rebuild_blacklist does not ROLLBACK TO SAVEPOINT on failure",
     '    except Exception:\n'
     '        conn.execute("ROLLBACK TO SAVEPOINT rebuild_blacklist_sp")\n'
     '        conn.execute("RELEASE SAVEPOINT rebuild_blacklist_sp")\n'
     '        raise',
     '    except Exception:\n'
     '        conn.execute("RELEASE SAVEPOINT rebuild_blacklist_sp")\n'
     '        raise'),
    ("is_blacklisted_ttl_strict", "is_blacklisted TTL uses < instead of <=",
     "    return now - float(row[0]) <= BLACKLIST_TTL_SEC",
     "    return now - float(row[0]) < BLACKLIST_TTL_SEC"),
    ("is_blacklisted_missing_true", "is_blacklisted returns True for missing accounts",
     "    if row is None:\n        return False",
     "    if row is None:\n        return True"),
    # -- incidents / report --------------------------------------------------
    ("incident_duplicate_unchecked", "create_incident skips duplicate pre-check",
     '    if conn.execute("SELECT 1 FROM incidents WHERE incident_id = ?", (incident_id,)).fetchone() is not None:\n'
     '        raise DuplicateIncident(incident_id)',
     '    if False:\n        raise DuplicateIncident(incident_id)'),
    ("incident_open_detail_wrong", "create_incident writes detail 'x' for OPENED",
     '"INSERT INTO incident_actions (incident_id, action, detail, at) VALUES (?, \'OPENED\', \'\', ?)"',
     '"INSERT INTO incident_actions (incident_id, action, detail, at) VALUES (?, \'OPENED\', \'x\', ?)"'),
    ("incident_rollback_removed", "create_incident does not ROLLBACK TO SAVEPOINT on failure",
     '    except Exception:\n'
     '        conn.execute("ROLLBACK TO SAVEPOINT create_incident_sp")\n'
     '        conn.execute("RELEASE SAVEPOINT create_incident_sp")\n'
     '        raise',
     '    except Exception:\n'
     '        conn.execute("RELEASE SAVEPOINT create_incident_sp")\n'
     '        raise'),
    ("resolve_state_check_removed", "resolve_incident skips the OPEN state check",
     '    if str(row[0]) != INCIDENT_OPEN:\n'
     '        raise IncidentStateError(f"incident {incident_id} is {row[0]}")',
     '    if False:\n'
     '        raise IncidentStateError(f"incident {incident_id} is {row[0]}")'),
    ("resolve_findings_check_removed", "resolve_incident skips the UnresolvedFindings check",
     "    findings = detect_incidents(conn, now)\n    if findings:\n        raise UnresolvedFindings(",
     "    findings = detect_incidents(conn, now)\n    if False:\n        raise UnresolvedFindings("),
    ("resolve_resolved_at_wrong", "resolve_incident stores resolved_at = now + 1",
     '"UPDATE incidents SET status = \'RESOLVED\', resolved_at = ? WHERE incident_id = ?",\n'
     "            (now, incident_id),",
     '"UPDATE incidents SET status = \'RESOLVED\', resolved_at = ? + 1.0 WHERE incident_id = ?",\n'
     "            (now, incident_id),"),
    ("resolve_action_wrong", "resolve_incident logs OPENED instead of RESOLVED",
     '"INSERT INTO incident_actions (incident_id, action, detail, at) VALUES (?, \'RESOLVED\', \'\', ?)"',
     '"INSERT INTO incident_actions (incident_id, action, detail, at) VALUES (?, \'OPENED\', \'\', ?)"'),
    ("resolve_rollback_removed", "resolve_incident does not ROLLBACK TO SAVEPOINT on failure",
     '    except Exception:\n'
     '        conn.execute("ROLLBACK TO SAVEPOINT resolve_incident_sp")\n'
     '        conn.execute("RELEASE SAVEPOINT resolve_incident_sp")\n'
     '        raise',
     '    except Exception:\n'
     '        conn.execute("RELEASE SAVEPOINT resolve_incident_sp")\n'
     '        raise'),
    ("report_findings_zero", "recovery_report reports findings = 0",
     "    findings = len(detect_incidents(conn, now))", "    findings = 0"),
    ("report_version_zero", "recovery_report reports blacklist_version = 0",
     "    version = int(ver_row[0]) if ver_row is not None else 0", "    version = 0"),
    ("report_active_counts_all", "rules_active counts quarantined rules too",
     '"SELECT COUNT(*) FROM rules WHERE status = \'ACTIVE\'"',
     '"SELECT COUNT(*) FROM rules WHERE 1 = 1"'),
    ("report_open_incidents_all", "open_incidents counts resolved incidents too",
     '"SELECT COUNT(*) FROM incidents WHERE status = \'OPEN\'"',
     '"SELECT COUNT(*) FROM incidents WHERE 1 = 1"'),
    # -- schema --------------------------------------------------------------
    ("schema_verdict_check_dropped", "decisions.verdict CHECK constraint removed",
     "    verdict TEXT NOT NULL CHECK(verdict IN ('ALLOW', 'REVIEW', 'BLOCK')),",
     "    verdict TEXT NOT NULL,"),
    ("schema_replayed_score_check_dropped", "decisions.replayed_score CHECK constraint removed",
     "    replayed_score INTEGER CHECK(replayed_score IS NULL OR replayed_score >= 0),",
     "    replayed_score INTEGER,"),
    ("schema_index_missing", "idx_decisions_txn index not created",
     "CREATE INDEX IF NOT EXISTS idx_decisions_txn ON decisions(txn_id);\n", ""),
    ("schema_weight_check_dropped", "rules.weight CHECK constraint removed",
     "    name TEXT NOT NULL CHECK(length(trim(name)) > 0),\n"
     "    weight INTEGER NOT NULL CHECK(weight BETWEEN 1 AND 100),\n"
     "    threshold_cents INTEGER NOT NULL CHECK(threshold_cents >= 0),\n"
     "    version INTEGER NOT NULL CHECK(version >= 1),\n",
     "    name TEXT NOT NULL CHECK(length(trim(name)) > 0),\n"
     "    weight INTEGER NOT NULL,\n"
     "    threshold_cents INTEGER NOT NULL CHECK(threshold_cents >= 0),\n"
     "    version INTEGER NOT NULL CHECK(version >= 1),\n"),
]


def main() -> int:
    workdir = Path(sys.argv[1]).resolve()
    source = (workdir / MODULE).read_text(encoding="utf-8")
    killed = 0
    results = []
    for label, description, old, new in MUTANTS:
        count = source.count(old)
        if count != 1:
            results.append({
                "label": label, "description": description, "module": MODULE,
                "status": "invalid", "reason": f"anchor matched {count} times", "failed_tests": [],
            })
            continue
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp) / "work"
            shutil.copytree(workdir, copy)
            (copy / MODULE).write_text(source.replace(old, new, 1), encoding="utf-8")
            env = dict(os.environ)
            env["HARBOR_WORKDIR"] = str(copy)
            env["HARBOR_MUTATION_RUN"] = "1"
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            proc = subprocess.run(
                [sys.executable, "-m", "pytest", "tests/test_outputs.py", "-q", "-p", "no:cacheprovider",
                 "--tb=no"],
                cwd=TASK_ROOT, env=env, capture_output=True, text=True,
            )
            is_killed = proc.returncode != 0
            failed = list(dict.fromkeys(FAILED_RE.findall(proc.stdout + "\n" + proc.stderr)))[:12]
            killed += int(is_killed)
            row: dict[str, object] = {
                "label": label, "description": description, "module": MODULE,
                "status": "killed" if is_killed else "survived",
                "returncode": proc.returncode, "failed_tests": failed,
            }
            if not is_killed:
                row["output_tail"] = (proc.stdout + proc.stderr)[-600:]
            results.append(row)
    total = len(MUTANTS)
    invalid = [r["label"] for r in results if r["status"] == "invalid"]
    report = {
        "task_id": "16978",
        "python": platform.python_version(),
        "mutants": total,
        "killed": killed,
        "invalid": invalid,
        "kill_rate": round(killed / total, 3) if total else 0.0,
        "results": results,
    }
    out = TASK_ROOT / "docs" / "mutation_report.json"
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"task_id": "16978", "python": report["python"], "mutants": total,
                      "killed": killed, "kill_rate": report["kill_rate"], "invalid": invalid},
                     ensure_ascii=False))
    return 0 if (killed == total and not invalid) else 1


if __name__ == "__main__":
    sys.exit(main())
