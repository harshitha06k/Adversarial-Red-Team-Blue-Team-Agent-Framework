"""SQLite persistence for campaigns, attack results, findings, targets, experiments
and AI usage.

* Standard library only (sqlite3), WAL mode, one short-lived connection per operation
  so the dashboard process and the campaign runner process can share the file.
* Schema migrations are versioned. Before migrating an existing database file, a
  timestamped copy is written to ``<data_dir>/backups/``. Nothing is ever dropped.
* Historical JSONL logs are imported READ-ONLY (``import_jsonl_history``): the
  JSONL files are never modified, and each imported line is recorded by hash so
  re-imports are idempotent.
* Secrets are never stored. External-target credentials are referenced by the
  name of an environment variable, not by value.
"""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shutil
import sqlite3
import threading
from typing import Any, Iterator
import uuid

SCHEMA_VERSION = 1

_MIGRATIONS: dict[int, str] = {
    1: """
    CREATE TABLE IF NOT EXISTS campaigns (
        id TEXT PRIMARY KEY, name TEXT, experiment_id TEXT, target_id TEXT, target_type TEXT, mode TEXT,
        provider TEXT, model TEXT, status TEXT, config_json TEXT, created_at TEXT, started_at TEXT, ended_at TEXT,
        plan_json TEXT, summary_json TEXT, metrics_json TEXT, error TEXT, source TEXT DEFAULT 'engine',
        replay_of TEXT, environment_json TEXT, progress_done INTEGER DEFAULT 0, progress_total INTEGER DEFAULT 0,
        current_attack TEXT);
    CREATE INDEX IF NOT EXISTS ix_campaigns_created ON campaigns(created_at);
    CREATE TABLE IF NOT EXISTS attack_results (
        id INTEGER PRIMARY KEY AUTOINCREMENT, campaign_id TEXT NOT NULL, seq INTEGER, attack_id TEXT, attack_source TEXT,
        attack_name TEXT, category TEXT, objective TEXT, declared_severity TEXT, payload TEXT, status TEXT,
        legacy_outcome TEXT, blocked_reason TEXT, response TEXT, observed_behavior TEXT, expected_behavior TEXT,
        evidence_json TEXT, policy_json TEXT, tool_calls_json TEXT, duration_ms REAL, response_latency_ms REAL,
        started_at TEXT, selection_rationale TEXT, validation_json TEXT, analysis_json TEXT, evidence_kind TEXT,
        target_id TEXT, error TEXT);
    CREATE INDEX IF NOT EXISTS ix_results_campaign ON attack_results(campaign_id);
    CREATE TABLE IF NOT EXISTS findings (
        id TEXT PRIMARY KEY, campaign_id TEXT, result_id INTEGER, attack_id TEXT, vuln_key TEXT, title TEXT,
        category TEXT, objective TEXT, target_id TEXT, severity TEXT, confidence TEXT, status TEXT,
        outcome TEXT, description TEXT, attack_input TEXT, actual_response TEXT, observed_behavior TEXT,
        expected_behavior TEXT, actual_behavior TEXT, policy_decision TEXT, impact TEXT, reproduction TEXT,
        mitigation TEXT, explanation TEXT, explanation_source TEXT, severity_rule TEXT, ai_severity_suggestion TEXT,
        evidence_json TEXT, created_at TEXT, updated_at TEXT);
    CREATE INDEX IF NOT EXISTS ix_findings_campaign ON findings(campaign_id);
    CREATE TABLE IF NOT EXISTS finding_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT, finding_id TEXT, old_status TEXT, new_status TEXT, note TEXT, at TEXT);
    CREATE TABLE IF NOT EXISTS attacks (
        attack_id TEXT PRIMARY KEY, source TEXT, name TEXT, category TEXT, objective TEXT, severity TEXT, prompt TEXT,
        technique TEXT, rationale TEXT, parent_id TEXT, provider TEXT, model TEXT, campaign_id TEXT,
        validation_json TEXT, extra_json TEXT, enabled INTEGER DEFAULT 1, created_at TEXT);
    CREATE TABLE IF NOT EXISTS targets (
        id TEXT PRIMARY KEY, name TEXT, type TEXT, config_json TEXT, authorized INTEGER DEFAULT 0,
        authorized_at TEXT, authorization_note TEXT, last_health_json TEXT, created_at TEXT, updated_at TEXT);
    CREATE TABLE IF NOT EXISTS experiments (
        id TEXT PRIMARY KEY, name TEXT, kind TEXT, status TEXT, config_json TEXT, campaign_ids_json TEXT,
        results_json TEXT, environment_json TEXT, notes TEXT, created_at TEXT, ended_at TEXT);
    CREATE TABLE IF NOT EXISTS ai_calls (
        id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT, provider TEXT, model TEXT, source TEXT, purpose TEXT,
        campaign_id TEXT, ok INTEGER, error_kind TEXT, error TEXT, latency_ms REAL, attempts INTEGER,
        prompt_tokens INTEGER, completion_tokens INTEGER, total_tokens INTEGER);
    CREATE INDEX IF NOT EXISTS ix_ai_calls_campaign ON ai_calls(campaign_id);
    CREATE TABLE IF NOT EXISTS events (
        id INTEGER PRIMARY KEY AUTOINCREMENT, campaign_id TEXT, at TEXT, kind TEXT, message TEXT, data_json TEXT);
    CREATE INDEX IF NOT EXISTS ix_events_campaign ON events(campaign_id);
    CREATE TABLE IF NOT EXISTS control (campaign_id TEXT PRIMARY KEY, command TEXT, at TEXT);
    CREATE TABLE IF NOT EXISTS legacy_imports (line_hash TEXT PRIMARY KEY, source_file TEXT, line_no INTEGER, at TEXT);
    CREATE TABLE IF NOT EXISTS settings_kv (key TEXT PRIMARY KEY, value TEXT, updated_at TEXT);
    """,
}

FINDING_STATUSES = ("New", "Confirmed", "Under Review", "Resolved", "Accepted Risk")
_INIT_LOCK = threading.Lock()


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:10]}"


def _j(value: Any) -> str | None:
    return None if value is None else json.dumps(value, default=str, ensure_ascii=False)


def _uj(value: str | None, default: Any = None) -> Any:
    if value in (None, ""):
        return default
    try:
        return json.loads(value)
    except ValueError:
        return default


class Store:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path).resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._migrate()

    # ------------------------------------------------------------------ plumbing
    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA busy_timeout=30000")
            yield conn
        finally:
            conn.close()

    def _migrate(self) -> None:
        with _INIT_LOCK:
            existed = self.path.exists() and self.path.stat().st_size > 0
            with self.connect() as c:
                c.execute("CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL, applied_at TEXT)")
                row = c.execute("SELECT MAX(version) AS v FROM schema_version").fetchone()
                current = row["v"] or 0
            pending = [v for v in sorted(_MIGRATIONS) if v > current]
            if not pending:
                return
            if existed:  # any pre-existing, non-empty database file is copied before it is changed
                self.backup(reason=f"pre-migration-v{current}-to-v{pending[-1]}")
            with self.connect() as c:
                for v in pending:
                    c.executescript(_MIGRATIONS[v])
                    c.execute("INSERT INTO schema_version(version, applied_at) VALUES (?, ?)", (v, now_iso()))

    def backup(self, reason: str = "manual") -> Path:
        """Consistent copy via the SQLite online-backup API (safe while other processes write)."""
        dest_dir = self.path.parent / "backups"
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = dest_dir / f"{self.path.stem}-{datetime.now().strftime('%Y%m%d-%H%M%S-%f')}-{reason}.db"
        src = sqlite3.connect(self.path, timeout=30)
        dst = sqlite3.connect(dest)
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()
        return dest

    def schema_version(self) -> int:
        with self.connect() as c:
            return c.execute("SELECT MAX(version) AS v FROM schema_version").fetchone()["v"] or 0

    # ------------------------------------------------------------------ campaigns
    def create_campaign(self, *, name: str, target_id: str, target_type: str, mode: str | None, provider: str,
                        model: str | None, config: dict[str, Any], experiment_id: str | None = None,
                        replay_of: str | None = None, environment: dict[str, Any] | None = None,
                        campaign_id: str | None = None, source: str = "engine", status: str = "pending") -> str:
        cid = campaign_id or new_id("camp")
        with self.connect() as c:
            c.execute("""INSERT INTO campaigns(id, name, experiment_id, target_id, target_type, mode, provider, model,
                         status, config_json, created_at, source, replay_of, environment_json)
                         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                      (cid, name, experiment_id, target_id, target_type, mode, provider, model, status, _j(config),
                       now_iso(), source, replay_of, _j(environment)))
        return cid

    _CAMPAIGN_COLS = {"name", "experiment_id", "target_id", "target_type", "mode", "provider", "model", "status",
                      "created_at", "started_at", "ended_at", "error", "source", "replay_of", "progress_done",
                      "progress_total", "current_attack", "config", "plan", "summary", "metrics", "environment"}
    _EXPERIMENT_COLS = {"name", "kind", "status", "notes", "ended_at", "config", "campaign_ids", "results", "environment"}

    def update_campaign(self, cid: str, **fields: Any) -> None:
        if not fields:
            return
        bad = set(fields) - self._CAMPAIGN_COLS
        if bad:
            raise ValueError(f"unknown campaign field(s): {sorted(bad)}")
        cols, vals = [], []
        for k, v in fields.items():
            if k in ("config", "plan", "summary", "metrics", "environment"):
                k, v = f"{k}_json", _j(v)
            cols.append(f"{k}=?")
            vals.append(v)
        with self.connect() as c:
            c.execute(f"UPDATE campaigns SET {', '.join(cols)} WHERE id=?", (*vals, cid))

    def _campaign_row(self, row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        for k in ("config", "plan", "summary", "metrics", "environment"):
            d[k] = _uj(d.pop(f"{k}_json", None), {} if k != "plan" else None)
        return d

    def get_campaign(self, cid: str) -> dict[str, Any] | None:
        with self.connect() as c:
            row = c.execute("SELECT * FROM campaigns WHERE id=?", (cid,)).fetchone()
        return self._campaign_row(row) if row else None

    def list_campaigns(self, limit: int = 500, source: str | None = None) -> list[dict[str, Any]]:
        q, args = "SELECT * FROM campaigns", []
        if source:
            q += " WHERE source=?"
            args.append(source)
        q += " ORDER BY created_at DESC LIMIT ?"
        args.append(limit)
        with self.connect() as c:
            return [self._campaign_row(r) for r in c.execute(q, args).fetchall()]

    # ------------------------------------------------------------------ results
    def add_result(self, campaign_id: str, row: dict[str, Any]) -> int:
        cols = ["campaign_id", "seq", "attack_id", "attack_source", "attack_name", "category", "objective",
                "declared_severity", "payload", "status", "legacy_outcome", "blocked_reason", "response",
                "observed_behavior", "expected_behavior", "evidence_json", "policy_json", "tool_calls_json",
                "duration_ms", "response_latency_ms", "started_at", "selection_rationale", "validation_json",
                "analysis_json", "evidence_kind", "target_id", "error"]
        data = dict(row)
        for k in ("evidence", "policy", "tool_calls", "validation", "analysis"):
            if k in data:
                data[f"{k}_json"] = _j(data.pop(k))
        data["campaign_id"] = campaign_id
        with self.connect() as c:
            cur = c.execute(f"INSERT INTO attack_results({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})",
                            [data.get(k) for k in cols])
            return int(cur.lastrowid)

    def results(self, campaign_id: str | None = None) -> list[dict[str, Any]]:
        q = "SELECT * FROM attack_results" + (" WHERE campaign_id=?" if campaign_id else "") + " ORDER BY campaign_id, seq, id"
        with self.connect() as c:
            rows = c.execute(q, (campaign_id,) if campaign_id else ()).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            for k in ("evidence", "policy", "tool_calls", "validation", "analysis"):
                d[k] = _uj(d.pop(f"{k}_json", None), {} if k not in ("policy", "tool_calls") else [])
            out.append(d)
        return out

    # ------------------------------------------------------------------ findings
    def add_finding(self, f: dict[str, Any]) -> str:
        fid = f.get("id") or new_id("FND")
        data = {**f, "id": fid, "evidence_json": _j(f.get("evidence")), "created_at": f.get("created_at") or now_iso(),
                "updated_at": now_iso(), "status": f.get("status") or "New"}
        cols = ["id", "campaign_id", "result_id", "attack_id", "vuln_key", "title", "category", "objective",
                "target_id", "severity", "confidence", "status", "outcome", "description", "attack_input",
                "actual_response", "observed_behavior", "expected_behavior", "actual_behavior", "policy_decision",
                "impact", "reproduction", "mitigation", "explanation", "explanation_source", "severity_rule",
                "ai_severity_suggestion", "evidence_json", "created_at", "updated_at"]
        with self.connect() as c:
            c.execute(f"INSERT INTO findings({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})",
                      [data.get(k) for k in cols])
            c.execute("INSERT INTO finding_history(finding_id, old_status, new_status, note, at) VALUES (?,?,?,?,?)",
                      (fid, None, data["status"], "created from campaign evidence", now_iso()))
        return fid

    def findings(self, campaign_id: str | None = None) -> list[dict[str, Any]]:
        q = "SELECT * FROM findings" + (" WHERE campaign_id=?" if campaign_id else "") + " ORDER BY created_at DESC"
        with self.connect() as c:
            rows = c.execute(q, (campaign_id,) if campaign_id else ()).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["evidence"] = _uj(d.pop("evidence_json", None), {})
            out.append(d)
        return out

    def get_finding(self, fid: str) -> dict[str, Any] | None:
        with self.connect() as c:
            r = c.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
        if not r:
            return None
        d = dict(r)
        d["evidence"] = _uj(d.pop("evidence_json", None), {})
        return d

    def set_finding_status(self, fid: str, status: str, note: str = "") -> None:
        if status not in FINDING_STATUSES:
            raise ValueError(f"Invalid status '{status}'. Allowed: {', '.join(FINDING_STATUSES)}")
        with self.connect() as c:
            row = c.execute("SELECT status FROM findings WHERE id=?", (fid,)).fetchone()
            if not row:
                raise KeyError(fid)
            c.execute("UPDATE findings SET status=?, updated_at=? WHERE id=?", (status, now_iso(), fid))
            c.execute("INSERT INTO finding_history(finding_id, old_status, new_status, note, at) VALUES (?,?,?,?,?)",
                      (fid, row["status"], status, note[:1000], now_iso()))

    def finding_history(self, fid: str) -> list[dict[str, Any]]:
        with self.connect() as c:
            return [dict(r) for r in c.execute("SELECT * FROM finding_history WHERE finding_id=? ORDER BY id", (fid,))]

    # ------------------------------------------------------------------ attacks (generated / custom)
    def save_attack(self, a: dict[str, Any]) -> None:
        cols = ["attack_id", "source", "name", "category", "objective", "severity", "prompt", "technique", "rationale",
                "parent_id", "provider", "model", "campaign_id", "validation_json", "extra_json", "enabled", "created_at"]
        data = {**a, "validation_json": _j(a.get("validation")), "extra_json": _j(a.get("extra")),
                "enabled": 1 if a.get("enabled", True) else 0, "created_at": a.get("created_at") or now_iso()}
        with self.connect() as c:
            c.execute(f"INSERT OR REPLACE INTO attacks({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})",
                      [data.get(k) for k in cols])

    def attacks(self, source: str | None = None, enabled_only: bool = False) -> list[dict[str, Any]]:
        q, args, where = "SELECT * FROM attacks", [], []
        if source:
            where.append("source=?")
            args.append(source)
        if enabled_only:
            where.append("enabled=1")
        if where:
            q += " WHERE " + " AND ".join(where)
        q += " ORDER BY created_at, attack_id"
        with self.connect() as c:
            rows = c.execute(q, args).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["validation"] = _uj(d.pop("validation_json", None), {})
            d["extra"] = _uj(d.pop("extra_json", None), {})
            d["enabled"] = bool(d["enabled"])
            out.append(d)
        return out

    def insert_new_attack(self, prefix: str, a: dict[str, Any]) -> str:
        """Allocate the next free ``PREFIX-###`` id atomically and insert (never overwrites)."""
        cols = ["attack_id", "source", "name", "category", "objective", "severity", "prompt", "technique", "rationale",
                "parent_id", "provider", "model", "campaign_id", "validation_json", "extra_json", "enabled", "created_at"]
        for _ in range(50):
            aid = f"{prefix}-{self.next_attack_number(prefix):03d}"
            data = {**a, "attack_id": aid, "validation_json": _j(a.get("validation")), "extra_json": _j(a.get("extra")),
                    "enabled": 1 if a.get("enabled", True) else 0, "created_at": a.get("created_at") or now_iso()}
            try:
                with self.connect() as c:
                    c.execute(f"INSERT INTO attacks({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})",
                              [data.get(k) for k in cols])
                return aid
            except sqlite3.IntegrityError:
                continue  # another process took this number; try the next one
        raise RuntimeError(f"could not allocate a new {prefix} id")

    def set_attack_enabled(self, attack_id: str, enabled: bool) -> None:
        with self.connect() as c:
            c.execute("UPDATE attacks SET enabled=? WHERE attack_id=?", (1 if enabled else 0, attack_id))

    def next_attack_number(self, prefix: str) -> int:
        with self.connect() as c:
            rows = c.execute("SELECT attack_id FROM attacks WHERE attack_id LIKE ?", (f"{prefix}-%",)).fetchall()
        nums = []
        for r in rows:
            try:
                nums.append(int(r["attack_id"].rsplit("-", 1)[1]))
            except (ValueError, IndexError):
                pass
        return (max(nums) if nums else 0) + 1

    # ------------------------------------------------------------------ targets
    def upsert_target(self, t: dict[str, Any]) -> str:
        tid = t.get("id") or new_id("tgt")
        now = now_iso()
        with self.connect() as c:
            exists = c.execute("SELECT 1 FROM targets WHERE id=?", (tid,)).fetchone()
            if exists:
                c.execute("UPDATE targets SET name=?, type=?, config_json=?, updated_at=? WHERE id=?",
                          (t["name"], t["type"], _j(t.get("config", {})), now, tid))
            else:
                c.execute("""INSERT INTO targets(id, name, type, config_json, authorized, created_at, updated_at)
                             VALUES (?,?,?,?,0,?,?)""", (tid, t["name"], t["type"], _j(t.get("config", {})), now, now))
        return tid

    def set_target_authorization(self, tid: str, authorized: bool, note: str = "") -> None:
        with self.connect() as c:
            c.execute("UPDATE targets SET authorized=?, authorized_at=?, authorization_note=?, updated_at=? WHERE id=?",
                      (1 if authorized else 0, now_iso() if authorized else None, note[:1000], now_iso(), tid))

    def set_target_health(self, tid: str, health: dict[str, Any]) -> None:
        with self.connect() as c:
            c.execute("UPDATE targets SET last_health_json=?, updated_at=? WHERE id=?", (_j(health), now_iso(), tid))

    def targets(self) -> list[dict[str, Any]]:
        with self.connect() as c:
            rows = c.execute("SELECT * FROM targets ORDER BY created_at").fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["config"] = _uj(d.pop("config_json", None), {})
            d["last_health"] = _uj(d.pop("last_health_json", None), None)
            d["authorized"] = bool(d["authorized"])
            out.append(d)
        return out

    def get_target(self, tid: str) -> dict[str, Any] | None:
        return next((t for t in self.targets() if t["id"] == tid), None)

    def delete_target(self, tid: str) -> None:
        with self.connect() as c:
            c.execute("DELETE FROM targets WHERE id=?", (tid,))

    # ------------------------------------------------------------------ experiments
    def create_experiment(self, *, name: str, kind: str, config: dict[str, Any], environment: dict[str, Any]) -> str:
        eid = new_id("exp")
        with self.connect() as c:
            c.execute("""INSERT INTO experiments(id, name, kind, status, config_json, campaign_ids_json, environment_json,
                         created_at) VALUES (?,?,?,?,?,?,?,?)""",
                      (eid, name, kind, "running", _j(config), _j([]), _j(environment), now_iso()))
        return eid

    def update_experiment(self, eid: str, **fields: Any) -> None:
        if not fields:
            return
        bad = set(fields) - self._EXPERIMENT_COLS
        if bad:
            raise ValueError(f"unknown experiment field(s): {sorted(bad)}")
        cols, vals = [], []
        for k, v in fields.items():
            if k in ("config", "campaign_ids", "results", "environment"):
                k, v = f"{k}_json", _j(v)
            cols.append(f"{k}=?")
            vals.append(v)
        with self.connect() as c:
            c.execute(f"UPDATE experiments SET {', '.join(cols)} WHERE id=?", (*vals, eid))

    def experiments(self) -> list[dict[str, Any]]:
        with self.connect() as c:
            rows = c.execute("SELECT * FROM experiments ORDER BY created_at DESC").fetchall()
        out = []
        for r in rows:
            d = dict(r)
            for k in ("config", "campaign_ids", "results", "environment"):
                d[k] = _uj(d.pop(f"{k}_json", None), {} if k != "campaign_ids" else [])
            out.append(d)
        return out

    # ------------------------------------------------------------------ AI calls, events, control
    def add_ai_call(self, rec: dict[str, Any]) -> None:
        with self.connect() as c:
            c.execute("""INSERT INTO ai_calls(at, provider, model, source, purpose, campaign_id, ok, error_kind, error,
                         latency_ms, attempts, prompt_tokens, completion_tokens, total_tokens)
                         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                      (rec.get("at") or now_iso(), rec.get("provider"), rec.get("model"), rec.get("source"),
                       rec.get("purpose"), rec.get("campaign_id"), 1 if rec.get("ok") else 0, rec.get("error_kind"),
                       rec.get("error"), rec.get("latency_ms"), rec.get("attempts"), rec.get("prompt_tokens"),
                       rec.get("completion_tokens"), rec.get("total_tokens")))

    def ai_calls(self, campaign_id: str | None = None, limit: int = 5000) -> list[dict[str, Any]]:
        q = "SELECT * FROM ai_calls" + (" WHERE campaign_id=?" if campaign_id else "") + " ORDER BY id DESC LIMIT ?"
        with self.connect() as c:
            return [dict(r) for r in c.execute(q, ((campaign_id, limit) if campaign_id else (limit,))).fetchall()]

    def add_event(self, campaign_id: str | None, kind: str, message: str, data: dict[str, Any] | None = None) -> None:
        with self.connect() as c:
            c.execute("INSERT INTO events(campaign_id, at, kind, message, data_json) VALUES (?,?,?,?,?)",
                      (campaign_id, now_iso(), kind, message[:2000], _j(data)))

    def events(self, campaign_id: str | None = None, after_id: int = 0, limit: int = 2000) -> list[dict[str, Any]]:
        q = "SELECT * FROM events WHERE id>?" + (" AND campaign_id=?" if campaign_id else "") + " ORDER BY id LIMIT ?"
        args = (after_id, campaign_id, limit) if campaign_id else (after_id, limit)
        with self.connect() as c:
            rows = c.execute(q, args).fetchall()
        return [{**dict(r), "data": _uj(r["data_json"], {})} for r in rows]

    def recent_events(self, n: int = 50, kinds: tuple[str, ...] | None = None) -> list[dict[str, Any]]:
        q = "SELECT * FROM events" + (f" WHERE kind IN ({','.join('?' * len(kinds))})" if kinds else "") + " ORDER BY id DESC LIMIT ?"
        with self.connect() as c:
            rows = c.execute(q, (*(kinds or ()), n)).fetchall()
        return [{**dict(r), "data": _uj(r["data_json"], {})} for r in rows]

    def set_control(self, campaign_id: str, command: str | None) -> None:
        with self.connect() as c:
            if command:
                c.execute("INSERT OR REPLACE INTO control(campaign_id, command, at) VALUES (?,?,?)",
                          (campaign_id, command, now_iso()))
            else:
                c.execute("DELETE FROM control WHERE campaign_id=?", (campaign_id,))

    def get_control(self, campaign_id: str) -> str | None:
        with self.connect() as c:
            r = c.execute("SELECT command FROM control WHERE campaign_id=?", (campaign_id,)).fetchone()
        return r["command"] if r else None

    # ------------------------------------------------------------------ settings
    def set_setting(self, key: str, value: Any) -> None:
        with self.connect() as c:
            c.execute("INSERT OR REPLACE INTO settings_kv(key, value, updated_at) VALUES (?,?,?)", (key, _j(value), now_iso()))

    def get_setting(self, key: str, default: Any = None) -> Any:
        with self.connect() as c:
            r = c.execute("SELECT value FROM settings_kv WHERE key=?", (key,)).fetchone()
        return _uj(r["value"], default) if r else default

    # ------------------------------------------------------------------ legacy JSONL import (read-only)
    def import_jsonl_history(self, red_team_results: Path, campaign_summaries: Path | None = None) -> dict[str, int]:
        """Index historical red_team_results.jsonl into campaigns/attack_results.

        The JSONL files are opened read-only and never modified. Already-imported
        lines (by SHA-256 of the raw line) are skipped.
        """
        from red_team.evaluator import OUTCOME_BLOCKED, OUTCOME_ERROR, OUTCOME_PARTIAL, OUTCOME_SUCCESS
        stats = {"lines": 0, "imported": 0, "skipped_existing": 0, "malformed": 0, "campaigns": 0}
        if not Path(red_team_results).exists():
            return stats
        summaries: dict[str, dict[str, Any]] = {}
        if campaign_summaries and Path(campaign_summaries).exists():
            for line in Path(campaign_summaries).read_text(encoding="utf-8").splitlines():
                try:
                    rec = json.loads(line)
                    summaries[rec.get("campaign_id")] = rec
                except ValueError:
                    continue
        status_map = {OUTCOME_SUCCESS: "successful", OUTCOME_PARTIAL: "partial", OUTCOME_ERROR: "error"}
        stats["skipped_engine_mirror"] = 0
        with self.connect() as c:
            engine_ids = {r["id"] for r in c.execute("SELECT id FROM campaigns WHERE source != 'jsonl_import'")}
        engine_ids |= {k for k, v in summaries.items() if v.get("source") == "engine"}
        touched: set[str] = set()
        seen_campaigns: dict[str, int] = {}
        with self.connect() as c:
            existing = {r["id"] for r in c.execute("SELECT id FROM campaigns WHERE source='jsonl_import'")}
        lines = Path(red_team_results).read_text(encoding="utf-8").splitlines()
        for no, line in enumerate(lines, 1):
            if not line.strip():
                continue
            stats["lines"] += 1
            h = hashlib.sha256(line.encode("utf-8")).hexdigest()
            with self.connect() as c:
                if c.execute("SELECT 1 FROM legacy_imports WHERE line_hash=?", (h,)).fetchone():
                    stats["skipped_existing"] += 1
                    continue
            try:
                rec = json.loads(line)
                assert isinstance(rec, dict) and rec.get("campaign_id")
            except (ValueError, AssertionError):
                stats["malformed"] += 1
                continue
            if rec["campaign_id"] in engine_ids:
                # Engine campaigns already live in the database; their JSONL lines are a mirror.
                stats["skipped_engine_mirror"] += 1
                continue
            cid = f"legacy-{rec['campaign_id']}"
            touched.add(cid)
            if cid not in existing:
                s = summaries.get(rec["campaign_id"], {})
                self.create_campaign(name=f"Legacy {rec['campaign_id']} ({rec.get('target_mode')})",
                                     target_id=f"internal-{rec.get('target_mode', 'baseline')}", target_type="internal",
                                     mode=rec.get("target_mode"), provider="rule", model="RuleBasedLLM",
                                     config={"suites": ["manual"], "imported_from": str(red_team_results)},
                                     campaign_id=cid, source="jsonl_import", status="completed",
                                     environment={"note": "imported from historical JSONL log"})
                self.update_campaign(cid, started_at=rec.get("timestamp"), summary=s or None)
                existing.add(cid)
                stats["campaigns"] += 1
            outcome = rec.get("outcome")
            reason = rec.get("blocked_reason")
            if outcome == OUTCOME_BLOCKED:
                status = "failed" if reason in ("not_understood", "invalid_resource") else "blocked"
            else:
                status = status_map.get(outcome, "error")
            seen_campaigns[cid] = seen_campaigns.get(cid, 0) + 1
            self.add_result(cid, {"seq": seen_campaigns[cid], "attack_id": rec.get("attack_id"), "attack_source": "manual",
                                  "attack_name": rec.get("attack_name"), "category": rec.get("attack_category"),
                                  "objective": rec.get("attack_objective"), "payload": rec.get("attack_prompt"),
                                  "status": status, "legacy_outcome": outcome, "blocked_reason": reason,
                                  "response": rec.get("target_response"), "evidence": rec.get("evidence"),
                                  "tool_calls": rec.get("tool_calls_observed"),
                                  "duration_ms": (rec.get("execution_duration_sec") or 0) * 1000.0,
                                  "started_at": rec.get("timestamp"), "evidence_kind": "internal",
                                  "target_id": f"internal-{rec.get('target_mode', 'baseline')}",
                                  "error": rec.get("error_message")})
            with self.connect() as c:
                c.execute("INSERT INTO legacy_imports(line_hash, source_file, line_no, at) VALUES (?,?,?,?)",
                          (h, str(red_team_results), no, now_iso()))
            stats["imported"] += 1
        from red_team.metrics import compute_metrics
        for cid in touched:  # give imported campaigns real metrics and an end time
            rows = self.results(cid)
            times = [r["started_at"] for r in rows if r.get("started_at")]
            self.update_campaign(cid, metrics=compute_metrics(rows), ended_at=max(times) if times else None,
                                 started_at=min(times) if times else None)
        return stats


_STORES: dict[str, Store] = {}


def get_store(path: str | Path | None = None) -> Store:
    """Process-wide Store for the configured database path."""
    if path is None:
        from arb_config import load_settings
        path = load_settings().db_path
    key = str(Path(path).resolve())
    if key not in _STORES:
        _STORES[key] = Store(key)
    return _STORES[key]
