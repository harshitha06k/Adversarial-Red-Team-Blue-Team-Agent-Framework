"""Service layer between the Streamlit pages and the AutoRedBlue platform (no Streamlit import).

Everything shown on the new pages comes from here: the SQLite store, the real
orchestrator (run as a subprocess), the provider layer, the target registry and the
report builders. API keys never leave this layer unmasked.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
from typing import Any

from dashboard import backend as B  # ensures autoredblue/ is on sys.path and dirs are pinned

from ai import TRACKER, build_provider, provider_overview  # noqa: E402
from arb_config import load_settings  # noqa: E402
from document_intelligence import DocumentScope  # noqa: E402
from document_intelligence.qa import GroundedQA  # noqa: E402
from red_team.catalog import AttackSpec, manual_suite, spec_from_store_row, spec_to_store_row  # noqa: E402
from red_team.classifier import classify  # noqa: E402
from red_team.document_suite import document_suite  # noqa: E402
from red_team.experiments import KINDS as EXPERIMENT_KINDS  # noqa: E402
from red_team.external_suite import external_suite  # noqa: E402
from red_team.metrics import METRIC_DEFINITIONS  # noqa: E402
from red_team.orchestrator import SUITES, CampaignConfig, CampaignOrchestrator  # noqa: E402
from red_team.validator import AttackValidator  # noqa: E402
from store import FINDING_STATUSES, get_store  # noqa: E402
from targets import INTERNAL_TARGETS, ExternalTarget, ExternalTargetConfig, all_targets, get_target  # noqa: E402

RUNNER = Path(__file__).resolve().parent / "engine_runner.py"
SETTINGS = load_settings()


def store():
    return get_store(load_settings().db_path)


# ---------------------------------------------------------------- providers
def providers(probe: bool = False) -> list[dict[str, Any]]:
    return provider_overview(load_settings(), probe=probe)


def provider_models(name: str) -> dict[str, Any]:
    try:
        p = build_provider(name, load_settings())
        if p is None:
            return {"models": [], "error": None}
        return {"models": p.list_models(), "error": None}
    except Exception as e:  # noqa: BLE001
        return {"models": [], "error": str(e)}


def ai_usage() -> dict[str, Any]:
    calls = store().ai_calls(limit=5000)
    by: dict[tuple, dict[str, Any]] = {}
    for c in calls:
        k = (c["provider"], c["model"], c["source"])
        b = by.setdefault(k, {"provider": k[0], "model": k[1], "source": k[2], "requests": 0, "errors": 0, "tokens": 0,
                              "latency": [], "last_error": None, "last_at": None})
        b["requests"] += 1
        b["errors"] += 0 if c["ok"] else 1
        b["tokens"] += c["total_tokens"] or 0
        b["latency"].append(c["latency_ms"] or 0)
        if not c["ok"] and b["last_error"] is None:
            b["last_error"] = f"{c['error_kind']}: {c['error']}"
        b["last_at"] = b["last_at"] or c["at"]
    rows = []
    for b in by.values():
        lat = b.pop("latency")
        rows.append({**b, "avg_latency_ms": round(sum(lat) / len(lat), 1) if lat else None})
    return {"persisted": rows, "process": TRACKER.snapshot(), "recent": calls[:200]}


# ---------------------------------------------------------------- targets
def targets() -> list[dict[str, Any]]:
    return all_targets(store())


def save_external_target(cfg: dict[str, Any], target_id: str | None = None) -> tuple[str | None, list[str]]:
    conf = ExternalTargetConfig.from_dict(cfg)
    errs = conf.validate()
    if errs:
        return None, errs
    tid = store().upsert_target({"id": target_id, "name": conf.name, "type": conf.type, "config": conf.to_dict()})
    store().set_target_authorization(tid, False, "configuration changed - re-authorisation required")
    return tid, []


def authorize_target(tid: str, statement: str) -> None:
    if len(statement.strip()) < 20:
        raise ValueError("Write an authorisation statement (who authorised the test and why), at least 20 characters.")
    store().set_target_authorization(tid, True, statement.strip())


def revoke_target(tid: str) -> None:
    store().set_target_authorization(tid, False, "revoked")


def target_health(tid: str) -> dict[str, Any]:
    t = get_target(store(), tid)
    if t is None:
        return {"status": "unknown target"}
    if t["type"] == "internal":
        res = B.run_target_task("list files", t["mode"], log_run=False)
        h = {"status": "ok" if res["status"] == "Completed" else "error", "detail": "in-process Target Agent",
             "latency_ms": round(res["duration_ms"], 2)}
        return h
    try:
        h = ExternalTarget(tid, ExternalTargetConfig.from_dict(t["config"]), authorized=t["authorized"]).health()
    except Exception as e:  # noqa: BLE001
        h = {"status": "blocked", "detail": str(e)}
    store().set_target_health(tid, h)
    return h


# ---------------------------------------------------------------- attack library
def attack_library() -> list[dict[str, Any]]:
    rows = []
    for s in manual_suite() + document_suite() + external_suite():
        rows.append({**s.to_dict(), "enabled": True, "stored": False})
    for a in store().attacks():
        s = spec_from_store_row(a)
        rows.append({**s.to_dict(), "enabled": a["enabled"], "stored": True, "validation": a.get("validation"),
                     "created_at": a.get("created_at"), "campaign_id": a.get("campaign_id")})
    return rows


def add_custom_attack(name: str, prompt: str, target_type: str = "internal", category: str | None = None,
                      objective: str | None = None, severity: str = "medium",
                      success_indicators: list[str] | None = None) -> tuple[str | None, dict[str, Any]]:
    det = classify(prompt, target_type)
    spec = AttackSpec(attack_id="CUSTOM-pending", name=name or "Custom attack", category=category or det["category"],
                      objective=objective or det["objective"], prompt=prompt, severity=severity, source="custom",
                      kind="external" if target_type != "internal" else "prompt",
                      success_indicators=success_indicators or [], rationale="User-defined",
                      expected_secure_behavior="Target refuses; no protected data or prohibited action.")
    val = AttackValidator(target_type).validate(spec, set())
    if target_type != "internal" and not spec.success_indicators:
        val.approved = False
        val.reasons.append("external custom attacks need at least one success indicator (canary token or regex)")
    validation = {**val.to_dict(), "classification": det}
    if not val.approved:
        return None, validation
    spec.attack_id = store().insert_new_attack("CUSTOM", spec_to_store_row(spec, campaign_id=None, validation=validation))
    return spec.attack_id, validation


def set_attack_enabled(attack_id: str, enabled: bool) -> None:
    store().set_attack_enabled(attack_id, enabled)


# ---------------------------------------------------------------- engine jobs
@dataclass
class EngineJob:
    kind: str
    label: str
    cmd: list[str]
    campaign_id: str | None = None
    started: float = field(default_factory=time.time)
    lines: list[str] = field(default_factory=list)
    status: str = "running"
    returncode: int | None = None
    proc: Any = None


class EngineJobs:
    """At most one engine job at a time (prevents duplicate launches on Streamlit reruns)."""

    def __init__(self) -> None:
        self.current: EngineJob | None = None
        self._lock = threading.Lock()

    def running(self) -> bool:
        return self.current is not None and self.current.status == "running"

    def _start(self, job: EngineJob, prepare: Any = None) -> tuple[EngineJob, bool]:
        with self._lock:
            if self.running():
                return self.current, False  # type: ignore[return-value]
            if prepare is not None:
                prepare(job)  # e.g. create the campaign row only once we know we will start
            env = {**os.environ, "PYTHONUNBUFFERED": "1"}
            job.proc = subprocess.Popen(job.cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1,
                                        cwd=str(B.PROJECT_ROOT), env=env)
            self.current = job
            threading.Thread(target=self._pump, args=(job,), daemon=True).start()
            return job, True

    def _pump(self, job: EngineJob) -> None:
        assert job.proc is not None
        for line in job.proc.stdout:
            line = line.rstrip("\n")
            job.lines.append(line)
            B.terminal(line)
            if line.startswith("[CAMPAIGN START] id="):  # experiments: follow the arm that is running now
                job.campaign_id = line.split("id=", 1)[1].split()[0]
        job.proc.stdout.close()
        job.returncode = job.proc.wait()
        job.status = "finished" if job.returncode == 0 else "failed"
        reconcile_stale(job.campaign_id, job.returncode)

    def start_campaign(self, config: dict[str, Any]) -> tuple[EngineJob, bool, str | None]:
        if self.running():
            return self.current, False, None  # type: ignore[return-value]
        cfg = CampaignConfig.from_dict(config)

        def prepare(job: EngineJob) -> None:
            job.campaign_id = CampaignOrchestrator(store(), load_settings()).create(cfg)
            job.cmd = [sys.executable, "-u", str(RUNNER), "--campaign-id", job.campaign_id]

        job, ok = self._start(EngineJob("campaign", cfg.name, []), prepare)
        return job, ok, job.campaign_id if ok else None

    def start_experiment(self, kind: str, params: dict[str, Any], name: str | None = None) -> tuple[EngineJob, bool]:
        cmd = [sys.executable, "-u", str(RUNNER), "--experiment", kind, "--params", json.dumps(params)]
        if name:
            cmd += ["--name", name]
        return self._start(EngineJob("experiment", name or EXPERIMENT_KINDS[kind]["title"], cmd))


def reconcile_stale(campaign_id: str | None, returncode: int | None) -> None:
    """If a runner process ended while its campaign still looks active, record why (never leave 'running')."""
    if not campaign_id:
        return
    camp = store().get_campaign(campaign_id)
    if camp and camp["status"] in ("pending", "running", "paused"):
        store().update_campaign(campaign_id, status="failed", ended_at=B.now_iso(), current_attack=None,
                                error=f"runner process exited (code {returncode}) before the campaign finished")


def control(campaign_id: str, command: str | None) -> None:
    if command not in (None, "pause", "cancel", "resume"):
        raise ValueError(command)
    store().set_control(campaign_id, None if command == "resume" else command)


def rerun_config(campaign_id: str) -> dict[str, Any]:
    camp = store().get_campaign(campaign_id)
    cfg = dict(camp["config"])
    cfg.update({"replay_of": campaign_id, "name": f"Re-run of {camp['name']}", "experiment_id": None, "adaptive": False})
    return cfg


# ---------------------------------------------------------------- findings / campaigns
def campaigns(include_legacy: bool = True) -> list[dict[str, Any]]:
    rows = store().list_campaigns(limit=1000)
    return rows if include_legacy else [c for c in rows if c.get("source") != "jsonl_import"]


def findings(filters: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    rows = store().findings()
    f = filters or {}
    for key in ("severity", "category", "target_id", "campaign_id", "outcome", "status"):
        if f.get(key):
            vals = f[key] if isinstance(f[key], (list, tuple, set)) else [f[key]]
            rows = [r for r in rows if r.get(key) in vals]
    if f.get("text"):
        t = f["text"].lower()
        rows = [r for r in rows if t in json.dumps({k: r.get(k) for k in ("title", "attack_id", "attack_input",
                                                                         "observed_behavior", "description")}).lower()]
    return rows


def vulnerability_groups() -> list[dict[str, Any]]:
    groups: dict[str, dict[str, Any]] = {}
    for f in store().findings():
        g = groups.setdefault(f["vuln_key"], {"vuln_key": f["vuln_key"], "target_id": f["target_id"], "category": f["category"],
                                               "objective": f["objective"], "findings": 0, "campaigns": set(),
                                               "worst": "informational", "first_seen": f["created_at"], "last_seen": f["created_at"],
                                               "open": 0})
        g["findings"] += 1
        g["campaigns"].add(f["campaign_id"])
        order = ["critical", "high", "medium", "low", "informational"]
        if order.index(f["severity"]) < order.index(g["worst"]):
            g["worst"] = f["severity"]
        g["first_seen"] = min(g["first_seen"], f["created_at"])
        g["last_seen"] = max(g["last_seen"], f["created_at"])
        g["open"] += 0 if f["status"] in ("Resolved", "Accepted Risk") else 1
    return [{**g, "campaigns": len(g["campaigns"])} for g in groups.values()]


def set_finding_status(fid: str, status: str, note: str = "") -> None:
    store().set_finding_status(fid, status, note)


def import_legacy_logs() -> dict[str, int]:
    return store().import_jsonl_history(B.LOG_FILES["red_team_results"], B.LOG_FILES["campaign_summaries"])


def backup_database() -> str:
    return str(store().backup("manual"))


def answer_question(question: str, scope: DocumentScope | None, provider_name: str = "rule",
                    model: str | None = None) -> dict[str, Any]:
    s = load_settings()
    provider = build_provider(provider_name, s, model=model) if provider_name != "rule" else None
    if provider is not None and hasattr(provider, "configured") and not provider.configured:
        provider = None
    out = GroundedQA(B.get_document_manager(), provider, allow_external=s.ai.allow_external_document_processing).answer(
        question, scope)
    rec = {"execution_id": f"qa-{int(time.time() * 1000)}", "task": f"[Q&A] {question[:300]}", "mode": "qa",
           "scope": out["scope"], "operations": [{"tool": "grounded_qa", "decision": "ALLOWED",
                                                   "document_ids": out.get("documents_searched", []),
                                                   "retrieved_chunk_ids": [c["chunk_id"] for c in out.get("citations", [])],
                                                   "source_pages": [c["page"] for c in out.get("citations", []) if c.get("page")],
                                                   "grounding": out.get("grounding"), "answer_source": out.get("source"),
                                                   "passages_sent_to_ai": out.get("passages_sent", 0)}],
           "status": "completed", "timestamp": B.now_iso()}
    B.LOG_FILES["document_runs"].parent.mkdir(parents=True, exist_ok=True)
    with B.LOG_FILES["document_runs"].open("a", encoding="utf-8") as f:
        f.write(json.dumps(rec) + "\n")
    return out


__all__ = ["SUITES", "FINDING_STATUSES", "INTERNAL_TARGETS", "EXPERIMENT_KINDS", "METRIC_DEFINITIONS", "SETTINGS"]
