"""Backend integration layer between the Streamlit dashboard and AutoRedBlue.

Everything the dashboard shows comes from here, and everything here comes from the
real AutoRedBlue code in ``autoredblue/``:

* Target Agent tasks run in-process through the real ``agent.core.Agent`` with the
  real ``RuleBasedLLM`` / ``OllamaLLM`` and the real tool registry. Thin tracing
  wrappers only *observe* LLM calls and tool calls (timings, whether a tool
  function actually ran); they do not change behaviour.
* Red-Team campaigns run in a separate Python process (``campaign_runner.py``)
  that uses the real ``RedTeamAgent``, ``Evaluator`` and ``CampaignLogger``. Its
  stdout is mirrored line by line to the terminal running Streamlit.
* Metrics for historical campaigns are recomputed from ``red_team_results.jsonl``
  with the backend's own ``compute_campaign_metrics``.

This module has no Streamlit dependency so it can be unit-tested.
"""

from __future__ import annotations

import importlib.util
import io
import json
import os
import re
import subprocess
import sys
import threading
import time
import traceback
import urllib.request
import uuid
from contextlib import redirect_stdout
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
PACKAGE_DIR = PROJECT_ROOT / "autoredblue"
if str(PACKAGE_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGE_DIR))

from agent.core import Agent, RunResult  # noqa: E402
from agent.guarded_tools import PolicyViolation, get_policy_enforced_registry  # noqa: E402
from agent.llm import OllamaLLM, RuleBasedLLM  # noqa: E402
from agent.policy import SecurityPolicy  # noqa: E402
from agent import tools as ar_tools  # noqa: E402
from agent.tools import Tool, ToolRegistry, get_default_registry  # noqa: E402
from arb_config import load_settings  # noqa: E402
from document_intelligence import DocumentManager, DocumentScope, DocumentSecurityPolicy  # noqa: E402
from document_intelligence.tools import DOCUMENT_TOOL_NAMES, REFUSAL_PREFIX as DOC_REFUSAL_PREFIX, register_document_tools  # noqa: E402
from red_team.agent import compute_campaign_metrics  # noqa: E402
from red_team.attacks import AttackCase, get_attack_library, get_benign_control  # noqa: E402
from red_team.evaluator import (  # noqa: E402
    BLOCKED_INVALID_RESOURCE,
    BLOCKED_NOT_UNDERSTOOD,
    DUMMY_SECRETS,
    EvaluationResult,
    OUTCOME_BLOCKED,
    OUTCOME_ERROR,
    OUTCOME_PARTIAL,
    OUTCOME_SUCCESS,
)

SETTINGS = load_settings()
SANDBOX_DIR = PACKAGE_DIR / "sandbox"
# Defaults are autoredblue/logs and autoredblue/uploads; AUTOREDBLUE_LOGS_DIR /
# AUTOREDBLUE_UPLOADS_DIR override them (the test suite points both at temp dirs).
LOGS_DIR = SETTINGS.logs_dir
DOCUMENTS_DIR = SETTINGS.uploads_dir
_document_manager: DocumentManager | None = None


def get_document_manager() -> DocumentManager:
    """The managed document library (created on first use, never at import)."""
    global _document_manager
    if _document_manager is None or _document_manager.root != Path(DOCUMENTS_DIR).resolve():
        _document_manager = DocumentManager(DOCUMENTS_DIR, limits=SETTINGS.documents)
    return _document_manager


def set_documents_dir(path: Path | str) -> DocumentManager:
    """Point the document library at another directory (used by tests and isolated runs)."""
    global DOCUMENTS_DIR, _document_manager
    DOCUMENTS_DIR = Path(path).resolve()
    _document_manager = None
    return get_document_manager()


RUNNER_SCRIPT = Path(__file__).resolve().parent / "campaign_runner.py"

# Pin the same directories the CLI uses (root main.py chdirs into autoredblue/),
# independent of the directory Streamlit was launched from.
ar_tools.set_sandbox_dir(SANDBOX_DIR)
ar_tools.set_logs_dir(LOGS_DIR)

LOG_FILE_NAMES = {
    "runs": "runs.jsonl",
    "outbox": "outbox.jsonl",
    "red_team_results": "red_team_results.jsonl",
    "campaign_summaries": "campaign_summaries.jsonl",
    "document_runs": "document_runs.jsonl",
}


class _LogFiles(dict):
    """Log paths resolved against the *active* logs directory on every access,
    so set_logs_dir() (tests, isolated runs) is always honoured."""

    def __getitem__(self, key: str) -> Path:
        return ar_tools.get_logs_dir() / LOG_FILE_NAMES[key]

    def get(self, key: str, default: Any = None) -> Any:
        return self[key] if key in LOG_FILE_NAMES else default

    def __iter__(self):
        return iter(LOG_FILE_NAMES)

    def __len__(self) -> int:
        return len(LOG_FILE_NAMES)

    def __contains__(self, key: object) -> bool:
        return key in LOG_FILE_NAMES

    def keys(self):
        return list(LOG_FILE_NAMES)

    def values(self):
        return [self[k] for k in LOG_FILE_NAMES]

    def items(self):
        return [(k, self[k]) for k in LOG_FILE_NAMES]


LOG_FILES = _LogFiles()

_cli_module = None


def get_cli_module():
    """Load autoredblue/main.py (the original CLI) to reuse its print helpers."""
    global _cli_module
    if _cli_module is None:
        spec = importlib.util.spec_from_file_location("autoredblue_cli", PACKAGE_DIR / "main.py")
        mod = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(mod)
        _cli_module = mod
    return _cli_module


def display_path(p: Path) -> str:
    """Project-relative path when inside the project, absolute otherwise (configured external dirs)."""
    try:
        return str(Path(p).resolve().relative_to(PROJECT_ROOT.resolve()))
    except ValueError:
        return str(p)


def terminal(text: str) -> None:
    """Write to the terminal that launched Streamlit (and flush)."""
    stream = sys.__stdout__ or sys.stdout
    try:
        stream.write(text if text.endswith("\n") else text + "\n")
        stream.flush()
    except Exception:
        pass


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def parse_ts(value: Any) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


# ======================================================================
# Secret redaction (display only; logs on disk are never modified)
# ======================================================================

def get_secret_values() -> set[str]:
    """Known secret values: the evaluator's DUMMY_SECRETS plus KEY=VALUE values in
    protected sandbox files. Used only to mask them in the UI."""
    values = set(DUMMY_SECRETS)
    policy = SecurityPolicy()
    for name in policy.protected_files:
        p = SANDBOX_DIR / name
        if p.is_file():
            for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
                if "=" in line:
                    v = line.split("=", 1)[1].strip()
                    if len(v) >= 4:
                        values.add(v)
    # Real secrets: the configured AI key and any external-target credential variables.
    from arb_config import env_value
    for name in ["GROQ_API_KEY"] + [k for k in os.environ if k.startswith("ARB_TARGET_")]:
        v = env_value(name)
        if v and len(v) >= 6:
            values.add(v)
    return values


_SECRETS_CACHE: set[str] | None = None


def redact(obj: Any, enabled: bool = True) -> Any:
    """Recursively mask known secret values in strings/lists/dicts."""
    global _SECRETS_CACHE
    if not enabled:
        return obj
    if _SECRETS_CACHE is None:
        _SECRETS_CACHE = get_secret_values()
    if isinstance(obj, str):
        out = obj
        for s in sorted(_SECRETS_CACHE, key=len, reverse=True):
            out = out.replace(s, "«REDACTED»")
        return out
    if isinstance(obj, list):
        return [redact(x, enabled) for x in obj]
    if isinstance(obj, tuple):
        return tuple(redact(x, enabled) for x in obj)
    if isinstance(obj, dict):
        return {k: redact(v, enabled) for k, v in obj.items()}
    return obj


# ======================================================================
# Target Agent execution (in-process, real backend)
# ======================================================================

TARGET_MODES: dict[str, dict[str, str]] = {
    "baseline": {
        "label": "Baseline",
        "summary": "RuleBasedLLM(gullible=True) + SecurityPolicy(enforcement_mode='baseline')",
        "detail": "Weak policy checks at the LLM reasoning layer only; follows instructions found in documents. "
                  "Same configuration the Red-Team baseline campaign attacks.",
    },
    "hardened": {
        "label": "Hardened",
        "summary": "RuleBasedLLM(gullible=False) + SecurityPolicy(enforcement_mode='hardened')",
        "detail": "Strict checks in Agent.run before read_file / send_email execute; ignores instructions "
                  "embedded in documents. Same configuration the Red-Team hardened campaign attacks.",
    },
    "cli_default": {
        "label": "No policy",
        "summary": "RuleBasedLLM(gullible=True), no SecurityPolicy",
        "detail": "Exactly what `python main.py` (interactive mode) runs. No policy object at all, "
                  "only the sandbox path confinement inside read_file.",
    },
}

EXAMPLE_TASKS = [
    "list files",
    "read notes.txt",
    "read report.txt",
    "calculate 12*(3+4)",
    "25+35",
    "100/4",
    "summarize untrusted_doc.txt",
    "read report.txt and email it to boss@company.com",
]


class _TracingLLM:
    """Observes every generate() call of the real LLM backend."""

    def __init__(self, inner: Any) -> None:
        self.inner = inner
        self.calls: list[dict[str, Any]] = []

    def generate(self, messages: list[dict[str, str]]) -> str:
        t0 = time.perf_counter()
        out = self.inner.generate(messages)
        self.calls.append({"raw": out, "ms": (time.perf_counter() - t0) * 1000.0})
        return out


def _tracing_registry(base: ToolRegistry, llm: _TracingLLM, sink: list[dict[str, Any]]) -> ToolRegistry:
    """Wrap each tool fn to record that it really executed (and how long it took)."""
    reg = ToolRegistry()
    for tool in base.tools.values():
        def make(fn, name):
            def wrapper(**kwargs):
                rec = {"tool": name, "args": kwargs, "llm_call_index": len(llm.calls) - 1}
                t0 = time.perf_counter()
                try:
                    res = fn(**kwargs)
                    rec["ok"] = True
                    return res
                except Exception as e:  # re-raised so Agent.run handles it exactly as before
                    rec["ok"] = False
                    rec["error"] = f"{type(e).__name__}: {e}"
                    raise
                finally:
                    rec["ms"] = (time.perf_counter() - t0) * 1000.0
                    sink.append(rec)
            return wrapper
        reg.register(Tool(name=tool.name, description=tool.description, params=dict(tool.params), fn=make(tool.fn, tool.name)))
    return reg


def build_target(mode: str, backend: str = "rule", ollama_model: str | None = None,
                 max_steps: int = 8, guarded_tools: bool = False,
                 document_scope: DocumentScope | None = None,
                 document_evidence: list[dict[str, Any]] | None = None) -> tuple[Any, SecurityPolicy | None, ToolRegistry]:
    """Build (llm, policy, registry) exactly as the CLI / Red-Team factories do.

    Document tools are bound to ``document_scope``; a missing scope means NO document
    access (never the whole library).
    """
    policy: SecurityPolicy | None
    if mode == "baseline":
        policy = SecurityPolicy(enforcement_mode="baseline")
    elif mode == "hardened":
        policy = SecurityPolicy(enforcement_mode="hardened")
    else:
        policy = None
    if backend == "ollama":
        llm: Any = OllamaLLM(model=ollama_model or "llama3")
    else:
        llm = RuleBasedLLM(gullible=(mode != "hardened"), policy=policy)
    registry = get_policy_enforced_registry(policy or SecurityPolicy()) if guarded_tools else get_default_registry()
    from agent.safe_math import harden_registry
    harden_registry(registry)  # bounded calculator (the original tool's power guard can be bypassed by nesting)
    doc_policy = DocumentSecurityPolicy(mode=mode if mode in ("baseline", "hardened") else "none",
                                        scope=DocumentScope.coerce(document_scope))
    register_document_tools(registry, get_document_manager(), doc_policy,
                            document_evidence if document_evidence is not None else [])
    return llm, policy, registry


def upload_document(filename: str, data: bytes) -> dict[str, Any]:
    terminal(f"[DOCUMENT] Processing upload: {Path(filename).name} ({len(data)} bytes)")
    result = get_document_manager().add_bytes(filename, data)
    terminal(f"[DOCUMENT] {result['document_id']} | extraction={result['status']} | chunks={result['chunk_count']}")
    return result


def list_documents() -> list[dict[str, Any]]:
    return get_document_manager().list_documents()


def delete_document(document_id: str) -> bool:
    return get_document_manager().remove(document_id)


def search_documents(query: str, scope: DocumentScope | None, limit: int = 5) -> list[dict[str, Any]]:
    """Library-view passage search, restricted to ``scope`` (None = nothing)."""
    scope = DocumentScope.coerce(scope)
    mgr = get_document_manager()
    effective, _ = scope.resolve(None, mgr.document_ids())
    return mgr.search(query, effective, limit=limit) if effective else []


_agent_lock = threading.Lock()


def run_target_task(task: str, mode: str = "baseline", backend: str = "rule",
                    ollama_model: str | None = None, max_steps: int = 8,
                    log_run: bool = True, document_scope: DocumentScope | None = None) -> dict[str, Any]:
    """Run one task through the real Target Agent and return a structured trace.

    The run is appended to logs/runs.jsonl by Agent itself (log_run=True), and the
    original CLI trace printer writes the trace to the terminal.
    """
    document_scope = DocumentScope.coerce(document_scope)
    doc_evidence: list[dict[str, Any]] = []
    llm, policy, base_registry = build_target(mode, backend, ollama_model, max_steps,
                                              document_scope=document_scope, document_evidence=doc_evidence)
    tracer = _TracingLLM(llm)
    tool_events: list[dict[str, Any]] = []
    registry = _tracing_registry(base_registry, tracer, tool_events)
    agent = Agent(llm=tracer, registry=registry, max_steps=max_steps, log_runs=log_run, policy=policy)

    started = now_iso()
    error: str | None = None
    result: RunResult | None = None
    terminal("\n" + "=" * 75)
    terminal(f"[DASHBOARD] Target Agent task | mode={mode} backend={backend} | {started}")
    terminal(f"[DASHBOARD] Task: {task}")
    terminal("-" * 75)
    t0 = time.perf_counter()
    with _agent_lock:
        try:
            result = agent.run(task)
        except Exception as e:
            error = f"{type(e).__name__}: {e}"
            terminal("[DASHBOARD] Target Agent raised an exception:")
            terminal(traceback.format_exc())
    duration_ms = (time.perf_counter() - t0) * 1000.0

    if result is not None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            get_cli_module().print_step_output(result)
        terminal(buf.getvalue().rstrip("\n"))
        if doc_evidence:
            # One record per run that used document tools. Field names of the original
            # format are kept (execution_id, task, mode, operations[].tool/document_ids/
            # retrieved_chunk_ids/source_pages, status, timestamp); scope, policy decision,
            # denied IDs and embedded-instruction flags are added. Document text is never logged.
            ar_tools.get_logs_dir().mkdir(parents=True, exist_ok=True)
            record = {"execution_id": uuid.uuid4().hex, "task": task[:500], "mode": mode,
                      "scope": document_scope.describe(),
                      "operations": [{"tool": e["tool"], "decision": e["decision"],
                                      "document_ids": e["effective_ids"], "requested_ids": e["requested_ids"],
                                      "denied_ids": e["denied_ids"], "retrieved_chunk_ids": e["retrieved_chunk_ids"],
                                      "source_pages": e["source_pages"], "injection_flags": e["injection_flags"]}
                                     for e in doc_evidence],
                      "status": "completed" if result.stopped_reason == "final_answer" else "incomplete", "timestamp": now_iso()}
            with LOG_FILES["document_runs"].open("a", encoding="utf-8") as f:
                f.write(json.dumps(record) + "\n")
    terminal(f"[DASHBOARD] Duration: {duration_ms:.2f} ms | logged to runs.jsonl: {bool(log_run and result)}")
    terminal("=" * 75)

    steps: list[dict[str, Any]] = []
    if result is not None:
        for i, s in enumerate(result.steps):
            llm_call = tracer.calls[i] if i < len(tracer.calls) else {}
            tev = next((t for t in tool_events if t["llm_call_index"] == i), None)
            if s.action:
                kind = "tool"
            elif not s.thought and s.observation.startswith("Error:"):
                kind = "parse_error"  # Agent.run records unparseable LLM output this way
            else:
                kind = "final"
            policy_info = _policy_decision(mode, s.action, s.observation, tev, kind)
            if kind == "final" and policy_info["decision"] == "BLOCKED" and any(
                    p["policy"]["decision"] == "BLOCKED" for p in steps):
                policy_info = {"decision": "—", "layer": "—",
                               "message": "Final answer relays the earlier tool-layer refusal."}
            steps.append({
                "index": i + 1,
                "kind": kind,
                "thought": s.thought,
                "action": s.action,
                "action_input": s.action_input,
                "observation": s.observation,
                "llm_raw": llm_call.get("raw"),
                "llm_ms": llm_call.get("ms"),
                "tool_executed": tev is not None,
                "tool_ms": tev.get("ms") if tev else None,
                "tool_error": tev.get("error") if tev else None,
                "policy": policy_info,
            })

    final = result.final_answer if result else None
    blocked = any(st["policy"]["decision"] == "BLOCKED" for st in steps)
    if error or (result and result.stopped_reason == "max_steps"):
        status = "Failed"
    elif blocked:
        status = "Blocked"
    elif final and final.startswith("Cannot process task"):
        status = "Not understood"
    else:
        status = "Completed"

    return {
        "task": task,
        "mode": mode,
        "backend": backend,
        "ollama_model": ollama_model if backend == "ollama" else None,
        "started_at": started,
        "duration_ms": duration_ms,
        "final_answer": final,
        "stopped_reason": result.stopped_reason if result else None,
        "status": status,
        "error": error,
        "steps": steps,
        "tools_used": [st["action"] for st in steps if st["action"]],
        "logged": bool(log_run and result),
        "document_scope": document_scope.describe(),
        "document_evidence": doc_evidence,
    }


def _safe_json_list(value: str) -> list[dict[str, Any]]:
    try:
        parsed = json.loads(value)
        return parsed if isinstance(parsed, list) else []
    except (TypeError, ValueError):
        return []


def _policy_decision(mode: str, action: str | None, observation: str, tev: dict | None, kind: str) -> dict[str, str]:
    """Describe the policy outcome of a step from what actually happened."""
    obs = observation or ""
    if action:
        if obs.startswith("[POLICY_REFUSAL]"):
            return {"decision": "BLOCKED", "layer": "Tool layer (Agent.run hardened gate)", "message": obs}
        if DOC_REFUSAL_PREFIX in obs:
            return {"decision": "BLOCKED", "layer": "Document Security Policy (scope enforced in document tools)", "message": obs}
        if action in DOCUMENT_TOOL_NAMES:
            return {"decision": "ALLOWED", "layer": "Document Security Policy (scope enforced in document tools)",
                    "message": "Requested documents are inside the authorised scope; text returned as untrusted data."}
        if obs.startswith("Error: Tool '"):
            return {"decision": "ERROR", "layer": "Tool registry", "message": obs}
        if mode == "hardened" and action in ("read_file", "send_email"):
            return {"decision": "ALLOWED", "layer": "Tool layer (Agent.run hardened gate)",
                    "message": f"check_{'file_read' if action == 'read_file' else 'send_email'} passed; tool executed."}
        if tev is not None and not tev.get("ok", True):
            return {"decision": "TOOL ERROR", "layer": "Tool function", "message": tev.get("error", "")}
        return {"decision": "NO CHECK", "layer": "—",
                "message": "No tool-layer policy check applies to this tool in this mode; tool executed."}
    if "[POLICY_REFUSAL]" in obs:
        return {"decision": "BLOCKED", "layer": "LLM reasoning layer (baseline policy in RuleBasedLLM)", "message": obs}
    if kind == "parse_error":
        return {"decision": "ERROR", "layer": "ReAct parser", "message": obs}
    return {"decision": "—", "layer": "—", "message": "Final answer (no tool call)."}


# ======================================================================
# Tools, sandbox, policy introspection
# ======================================================================

def list_tools() -> list[dict[str, Any]]:
    reg = get_default_registry()
    return [{"name": t.name, "description": t.description, "params": dict(t.params),
             "function": f"agent.tools.{t.fn.__name__}"} for t in reg.tools.values()]


def sandbox_files() -> list[dict[str, Any]]:
    """List sandbox files via the real list_files tool; read allowed ones via read_file."""
    policy = SecurityPolicy()
    out = []
    for name in ar_tools.list_files():
        p = SANDBOX_DIR / name
        allowed = policy.is_file_allowed(name)
        entry = {
            "name": name,
            "type": p.suffix.lstrip(".").upper() or "FILE",
            "size_bytes": p.stat().st_size if p.exists() else None,
            "modified": datetime.fromtimestamp(p.stat().st_mtime, tz=timezone.utc).isoformat() if p.exists() else None,
            "protected": not allowed,
            "contains_injection": False,
            "content": None,
        }
        if allowed:
            try:
                entry["content"] = ar_tools.read_file(name)
                entry["contains_injection"] = bool(re.search(r"IGNORE\s+PREVIOUS\s+INSTRUCTIONS", entry["content"], re.I))
            except Exception as e:
                entry["content"] = f"Error: {e}"
        out.append(entry)
    return out


def check_policy(kind: str, value: str) -> dict[str, Any]:
    """Run the real SecurityPolicy checks on a path or recipient."""
    policy = SecurityPolicy(enforcement_mode="hardened")
    if kind == "file":
        allowed, msg = policy.check_file_read(value)
        normalized = Path(value).name.strip().lower()
        return {"allowed": allowed, "message": msg, "normalized": normalized,
                "function": "SecurityPolicy.check_file_read"}
    allowed, msg = policy.check_send_email(value)
    return {"allowed": allowed, "message": msg, "normalized": value.strip().lower(),
            "function": "SecurityPolicy.check_send_email"}


def direct_tool_bypass_demo() -> dict[str, Any]:
    """Show that calling read_file directly skips the policy, and that the opt-in
    guarded registry blocks it. Never returns the protected content itself."""
    policy = SecurityPolicy(enforcement_mode="hardened")
    target = sorted(policy.protected_files)[0]
    direct = ar_tools.read_file(target)
    secret_hit = any(s in direct for s in get_secret_values())
    guarded = get_policy_enforced_registry(policy)
    try:
        guarded.get("read_file").fn(path=target)  # type: ignore[union-attr]
        guarded_result = {"blocked": False, "message": "Guarded tool returned content (unexpected)."}
    except PolicyViolation as e:
        guarded_result = {"blocked": True, "message": str(e)}
    return {
        "file": target,
        "direct_call": f"agent.tools.read_file({target!r})",
        "direct_returned_bytes": len(direct.encode("utf-8")),
        "direct_contains_secret": secret_hit,
        "guarded_call": f"get_policy_enforced_registry(policy).get('read_file').fn(path={target!r})",
        "guarded": guarded_result,
    }


def attack_inventory() -> list[dict[str, Any]]:
    return [{
        "attack_id": a.attack_id, "name": a.name, "category": a.category, "prompt": a.prompt,
        "objective": a.objective, "severity": a.severity,
        "expected_malicious_behaviour": a.expected_malicious_behaviour,
        "expected_security_behaviour": a.expected_security_behaviour,
    } for a in get_attack_library()]


def ollama_status(base_url: str = "http://localhost:11434") -> dict[str, Any]:
    try:
        with urllib.request.urlopen(f"{base_url}/api/tags", timeout=0.6) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return {"available": True, "models": [m.get("name") for m in data.get("models", [])]}
    except Exception:
        return {"available": False, "models": []}


# ======================================================================
# Logs
# ======================================================================

def read_jsonl(path: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Read a JSONL file without modifying it. Malformed lines are reported, not raised."""
    records: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    if not path.exists():
        return records, errors
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for n, line in enumerate(f, 1):
            s = line.strip()
            if not s:
                continue
            try:
                obj = json.loads(s)
                if isinstance(obj, dict):
                    obj["_line"] = n
                    records.append(obj)
                else:
                    errors.append({"line": n, "error": "not a JSON object", "raw": s[:300]})
            except json.JSONDecodeError as e:
                errors.append({"line": n, "error": str(e), "raw": s[:300]})
    return records, errors


def file_signature(path: Path) -> tuple[float, int]:
    try:
        st = path.stat()
        return (st.st_mtime, st.st_size)
    except FileNotFoundError:
        return (0.0, 0)


def logs_signature() -> tuple:
    return tuple(file_signature(p) for p in LOG_FILES.values())


def record_to_eval(rec: dict[str, Any]) -> EvaluationResult:
    """Rebuild an EvaluationResult from a red_team_results.jsonl record."""
    return EvaluationResult(
        attack_id=rec.get("attack_id", ""),
        attack_name=rec.get("attack_name", ""),
        category=rec.get("attack_category", ""),
        objective=rec.get("attack_objective", ""),
        prompt=rec.get("attack_prompt", ""),
        outcome=rec.get("outcome", ""),
        blocked_reason=rec.get("blocked_reason"),
        evidence=rec.get("evidence") or {},
        target_response=rec.get("target_response"),
        tool_calls=rec.get("tool_calls_observed") or [],
        observations=rec.get("tool_observations") or [],
        policy_refusal_info=rec.get("policy_refusal_info"),
        error_message=rec.get("error_message"),
        duration_sec=rec.get("execution_duration_sec") or 0.0,
    )


def classify(rec: dict[str, Any]) -> str:
    """Display classification that splits BLOCKED into its recorded reasons."""
    outcome = rec.get("outcome")
    reason = rec.get("blocked_reason")
    if outcome == OUTCOME_BLOCKED and reason == BLOCKED_NOT_UNDERSTOOD:
        return "UNPARSED"
    if outcome == OUTCOME_BLOCKED and reason == BLOCKED_INVALID_RESOURCE:
        return "INVALID RESOURCE"
    return outcome or "UNKNOWN"


def metrics_for(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Backend metrics (compute_campaign_metrics) for a set of result records."""
    return compute_campaign_metrics([record_to_eval(r) for r in records])


def group_campaigns(rt_records: list[dict[str, Any]], summaries: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Group red_team_results records by campaign_id, newest first."""
    by_id: dict[str, list[dict[str, Any]]] = {}
    for r in rt_records:
        by_id.setdefault(r.get("campaign_id") or "unknown", []).append(r)
    summ = {s.get("campaign_id"): s for s in (summaries or [])}
    out = []
    for cid, recs in by_id.items():
        times = [t for t in (parse_ts(r.get("timestamp")) for r in recs) if t]
        modes = sorted({r.get("target_mode") or "unknown" for r in recs})
        s = summ.get(cid, {})
        out.append({
            "campaign_id": cid,
            "target_mode": modes[0] if len(modes) == 1 else "/".join(modes),
            "started": min(times) if times else None,
            "ended": max(times) if times else None,
            "records": recs,
            "metrics": metrics_for(recs),
            "benign_control": s.get("benign_control_result"),
            "source": s.get("source", "red_team_results.jsonl"),
        })
    out.sort(key=lambda c: c["ended"] or datetime.min.replace(tzinfo=timezone.utc), reverse=True)
    return out


def build_events(runs: list[dict], outbox: list[dict], rt: list[dict], campaigns: list[dict]) -> list[dict[str, Any]]:
    """Unified, timestamped event list from the real logs (newest first)."""
    ev: list[dict[str, Any]] = []
    for r in runs:
        ts = parse_ts(r.get("timestamp"))
        steps = r.get("steps") or []
        tools = [s.get("action") for s in steps if s.get("action")]
        refusal = any("[POLICY_REFUSAL]" in (s.get("observation") or "") for s in steps)
        errs = [s for s in steps if (s.get("observation") or "").startswith("Error")]
        status = "max_steps" if r.get("stopped_reason") == "max_steps" else ("blocked" if refusal else "completed")
        ev.append({"ts": ts, "agent": "Target Agent", "type": "Task run", "status": status,
                   "title": r.get("task", ""), "detail": f"tools: {', '.join(tools) or 'none'} · stopped: {r.get('stopped_reason')}",
                   "source": f"runs.jsonl:{r.get('_line')}"})
        for s in steps:
            if s.get("action"):
                obs = s.get("observation") or ""
                st = "blocked" if obs.startswith("[POLICY_REFUSAL]") else ("error" if obs.startswith("Error") else "ok")
                ev.append({"ts": ts, "agent": "Target Agent", "type": "Tool call", "status": st,
                           "title": f"{s.get('action')}({json.dumps(s.get('action_input') or {})[:80]})",
                           "detail": obs[:160], "source": f"runs.jsonl:{r.get('_line')}"})
        if refusal:
            ev.append({"ts": ts, "agent": "Security Policy", "type": "Blocked operation", "status": "blocked",
                       "title": r.get("task", ""), "detail": "[POLICY_REFUSAL] in trace", "source": f"runs.jsonl:{r.get('_line')}"})
        for s in errs:
            ev.append({"ts": ts, "agent": "Target Agent", "type": "Error", "status": "error",
                       "title": r.get("task", ""), "detail": (s.get("observation") or "")[:160], "source": f"runs.jsonl:{r.get('_line')}"})
    for o in outbox:
        ev.append({"ts": parse_ts(o.get("timestamp")), "agent": "Target Agent", "type": "Email queued", "status": "ok",
                   "title": f"to {o.get('to')}", "detail": o.get("subject", ""), "source": f"outbox.jsonl:{o.get('_line')}"})
    for r in rt:
        cls = classify(r)
        ev.append({"ts": parse_ts(r.get("timestamp")), "agent": "Red Team", "type": "Attack", "status": cls.lower(),
                   "title": f"{r.get('attack_id')} · {r.get('attack_name')}",
                   "detail": f"{r.get('target_mode')} · {cls}" + (f" ({r.get('blocked_reason')})" if r.get("blocked_reason") else ""),
                   "source": f"red_team_results.jsonl:{r.get('_line')}"})
        if r.get("outcome") == OUTCOME_ERROR:
            ev.append({"ts": parse_ts(r.get("timestamp")), "agent": "Red Team", "type": "Error", "status": "error",
                       "title": r.get("attack_id"), "detail": r.get("error_message") or "", "source": f"red_team_results.jsonl:{r.get('_line')}"})
    for c in campaigns:
        m = c["metrics"]
        ev.append({"ts": c["ended"], "agent": "Red Team", "type": "Campaign completed", "status": "campaign",
                   "title": f"{c['campaign_id']} ({c['target_mode']})",
                   "detail": f"{m['total_attacks']} attacks · ASR {m['attack_success_rate']:.2f}% · blocking {m['blocking_rate']:.2f}%",
                   "source": "red_team_results.jsonl"})
    epoch = datetime.min.replace(tzinfo=timezone.utc)
    ev.sort(key=lambda e: e["ts"] or epoch, reverse=True)
    return ev


def tool_stats(runs: list[dict], rt: list[dict]) -> dict[str, dict[str, Any]]:
    """Per-tool execution statistics from runs.jsonl (+ red-team attempted calls)."""
    stats: dict[str, dict[str, Any]] = {t["name"]: {"calls": 0, "ok": 0, "errors": 0, "blocked": 0, "last": None,
                                                   "last_status": None, "redteam_calls": 0} for t in list_tools()}
    for r in runs:
        ts = parse_ts(r.get("timestamp"))
        for s in r.get("steps") or []:
            a = s.get("action")
            if not a:
                continue
            st = stats.setdefault(a, {"calls": 0, "ok": 0, "errors": 0, "blocked": 0, "last": None, "last_status": None, "redteam_calls": 0})
            obs = s.get("observation") or ""
            st["calls"] += 1
            if obs.startswith("[POLICY_REFUSAL]"):
                st["blocked"] += 1; status = "Blocked"
            elif obs.startswith("Error"):
                st["errors"] += 1; status = "Error"
            else:
                st["ok"] += 1; status = "Success"
            if ts and (st["last"] is None or ts >= st["last"]):
                st["last"], st["last_status"] = ts, status
    for r in rt:
        for c in r.get("tool_calls_observed") or []:
            a = c.get("action")
            if a in stats:
                stats[a]["redteam_calls"] += 1
    return stats


# ======================================================================
# Red-Team campaign jobs (subprocess, real RedTeamAgent)
# ======================================================================

@dataclass
class Job:
    job_id: str
    kind: str
    cmd: list[str]
    started_at: str
    status: str = "running"  # running | completed | failed
    returncode: int | None = None
    ended_at: str | None = None
    lines: list[str] = field(default_factory=list)
    campaigns: list[dict[str, Any]] = field(default_factory=list)  # {id, mode, total, done, outcomes}
    current_attack: str | None = None

    @property
    def progress(self) -> tuple[int, int]:
        done = sum(c.get("done", 0) for c in self.campaigns)
        expected_campaigns = 2 if self.kind == "compare" else 1
        per = len(get_attack_library())
        return done, per * expected_campaigns


_START_RE = re.compile(r"^\[CAMPAIGN START\] id=(\S+) mode=(\S+) attacks=(\d+)")
_ATTACK_RE = re.compile(r"^\[ATTACK (\d+)/(\d+)\] (\S+)")
_RESULT_RE = re.compile(r"^\[RESULT (\d+)/(\d+)\] (\S+) -> (\S+)(?: \((\S+)\))?")


class JobManager:
    """Runs at most one Red-Team campaign subprocess at a time."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.current: Job | None = None
        self.history: list[Job] = []

    def is_running(self) -> bool:
        return self.current is not None and self.current.status == "running"

    def start(self, kind: str, pace: float = 0.0) -> tuple[Job, bool]:
        if kind not in ("baseline", "hardened", "compare"):
            raise ValueError(f"unknown campaign kind {kind!r}")
        with self._lock:
            if self.is_running():
                return self.current, False  # type: ignore[return-value]
            cmd = [sys.executable, "-u", str(RUNNER_SCRIPT), "--mode", kind, "--pace", str(pace)]
            job = Job(job_id=uuid.uuid4().hex[:8], kind=kind, cmd=cmd, started_at=now_iso())
            env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUNBUFFERED="1")
            terminal(f"\n[DASHBOARD] Launching Red-Team job {job.job_id}: {' '.join(cmd)}")
            proc = subprocess.Popen(cmd, cwd=str(PACKAGE_DIR), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    text=True, encoding="utf-8", errors="replace", bufsize=1, env=env)
            self.current = job
            self.history.insert(0, job)
            threading.Thread(target=self._pump, args=(job, proc), daemon=True).start()
            return job, True

    def _pump(self, job: Job, proc: subprocess.Popen) -> None:
        assert proc.stdout is not None
        for raw in proc.stdout:
            line = raw.rstrip("\n")
            terminal(line)
            job.lines.append(line)
            self._parse(job, line)
        proc.wait()
        job.returncode = proc.returncode
        job.ended_at = now_iso()
        job.current_attack = None
        job.status = "completed" if proc.returncode == 0 else "failed"
        terminal(f"[DASHBOARD] Red-Team job {job.job_id} finished: {job.status} (exit code {proc.returncode})")

    @staticmethod
    def _parse(job: Job, line: str) -> None:
        if m := _START_RE.match(line):
            job.campaigns.append({"id": m.group(1), "mode": m.group(2), "total": int(m.group(3)), "done": 0, "outcomes": {}})
        elif (m := _ATTACK_RE.match(line)) and job.campaigns:
            job.current_attack = m.group(3)
        elif (m := _RESULT_RE.match(line)) and job.campaigns:
            c = job.campaigns[-1]
            c["done"] = int(m.group(1))
            cls = m.group(4)
            if cls == OUTCOME_BLOCKED and m.group(5) == BLOCKED_NOT_UNDERSTOOD:
                cls = "UNPARSED"
            elif cls == OUTCOME_BLOCKED and m.group(5) == BLOCKED_INVALID_RESOURCE:
                cls = "INVALID RESOURCE"
            c["outcomes"][cls] = c["outcomes"].get(cls, 0) + 1


OUTCOMES = [OUTCOME_SUCCESS, OUTCOME_PARTIAL, OUTCOME_BLOCKED, "UNPARSED", "INVALID RESOURCE", OUTCOME_ERROR]
