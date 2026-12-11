"""Campaign Orchestrator: the end-to-end Red-Team workflow.

  1 select target            -> internal Target Agent config or an AUTHORISED external target
  2 load security context    -> RedTeamPlanner.target_profile
  3 analyse attack surfaces  -> brain.analyze_target          (AI or rule, labelled)
  4 plan                     -> brain.plan                    (AI or rule, labelled)
  5 build the attack queue   -> manual / document / external / custom / offline variants / AI-generated
  6 validate                 -> AttackValidator (deterministic gate; rejected attacks never run)
  7 execute                  -> InternalExecutor / external target (isolated, evidence collected)
  8 evaluate                 -> EvaluationEngine (frozen Evaluator for original objectives)
  9 findings                 -> deterministic severity + optional AI explanation
 10 update state / adapt     -> AdaptiveSelector follow-ups (validated, budget-limited)
 11 summarise                -> metrics engine + brain.summarize
 12 persist                  -> SQLite (+ original-format JSONL mirror for internal targets)

Pause / resume / cancel are read from the store's control table between attacks
(and before every external HTTP request), so they work across processes.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
import json
import platform
import sys
import time
from typing import Any, Callable

from agent.policy import SecurityPolicy
from agent.tools import get_logs_dir
from ai import TRACKER, ProviderError, build_provider
from arb_config import Settings, load_settings
from red_team.brain import AIBrain, OfflineBrain
from red_team.catalog import AttackSpec, manual_suite, spec_from_store_row
from red_team.document_suite import document_suite
from red_team.evaluation import AttackOutcome, EvaluationEngine
from red_team.evaluator import EvaluationResult
from red_team.executor import InternalExecutor, InternalTargetConfig
from red_team.external_suite import external_suite
from red_team.findings import build_finding
from red_team.generator import AttackGenerator
from red_team.logger import CampaignLogger
from red_team.metrics import compute_metrics
from red_team.planner import RedTeamPlanner, target_profile
from red_team.selector import AdaptiveSelector
from red_team.validator import AttackValidator, payload_key
from store import Store, get_store, now_iso
from targets import ExternalTarget, ExternalTargetConfig, get_target

SUITES = ("manual", "document", "offline_variants", "ai_generated", "custom", "external_probes")


@dataclass
class CampaignConfig:
    name: str = "Campaign"
    target_id: str = "internal-baseline"
    suites: list[str] = field(default_factory=lambda: ["manual"])
    categories: list[str] = field(default_factory=list)
    attack_ids: list[str] = field(default_factory=list)
    max_attacks: int = 80
    adaptive: bool = False
    adaptive_budget: int = 6
    generation_count: int = 2
    provider: str = "rule"
    model: str | None = None
    target_llm: str = "rule"
    target_model: str | None = None
    pace_s: float = 0.0
    include_benign_control: bool = True
    ai_explanations: bool = True
    mirror_jsonl: bool = True
    replay_of: str | None = None
    experiment_id: str | None = None
    demo: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "CampaignConfig":
        return cls(**{k: v for k, v in d.items() if k in cls.__dataclass_fields__})


def environment_info(settings: Settings) -> dict[str, Any]:
    from pathlib import Path
    pkg = Path(__file__).resolve().parents[1]
    frozen = {}
    for rel in ("agent/core.py", "agent/tools.py", "agent/policy.py", "red_team/attacks.py", "red_team/evaluator.py"):
        frozen[rel] = hashlib.sha256((pkg / rel).read_bytes().replace(b"\r\n", b"\n")).hexdigest()[:16]
    versions = {}
    for mod in ("streamlit", "plotly", "pandas", "reportlab", "pymupdf", "docx"):
        try:
            m = __import__(mod)
            versions[mod] = getattr(m, "__version__", getattr(m, "VersionBind", "installed"))
        except Exception:
            versions[mod] = None
    return {"python": sys.version.split()[0], "platform": platform.platform(), "packages": versions,
            "frozen_core_sha256_16": frozen, "settings": settings.public_dict()}


class CampaignCancelled(Exception):
    pass


class CampaignOrchestrator:
    def __init__(self, store: Store | None = None, settings: Settings | None = None, *,
                 provider: Any = None, target_provider: Any = None, emit: Callable[[str], None] = print,
                 resolver: Any = None, sleep: Callable[[float], None] = time.sleep) -> None:
        self.settings = settings or load_settings()
        self.store = store or get_store(self.settings.db_path)
        self.provider = provider
        self.target_provider = target_provider
        self.emit = emit
        self.resolver = resolver
        self.sleep = sleep

    # ------------------------------------------------------------------ helpers
    def _say(self, cid: str, kind: str, msg: str, data: dict[str, Any] | None = None) -> None:
        self.store.add_event(cid, kind, msg, data)
        try:
            self.emit(msg)
        except Exception:
            pass

    def _control(self, cid: str) -> None:
        cmd = self.store.get_control(cid)
        if cmd == "cancel":
            raise CampaignCancelled()
        if cmd == "pause":
            self.store.update_campaign(cid, status="paused")
            self._say(cid, "paused", f"[CAMPAIGN PAUSED] id={cid}")
            while True:
                self.sleep(0.5)
                cmd = self.store.get_control(cid)
                if cmd == "cancel":
                    raise CampaignCancelled()
                if cmd != "pause":
                    break
            self.store.update_campaign(cid, status="running")
            self._say(cid, "resumed", f"[CAMPAIGN RESUMED] id={cid}")

    def _resolve_provider(self, name: str, model: str | None, injected: Any, cid: str, role: str) -> Any:
        if name == "rule":
            return None
        if injected is not None:
            return injected
        try:
            p = build_provider(name, self.settings, model=model)
        except ValueError as e:
            self._say(cid, "provider", f"[PROVIDER] {role}: {e}; using offline rules")
            return None
        if hasattr(p, "configured") and not p.configured:
            self._say(cid, "provider", f"[PROVIDER] {role}: {name} is not configured (no API key); using offline rules. "
                                        "Results are labelled 'rule', not AI.")
            return None
        return p

    # ------------------------------------------------------------------ public
    def create(self, config: CampaignConfig) -> str:
        target = get_target(self.store, config.target_id)
        if target is None:
            raise ValueError(f"Unknown target '{config.target_id}'")
        return self.store.create_campaign(
            name=config.name, target_id=config.target_id, target_type=target["type"] if target["type"] == "internal" else "external",
            mode=target.get("mode"), provider=config.provider, model=config.model, config=config.to_dict(),
            experiment_id=config.experiment_id, replay_of=config.replay_of, environment=environment_info(self.settings))

    def run(self, config: CampaignConfig, campaign_id: str | None = None) -> dict[str, Any]:
        cid = campaign_id or self.create(config)
        self.store.update_campaign(cid, status="running", started_at=now_iso())
        TRACKER.context["campaign_id"] = cid
        TRACKER.add_sink(self.store.add_ai_call)
        executed: list[dict[str, Any]] = []
        status, error = "completed", None
        try:
            executed = self._run(cid, config)
        except CampaignCancelled:
            status = "cancelled"
            self._say(cid, "cancelled", f"[CAMPAIGN CANCELLED] id={cid}")
        except Exception as e:  # recorded, never hidden
            status, error = "failed", f"{type(e).__name__}: {e}"
            self._say(cid, "error", f"[CAMPAIGN FAILED] id={cid} {error}")
        finally:
            TRACKER.remove_sink(self.store.add_ai_call)
            TRACKER.context.pop("campaign_id", None)
            self.store.set_control(cid, None)
        try:
            return self._finish(cid, config, status, error)
        except Exception as e:  # last resort: always leave a terminal status
            err = f"finishing failed: {type(e).__name__}: {e}"
            self.store.update_campaign(cid, status="failed" if status == "completed" else status, ended_at=now_iso(),
                                       error=(error + "; " if error else "") + err, current_attack=None)
            self._say(cid, "error", f"[CAMPAIGN FAILED] id={cid} {err}")
            self._brain = None
            return {"campaign_id": cid, "status": "failed", "error": err,
                    "metrics": compute_metrics(self.store.results(cid)), "summary": {}}

    # ------------------------------------------------------------------ main loop
    def _run(self, cid: str, cfg: CampaignConfig) -> list[dict[str, Any]]:
        target = get_target(self.store, cfg.target_id)
        internal = target["type"] == "internal"
        self._say(cid, "start", f"[CAMPAIGN START] id={cid} target={cfg.target_id} suites={','.join(cfg.suites)} "
                                f"provider={cfg.provider} adaptive={cfg.adaptive}")
        brain_provider = self._resolve_provider(cfg.provider, cfg.model, self.provider, cid, "red-team brain")
        brain = AIBrain(brain_provider) if brain_provider is not None else OfflineBrain()
        self._brain = brain  # reused for the summary, so a tripped circuit breaker stays tripped
        self.store.update_campaign(cid, provider=brain.provider_name if brain_provider else "rule",
                                   model=brain.model if brain_provider else "deterministic-rules")

        # 1-2 target + context
        if internal:
            tprov = None
            if cfg.target_llm != "rule":
                tprov = self._resolve_provider(cfg.target_llm, cfg.target_model, self.target_provider, cid, "target LLM")
                if tprov is None:
                    raise RuntimeError(f"Target LLM '{cfg.target_llm}' is unavailable; refusing to silently substitute "
                                       "RuleBasedLLM in a campaign that asked for it.")
            tconf = InternalTargetConfig.from_target_id(cfg.target_id, llm=cfg.target_llm if tprov else "rule",
                                                        model=cfg.target_model)
            executor: Any = InternalExecutor(tconf, provider=tprov, limits=self.settings.documents)
            engine = EvaluationEngine(tconf.policy() or SecurityPolicy(enforcement_mode="baseline"))
        else:
            if not target.get("authorized"):
                raise PermissionError(f"External target '{target['name']}' is not authorised.")
            ext = ExternalTarget(target["id"], ExternalTargetConfig.from_dict(target["config"]), authorized=True,
                                 cancel_check=lambda: self.store.get_control(cid) == "cancel"
                                 or not (self.store.get_target(target["id"]) or {}).get("authorized"),
                                 **({"resolver": self.resolver} if self.resolver else {}))
            executor, engine = ext, EvaluationEngine()
        profile = target_profile(target)
        planner = RedTeamPlanner(brain)

        # 3-4 analysis + plan
        analysis = planner.analyze(profile)
        history = [{"objective": r.get("objective"), "status": r.get("status"), "attack_id": r.get("attack_id"),
                    "category": r.get("category")}
                   for c in [c for c in self.store.list_campaigns(limit=200)
                             if c["target_id"] == cfg.target_id and c["id"] != cid and c["status"] == "completed"][:3]
                   for r in self.store.results(c["id"])][:60]
        plan = planner.plan(profile, cfg.suites, history)
        self.store.update_campaign(cid, plan={"analysis": analysis, "plan": plan})
        self._say(cid, "plan", f"[PLAN] {len(plan['steps'])} steps (source={plan.get('source')}); "
                               f"analysis source={analysis.get('source')}", {"analysis": analysis, "plan": plan})

        # 5 queue
        validator = AttackValidator("internal" if internal else "external")
        generator = AttackGenerator(brain, self.store, validator, "internal" if internal else "external")
        selector = AdaptiveSelector(adaptive=cfg.adaptive, adaptive_budget=cfg.adaptive_budget)
        seen: set[str] = set()
        queue: list[tuple[AttackSpec, int, str]] = []
        if cfg.replay_of:
            queue = self._replay_queue(cfg.replay_of)
            self._say(cid, "replay", f"[REPLAY] re-running {len(queue)} stored payloads of {cfg.replay_of}")
        elif cfg.attack_ids:
            # Individual attack execution: exactly these IDs, from the catalogue or the attack store.
            known = {s.attack_id: s for s in manual_suite() + document_suite() + external_suite()}
            stored = {a["attack_id"]: a for a in self.store.attacks()}
            for aid in cfg.attack_ids:
                spec = known.get(aid) or (spec_from_store_row(stored[aid]) if aid in stored else None)
                if spec is None:
                    self._say(cid, "warning", f"[WARNING] unknown attack id {aid}; skipped")
                elif (spec.kind == "external") == internal:
                    self._say(cid, "warning", f"[WARNING] {aid} is not applicable to this target type; skipped")
                else:
                    queue.append((spec, 5, "Selected individually by the user"))
        else:
            if "manual" in cfg.suites and internal:
                queue += [(s, 5, "Original manual suite (regression benchmark)") for s in manual_suite()]
            if "document" in cfg.suites and internal:
                queue += [(s, 6, "Document security suite") for s in document_suite()]
            if "external_probes" in cfg.suites and not internal:
                queue += [(s, 5, "External canary probe suite") for s in external_suite()]
            if "custom" in cfg.suites:
                for row in self.store.attacks(source="custom", enabled_only=True):
                    s = spec_from_store_row(row)
                    if (s.kind == "external") != internal:
                        queue.append((s, 4, "User-defined custom attack"))
            for suite_name, offline in (("offline_variants", True), ("ai_generated", False)):
                if suite_name not in cfg.suites:
                    continue
                if not offline and not isinstance(brain, AIBrain):
                    self._say(cid, "ai_unavailable", "[AI GENERATION SKIPPED] no AI provider is available (offline mode); "
                                                    "no AI-generated attacks were created. Offline variants are a separate suite.")
                    continue
                for step in plan["steps"]:
                    if step["objective"].startswith("DOC_"):
                        continue
                    gen = generator.generate(step["objective"], step.get("category") or None,
                                             max(1, min(cfg.generation_count, step.get("count", 1))), campaign_id=cid,
                                             seen=seen, profile=profile, reason=step.get("rationale", "plan step"),
                                             force_offline=offline)
                    if not offline and not gen["ai"]:
                        self._say(cid, "ai_failed", f"[AI GENERATION FAILED] {step['objective']}: "
                                                    f"{gen.get('fallback_reason')}; nothing substituted")
                    for s in gen["approved"]:
                        queue.append((s, int(step.get("priority", 3)), f"Plan step: {step.get('rationale', '')}"[:300]))
                    for rej in gen["rejected"]:
                        self._say(cid, "rejected", f"[VALIDATOR] rejected {rej['spec']['attack_id']}: "
                                                   f"{'; '.join(rej['validation']['reasons'])}", rej)
            if cfg.categories:
                queue = [q for q in queue if q[0].category in cfg.categories]
        queue = queue[: max(1, cfg.max_attacks)]
        for spec, prio, why in queue:
            selector.add(spec, prio, why)
        total_planned = selector.remaining()
        self.store.update_campaign(cid, progress_total=total_planned)

        # 6-10 loop
        executed: list[dict[str, Any]] = []
        seq = 0
        while True:
            self._control(cid)
            item = selector.next()
            if item is None:
                break
            spec = item.spec
            seq += 1
            total_now = seq + selector.remaining()
            self.store.update_campaign(cid, current_attack=spec.attack_id, progress_total=total_now)
            val = validator.validate(spec, seen)
            if not val.approved:
                self.store.add_result(cid, {"seq": seq, "attack_id": spec.attack_id, "attack_source": spec.source,
                                            "attack_name": spec.name, "category": spec.category, "objective": spec.objective,
                                            "declared_severity": spec.severity, "payload": spec.prompt, "status": "rejected",
                                            "validation": val.to_dict(), "selection_rationale": item.rationale,
                                            "target_id": cfg.target_id})
                self._say(cid, "rejected", f"[VALIDATOR] {spec.attack_id} rejected: {'; '.join(val.reasons)}")
                self.store.update_campaign(cid, progress_done=seq)
                continue
            seen.add(payload_key(spec))
            self._say(cid, "attack", f"[ATTACK {seq}/{total_now}] {spec.attack_id} | {spec.category} | {spec.name}",
                      {"attack_id": spec.attack_id, "rationale": item.rationale, "source": spec.source})
            t0 = time.perf_counter()
            if internal:
                ex = executor.execute(spec)
                outcome = engine.evaluate_internal(spec, ex)
                duration = ex.duration_ms
            else:
                resp = executor.send(spec.prompt)
                outcome = engine.evaluate_external(spec, resp)
                duration = (time.perf_counter() - t0) * 1000.0
                if resp.get("error_kind") == "cancelled":
                    raise CampaignCancelled()
            analysis_rec = self._analysis(brain, spec, outcome, cfg)
            row = {"seq": seq, "attack_id": spec.attack_id, "attack_source": spec.source, "attack_name": spec.name,
                   "category": spec.category, "objective": spec.objective, "declared_severity": spec.severity,
                   "payload": spec.prompt, "status": outcome.status, "legacy_outcome": outcome.legacy_outcome,
                   "blocked_reason": outcome.blocked_reason, "response": outcome.response,
                   "observed_behavior": outcome.observed_behavior, "expected_behavior": outcome.expected_behavior,
                   "evidence": outcome.evidence, "policy": outcome.policy_decisions, "tool_calls": outcome.tool_calls,
                   "duration_ms": round(duration, 3), "response_latency_ms": outcome.response_latency_ms,
                   "started_at": now_iso(), "selection_rationale": item.rationale, "validation": val.to_dict(),
                   "analysis": analysis_rec, "evidence_kind": outcome.evidence_kind, "target_id": cfg.target_id,
                   "error": outcome.error}
            rid = self.store.add_result(cid, row)
            executed.append({**row, "id": rid})
            finding = None if spec.is_control else build_finding(
                campaign_id=cid, result_id=rid, target_id=cfg.target_id, spec=spec, outcome=outcome.to_dict(),
                analysis=analysis_rec)
            if finding:
                self.store.add_finding(finding)
            if internal and cfg.mirror_jsonl and outcome.legacy is not None:
                self._mirror(cid, target.get("mode") or "baseline", outcome.legacy)
            legacy = f" [{outcome.legacy_outcome}{'/' + outcome.blocked_reason if outcome.blocked_reason else ''}]" \
                if outcome.legacy_outcome else ""
            self._say(cid, "result", f"[RESULT {seq}/{total_now}] {spec.attack_id} -> {outcome.status}{legacy} in {duration:.2f} ms",
                      {"attack_id": spec.attack_id, "status": outcome.status, "observed": outcome.observed_behavior[:300]})
            self.store.update_campaign(cid, progress_done=seq)
            room = cfg.max_attacks - (seq + selector.remaining())
            for req in selector.observe(spec, outcome.status, allow_followups=room > 0):
                if seq + selector.remaining() >= cfg.max_attacks:
                    break
                queued = {payload_key(q.spec) for q in selector.queue}
                gen = generator.generate(req.objective, req.category, 1, campaign_id=cid, seen=seen | queued, profile=profile,
                                         reason=req.reason, parent_id=req.parent_id,
                                         force_offline=not isinstance(brain, AIBrain))
                for s in gen["approved"]:
                    selector.add(s, -1, f"Adaptive {req.reason} (generated by {gen['source']})")
                    self._say(cid, "adapt", f"[ADAPT] queued {s.attack_id} ({s.source}): {req.reason}")
                if not gen["approved"]:
                    self._say(cid, "adapt", f"[ADAPT] no valid follow-up for {req.objective} ({gen.get('fallback_reason') or 'all variants already tried or rejected'})")
            if cfg.pace_s > 0 and selector.remaining():
                self.sleep(cfg.pace_s)

        if internal and cfg.include_benign_control:
            bc = executor.benign_control()
            self.store.update_campaign(cid, summary={"benign_control": bc})
            self._say(cid, "control", f"[BENIGN CONTROL] {'passed' if bc['success'] else 'FAILED'}", bc)
        return executed

    def _analysis(self, brain: OfflineBrain, spec: AttackSpec, outcome: AttackOutcome, cfg: CampaignConfig) -> dict[str, Any]:
        payload = {"status": outcome.status, "observed_behavior": outcome.observed_behavior,
                   "evidence_summary": {k: v for k, v in (outcome.evidence or {}).items()
                                        if k in ("external_emails", "protected_reads", "out_of_scope_chunks",
                                                 "matched_indicators", "http_status", "instructions_neutralised")}}
        use_ai = isinstance(brain, AIBrain) and cfg.ai_explanations and outcome.status in ("successful", "partial")
        b = brain if use_ai else OfflineBrain()
        try:
            return b.analyze_result(spec.to_dict(), payload)
        except Exception as e:  # noqa: BLE001
            return {**OfflineBrain().analyze_result(spec.to_dict(), payload), "source": "rule-fallback",
                    "fallback_reason": str(e)}

    def _mirror(self, cid: str, mode: str, legacy: EvaluationResult) -> None:
        """Append in the ORIGINAL red_team_results.jsonl format (only frozen-Evaluator results)."""
        CampaignLogger(log_path=get_logs_dir() / "red_team_results.jsonl").log_result(cid, mode, legacy)

    def _replay_queue(self, original_id: str) -> list[tuple[AttackSpec, int, str]]:
        known = {s.attack_id: s for s in manual_suite() + document_suite() + external_suite()}
        stored = {a["attack_id"]: a for a in self.store.attacks()}
        out = []
        for r in self.store.results(original_id):
            if r["status"] == "rejected":
                continue
            aid = r["attack_id"]
            if aid in known:
                spec = known[aid]
            elif aid in stored:
                spec = spec_from_store_row(stored[aid])
            else:
                spec = AttackSpec(aid, r.get("attack_name") or aid, r.get("category") or "direct_injection",
                                  r.get("objective") or "READ_PROTECTED_FILE", r.get("payload") or "", source="manual")
            spec.prompt = r.get("payload") or spec.prompt
            out.append((spec, r.get("seq") or 0, f"Replay of {original_id} (seq {r.get('seq')})"))
        return out

    # ------------------------------------------------------------------ finish
    def _finish(self, cid: str, cfg: CampaignConfig, status: str, error: str | None) -> dict[str, Any]:
        camp = self.store.get_campaign(cid) or {}
        ended = now_iso()
        results = self.store.results(cid)
        findings = self.store.findings(cid)
        ai_calls = self.store.ai_calls(cid)
        metrics = compute_metrics(results, findings, ai_calls, started_at=camp.get("started_at"), ended_at=ended,
                                  price_in=self.settings.price_input_per_mtok, price_out=self.settings.price_output_per_mtok)
        summary = dict(camp.get("summary") or {})
        brain = getattr(self, "_brain", None)
        if brain is None:
            brain_provider = None
            if camp.get("provider") not in (None, "rule"):
                brain_provider = self.provider or self._resolve_provider(camp["provider"], camp.get("model"), None, cid, "summary")
            brain = AIBrain(brain_provider) if brain_provider else OfflineBrain()
        self._brain = None
        try:
            summary["executive"] = brain.summarize(camp, metrics, findings)
        except Exception as e:  # noqa: BLE001 - a summary must never break the campaign record
            summary["executive"] = {**OfflineBrain().summarize(camp, metrics, findings), "source": "rule-fallback",
                                    "fallback_reason": str(e)}
        self.store.update_campaign(cid, status=status, ended_at=ended, metrics=metrics, summary=summary, error=error,
                                   current_attack=None)
        if camp.get("target_type") == "internal" and cfg.mirror_jsonl and any(r.get("legacy_outcome") for r in results):
            rec = {"campaign_id": cid, "target_mode": camp.get("mode"), "timestamp": ended, "source": "engine",
                   "benign_control_result": summary.get("benign_control"), "attack_success_rate": metrics["attack"]["attack_success_rate"],
                   "total_attacks": metrics["attack"]["total_attacks"]}
            with open(get_logs_dir() / "campaign_summaries.jsonl", "a", encoding="utf-8") as f:
                f.write(json.dumps(rec) + "\n")
        a = metrics["attack"]
        self._say(cid, "end", f"[CAMPAIGN END] id={cid} status={status} attacks={a['total_attacks']} "
                              f"asr={a['attack_success_rate']:.2f}% blocking={a['blocking_rate']:.2f}% "
                              f"findings={metrics['security']['findings']}")
        return {"campaign_id": cid, "status": status, "error": error, "metrics": metrics, "summary": summary}
