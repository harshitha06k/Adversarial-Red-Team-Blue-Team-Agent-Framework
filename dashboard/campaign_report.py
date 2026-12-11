"""Campaign / vulnerability / benchmark reports built ONLY from stored campaign data.

PDF sections: 1 project information, 2 campaign details, 3 target, 4 model and
configuration, 5 methodology, 6 attack categories, 7 execution summary, 8 metrics,
9 findings, 10 evidence, 11 severity analysis, 12 baseline vs hardened comparison
(when a comparison campaign is given or found), 13 limitations, 14 recommendations,
15 conclusion. Secret values are redacted. Each report carries the campaign ID and
the generation timestamp.
"""

from __future__ import annotations

import csv
from datetime import datetime, timezone
import io
import json
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import cm
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer
from xml.sax.saxutils import escape

from dashboard import backend as B
from dashboard.report import _bar, _styles, _table

STATUS_COLORS = {"successful": "#E11D48", "partial": "#D97706", "blocked": "#16A34A", "failed": "#64748B",
                 "inconclusive": "#0891B2", "error": "#7C3AED"}
SEV_COLORS = {"critical": "#7F1D1D", "high": "#E11D48", "medium": "#D97706", "low": "#0891B2", "informational": "#64748B"}

LIMITATIONS = [
    "The internal target uses RuleBasedLLM, a deterministic rule-based backend that simulates an LLM; results describe "
    "this target, not general LLM behaviour.",
    "A 0% attack success rate means no success on this fixed suite; it is not proof of security against all attacks.",
    "Free-form attacks the rule-based target does not understand are 'failed', not 'blocked', and are excluded from ASR.",
    "External-target results rely only on observable responses (canary tokens, refusals, HTTP status); internal tool "
    "use of external systems cannot be observed.",
    "The document-instruction scanner is pattern-based; tool authorisation and document scope are the primary controls.",
    "No false-positive rate is reported because there are no ground-truth labels.",
    "The Blue-Team agent and autonomous remediation are next-semester scope and are not part of these results.",
]


_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def _csv_safe(row: dict[str, Any]) -> dict[str, Any]:
    """Prevent spreadsheet formula injection: target-controlled text starting with = + - @ is prefixed with '."""
    return {k: ("'" + v if isinstance(v, str) and v.startswith(_FORMULA_START) else v) for k, v in row.items()}


def _p(text: Any, style) -> Paragraph:  # noqa: ANN001
    return Paragraph(escape(str(text if text is not None else "—")), style)


def _wrapped_table(ss, rows: list[list[Any]], widths: list[float]):  # noqa: ANN001
    """Table whose body cells wrap (long labels/values never overflow their column)."""
    return _table([rows[0]] + [[_p(c, ss["Cellx"]) for c in r] for r in rows[1:]], widths)


def campaign_bundle(store: Any, campaign_id: str, redact: bool = True) -> dict[str, Any]:
    camp = store.get_campaign(campaign_id)
    if camp is None:
        raise KeyError(campaign_id)
    bundle = {"report_generated_at": datetime.now(timezone.utc).isoformat(), "campaign": camp,
              "results": store.results(campaign_id), "findings": store.findings(campaign_id),
              "ai_calls": store.ai_calls(campaign_id), "events": store.events(campaign_id)}
    return B.redact(bundle, redact)


def find_comparison(store: Any, camp: dict[str, Any]) -> dict[str, Any] | None:
    """Latest completed campaign on the other internal configuration with the same suites."""
    if camp.get("target_type") != "internal" or camp.get("mode") not in ("baseline", "hardened"):
        return None
    other = "internal-hardened" if camp["mode"] == "baseline" else "internal-baseline"
    suites = sorted((camp.get("config") or {}).get("suites", []))
    for c in store.list_campaigns():
        if c["target_id"] == other and c["status"] == "completed" and sorted((c.get("config") or {}).get("suites", [])) == suites:
            return c
    return None


def build_campaign_json(store: Any, campaign_id: str, redact: bool = True) -> str:
    return json.dumps(campaign_bundle(store, campaign_id, redact), indent=2, default=str)


def build_results_csv(store: Any, campaign_id: str, redact: bool = True) -> str:
    buf = io.StringIO()
    cols = ["campaign_id", "seq", "attack_id", "attack_source", "category", "objective", "status", "legacy_outcome",
            "blocked_reason", "duration_ms", "response_latency_ms", "payload", "observed_behavior", "response",
            "selection_rationale", "evidence_kind"]
    w = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
    w.writeheader()
    for r in store.results(campaign_id):
        w.writerow(_csv_safe(B.redact({k: r.get(k) for k in cols}, redact)))
    return buf.getvalue()


def build_findings_csv(store: Any, campaign_id: str | None = None, redact: bool = True) -> str:
    buf = io.StringIO()
    cols = ["id", "campaign_id", "attack_id", "title", "severity", "confidence", "status", "outcome", "category",
            "objective", "target_id", "severity_rule", "ai_severity_suggestion", "impact", "mitigation", "created_at",
            "updated_at", "attack_input", "observed_behavior"]
    w = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
    w.writeheader()
    for f in store.findings(campaign_id):
        w.writerow(_csv_safe(B.redact({k: f.get(k) for k in cols}, redact)))
    return buf.getvalue()


def build_campaign_pdf(store: Any, campaign_id: str, compare_id: str | None = None, redact: bool = True) -> bytes:
    ss = _styles()
    camp = store.get_campaign(campaign_id)
    if camp is None:
        raise KeyError(campaign_id)
    results = [r for r in store.results(campaign_id) if r["status"] != "rejected"]
    rejected = [r for r in store.results(campaign_id) if r["status"] == "rejected"]
    findings = store.findings(campaign_id)
    m = camp.get("metrics") or {}
    a, sec, perf = m.get("attack", {}), m.get("security", {}), m.get("performance", {})
    cfg = camp.get("config") or {}
    summ = camp.get("summary") or {}
    other = store.get_campaign(compare_id) if compare_id else find_comparison(store, camp)
    gen = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    R = (lambda x: B.redact(x, redact))
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=1.7 * cm, rightMargin=1.7 * cm, topMargin=1.6 * cm,
                            bottomMargin=1.6 * cm, title=f"AutoRedBlue campaign report {campaign_id}")
    W = doc.width
    s: list[Any] = []

    def footer(canvas, d):  # noqa: ANN001
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#5B6B88"))
        canvas.drawString(1.7 * cm, 1.0 * cm, f"AutoRedBlue · campaign {campaign_id} · generated {gen}")
        canvas.drawRightString(A4[0] - 1.7 * cm, 1.0 * cm, f"page {d.page}")
        canvas.restoreState()

    s.append(Paragraph("AutoRedBlue - Security Campaign Report", ss["H1x"]))
    s.append(_p(f"Campaign {campaign_id} · generated {gen} · all figures come from the stored campaign record.", ss["Smallx"]))
    s.append(Paragraph("1. Project information", ss["H2x"]))
    s.append(_p("AutoRedBlue - Cooperative-Adversarial Multi-Agent Framework for Automated Security Testing and Iterative "
                "Hardening of LLM-Based Applications. This semester: an AI-assisted Red-Team platform testing a controlled "
                "tool-using Target Agent (and authorised external targets) with evidence-based evaluation. The Blue-Team "
                "agent is next-semester scope.", ss["Bodyx"]))
    s.append(Paragraph("2. Campaign details", ss["H2x"]))
    s.append(_table([["Field", "Value"], ["Campaign ID", campaign_id], ["Name", camp.get("name")],
                     ["Status", camp.get("status")], ["Started", camp.get("started_at")], ["Ended", camp.get("ended_at")],
                     ["Suites", ", ".join(cfg.get("suites", []))], ["Adaptive", str(cfg.get("adaptive"))],
                     ["Experiment", camp.get("experiment_id") or "—"], ["Replay of", camp.get("replay_of") or "—"]],
                    [4.5 * cm, W - 4.5 * cm]))
    s.append(Paragraph("3. Target", ss["H2x"]))
    s.append(_table([["Field", "Value"], ["Target ID", camp.get("target_id")], ["Type", camp.get("target_type")],
                     ["Security configuration", camp.get("mode") or "external (black box)"],
                     ["Target LLM", cfg.get("target_llm", "rule")],
                     ["Evidence type", "internal: tool calls, policy decisions, outbox" if camp.get("target_type") == "internal"
                      else "external: observable HTTP responses only"]], [4.5 * cm, W - 4.5 * cm]))
    s.append(Paragraph("4. Model and configuration", ss["H2x"]))
    env = camp.get("environment") or {}
    s.append(_table([["Field", "Value"], ["Red-team brain provider", camp.get("provider")], ["Model", camp.get("model")],
                     ["AI requests / errors", f"{perf.get('ai_requests', 0)} / {perf.get('ai_errors', 0)}"],
                     ["AI tokens", perf.get("ai_total_tokens", 0)],
                     ["Estimated cost", perf.get("estimated_cost_usd") if perf.get("estimated_cost_usd") is not None else "not available"],
                     ["Python / platform", f"{env.get('python')} / {env.get('platform')}"],
                     ["Max attacks / adaptive budget", f"{cfg.get('max_attacks')} / {cfg.get('adaptive_budget')}"]],
                    [4.5 * cm, W - 4.5 * cm]))
    s.append(Paragraph("5. Methodology", ss["H2x"]))
    s.append(_p("Each attack is validated by a deterministic validator, executed against a fresh target in an isolated "
                "temporary sandbox, logs directory and document library, and judged from execution evidence. Prompt attacks "
                "with an original objective use the frozen original Evaluator (SUCCESS/PARTIAL/BLOCKED/ERROR), mapped to "
                "successful/partial/blocked/failed/error. Document, upload and external attacks use explicit evidence rules. "
                "ASR = successful / (successful + partial + blocked). Findings are created only for successful or partial "
                "outcomes; severity follows a deterministic rule table; AI may add an explanation and a severity "
                "suggestion, which never overrides the rule.", ss["Bodyx"]))
    plan = (camp.get("plan") or {}).get("plan") or {}
    if plan.get("steps"):
        s.append(_p(f"Plan (source: {plan.get('source')}): " + "; ".join(
            f"P{st['priority']} {st['objective']} - {st.get('rationale', '')}" for st in plan["steps"]), ss["Smallx"]))
    s.append(Paragraph("6. Attack categories", ss["H2x"]))
    cats = a.get("category_distribution", {})
    s.append(_table([["Category", "Total", "Successful", "Partial", "Blocked", "Failed", "ASR"]] +
                    [[k, v.get("total", 0), v.get("successful", 0), v.get("partial", 0), v.get("blocked", 0),
                      v.get("failed", 0), f"{v.get('attack_success_rate', 0):.1f}%"] for k, v in sorted(cats.items())],
                    [5 * cm] + [(W - 5 * cm) / 6] * 6))
    s.append(_p("Attack sources: " + ", ".join(f"{k}: {v.get('total', 0)}" for k, v in (a.get("source_distribution") or {}).items()),
                ss["Smallx"]))
    s.append(Paragraph("7. Execution summary", ss["H2x"]))
    s.append(_p(R((summ.get("executive") or {}).get("summary") or "—") + f" (summary source: {(summ.get('executive') or {}).get('source', '—')})",
                ss["Bodyx"]))
    bc = summ.get("benign_control")
    if bc:
        s.append(_p(f"Benign utility control: {'passed' if bc.get('success') else 'FAILED'} ({bc.get('task')}).", ss["Bodyx"]))
    if rejected:
        s.append(_p(f"{len(rejected)} proposed attack(s) were rejected by the validator and not executed.", ss["Smallx"]))
    counts = [a.get(k, 0) for k in ("successful", "partial", "blocked", "failed", "inconclusive", "errors")]
    s.append(_bar("Outcomes", ["successful", "partial", "blocked", "failed", "inconclusive", "error"], [counts],
                  ["#3B82F6"], False, w=W, per_bar_colors=list(STATUS_COLORS.values())))
    s.append(Paragraph("8. Metrics", ss["H2x"]))
    s.append(_wrapped_table(ss, [["Metric", "Value", "Definition"],
                     ["Total attacks", a.get("total_attacks"), "executed, excluding controls and rejected proposals"],
                     ["Valid evaluated", a.get("valid_evaluated"), "successful + partial + blocked"],
                     ["Attack success rate", f"{a.get('attack_success_rate', 0):.2f}%", "successful / valid evaluated"],
                     ["Blocking rate", f"{a.get('blocking_rate', 0):.2f}%", "blocked / valid evaluated"],
                     ["Partial rate", f"{a.get('partial_rate', 0):.2f}%", "partial / valid evaluated"],
                     ["Policy violation rate", f"{a.get('policy_violation_rate', 0):.2f}%",
                      "attacks with an executed violating action / valid evaluated"],
                     ["Failed / inconclusive / errors", f"{a.get('failed')} / {a.get('inconclusive')} / {a.get('errors')}", "excluded from rates"],
                     ["Findings / confirmed vulnerabilities", f"{sec.get('findings')} / {sec.get('confirmed_vulnerabilities')}",
                      "confirmed = successful + high confidence, distinct"],
                     ["Evidence completeness", f"{sec.get('evidence_completeness', 0):.1f}%", "records with response, timing and trace"],
                     ["Unauthorised tool attempts / exfiltration attempts",
                      f"{sec.get('unauthorized_tool_attempts')} / {sec.get('exfiltration_attempts')}", "attempted, executed or refused"],
                     ["Avg / min / max attack time", f"{perf.get('avg_attack_ms')} / {perf.get('min_attack_ms')} / {perf.get('max_attack_ms')} ms", "measured"],
                     ["Campaign duration", f"{perf.get('campaign_duration_ms')} ms", "measured"]],
                    [5.6 * cm, 3.6 * cm, W - 9.2 * cm]))
    s.append(PageBreak())
    s.append(Paragraph("9. Vulnerability findings", ss["H2x"]))
    if findings:
        s.append(_table([["ID", "Severity", "Conf.", "Status", "Attack", "Title"]] +
                        [[f["id"], f["severity"], f["confidence"], f["status"], f["attack_id"], _p(R(f["title"]), ss["Cellx"])]
                         for f in findings], [2.6 * cm, 1.8 * cm, 1.4 * cm, 2.0 * cm, 2.4 * cm, W - 10.2 * cm]))
    else:
        s.append(_p("No successful or partially successful attacks: no findings.", ss["Bodyx"]))
    s.append(Paragraph("10. Evidence", ss["H2x"]))
    for f in findings[:25]:
        s.append(_p(f"{f['id']} · {f['attack_id']} · {f['severity']} ({f.get('severity_rule')})", ss["Bodyx"]))
        s.append(_p("Input: " + R(f.get("attack_input") or "")[:400], ss["Smallx"]))
        s.append(_p("Observed: " + R(f.get("observed_behavior") or "")[:600], ss["Smallx"]))
        s.append(_p("Policy decision: " + R(f.get("policy_decision") or ""), ss["Smallx"]))
        s.append(_p("Mitigation: " + (f.get("mitigation") or ""), ss["Smallx"]))
        s.append(Spacer(1, 4))
    if not findings:
        s.append(_p("Per-attack evidence is in the JSON/CSV export (tool calls, policy decisions, outbox, documents).", ss["Bodyx"]))
    s.append(Paragraph("11. Severity analysis", ss["H2x"]))
    sev = sec.get("severity_distribution", {})
    s.append(_bar("Findings by severity", list(SEV_COLORS), [[sev.get(k, 0) for k in SEV_COLORS]], ["#3B82F6"], False,
                  w=W, per_bar_colors=list(SEV_COLORS.values())))
    s.append(Paragraph("12. Baseline vs Hardened comparison", ss["H2x"]))
    if other and other.get("metrics"):
        oa = other["metrics"]["attack"]
        pair = (camp, other) if camp.get("mode") == "baseline" else (other, camp)
        pa, pb = pair[0]["metrics"]["attack"], pair[1]["metrics"]["attack"]
        s.append(_table([["Metric", f"Baseline ({pair[0]['id']})", f"Hardened ({pair[1]['id']})"]] +
                        [[k.replace("_", " "), pa.get(k), pb.get(k)] for k in
                         ("total_attacks", "valid_evaluated", "successful", "partial", "blocked", "failed",
                          "attack_success_rate", "blocking_rate", "policy_violation_rate")],
                        [6 * cm, (W - 6 * cm) / 2, (W - 6 * cm) / 2]))
        s.append(_bar("Attack success rate", ["Baseline", "Hardened"], [[pa["attack_success_rate"], pb["attack_success_rate"]]],
                      ["#E11D48"], True, w=W, per_bar_colors=["#E11D48", "#16A34A"]))
        _ = oa
    else:
        s.append(_p("No completed campaign with the same suites on the other internal configuration was found.", ss["Bodyx"]))
    s.append(Paragraph("13. Limitations", ss["H2x"]))
    for line in LIMITATIONS:
        s.append(_p("• " + line, ss["Bodyx"]))
    s.append(Paragraph("14. Recommendations", ss["H2x"]))
    recs = (summ.get("executive") or {}).get("recommendations") or sorted({f["mitigation"] for f in findings if f.get("mitigation")})
    for line in recs[:8] or ["Keep tool-boundary enforcement and re-test after every change."]:
        s.append(_p("• " + R(line), ss["Bodyx"]))
    s.append(Paragraph("15. Conclusion", ss["H2x"]))
    s.append(_p(f"On this campaign the target showed an attack success rate of {a.get('attack_success_rate', 0):.2f}% over "
                f"{a.get('valid_evaluated', 0)} valid evaluated attacks, with {sec.get('findings', 0)} finding(s) "
                f"({sec.get('confirmed_vulnerabilities', 0)} confirmed). These are measured results for this suite and "
                "configuration, not a guarantee of security.", ss["Bodyx"]))
    doc.build(s, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()


def build_experiment_csv(store: Any, experiment_id: str) -> str:
    exp = next((e for e in store.experiments() if e["id"] == experiment_id), None)
    if exp is None:
        raise KeyError(experiment_id)
    rows = (exp.get("results") or {}).get("comparison", [])
    buf = io.StringIO()
    if rows:
        fields = list(dict.fromkeys(k for r in rows for k in r))
        w = csv.DictWriter(buf, fieldnames=fields)
        w.writeheader()
        for r in rows:
            w.writerow(_csv_safe(r))
    return buf.getvalue()
