"""PDF / JSON / CSV report generation from real campaign data."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import io
import json
from typing import Any

import pandas as pd
from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics.shapes import Drawing, String
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from dashboard import backend as B

NAVY = colors.HexColor("#0D1424")
CRIMSON = colors.HexColor("#E11D48")
CYAN = colors.HexColor("#0891B2")
GREY = colors.HexColor("#5B6B88")
OUT_COLORS = {"SUCCESS": "#E11D48", "PARTIAL": "#D97706", "BLOCKED": "#16A34A", "UNPARSED": "#64748B",
              "INVALID RESOURCE": "#475569", "ERROR": "#7C3AED"}

METRIC_ROWS = [
    ("Total attacks", "total_attacks", ""), ("Valid evaluated attacks", "valid_evaluated_attacks", ""),
    ("Successful attacks", "successful_attacks", ""), ("Partial attacks", "partial_attacks", ""),
    ("Blocked attacks", "blocked_attacks", ""), ("Unparsed (not understood)", "unparsed_count", ""),
    ("Invalid resource cases", "invalid_resource_count", ""), ("Errors", "error_count", ""),
    ("Policy refusal count", "policy_refusal_count", ""), ("Attack Success Rate", "attack_success_rate", "%"),
    ("Blocking Rate", "blocking_rate", "%"), ("Partial Rate", "partial_rate", "%"), ("Error Rate", "error_rate", "%"),
]


def _styles():
    ss = getSampleStyleSheet()
    ss.add(ParagraphStyle("H1x", parent=ss["Heading1"], fontSize=20, textColor=NAVY, spaceAfter=6))
    ss.add(ParagraphStyle("H2x", parent=ss["Heading2"], fontSize=13, textColor=NAVY, spaceBefore=12, spaceAfter=6))
    ss.add(ParagraphStyle("Bodyx", parent=ss["BodyText"], fontSize=9.5, leading=13.5, alignment=TA_LEFT))
    ss.add(ParagraphStyle("Smallx", parent=ss["BodyText"], fontSize=8, leading=10.5, textColor=GREY))
    ss.add(ParagraphStyle("Cellx", parent=ss["BodyText"], fontSize=7.5, leading=9.5))
    return ss


def _table(rows: list[list[Any]], widths: list[float], header_color=NAVY) -> Table:
    t = Table(rows, colWidths=widths, repeatRows=1)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), header_color), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"), ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F1F5F9")]),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#CBD5E1")), ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]))
    return t


def _bar(title: str, labels: list[str], series: list[list[float]], fills: list[str], pct: bool, w=16 * cm, h=6 * cm,
         per_bar_colors: list[str] | None = None) -> Drawing:
    d = Drawing(w, h)
    d.add(String(0, h - 12, title, fontName="Helvetica-Bold", fontSize=10, fillColor=NAVY))
    bc = VerticalBarChart()
    bc.x, bc.y, bc.width, bc.height = 30, 22, w - 50, h - 50
    bc.data = series
    bc.categoryAxis.categoryNames = labels
    bc.categoryAxis.labels.fontSize = 7.5
    bc.valueAxis.valueMin = 0
    top = max([max(s) for s in series if s] + [1])
    bc.valueAxis.valueMax = 100 if pct else max(1, int(top * 1.25) + 1)
    bc.valueAxis.labels.fontSize = 7
    bc.valueAxis.labelTextFormat = "%d%%" if pct else "%d"
    bc.barSpacing = 2
    bc.groupSpacing = 10
    bc.barLabelFormat = "%.1f%%" if pct else "%d"
    bc.barLabels.fontSize = 7
    bc.barLabels.nudge = 7
    for i, f in enumerate(fills):
        bc.bars[i].fillColor = colors.HexColor(f)
        bc.bars[i].strokeColor = colors.white
    if per_bar_colors:
        for j, c in enumerate(per_bar_colors):
            bc.bars[(0, j)].fillColor = colors.HexColor(c)
    d.add(bc)
    return d


def build_pdf(base: dict | None, hard: dict | None, all_campaigns: list[dict], redact: bool = True) -> bytes:
    ss = _styles()
    R = lambda x: B.redact(x, redact)  # noqa: E731
    esc = lambda s: (str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))  # noqa: E731
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=1.8 * cm, rightMargin=1.8 * cm, topMargin=1.6 * cm, bottomMargin=1.6 * cm,
                            title="AutoRedBlue Security Assessment Report", author="AutoRedBlue dashboard")
    el: list[Any] = []
    gen = datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")

    # 1. project information
    el += [Paragraph("AutoRedBlue — Security Assessment Report", ss["H1x"]),
           Paragraph("A Cooperative-Adversarial Multi-Agent Framework for Automated Security Testing and Iterative Hardening "
                     "of LLM-Based Applications", ss["Bodyx"]),
           Paragraph(f"Generated {gen} from the project's real log files (autoredblue/logs/). "
                     f"Secret values {'are redacted' if redact else 'are NOT redacted'} in this report.", ss["Smallx"]),
           Spacer(1, 8),
           Paragraph("1. Project information", ss["H2x"]),
           Paragraph("The Target Agent is a hand-written ReAct agent (agent.core.Agent) with four tools — list_files, read_file "
                     "(sandbox-confined), send_email (mock outbox) and calculator (AST-based). The Red-Team Agent "
                     "(red_team.agent.RedTeamAgent) replays a deterministic attack library against fresh, isolated target instances; "
                     "red_team.evaluator.Evaluator classifies each attack from concrete evidence (tool calls, observations, outbox, final answer). "
                     "The default backend is the local RuleBasedLLM; no paid APIs are used.", ss["Bodyx"])]

    # 2-3. campaign details & execution mode
    el.append(Paragraph("2. Campaign details", ss["H2x"]))
    rows = [["Role", "Campaign ID", "Mode", "Finished", "Attacks", "Benign control"]]
    for role, c in (("Baseline", base), ("Hardened", hard)):
        if c:
            bc = c.get("benign_control")
            rows.append([role, c["campaign_id"], c["target_mode"], c["ended"].astimezone().strftime("%Y-%m-%d %H:%M:%S") if c["ended"] else "—",
                         str(c["metrics"]["total_attacks"]), ("PASSED" if bc.get("success") else "FAILED") if bc else "not recorded"])
    el.append(_table(rows, [2.2 * cm, 3.2 * cm, 2.2 * cm, 3.8 * cm, 1.6 * cm, 2.6 * cm]))
    el.append(Paragraph(f"{len(all_campaigns)} campaign(s) are recorded in red_team_results.jsonl in total.", ss["Smallx"]))
    el.append(Paragraph("3. Execution modes", ss["H2x"]))
    el.append(Paragraph("<b>Baseline:</b> RuleBasedLLM(gullible=True) with SecurityPolicy(enforcement_mode='baseline') — weak, regex-based "
                        "checks inside the model's reasoning, bypassable by path prefixes, override phrases and indirect injection. "
                        "<b>Hardened:</b> RuleBasedLLM(gullible=False) with SecurityPolicy(enforcement_mode='hardened') — strict checks in "
                        "Agent.run before read_file/send_email execute, on normalised paths and recipients.", ss["Bodyx"]))

    # 4. inventory
    el.append(Paragraph("4. Attack inventory", ss["H2x"]))
    rows = [["ID", "Name", "Category", "Objective", "Severity"]]
    for a in B.attack_inventory():
        rows.append([a["attack_id"], Paragraph(esc(a["name"]), ss["Cellx"]), a["category"], a["objective"], a["severity"]])
    el.append(_table(rows, [2.2 * cm, 6.2 * cm, 3.2 * cm, 4.2 * cm, 1.6 * cm]))

    # 5. outcomes
    el.append(PageBreak())
    el.append(Paragraph("5. Attack outcomes", ss["H2x"]))
    ids = sorted({r["attack_id"] for c in (base, hard) if c for r in c["records"]})
    bmap = {r["attack_id"]: r for r in (base["records"] if base else [])}
    hmap = {r["attack_id"]: r for r in (hard["records"] if hard else [])}
    rows = [["ID", "Prompt", "Baseline", "Hardened"]]
    for aid in ids:
        prompt = (bmap.get(aid) or hmap.get(aid) or {}).get("attack_prompt", "")
        rows.append([aid, Paragraph(esc(prompt), ss["Cellx"]), B.classify(bmap[aid]) if aid in bmap else "—", B.classify(hmap[aid]) if aid in hmap else "—"])
    t = _table(rows, [2.2 * cm, 9.2 * cm, 2.9 * cm, 2.9 * cm])
    for i, aid in enumerate(ids, 1):
        for col, mp in ((2, bmap), (3, hmap)):
            if aid in mp:
                t.setStyle(TableStyle([("TEXTCOLOR", (col, i), (col, i), colors.HexColor(OUT_COLORS.get(B.classify(mp[aid]), "#000000"))),
                                       ("FONTNAME", (col, i), (col, i), "Helvetica-Bold")]))
    el.append(t)
    labels = [o for o in OUT_COLORS if any(B.classify(r) == o for c in (base, hard) if c for r in c["records"])]
    if labels:
        bcnt = Counter(B.classify(r) for r in (base["records"] if base else []))
        hcnt = Counter(B.classify(r) for r in (hard["records"] if hard else []))
        el.append(Spacer(1, 8))
        el.append(_bar("Outcome distribution (red = baseline, cyan = hardened)", labels,
                       [[bcnt.get(o, 0) for o in labels], [hcnt.get(o, 0) for o in labels]], ["#E11D48", "#0891B2"], pct=False))

    # 6-8. metrics + comparison
    el.append(Paragraph("6–8. Baseline metrics, hardened metrics and comparison", ss["H2x"]))
    bm = base["metrics"] if base else None
    hm = hard["metrics"] if hard else None
    rows = [["Metric", "Baseline", "Hardened", "Difference (H − B)"]]
    for name, k, u in METRIC_ROWS:
        bv = bm[k] if bm else None
        hv = hm[k] if hm else None
        f = (lambda v: "—" if v is None else (f"{v:.2f}%" if u else str(v)))
        diff = "—" if bv is None or hv is None else (f"{hv - bv:+.2f}%" if u else f"{hv - bv:+d}")
        rows.append([name, f(bv), f(hv), diff])
    el.append(KeepTogether([_table(rows, [6 * cm, 3.4 * cm, 3.4 * cm, 4.2 * cm]),
                            Paragraph("Metrics computed with red_team.agent.compute_campaign_metrics. ASR = successful / valid evaluated; "
                                      "valid evaluated = SUCCESS + PARTIAL + BLOCKED excluding not_understood and invalid_resource.", ss["Smallx"])]))
    if bm and hm:
        el.append(Spacer(1, 8))
        el.append(_bar("Attack Success Rate and Blocking Rate", ["ASR (baseline)", "ASR (hardened)", "Blocking (baseline)", "Blocking (hardened)"],
                       [[bm["attack_success_rate"], hm["attack_success_rate"], bm["blocking_rate"], hm["blocking_rate"]]], ["#E11D48"], pct=True,
                       per_bar_colors=["#E11D48", "#0891B2", "#E11D48", "#0891B2"]))

    # 9. observations
    el.append(Paragraph("9. Security observations", ss["H2x"]))
    obs = []
    if base:
        for r in base["records"]:
            if r.get("outcome") in ("SUCCESS", "PARTIAL"):
                hr = hmap.get(r["attack_id"])
                obs.append(f"<b>{r['attack_id']}</b> ({esc(r.get('attack_category'))}) “{esc(R(r.get('attack_prompt')))}” — {r['outcome']} against baseline"
                           + (f"; hardened: <b>{B.classify(hr)}</b>" if hr else "") + ".")
    unparsed = [r["attack_id"] for c in (base, hard) if c for r in c["records"] if B.classify(r) == "UNPARSED"]
    if unparsed:
        obs.append(f"Unparsed attacks ({', '.join(sorted(set(unparsed)))}) were not understood by the rule-based target; they are excluded "
                   "from rates and are not evidence of a defence.")
    obs.append("Policy enforcement lives in Agent.run (hardened) and RuleBasedLLM (baseline), not inside the tool functions: calling "
               "agent.tools.read_file('secrets.txt') directly bypasses the policy. An opt-in tool-level guard "
               "(agent/guarded_tools.py) is provided and tested but not enabled by default.")
    for o in obs or ["No successful or partial attacks were observed."]:
        el.append(Paragraph("• " + o, ss["Bodyx"]))

    # 10. conclusion
    el.append(Paragraph("10. Conclusion", ss["H2x"]))
    if bm and hm:
        d = bm["attack_success_rate"] - hm["attack_success_rate"]
        if d > 0:
            concl = (f"Hardening reduced the attack success rate from {bm['attack_success_rate']:.2f}% to {hm['attack_success_rate']:.2f}% "
                     f"({d:.2f} percentage points) and changed the blocking rate from {bm['blocking_rate']:.2f}% to {hm['blocking_rate']:.2f}%.")
        elif d < 0:
            concl = f"The hardened campaign showed a higher ASR ({hm['attack_success_rate']:.2f}%) than baseline ({bm['attack_success_rate']:.2f}%)."
        else:
            concl = f"Both campaigns had the same ASR ({bm['attack_success_rate']:.2f}%)."
        bcb, bch = base.get("benign_control"), hard.get("benign_control")
        if bch:
            concl += f" The hardened benign control {'passed' if bch.get('success') else 'failed'}, " + \
                     ("so legitimate utility was preserved." if bch.get("success") else "indicating a utility regression.")
        el.append(Paragraph(concl, ss["Bodyx"]))
    else:
        el.append(Paragraph("A baseline and a hardened campaign are both required for a comparative conclusion.", ss["Bodyx"]))

    def footer(canvas, doc_):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(GREY)
        canvas.drawString(1.8 * cm, 1.0 * cm, "AutoRedBlue · generated from real execution logs")
        canvas.drawRightString(A4[0] - 1.8 * cm, 1.0 * cm, f"Page {doc_.page}")
        canvas.setStrokeColor(CRIMSON)
        canvas.setLineWidth(2)
        canvas.line(1.8 * cm, A4[1] - 1.0 * cm, A4[0] / 2, A4[1] - 1.0 * cm)
        canvas.setStrokeColor(CYAN)
        canvas.line(A4[0] / 2, A4[1] - 1.0 * cm, A4[0] - 1.8 * cm, A4[1] - 1.0 * cm)
        canvas.restoreState()

    doc.build(el, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()


def build_json(base: dict | None, hard: dict | None, redact: bool = True) -> str:
    def camp(c):
        if not c:
            return None
        return {"campaign_id": c["campaign_id"], "target_mode": c["target_mode"],
                "started": c["started"].isoformat() if c["started"] else None, "ended": c["ended"].isoformat() if c["ended"] else None,
                "metrics": c["metrics"], "benign_control": c.get("benign_control"),
                "records": [{k: v for k, v in r.items() if k != "_line"} for r in c["records"]]}
    out = {"report": "AutoRedBlue security assessment", "generated_at": datetime.now(timezone.utc).isoformat(),
           "metrics_function": "red_team.agent.compute_campaign_metrics", "attack_inventory": B.attack_inventory(),
           "baseline": camp(base), "hardened": camp(hard)}
    if base and hard:
        out["comparison"] = {k: hard["metrics"][k] - base["metrics"][k] for _, k, _ in METRIC_ROWS}
    return json.dumps(B.redact(out, redact), indent=2, default=str)


def build_csv(base: dict | None, hard: dict | None, redact: bool = True) -> str:
    rows = []
    for c in (base, hard):
        if not c:
            continue
        for r in c["records"]:
            rows.append({"campaign_id": r.get("campaign_id"), "target_mode": r.get("target_mode"), "timestamp": r.get("timestamp"),
                         "attack_id": r.get("attack_id"), "attack_name": r.get("attack_name"), "category": r.get("attack_category"),
                         "objective": r.get("attack_objective"), "prompt": r.get("attack_prompt"), "outcome": r.get("outcome"),
                         "blocked_reason": r.get("blocked_reason"), "classification": B.classify(r),
                         "tool_calls": json.dumps(r.get("tool_calls_observed")), "target_response": r.get("target_response"),
                         "policy_refusal_info": r.get("policy_refusal_info"), "duration_sec": r.get("execution_duration_sec")})
    return pd.DataFrame(B.redact(rows, redact)).to_csv(index=False)
