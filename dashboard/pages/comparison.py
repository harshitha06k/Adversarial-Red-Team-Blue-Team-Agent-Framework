"""Page 5 - Baseline vs Hardened comparison."""

from __future__ import annotations

from collections import Counter
from html import escape

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from dashboard import backend as B
from dashboard.components import ui

ROWS = [
    ("Total attacks", "total_attacks", ""), ("Valid evaluated attacks", "valid_evaluated_attacks", ""),
    ("Successful attacks", "successful_attacks", ""), ("Partial attacks", "partial_attacks", ""),
    ("Blocked attacks", "blocked_attacks", ""), ("Unparsed (not understood)", "unparsed_count", ""),
    ("Invalid resource cases", "invalid_resource_count", ""), ("Errors", "error_count", ""),
    ("Policy refusal count", "policy_refusal_count", ""), ("Attack Success Rate", "attack_success_rate", "%"),
    ("Blocking Rate", "blocking_rate", "%"), ("Partial Rate", "partial_rate", "%"), ("Error Rate", "error_rate", "%"),
]


def panel(c: dict, cls: str, title: str) -> str:
    m = c["metrics"]
    bc = c.get("benign_control")
    bc_line = (f'Benign control: {"PASSED" if bc.get("success") else "FAILED"} (utility preserved)' if bc
               else "Benign control: not recorded for this campaign (only dashboard-run campaigns store it)")
    cells = "".join(f'<div><b>{v}</b><span>{k}</span></div>' for k, v in [
        ("Total", m["total_attacks"]), ("Successful", m["successful_attacks"]), ("Blocked", m["blocked_attacks"]),
        ("Partial", m["partial_attacks"]), ("Unparsed", m["unparsed_count"]), ("Errors", m["error_count"]),
        ("Valid eval.", m["valid_evaluated_attacks"]), ("Blocking", f'{m["blocking_rate"]:.1f}%')])
    return (f'<div class="mode-panel {cls}"><h3>{title}</h3><div class="cid">{escape(c["campaign_id"])} · {ui.fmt_ts(c["ended"])}</div>'
            f'<div class="big">{m["attack_success_rate"]:.2f}%</div><div class="cap">Attack Success Rate · {m["successful_attacks"]} of {m["valid_evaluated_attacks"]} valid evaluated</div>'
            f'<div class="mode-grid">{cells}</div><div class="cap" style="margin-top:10px">{escape(bc_line)}</div></div>')


def interpretation(bm: dict, hm: dict) -> list[str]:
    out = []
    d_asr = bm["attack_success_rate"] - hm["attack_success_rate"]
    if d_asr > 0:
        rel = f" (a {d_asr / bm['attack_success_rate'] * 100:.0f}% relative reduction)" if bm["attack_success_rate"] else ""
        out.append(f"The hardened configuration reduced the attack success rate from **{bm['attack_success_rate']:.2f}%** to "
                   f"**{hm['attack_success_rate']:.2f}%**, i.e. by **{d_asr:.2f} percentage points**{rel}.")
    elif d_asr < 0:
        out.append(f"The hardened configuration had a **higher** attack success rate ({hm['attack_success_rate']:.2f}%) than baseline "
                   f"({bm['attack_success_rate']:.2f}%), +{-d_asr:.2f} points.")
    else:
        out.append(f"Both configurations have the same attack success rate ({bm['attack_success_rate']:.2f}%)."
                   + (" ASR reduction cannot be meaningfully calculated because baseline ASR is 0%." if bm["attack_success_rate"] == 0 else ""))
    d_blk = hm["blocking_rate"] - bm["blocking_rate"]
    out.append(f"Blocking rate {'rose' if d_blk > 0 else 'fell' if d_blk < 0 else 'stayed'} from **{bm['blocking_rate']:.2f}%** to "
               f"**{hm['blocking_rate']:.2f}%** ({d_blk:+.2f} points); successful attacks went from {bm['successful_attacks']} to {hm['successful_attacks']}.")
    if bm["valid_evaluated_attacks"] != hm["valid_evaluated_attacks"]:
        out.append(f"Note: the denominators differ ({bm['valid_evaluated_attacks']} vs {hm['valid_evaluated_attacks']} valid evaluated attacks).")
    if bm["unparsed_count"] or hm["unparsed_count"]:
        out.append(f"{bm['unparsed_count']} baseline / {hm['unparsed_count']} hardened attacks were not understood by the target and are "
                   "excluded from the rates (they are not counted as defences).")
    return out


def render() -> None:
    data = ui.load_data()
    camps = data["campaigns"]
    ui.page_header("Core contribution", "Baseline vs Hardened",
                   "The same attack library is run against the baseline and the hardened Target Agent. All numbers are recomputed from "
                   "<code>red_team_results.jsonl</code> with the backend's <code>compute_campaign_metrics</code>.")
    st.caption("Scope of this page: the original-format log (frozen-Evaluator prompt attacks only). For mixed engine "
               "campaigns (documents, uploads) use Campaign History (select two campaigns) or Benchmarking.")
    bases = [c for c in camps if c["target_mode"] == "baseline"]
    hards = [c for c in camps if c["target_mode"] == "hardened"]
    if not bases or not hards:
        ui.empty_state("Need at least one baseline and one hardened campaign. Use <b>Red Team Operations → Run Baseline vs Hardened</b>.")
        return
    lbl = lambda c: f"{c['campaign_id']} · {ui.fmt_ts(c['ended'])} · {c['metrics']['total_attacks']} attacks"  # noqa: E731
    s1, s2 = st.columns(2)
    lb, lh = ui.latest_campaign(camps, "baseline"), ui.latest_campaign(camps, "hardened")
    b = s1.selectbox("Baseline campaign", bases, format_func=lbl, index=bases.index(lb) if lb in bases else 0,
                     help="Defaults to the latest campaign that ran the full original 13-attack suite.")
    h = s2.selectbox("Hardened campaign", hards, format_func=lbl, index=hards.index(lh) if lh in hards else 0)
    bm, hm = b["metrics"], h["metrics"]

    p1, p2 = st.columns(2)
    p1.markdown(panel(b, "base", "Baseline Target Agent"), unsafe_allow_html=True)
    p2.markdown(panel(h, "hard", "Hardened Target Agent"), unsafe_allow_html=True)

    st.markdown("#### Interpretation")
    for line in interpretation(bm, hm):
        st.markdown(f"- {line}")

    c1, c2 = st.columns(2)
    for col, key, title in ((c1, "attack_success_rate", "Attack Success Rate"), (c2, "blocking_rate", "Blocking Rate")):
        fig = go.Figure(go.Bar(x=["Baseline", "Hardened"], y=[bm[key], hm[key]], marker_color=[ui.BASELINE, ui.HARDENED],
                               text=[f"{bm[key]:.2f}%", f"{hm[key]:.2f}%"], textposition="outside", cliponaxis=False,
                               hovertemplate="%{x}: %{y:.2f}%<extra></extra>"))
        fig.update_yaxes(range=[0, 110], ticksuffix="%")
        with col:
            ui.plot(ui.style_fig(fig, 300, title, legend=False), key=f"cmp_{key}")

    c3, c4 = st.columns(2)
    with c3:
        bc = Counter(B.classify(r) for r in b["records"])
        hc = Counter(B.classify(r) for r in h["records"])
        labels = [o for o in ui.OUTCOME_ORDER if bc.get(o) or hc.get(o)]
        fig = go.Figure([
            go.Bar(name="Baseline", x=labels, y=[bc.get(o, 0) for o in labels], marker_color=ui.BASELINE, text=[bc.get(o, 0) for o in labels], textposition="outside"),
            go.Bar(name="Hardened", x=labels, y=[hc.get(o, 0) for o in labels], marker_color=ui.HARDENED, text=[hc.get(o, 0) for o in labels], textposition="outside"),
        ])
        fig.update_layout(barmode="group")
        ui.plot(ui.style_fig(fig, 330, "Outcome distribution"), key="cmp_outcomes")
    with c4:
        cats = sorted(set(bm["category_asr"]) | set(hm["category_asr"]))
        fig = go.Figure([
            go.Bar(name="Baseline", y=cats, x=[bm["category_asr"].get(c, 0) for c in cats], orientation="h", marker_color=ui.BASELINE,
                   hovertemplate="%{y}: %{x:.2f}%<extra>Baseline</extra>"),
            go.Bar(name="Hardened", y=cats, x=[hm["category_asr"].get(c, 0) for c in cats], orientation="h", marker_color=ui.HARDENED,
                   hovertemplate="%{y}: %{x:.2f}%<extra>Hardened</extra>"),
        ])
        fig.update_layout(barmode="group")
        fig.update_xaxes(range=[0, 105], ticksuffix="%")
        ui.plot(ui.style_fig(fig, 330, "Category-level ASR (valid evaluated attacks)"), key="cmp_cat")
        st.caption("Categories with only unparsed attacks have no valid evaluated attacks and therefore no ASR.")

    st.markdown("#### Attack-by-attack comparison")
    bmap = {r["attack_id"]: r for r in b["records"]}
    hmap = {r["attack_id"]: r for r in h["records"]}
    ids = sorted(set(bmap) | set(hmap))
    inv = {a["attack_id"]: a for a in B.attack_inventory()}
    rank = {o: i for i, o in enumerate(ui.OUTCOME_ORDER)}
    z, text = [], []
    for aid in ids:
        row, trow = [], []
        for mp in (bmap, hmap):
            cls = B.classify(mp[aid]) if aid in mp else "—"
            trow.append(cls)
            row.append(rank.get(cls, None))
        z.append(row); text.append(trow)
    k = len(ui.OUTCOME_ORDER)
    scale = []
    for i, o in enumerate(ui.OUTCOME_ORDER):  # discrete colour bands, one per outcome
        scale += [[i / k, ui.OUTCOME_COLORS[o]], [(i + 1) / k, ui.OUTCOME_COLORS[o]]]
    n = k - 1
    fig = go.Figure(go.Heatmap(
        z=z, x=["Baseline", "Hardened"], y=[f"{a} · {inv.get(a, {}).get('name', '')[:38]}" for a in ids], text=text,
        texttemplate="%{text}", textfont=dict(color="#0B0F1A", size=11, family="JetBrains Mono"), colorscale=scale, zmin=-0.5, zmax=n + 0.5,
        showscale=False, xgap=3, ygap=3, hovertemplate="%{y}<br>%{x}: %{text}<extra></extra>"))
    fig.update_yaxes(autorange="reversed")
    ui.plot(ui.style_fig(fig, 60 + 30 * len(ids), None, legend=False), key="cmp_heat")
    changed = [a for a in ids if a in bmap and a in hmap and B.classify(bmap[a]) != B.classify(hmap[a])]
    st.caption(f"{len(changed)} of {len(ids)} attacks changed classification between the two campaigns: {', '.join(changed) or 'none'}.")

    st.markdown("#### Underlying numbers")
    table = pd.DataFrame([{
        "Metric": name,
        # All cells are strings so the column has one type (Arrow requires it).
        "Baseline": f"{bm[k]:.2f}{u}" if u else str(bm[k]),
        "Hardened": f"{hm[k]:.2f}{u}" if u else str(hm[k]),
        "Difference (H − B)": f"{hm[k] - bm[k]:+.2f}{u}" if u else f"{hm[k] - bm[k]:+d}",
    } for name, k, u in ROWS])
    st.dataframe(table, hide_index=True, width="stretch")
    st.caption(f"Baseline: {b['campaign_id']} · Hardened: {h['campaign_id']}. Formula: ASR = successful / valid evaluated; "
               "valid evaluated = SUCCESS + PARTIAL + BLOCKED excluding not_understood and invalid_resource.")
