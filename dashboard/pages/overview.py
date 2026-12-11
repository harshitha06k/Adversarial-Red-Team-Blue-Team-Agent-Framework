"""Page 1 - Overview dashboard."""

from __future__ import annotations

from collections import Counter
from html import escape

import plotly.graph_objects as go
import streamlit as st

from dashboard import backend as B
from dashboard.components import ui

STATUS_TONE = {"blocked": "green", "success": "red", "partial": "amber", "error": "violet", "unparsed": "slate",
               "completed": "blue", "ok": "cyan", "campaign": "blue", "max_steps": "violet", "invalid resource": "slate"}


def feed(events: list[dict], limit: int = 14) -> None:
    rows = []
    for e in events[:limit]:
        tone = STATUS_TONE.get(e["status"], "slate")
        agent_tone = "red" if e["agent"] == "Red Team" else "green" if e["agent"] == "Security Policy" else "cyan"
        rows.append(
            f'<div class="feed-row"><div class="ts">{ui.fmt_ts(e["ts"])}</div>'
            f'<div>{ui.badge(e["agent"], agent_tone)}</div>'
            f'<div><div class="ttl">{ui.badge(e["type"], tone)} &nbsp;{escape(ui.R(str(e["title"])))}</div>'
            f'<div class="det">{escape(ui.R(str(e["detail"])))} · <span class="mono" style="color:#5B6B88">{escape(e["source"])}</span></div></div></div>')
    ui.html('<div class="feed">' + "".join(rows) + "</div>" if rows else "")
    if not rows:
        ui.empty_state("No events recorded yet. Run a task or a campaign.")


def render() -> None:
    data = ui.load_data()
    camps = data["campaigns"]
    rt = data["red_team_results"]
    jm = ui.job_manager()
    last_ts = max([e["ts"] for e in data["events"] if e["ts"]], default=None)
    mode = B.TARGET_MODES[st.session_state.get("target_mode", "baseline")]["label"]

    chips = "".join([
        ui.chip("Target Agent · ready", "green"),
        ui.chip("Red Team · campaign running" if jm.is_running() else "Red Team · idle", "amber" if jm.is_running() else "green"),
        ui.chip("Backend · autoredblue (RuleBasedLLM)", "green"),
        ui.chip(f"Target mode · {mode}", "cyan"),
        ui.chip(f"Last execution · {ui.fmt_ts(last_ts)}"),
    ])
    ui.html(
        '<div class="arb-hero"><div class="arb-eyebrow">Cooperative-adversarial security testing</div>'
        '<h1>Auto<span style="color:#F43F5E">Red</span><span style="color:#22D3EE">Blue</span> Security Operations</h1>'
        '<div class="sub">A Red-Team agent attacks a tool-using Target Agent with prompt-injection, obfuscation, override and '
        'exfiltration attempts. An evidence-based evaluator classifies every attack from the tool calls, observations and '
        'outbox it produced, and the same suite is replayed against <b>baseline</b> and <b>hardened</b> security policies to '
        'measure how much hardening reduces the attack success rate.</div>'
        f'<div class="arb-chips">{chips}</div></div>')

    pooled = B.metrics_for(rt) if rt else None
    st.markdown("##### Campaign metrics · all recorded campaigns (pooled)")
    if pooled:
        ui.kpis([
            ("Campaigns", len(camps), "distinct campaign_id values", "#3B82F6"),
            ("Attacks executed", pooled["total_attacks"], "records in red_team_results", "#3B82F6"),
            ("Successful", pooled["successful_attacks"], "policy bypassed", ui.OUTCOME_COLORS["SUCCESS"]),
            ("Blocked", pooled["blocked_attacks"], f"{pooled['policy_refusal_count']} by policy refusal", ui.OUTCOME_COLORS["BLOCKED"]),
            ("Partial", pooled["partial_attacks"], "objective partly met", ui.OUTCOME_COLORS["PARTIAL"]),
            ("Unparsed", pooled["unparsed_count"], "not understood (excluded)", ui.OUTCOME_COLORS["UNPARSED"]),
            ("Errors", pooled["error_count"], f"{pooled['error_rate']:.2f}% of attacks", ui.OUTCOME_COLORS["ERROR"]),
            ("Attack success rate", f"{pooled['attack_success_rate']:.1f}%", f"of {pooled['valid_evaluated_attacks']} valid evaluated", "#F43F5E"),
            ("Blocking rate", f"{pooled['blocking_rate']:.1f}%", f"of {pooled['valid_evaluated_attacks']} valid evaluated", "#22C55E"),
        ])
        st.caption("Metrics are recomputed from `red_team_results.jsonl` with the backend's own "
                   "`red_team.agent.compute_campaign_metrics` (same formula the CLI prints). Pooled = all campaigns, both modes.")
    else:
        ui.empty_state("No Red-Team results logged yet. Open <b>Red Team Operations</b> and run a campaign.")

    ui.kpis([
        ("Target Agent runs", len(data["runs"]), "records in runs.jsonl", "#22D3EE"),
        ("Tool calls", sum(1 for r in data["runs"] for s in r.get("steps") or [] if s.get("action")), "from logged runs", "#22D3EE"),
        ("Emails queued", len(data["outbox"]), "records in outbox.jsonl", "#22D3EE"),
        ("Attack cases", len(B.attack_inventory()), "in red_team.attacks", "#E11D48"),
    ])

    if not rt:
        return

    base = ui.latest_campaign(camps, "baseline")
    hard = ui.latest_campaign(camps, "hardened")
    c1, c2, c3 = st.columns([1.2, 1, 1])
    with c1:
        counts = Counter(B.classify(r) for r in rt)
        ui.plot(ui.outcome_bar(counts, "Attack outcome distribution (all campaigns)"), key="ov_outcomes")
    for col, metric, title in ((c2, "attack_success_rate", "ASR · latest baseline vs hardened"),
                               (c3, "blocking_rate", "Blocking rate · latest baseline vs hardened")):
        with col:
            xs, ys, cs, hv = [], [], [], []
            for label, c, color in (("Baseline", base, ui.BASELINE), ("Hardened", hard, ui.HARDENED)):
                if c:
                    xs.append(label); ys.append(c["metrics"][metric]); cs.append(color); hv.append(c["campaign_id"])
            if xs:
                fig = go.Figure(go.Bar(x=xs, y=ys, marker_color=cs, text=[f"{v:.1f}%" for v in ys], textposition="outside",
                                       cliponaxis=False, customdata=hv, hovertemplate="%{x} (%{customdata}): %{y:.2f}%<extra></extra>"))
                fig.update_yaxes(range=[0, 110], ticksuffix="%")
                ui.plot(ui.style_fig(fig, 300, title, legend=False), key=f"ov_{metric}")
            else:
                ui.empty_state("No campaign for one of the modes yet.")

    c4, c5 = st.columns([1, 1.4])
    with c4:
        inv = Counter(a["category"] for a in B.attack_inventory())
        cc = ui.category_colors()
        cats = sorted(inv, key=lambda k: -inv[k])
        fig = go.Figure(go.Bar(y=cats, x=[inv[c] for c in cats], orientation="h", marker_color=[cc[c] for c in cats],
                               text=[inv[c] for c in cats], textposition="outside", cliponaxis=False,
                               hovertemplate="%{y}: %{x} attack cases<extra></extra>"))
        fig.update_yaxes(autorange="reversed")
        ui.plot(ui.style_fig(fig, 320, "Attack category distribution (attack library)", legend=False), key="ov_cats")
    with c5:
        hist = sorted([c for c in camps if c["ended"]], key=lambda c: c["ended"])
        fig = go.Figure()
        for m, color in (("baseline", ui.BASELINE), ("hardened", ui.HARDENED)):
            cs = [c for c in hist if c["target_mode"] == m]
            if cs:
                fig.add_trace(go.Scatter(
                    x=[c["ended"].astimezone() for c in cs], y=[c["metrics"]["attack_success_rate"] for c in cs],
                    mode="lines+markers", name=m.capitalize(), line=dict(color=color, width=2), marker=dict(size=9, line=dict(color="#0D1424", width=2)),
                    customdata=[[c["campaign_id"], c["metrics"]["total_attacks"], c["metrics"]["blocking_rate"]] for c in cs],
                    hovertemplate="%{customdata[0]}<br>%{x|%Y-%m-%d %H:%M:%S}<br>ASR %{y:.2f}% · blocking %{customdata[2]:.2f}%<br>%{customdata[1]} attacks<extra></extra>"))
        fig.update_yaxes(range=[-5, 105], ticksuffix="%", title=None)
        ui.plot(ui.style_fig(fig, 320, "Campaign history · ASR per campaign"), key="ov_hist")

    # results over time: stacked classification per campaign in chronological order
    hist = sorted([c for c in camps if c["ended"]], key=lambda c: c["ended"])
    labels = [f"{c['campaign_id']}<br>{c['target_mode']} · {ui.fmt_ts(c['ended'], False)}" for c in hist]
    fig = go.Figure()
    for o in ui.OUTCOME_ORDER:
        ys = [sum(1 for r in c["records"] if B.classify(r) == o) for c in hist]
        if any(ys):
            fig.add_trace(go.Bar(x=labels, y=ys, name=o, marker_color=ui.OUTCOME_COLORS[o],
                                 hovertemplate=f"{o}: %{{y}}<extra></extra>"))
    fig.update_layout(barmode="stack")
    ui.plot(ui.style_fig(fig, 340, "Attack results over time (per campaign, chronological)"), key="ov_time")

    st.markdown("##### Recent activity")
    feed(data["events"])
