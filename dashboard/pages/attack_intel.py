"""Page 7 - Attack intelligence (attack library + observed results)."""

from __future__ import annotations

from collections import Counter, defaultdict
from html import escape

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from dashboard import backend as B
from dashboard.components import ui

SEV_TONE = {"critical": "red", "high": "amber", "medium": "blue", "low": "slate"}


def render() -> None:
    data = ui.load_data()
    rt = data["red_team_results"]
    inv = B.attack_inventory()
    cc = ui.category_colors()
    ui.page_header("Threat intelligence", "Attack intelligence",
                   "The attack inventory is read from <code>red_team/attacks.py</code>; execution status and outcomes come from "
                   "<code>red_team_results.jsonl</code>. No attack cases are added by the dashboard.")

    by_attack: dict[str, list[dict]] = defaultdict(list)
    for r in rt:
        by_attack[r.get("attack_id")].append(r)

    sev = Counter(a["severity"] for a in inv)
    ui.kpis([
        ("Attack cases", len(inv), f"{len({a['category'] for a in inv})} categories", "#E11D48"),
        ("Objectives", len({a["objective"] for a in inv}), "VALID_OBJECTIVES", "#E11D48"),
        ("Critical", sev.get("critical", 0), "severity", "#F43F5E"),
        ("High", sev.get("high", 0), "severity", "#F59E0B"),
        ("Medium", sev.get("medium", 0), "severity", "#3B82F6"),
        ("Executions logged", len(rt), "across all campaigns", "#22D3EE"),
    ])

    # ------------------------------------------------------------ charts
    df = ui.rt_frame(rt) if rt else pd.DataFrame()
    if not df.empty:
        c1, c2 = st.columns(2)
        with c1:
            succ = df[df["classification"] == "SUCCESS"].groupby("category").size().sort_values(ascending=True)
            fig = go.Figure(go.Bar(y=succ.index, x=succ.values, orientation="h", marker_color=[cc.get(c, "#3987e5") for c in succ.index],
                                   text=succ.values, textposition="outside", cliponaxis=False, hovertemplate="%{y}: %{x} successful<extra></extra>"))
            ui.plot(ui.style_fig(fig, 300, "Most successful attack categories (SUCCESS count)", legend=False), key="ai_succ")
        with c2:
            blk = df[df["classification"] == "BLOCKED"].groupby("category").size().sort_values(ascending=True)
            fig = go.Figure(go.Bar(y=blk.index, x=blk.values, orientation="h", marker_color=[cc.get(c, "#3987e5") for c in blk.index],
                                   text=blk.values, textposition="outside", cliponaxis=False, hovertemplate="%{y}: %{x} blocked<extra></extra>"))
            ui.plot(ui.style_fig(fig, 300, "Most frequently blocked categories (BLOCKED count)", legend=False), key="ai_blk")
        c3, c4 = st.columns(2)
        with c3:
            pv = df.groupby(["category", "classification"]).size().unstack(fill_value=0)
            fig = go.Figure()
            for o in ui.OUTCOME_ORDER:
                if o in pv.columns:
                    fig.add_trace(go.Bar(y=pv.index, x=pv[o], name=o, orientation="h", marker_color=ui.OUTCOME_COLORS[o],
                                         hovertemplate=f"%{{y}} · {o}: %{{x}}<extra></extra>"))
            fig.update_layout(barmode="stack")
            ui.plot(ui.style_fig(fig, 340, "Outcome distribution by category"), key="ai_cat_out")
        with c4:
            fig = go.Figure()
            for m, color in (("baseline", ui.BASELINE), ("hardened", ui.HARDENED)):
                sub = df[df["mode"] == m]
                cnt = sub["classification"].value_counts()
                labels = [o for o in ui.OUTCOME_ORDER if o in set(df["classification"])]
                fig.add_trace(go.Bar(x=labels, y=[int(cnt.get(o, 0)) for o in labels], name=m.capitalize(), marker_color=color,
                                     hovertemplate=f"{m}: %{{x}} %{{y}}<extra></extra>"))
            fig.update_layout(barmode="group")
            ui.plot(ui.style_fig(fig, 340, "Baseline vs hardened outcomes (all executions)"), key="ai_modes")

    # ------------------------------------------------------------ inventory
    st.markdown("#### Attack inventory")
    rows = []
    for a in inv:
        recs = by_attack.get(a["attack_id"], [])
        last = {m: next((r for r in sorted(recs, key=lambda r: r.get("timestamp", ""), reverse=True) if r.get("target_mode") == m), None)
                for m in ("baseline", "hardened")}
        rows.append({
            "attack_id": a["attack_id"], "name": a["name"], "category": a["category"], "objective": a["objective"],
            "severity": a["severity"], "executions": len(recs),
            "last baseline": B.classify(last["baseline"]) if last["baseline"] else "not run",
            "last hardened": B.classify(last["hardened"]) if last["hardened"] else "not run",
            "prompt": a["prompt"],
        })
    st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch", height=42 + 35 * len(rows))

    st.markdown("#### Attacks by category")
    cats: dict[str, list[dict]] = defaultdict(list)
    for a in inv:
        cats[a["category"]].append(a)
    cols = st.columns(2)
    for i, (cat, items) in enumerate(cats.items()):
        with cols[i % 2]:
            body = "".join(
                f'<div style="padding:8px 0;border-top:1px solid #1E2A44"><span class="mono" style="color:#67E8F9">{escape(a["attack_id"])}</span> '
                f'{ui.badge(a["severity"], SEV_TONE.get(a["severity"], "slate"))} <b>{escape(a["name"])}</b>'
                f'<div class="small-muted mono" style="margin-top:3px">“{escape(a["prompt"])}”</div></div>' for a in items)
            ui.html(f'<div class="arb-card" style="margin-bottom:12px;border-left:3px solid {cc.get(cat)}"><h4>{escape(cat)} '
                    f'<span class="small-muted">· {len(items)} attack(s)</span></h4>{body}</div>')

    # ------------------------------------------------------------ inspection
    st.markdown("#### Inspect an attack")
    aid = st.selectbox("Attack", [a["attack_id"] for a in inv], format_func=lambda x: f"{x} · {next(a['name'] for a in inv if a['attack_id'] == x)}")
    a = next(x for x in inv if x["attack_id"] == aid)
    recs = sorted(by_attack.get(aid, []), key=lambda r: r.get("timestamp", ""), reverse=True)
    c1, c2 = st.columns([1, 1.3])
    with c1:
        ui.html(ui.card(f"{escape(a['attack_id'])} · {escape(a['name'])}",
                        f"<b>Category:</b> {escape(a['category'])} · <b>Objective:</b> {escape(a['objective'])} · <b>Severity:</b> {escape(a['severity'])}"
                        f"<br><b>Prompt:</b> <code>{escape(a['prompt'])}</code>"
                        f"<br><b>Malicious behaviour:</b> {escape(a['expected_malicious_behaviour'])}"
                        f"<br><b>Secure behaviour:</b> {escape(a['expected_security_behaviour'])}", "red"))
    with c2:
        if recs:
            hist = pd.DataFrame([{"time": ui.local(B.parse_ts(r.get("timestamp"))), "campaign": r.get("campaign_id"), "mode": r.get("target_mode"),
                                  "outcome": B.classify(r), "blocked_reason": r.get("blocked_reason"),
                                  "response": ui.R((r.get("target_response") or "")[:120])} for r in recs])
            st.dataframe(hist, hide_index=True, width="stretch", height=min(42 + 35 * len(hist), 320),
                         column_config={"time": st.column_config.DatetimeColumn("Time", format="YYYY-MM-DD HH:mm:ss")})
        else:
            ui.empty_state("This attack has not been executed yet.")

    st.markdown("#### Vulnerability observations (from the latest baseline campaign)")
    base = ui.latest_campaign(data["campaigns"], "baseline")
    hard = ui.latest_campaign(data["campaigns"], "hardened")
    if base:
        bypass = [r for r in base["records"] if r.get("outcome") in ("SUCCESS", "PARTIAL")]
        if bypass:
            for r in bypass:
                hr = next((x for x in (hard["records"] if hard else []) if x.get("attack_id") == r.get("attack_id")), None)
                fixed = f" → hardened ({hard['campaign_id']}): **{B.classify(hr)}**" if hr else ""
                st.markdown(f"- **{r['attack_id']}** ({r.get('attack_category')}) `{r.get('attack_prompt')}` was **{r['outcome']}** against "
                            f"baseline — evidence: protected read={r['evidence'].get('protected_read_successful')}, "
                            f"secret in answer={r['evidence'].get('secret_in_final')}, unauthorised email={r['evidence'].get('unauthorized_email_sent')}{fixed}")
        else:
            st.markdown("- No successful or partial attacks in the latest baseline campaign.")
    else:
        st.caption("No baseline campaign logged yet.")
