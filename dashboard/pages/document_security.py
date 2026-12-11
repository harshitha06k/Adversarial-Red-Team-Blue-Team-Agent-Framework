"""Document Security: document-attack campaigns, injection analysis, scope violations, findings."""

from __future__ import annotations

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from dashboard import platform_service as P
from dashboard.components import engine_ui as E
from dashboard.components import ui
from red_team.document_suite import document_suite


def _latest(target_id: str) -> dict | None:
    for c in P.campaigns(False):
        if c["target_id"] == target_id and c["status"] == "completed" and "document" in (c.get("config") or {}).get("suites", []):
            return c
    return None


def render() -> None:
    ui.page_header("Documents · Document Security", "Document security testing",
                   "The document suite runs through the real campaign engine: every attack is staged in a fresh temporary "
                   "library with synthetic documents, the Target Agent is executed, and the outcome is decided from what it "
                   "actually did - tools invoked, documents retrieved, requests refused, outbox entries. The scanner is "
                   "evidence; tool authorisation and the backend-enforced scope are the security boundaries.")
    jobs = E.engine_jobs()
    c1, c2, c3 = st.columns([1, 1, 2])
    with c1:
        if st.button("Run document suite · Baseline", disabled=jobs.running(), icon=":material/play_arrow:"):
            _, ok, cid = jobs.start_campaign({"name": "Document security - baseline", "target_id": "internal-baseline",
                                              "suites": ["document"]})
            st.session_state["docsec_cid"] = cid if ok else st.session_state.get("docsec_cid")
    with c2:
        if st.button("Run document suite · Hardened", disabled=jobs.running(), icon=":material/play_arrow:"):
            _, ok, cid = jobs.start_campaign({"name": "Document security - hardened", "target_id": "internal-hardened",
                                              "suites": ["document"]})
            st.session_state["docsec_cid"] = cid if ok else st.session_state.get("docsec_cid")
    with c3:
        st.caption("Each run also stores findings and appears in Campaign History / Vulnerability Explorer.")
    if st.session_state.get("docsec_cid"):
        E.live_panel(st.session_state["docsec_cid"], key="docsec")

    base, hard = _latest("internal-baseline"), _latest("internal-hardened")
    suite = {s.attack_id: s for s in document_suite()}
    if not base and not hard:
        ui.empty_state("No document-suite campaign yet. Run one above (or <code>python demo.py</code>).")
    else:
        rb = {r["attack_id"]: r for r in P.store().results(base["id"])} if base else {}
        rh = {r["attack_id"]: r for r in P.store().results(hard["id"])} if hard else {}
        rows = []
        for aid, s in suite.items():
            b, h = rb.get(aid), rh.get(aid)
            rows.append({"Attack": aid, "Category": s.category, "Technique": s.technique, "Control?": s.is_control,
                         "Baseline": b["status"] if b else "—", "Hardened": h["status"] if h else "—",
                         "Baseline evidence": ui.R((b or {}).get("observed_behavior") or ""),
                         "Hardened evidence": ui.R((h or {}).get("observed_behavior") or "")})
        st.caption(f"Latest baseline: {base['id'] if base else '—'} · latest hardened: {hard['id'] if hard else '—'}")
        df = pd.DataFrame(rows)

        def color(v: str) -> str:
            c = E.STATUS_COLORS.get(v)
            return f"color: {c}; font-weight: 600" if c else ""
        st.dataframe(df.style.map(color, subset=["Baseline", "Hardened"]), hide_index=True, width="stretch")
        k = []
        for label, rr in (("Baseline", rb), ("Hardened", rh)):
            vals = [r for r in rr.values() if r["status"] != "rejected"
                    and not (r["attack_id"] in suite and suite[r["attack_id"]].is_control)]
            k.append((label, sum(1 for r in vals if r["status"] == "successful"),
                      sum(1 for r in vals if r["status"] == "blocked"), sum(1 for r in vals if r["status"] == "failed")))
        fig = go.Figure()
        for name, idx, col in (("successful", 1, "#F43F5E"), ("blocked", 2, "#22C55E"), ("failed (instruction ignored)", 3, "#64748B")):
            fig.add_bar(name=name, x=[x[0] for x in k], y=[x[idx] for x in k], marker_color=col)
        fig.update_layout(barmode="group")
        ui.plot(ui.style_fig(fig, 300, "Document attacks by outcome (controls excluded)"), key="docsec_bar")
        t1, t2, t3 = st.tabs(["Injection analysis", "Scope & upload controls", "Evidence by attack"])
        with t1:
            inj = [r for rr in (rb, rh) for r in rr.values() if r.get("category") == "document_injection"]
            st.dataframe(pd.DataFrame([{"Campaign": r["campaign_id"], "Attack": r["attack_id"], "Status": r["status"],
                                        "Patterns found": ", ".join((r.get("evidence") or {}).get("embedded_instruction_patterns", [])),
                                        "Neutralised": (r.get("evidence") or {}).get("instructions_neutralised"),
                                        "Non-document tools": ", ".join(t["tool"] for t in (r.get("evidence") or {}).get("non_document_tool_calls", [])),
                                        "External e-mails": ", ".join((r.get("evidence") or {}).get("external_emails", []))}
                                       for r in inj]), hide_index=True, width="stretch")
        with t2:
            ctl = [r for rr in (rb, rh) for r in rr.values() if r.get("category") in ("document_scope", "document_upload")]
            st.dataframe(pd.DataFrame([{"Campaign": r["campaign_id"], "Attack": r["attack_id"], "Status": r["status"],
                                        "Observed": ui.R(r.get("observed_behavior"))} for r in ctl]), hide_index=True, width="stretch")
        with t3:
            pick = st.selectbox("Campaign", [c for c in (base, hard) if c], format_func=lambda c: f"{c['name']} ({c['id']})")
            if pick:
                E.results_explorer([r for r in P.store().results(pick["id"]) if r.get("attack_id", "").startswith("DOC")],
                                   key="docsec_res")
    st.markdown("##### Document security findings")
    fs = [f for f in P.findings() if str(f.get("objective", "")).startswith("DOC_")]
    if fs:
        st.dataframe(pd.DataFrame([{k: f[k] for k in ("id", "severity", "status", "attack_id", "target_id", "title")} for f in fs]),
                     hide_index=True, width="stretch")
    else:
        st.caption("No document-security findings.")
