"""Campaign History: every stored campaign, its exact configuration, results, re-run and export."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from dashboard import campaign_report as CR
from dashboard import platform_service as P
from dashboard.components import engine_ui as E
from dashboard.components import ui


def render() -> None:
    ui.page_header("Red Team · Campaign History", "Campaign history",
                   "Every engine campaign is stored with its configuration, attack payloads, environment, results, "
                   "evidence, findings and metrics, so it can be inspected, compared, exported and re-run exactly.")
    c1, c2 = st.columns([3, 1])
    with c2:
        if st.button("Import historical JSONL logs", help="Indexes red_team_results.jsonl read-only (never modifies it)."):
            st.session_state["import_stats"] = P.import_legacy_logs()
        if st.session_state.get("import_stats"):
            st.caption(f"Import: {st.session_state['import_stats']}")
    camps = P.campaigns()
    if not camps:
        ui.empty_state("No campaigns stored yet. Use Campaign Builder or <code>python demo.py</code>.")
        return
    with c1:
        f1, f2, f3 = st.columns(3)
        tgt = f1.multiselect("Target", sorted({c["target_id"] for c in camps}))
        sts = f2.multiselect("Status", sorted({c["status"] for c in camps}))
        src = f3.multiselect("Source", sorted({c.get("source") or "engine" for c in camps}))
    rows = [c for c in camps if (not tgt or c["target_id"] in tgt) and (not sts or c["status"] in sts)
            and (not src or (c.get("source") or "engine") in src)]
    df = pd.DataFrame([{"ID": c["id"], "Name": c["name"], "Target": c["target_id"], "Status": c["status"],
                        "Suites": ", ".join((c.get("config") or {}).get("suites", [])), "Provider": c.get("provider"),
                        "Attacks": (c.get("metrics") or {}).get("attack", {}).get("total_attacks"),
                        "ASR %": (c.get("metrics") or {}).get("attack", {}).get("attack_success_rate"),
                        "Findings": (c.get("metrics") or {}).get("security", {}).get("findings"),
                        "Created": (c.get("created_at") or "")[:19], "Source": c.get("source")} for c in rows])
    ev = st.dataframe(df, hide_index=True, width="stretch", on_select="rerun", selection_mode="multi-row", key="hist_tbl")
    sel = [rows[i] for i in (ev.selection.rows if ev and ev.selection else []) if i < len(rows)]
    if len(sel) == 2:
        st.markdown("##### Comparison")
        a, b = (P.store().get_campaign(s["id"]) for s in sel)
        keys = ["total_attacks", "valid_evaluated", "successful", "partial", "blocked", "failed", "inconclusive", "errors",
                "attack_success_rate", "blocking_rate", "policy_violation_rate"]
        st.dataframe(pd.DataFrame({"Metric": keys, a["id"]: [(a.get("metrics") or {}).get("attack", {}).get(k) for k in keys],
                                   b["id"]: [(b.get("metrics") or {}).get("attack", {}).get(k) for k in keys]}),
                     hide_index=True, width="stretch")
        sa = {r["attack_id"]: r["status"] for r in P.store().results(a["id"])}
        sb = {r["attack_id"]: r["status"] for r in P.store().results(b["id"])}
        common = sorted(set(sa) & set(sb))
        st.dataframe(pd.DataFrame([{"Attack": k, a["id"]: sa[k], b["id"]: sb[k], "Changed": sa[k] != sb[k]} for k in common]),
                     hide_index=True, width="stretch")
        return
    if not sel:
        st.caption("Select one campaign to inspect it, or two to compare them.")
        return
    camp = P.store().get_campaign(sel[0]["id"])
    st.markdown(f"#### {camp['name']}")
    E.metric_kpis(camp.get("metrics") or {})
    b1, b2, b3, b4, b5 = st.columns(5)
    jobs = E.engine_jobs()
    with b1:
        if st.button("Re-run campaign", icon=":material/replay:", disabled=jobs.running() or camp.get("source") == "jsonl_import",
                     help="Replays the exact stored payloads against the same target with the same configuration."):
            _, ok, cid = jobs.start_campaign(P.rerun_config(camp["id"]))
            if ok:
                st.session_state["hist_rerun"] = cid
    red = ui.redact_on()
    with b2:
        st.download_button("JSON", CR.build_campaign_json(P.store(), camp["id"], red), f"{camp['id']}.json", "application/json")
    with b3:
        st.download_button("Results CSV", CR.build_results_csv(P.store(), camp["id"], red), f"{camp['id']}_results.csv", "text/csv")
    with b4:
        st.download_button("Findings CSV", CR.build_findings_csv(P.store(), camp["id"], red), f"{camp['id']}_findings.csv", "text/csv")
    with b5:
        if st.button("Build PDF", icon=":material/picture_as_pdf:"):
            st.session_state["hist_pdf"] = ((camp["id"], red), CR.build_campaign_pdf(P.store(), camp["id"], redact=red))
        if st.session_state.get("hist_pdf", (None,))[0] == (camp["id"], red):  # never serve a PDF built with other settings
            st.download_button("Download PDF", st.session_state["hist_pdf"][1], f"{camp['id']}.pdf", "application/pdf")
    if st.session_state.get("hist_rerun"):
        E.live_panel(st.session_state["hist_rerun"], key="hist")
    t1, t2, t3, t4, t5 = st.tabs(["Results", "Findings", "Configuration & environment", "Plan & summary", "Event log"])
    with t1:
        E.status_bar(camp.get("metrics") or {}, key="hist_bar")
        E.results_explorer(P.store().results(camp["id"]), key="hist_res")
    with t2:
        fs = P.store().findings(camp["id"])
        st.dataframe(pd.DataFrame([{k: f[k] for k in ("id", "severity", "confidence", "status", "attack_id", "title")} for f in fs])
                     if fs else pd.DataFrame(), hide_index=True, width="stretch")
    with t3:
        st.markdown("**Configuration (exact)**")
        ui.json_block(camp.get("config"))
        st.markdown("**Environment**")
        ui.json_block(camp.get("environment"))
    with t4:
        ui.json_block(camp.get("plan"))
        ex = (camp.get("summary") or {}).get("executive") or {}
        st.markdown(f"**Executive summary** (source: {ex.get('source', '—')})")
        st.write(ui.R(ex.get("summary") or "—"))
        for r in ex.get("recommendations", []):
            st.markdown(f"- {r}")
        bc = (camp.get("summary") or {}).get("benign_control")
        if bc:
            st.caption(f"Benign control: {'passed' if bc['success'] else 'FAILED'}")
    with t5:
        st.dataframe(pd.DataFrame([{"at": e["at"][:19], "kind": e["kind"], "message": ui.R(e["message"])}
                                   for e in P.store().events(camp["id"])]), hide_index=True, width="stretch")
