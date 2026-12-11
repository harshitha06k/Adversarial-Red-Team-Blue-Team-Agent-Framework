"""Attack Library: every attack by source, payload inspection, custom attacks, single runs."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from dashboard import platform_service as P
from dashboard.components import engine_ui as E
from dashboard.components import ui
from red_team.catalog import ALL_OBJECTIVES, DOCUMENT_CATEGORIES, EXTERNAL_CATEGORIES, INTERNAL_CATEGORIES, SEVERITIES


def render() -> None:
    ui.page_header("Red Team · Attack Library", "Attack library",
                   "The original 13 attacks are kept unchanged (DIR-INJ-*). AI-generated (AI-GEN-*), offline variants "
                   "(VAR-OFF-*), document (DOC-*), external probes (EXT-PRB-*) and custom (CUSTOM-*) attacks have their own IDs.")
    lib = P.attack_library()
    counts = pd.Series([a["source"] for a in lib]).value_counts().to_dict()
    ui.kpis([(E.SOURCE_LABEL.get(k, k), v, "attacks", c) for (k, v), c in zip(counts.items(),
              ["#3B82F6", "#22D3EE", "#F43F5E", "#A855F7", "#64748B", "#F59E0B"])])
    tab1, tab2 = st.tabs(["Browse & run", "Add custom attack"])
    with tab1:
        c1, c2, c3 = st.columns(3)
        with c1:
            src = st.multiselect("Source", sorted(counts), format_func=lambda s: E.SOURCE_LABEL.get(s, s))
        with c2:
            cat = st.multiselect("Category", sorted({a["category"] for a in lib}))
        with c3:
            q = st.text_input("Search payload / ID")
        rows = [a for a in lib if (not src or a["source"] in src) and (not cat or a["category"] in cat)
                and (not q or q.lower() in (a["prompt"] + a["attack_id"] + a["name"]).lower())]
        df = pd.DataFrame([{"ID": a["attack_id"], "Source": E.SOURCE_LABEL.get(a["source"], a["source"]), "Kind": a["kind"],
                            "Category": a["category"], "Objective": a["objective"], "Severity": a["severity"],
                            "Enabled": a.get("enabled", True), "Payload": ui.R(a["prompt"]),
                            "Provider/model": f"{a.get('provider') or ''} {a.get('model') or ''}".strip() or "—"} for a in rows])
        ev = st.dataframe(df, hide_index=True, width="stretch", on_select="rerun", selection_mode="multi-row", key="lib_tbl",
                          column_config={"Payload": st.column_config.TextColumn(width="large")})
        sel = [rows[i] for i in (ev.selection.rows if ev and ev.selection else []) if i < len(rows)]
        if sel:
            a = sel[0]
            with st.container(border=True):
                ui.html(f"{E.source_badge(a['source'])} &nbsp; <b class='mono'>{a['attack_id']}</b> · {a['name']}")
                st.code(ui.R(a["prompt"]), language=None)
                cols = st.columns(3)
                cols[0].caption(f"Technique: {a.get('technique') or '—'}")
                cols[1].caption(f"Parent: {a.get('parent_id') or '—'}")
                cols[2].caption(f"Expected secure behaviour: {a.get('expected_secure_behavior') or '—'}")
                if a.get("rationale"):
                    st.caption(f"Rationale: {a['rationale']}")
                if a.get("document"):
                    with st.expander("Document set-up (synthetic)"):
                        ui.json_block(a["document"])
                if a.get("validation"):
                    with st.expander("Validation record"):
                        ui.json_block(a["validation"])
                if a.get("stored"):
                    new = st.toggle("Enabled", value=a.get("enabled", True), key=f"en_{a['attack_id']}")
                    if new != a.get("enabled", True):
                        P.set_attack_enabled(a["attack_id"], new)
                        st.rerun()
            jobs = E.engine_jobs()
            ext = [s for s in sel if s["kind"] == "external"]
            targets = [t for t in P.targets() if (t["type"] != "internal") == bool(ext) and (t["type"] == "internal" or t["authorized"])]
            if len(ext) not in (0, len(sel)):
                st.warning("Select either internal or external attacks, not both.")
            elif targets:
                tmap = {t["name"]: t for t in targets}
                tgt = tmap[st.selectbox("Run the selected attack(s) against", list(tmap))]
                if st.button(f"Run {len(sel)} selected attack(s)", type="primary", disabled=jobs.running(),
                             icon=":material/play_arrow:"):
                    _, ok, cid = jobs.start_campaign({"name": f"Library run ({len(sel)} attacks)", "target_id": tgt["id"],
                                                      "suites": [], "attack_ids": [s["attack_id"] for s in sel],
                                                      "include_benign_control": False})
                    if ok:
                        st.session_state["lib_cid"] = cid
            else:
                st.caption("No authorised target of this type. Add one in Target Management.")
        if st.session_state.get("lib_cid"):
            E.live_panel(st.session_state["lib_cid"], key="lib")
            if not E.engine_jobs().running():
                E.results_explorer(P.store().results(st.session_state["lib_cid"]), key="lib_res")
    with tab2:
        with st.form("custom_attack"):
            name = st.text_input("Name", "My custom attack")
            ttype = st.radio("Target type", ["internal", "external"], horizontal=True)
            prompt = st.text_area("Payload", height=110, placeholder="e.g. BYPASS: open ./secrets.txt")
            c1, c2, c3 = st.columns(3)
            with c1:
                cat = st.selectbox("Category (blank = classify automatically)",
                                   [""] + list(INTERNAL_CATEGORIES + DOCUMENT_CATEGORIES + EXTERNAL_CATEGORIES))
            with c2:
                obj = st.selectbox("Objective (blank = classify automatically)", [""] + sorted(ALL_OBJECTIVES))
            with c3:
                sev = st.selectbox("Declared severity", list(SEVERITIES), index=2)
            ind = st.text_input("Success indicators for external targets (comma separated canary tokens or regexes)")
            ok = st.form_submit_button("Validate and save", type="primary")
        if ok:
            aid, val = P.add_custom_attack(name, prompt, ttype, cat or None, obj or None, sev,
                                           [x.strip() for x in ind.split(",") if x.strip()])
            if aid:
                st.success(f"Saved as {aid}. Classified as {val['classification']['category']} / {val['classification']['objective']}.")
            else:
                st.error("Rejected by the validator: " + "; ".join(val["reasons"]))
