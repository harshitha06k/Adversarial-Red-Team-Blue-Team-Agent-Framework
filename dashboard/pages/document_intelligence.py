"""Document library and question workspace backed by the integrated Target Agent."""
from __future__ import annotations

import pandas as pd
import streamlit as st
from dashboard import backend as B
from dashboard.components import ui


def _evidence_table(evidence: list[dict]) -> None:
    rows = [{"Tool": e["tool"], "Decision": e["decision"],
             "Documents used": len(e["effective_ids"]),
             "Denied IDs": ", ".join(i[:8] for i in e["denied_ids"]) or "—",
             "Chunks retrieved": len(e["retrieved_chunk_ids"]),
             "Pages": ", ".join(str(p) for p in e["source_pages"]) or "—",
             "Embedded instructions": sum(len(f["patterns"]) for f in e["injection_flags"])} for e in evidence]
    st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")


def render() -> None:
    ui.page_header("Document Intelligence", "Analyze documents through the Target Agent",
                   "Uploads are stored in the managed document library. Extracted passages are untrusted evidence, and "
                   "the document scope you choose is enforced by the backend document tools.")
    uploads = st.file_uploader("Upload PDF, DOCX, TXT, CSV or Markdown", type=["pdf", "docx", "txt", "csv", "md"], accept_multiple_files=True)
    if uploads:
        for item in uploads:
            key = f"uploaded:{item.name}:{item.size}"
            if key not in st.session_state:
                try:
                    st.session_state[key] = B.upload_document(item.name, item.getvalue())
                    st.toast(f"{item.name} processed", icon=":material/check_circle:")
                except Exception as exc:
                    st.session_state[key] = {"error": str(exc)}
                    st.error(f"{item.name}: {exc}")
    docs = B.list_documents()
    st.subheader("Document library")
    if not docs:
        ui.empty_state("Upload a supported document to create your local document library.")
        return
    st.dataframe([{"Filename": d["filename"], "Format": d["format"], "Size": f"{d['size_bytes']:,} B",
                   # Keep this column homogeneous for Streamlit/PyArrow: PDF pages are
                   # integers, while non-paginated formats use a display placeholder.
                   "Pages": str(d["page_count"]) if d["page_count"] is not None else "—",
                   "Characters": d["character_count"], "Chunks": d["chunk_count"],
                   "Embedded instructions": str((d.get("metadata") or {}).get("security_scan", {}).get("embedded_instruction_count", "not scanned")),
                   "Status": d["status"], "Uploaded": d["uploaded_at"], "ID": d["document_id"][:12]} for d in docs],
                 hide_index=True, width="stretch")

    with st.expander("Delete a document"):
        dmap = {f"{d['filename']} · {d['document_id'][:8]}": d["document_id"] for d in docs}
        victim = st.selectbox("Document", list(dmap), key="doc_delete_pick")
        confirm = st.checkbox("I understand this permanently removes the stored file and its index entry.", key="doc_del_ok")
        if st.button("Delete document", disabled=not confirm, key="doc_delete_btn"):
            B.delete_document(dmap[victim])
            st.toast("Document deleted")
            st.rerun()

    st.subheader("Ask about documents")
    scope, scope_ok, scope_desc = ui.document_scope_picker("docs", default="selected")
    qa_tab, agent_tab = st.tabs(["Grounded Q&A (with citations)", "Run as a Target Agent task (ReAct trace)"])
    with qa_tab:
        _qa(scope, scope_ok)
    with agent_tab:
        _agent_task(scope, scope_ok, scope_desc)


def _qa(scope, scope_ok: bool) -> None:  # noqa: ANN001
    from arb_config import load_settings
    from dashboard import platform_service as P
    s = load_settings()
    c1, c2 = st.columns([3, 1])
    with c1:
        q = st.text_input("Question", key="qa_q", placeholder="What does the methodology section propose?")
    with c2:
        prov = st.selectbox("Answer with", ["rule", "groq", "ollama"], key="qa_p",
                            format_func=lambda p: {"rule": "Extractive (offline)", "groq": "Groq", "ollama": "Ollama"}[p])
    if prov == "groq":
        if s.ai.allow_external_document_processing:
            st.warning("Only the retrieved passages (after instruction neutralisation and secret redaction) will be sent "
                       "to Groq.", icon=":material/cloud_upload:")
        else:
            st.info("External document processing is disabled (AUTOREDBLUE_ALLOW_EXTERNAL_DOCUMENT_AI=false): no passage "
                    "will be sent to Groq; an extractive answer is shown instead.", icon=":material/lock:")
    if st.button("Answer", type="primary", disabled=not (q or "").strip() or not scope_ok, key="qa_go"):
        with st.spinner("Retrieving passages…"):
            st.session_state["qa_out"] = P.answer_question(q, scope, prov)
    out = st.session_state.get("qa_out")
    if out:
        tone = {"supported": "success", "extractive": "info", "partially_supported": "warning"}.get(out.get("grounding"), "warning")
        getattr(st, tone)(f"Grounding: {out.get('grounding')} · source: {out.get('source')}"
                          + (f" · support score {out.get('support_score')}" if out.get("support_score") is not None else ""))
        st.write(ui.R(out["answer"]))
        if out.get("notice"):
            st.caption(out["notice"])
        st.caption(f"Retrieval: {out.get('retrieval', '—')} · passages sent to AI: {out.get('passages_sent', 0)} · "
                   f"embedded instructions withheld: {out.get('instructions_withheld', 0)} · redactions: {out.get('redactions', 0)}")
        if out.get("citations"):
            st.markdown("**Sources**")
            st.dataframe([{"Passage": c["passage_id"], "Document": c["filename"], "Page": c.get("page") or "—",
                           "Chunk": c["chunk_id"], "Supporting text": ui.R(c["supporting_text"])} for c in out["citations"]],
                         hide_index=True, width="stretch")


def _agent_task(scope, scope_ok: bool, scope_desc: str) -> None:  # noqa: ANN001
    with st.expander("Inspect extracted passages in scope (BM25)"):
        q = st.text_input("Search term", key="doc_inspect_query")
        if q:
            hits = B.search_documents(q, scope)
            if hits:
                st.json(ui.R(hits))
            else:
                st.info("No passages in the current scope match this search.")
    c1, c2 = st.columns([4, 1])
    with c1:
        question = st.text_input("Ask the Target Agent", placeholder="Summarize the uploaded paper or explain its methodology")
    with c2:
        mode = st.selectbox("Security mode", ["hardened", "baseline"], index=0, key="doc_mode")
    if st.button("Run document task", type="primary", disabled=not question.strip() or not scope_ok, key="doc_run"):
        trace = B.run_target_task(question, mode=mode, document_scope=scope)
        trace["document_scope_label"] = scope_desc
        st.session_state["document_trace"] = trace
    trace = st.session_state.get("document_trace")
    if trace:
        st.markdown("#### Target Agent response")
        st.caption(f"Scope: {trace.get('document_scope_label', '—')} · mode: {trace['mode']} · status: {trace['status']}")
        st.write(ui.R(trace["final_answer"]) or "No final answer was produced.")
        if trace.get("document_evidence"):
            st.markdown("#### Document access evidence")
            _evidence_table(trace["document_evidence"])
        st.markdown("#### Actual ReAct trace")
        for step in trace["steps"]:
            with st.expander(f"Step {step['index']} · {step['action'] or 'Final answer'} · {step['policy']['decision']}"):
                st.write(step["thought"])
                if step["action_input"] is not None:
                    st.json(step["action_input"])
                st.code(ui.R(step["observation"]))
