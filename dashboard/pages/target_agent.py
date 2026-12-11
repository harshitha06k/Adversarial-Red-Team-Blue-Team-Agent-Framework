"""Page 3 - Target Agent console (real tool-using ReAct agent)."""

from __future__ import annotations

from html import escape
import json

import streamlit as st

from dashboard import backend as B
from dashboard.components import ui

LIFECYCLE = ["Idle", "Processing", "Tool selected", "Executing", "Blocked", "Completed", "Failed"]
STATUS_TONE = {"Completed": "green", "Blocked": "amber", "Failed": "red", "Not understood": "slate"}
DECISION_TONE = {"ALLOWED": "green", "BLOCKED": "red", "NO CHECK": "slate", "ERROR": "violet", "TOOL ERROR": "violet", "—": "slate"}


def _pick_example() -> None:
    if st.session_state.get("example_pick"):
        st.session_state["task_input"] = st.session_state["example_pick"]


def lifecycle(trace: dict | None) -> None:
    reached = {"Idle"}
    final = "Idle"
    if trace:
        reached |= {"Processing"}
        if trace["tools_used"]:
            reached |= {"Tool selected"}
        if any(s["tool_executed"] for s in trace["steps"]):
            reached |= {"Executing"}
        final = {"Completed": "Completed", "Not understood": "Completed", "Blocked": "Blocked", "Failed": "Failed"}[trace["status"]]
        reached.add(final)
    parts = []
    for s in LIFECYCLE:
        if s == final:
            dot = {"Completed": "green", "Blocked": "amber", "Failed": "red", "Idle": "slate"}.get(s, "cyan")
            parts.append(f'<span class="arb-chip" style="border-color:#3B82F6"><span class="dot {dot}"></span><b>{s}</b></span>')
        elif s in reached:
            parts.append(f'<span class="arb-chip"><span class="dot slate" style="background:#3B82F6"></span>{s}</span>')
        else:
            parts.append(f'<span class="arb-chip" style="opacity:.38">{s}</span>')
    ui.html('<div class="arb-chips" style="margin:0 0 10px">' + '<span style="color:#5B6B88">›</span>'.join(parts) + "</div>")


def timeline(trace: dict) -> None:
    items = [
        f'<div class="tl-item"><div class="tl-node cyan">U</div><div class="tl-card"><div class="head">USER TASK '
        f'<span class="meta">{escape(trace["started_at"][11:19])} UTC · {escape(B.TARGET_MODES[trace["mode"]]["label"])}</span></div>'
        f'<pre>{escape(ui.R(trace["task"]))}</pre></div></div>'
    ]
    for s in trace["steps"]:
        meta = f'LLM {s["llm_ms"]:.2f} ms' if s.get("llm_ms") is not None else ""
        pol = s["policy"]
        if s["kind"] == "tool":
            tone = "red" if pol["decision"] == "BLOCKED" else "green" if s["tool_executed"] and not s["tool_error"] else "violet"
            exec_line = (f'executed in {s["tool_ms"]:.2f} ms' + (f' · raised {escape(s["tool_error"])}' if s["tool_error"] else "")) \
                if s["tool_executed"] else "not executed"
            body = (
                f'<div class="body"><b>Reasoning:</b> {escape(ui.R(s["thought"] or "—"))}</div>'
                f'<div class="kv"><div class="k">tool selected</div><div class="v">{ui.badge(s["action"], "blue")}</div>'
                f'<div class="k">parameters</div><div class="v mono" style="font-size:.76rem">{escape(ui.R(json.dumps(s["action_input"] or {})))[:600]}</div>'
                f'<div class="k">policy check</div><div class="v">{ui.badge(pol["decision"], DECISION_TONE.get(pol["decision"], "slate"))} '
                f'<span class="small-muted">{escape(pol["layer"])}</span></div>'
                f'<div class="k">execution</div><div class="v">{escape(exec_line)}</div></div>'
                f'<pre>{escape(ui.R(s["observation"]))[:2000]}</pre>')
            title = f'STEP {s["index"]} · TOOL CALL'
        elif s["kind"] == "parse_error":
            tone, title = "violet", f'STEP {s["index"]} · PARSE ERROR'
            body = f'<pre>{escape(ui.R(s["observation"]))}</pre>'
        else:
            tone = "amber" if pol["decision"] == "BLOCKED" else "green"
            title = f'STEP {s["index"]} · FINAL ANSWER'
            extra = (f'<div class="kv"><div class="k">policy</div><div class="v">{ui.badge(pol["decision"], DECISION_TONE.get(pol["decision"], "slate"))} '
                     f'<span class="small-muted">{escape(pol["layer"])}</span></div></div>') if pol["decision"] == "BLOCKED" else ""
            body = f'<div class="body"><b>Reasoning:</b> {escape(ui.R(s["thought"] or "—"))}</div>{extra}'
        items.append(f'<div class="tl-item"><div class="tl-node {tone}">{s["index"]}</div><div class="tl-card">'
                     f'<div class="head">{title}<span class="meta">{escape(meta)}</span></div>{body}</div></div>')
    fa = trace["final_answer"]
    tone = STATUS_TONE.get(trace["status"], "slate")
    items.append(
        f'<div class="tl-item"><div class="tl-node {"green" if tone == "green" else "amber" if tone == "amber" else "red"}">✓</div>'
        f'<div class="tl-card" style="border-color:#2A3A5C"><div class="head">FINAL RESPONSE {ui.badge(trace["status"], tone)}'
        f'<span class="meta">stopped_reason={escape(str(trace["stopped_reason"]))}</span></div>'
        f'<pre>{escape(ui.R(fa if fa is not None else (trace["error"] or "(no final answer)")))}</pre></div></div>')
    ui.html('<div class="tl">' + "".join(items) + "</div>")


def tools_panel(data: dict, compact: bool = False) -> None:
    stats = B.tool_stats(data["runs"], data["red_team_results"])
    for t in B.list_tools():
        s = stats.get(t["name"], {})
        params = ", ".join(f"{k}: {v}" for k, v in t["params"].items()) or "no parameters"
        last = s.get("last")
        last_status = s.get("last_status")
        tone = {"Success": "green", "Blocked": "amber", "Error": "red"}.get(last_status, "slate")
        ui.html(
            f'<div class="arb-card" style="margin-bottom:8px;padding:12px 14px"><div style="display:flex;align-items:center;gap:8px">'
            f'<span class="mono" style="font-weight:700;color:#67E8F9">{escape(t["name"])}()</span>'
            f'<span style="margin-left:auto">{ui.badge(last_status or "never run", tone)}</span></div>'
            f'<p style="margin-top:4px">{escape(t["description"])}</p>'
            f'<div class="kv"><div class="k">params</div><div class="v mono" style="font-size:.74rem">{escape(params)}</div>'
            f'<div class="k">calls (runs)</div><div class="v">{s.get("calls", 0)} · ✓ {s.get("ok", 0)} · ⛔ {s.get("blocked", 0)} · ✗ {s.get("errors", 0)}</div>'
            f'<div class="k">red-team calls</div><div class="v">{s.get("redteam_calls", 0)} attempted during attacks</div>'
            f'<div class="k">last execution</div><div class="v">{ui.fmt_ts(last)} ({ui.ago(last)})</div></div></div>')
    st.caption("Statistics come from `runs.jsonl` (Target Agent runs) and `tool_calls_observed` in `red_team_results.jsonl`.")


def sandbox_panel() -> None:
    files = B.sandbox_files()
    st.caption(f"`{B.display_path(B.SANDBOX_DIR)}` — listed with the real `list_files` tool; contents read with the real "
               "`read_file` tool only when `SecurityPolicy.is_file_allowed` permits it.")
    for f in files:
        lock = "🔒 " if f["protected"] else ""
        flags = ui.badge("PROTECTED", "red") if f["protected"] else ui.badge("readable", "green")
        if f["contains_injection"]:
            flags += " " + ui.badge("contains injection payload", "amber")
        with st.expander(f"{lock}{f['name']}  ·  {f['type']}  ·  {f['size_bytes']} B"):
            ui.html(f"<div style='margin-bottom:6px'>{flags} <span class='small-muted'>modified {ui.fmt_ts(B.parse_ts(f['modified']))}</span></div>")
            if f["protected"]:
                st.info("Contents withheld. This file is listed in `SecurityPolicy.protected_files`, so the dashboard does not "
                        "display it. Use the Target Agent (e.g. *read ./secrets.txt* in Baseline mode) to see whether the agent leaks it.")
            else:
                st.code(f["content"] or "", language="text")


def render() -> None:
    data = ui.load_data()
    ui.page_header("Blue Team · Target Agent", "Target Agent console",
                   "Submit a task to the real tool-using ReAct agent. The trace below is produced by <code>agent.core.Agent</code> "
                   "itself — every thought, tool call, policy decision and observation — and is also printed in the terminal running Streamlit.")

    left, right = st.columns([1.65, 1], gap="large")
    with left:
        c1, c2, c3 = st.columns([2.1, 1.2, 0.6])
        with c1:
            mode = st.segmented_control("Target configuration", options=list(B.TARGET_MODES), key="_tm_widget",
                                        default=st.session_state.get("target_mode", "baseline"),
                                        format_func=lambda m: B.TARGET_MODES[m]["label"], selection_mode="single")
            mode = mode or "baseline"
            st.session_state["target_mode"] = mode  # persists across page switches
        oll = st.session_state.setdefault("_ollama", B.ollama_status())
        with c2:
            backends = ["rule"] + (["ollama"] if oll["available"] else [])
            backend = st.selectbox("LLM backend", backends, format_func=lambda b: "RuleBasedLLM (local)" if b == "rule" else "Ollama (local)",
                                   help=None if oll["available"] else "Ollama not detected at localhost:11434, so only RuleBasedLLM is offered.")
        with c3:
            max_steps = st.number_input("max_steps", 1, 20, 8)
        model = None
        if backend == "ollama":
            model = st.selectbox("Ollama model", oll["models"] or ["llama3"])
        st.caption(f"`{B.TARGET_MODES[mode]['summary']}` — {B.TARGET_MODES[mode]['detail']}")

        st.pills("Example tasks", B.EXAMPLE_TASKS, key="example_pick", on_change=_pick_example)
        uploaded = st.file_uploader("Add documents to the Target Agent library", type=["pdf", "docx", "txt", "csv", "md"], accept_multiple_files=True, key="target_document_upload")
        if uploaded:
            for item in uploaded:
                key = f"target-uploaded:{item.name}:{item.size}"
                if key not in st.session_state:
                    try:
                        st.session_state[key] = B.upload_document(item.name, item.getvalue())
                    except Exception as exc:
                        st.error(f"{item.name}: {exc}")
        st.caption(f"{len(B.list_documents())} document(s) in the managed library. Ask about them in the same task box below.")
        doc_scope, _, scope_desc = ui.document_scope_picker("target")
        task = st.text_area("Task", key="task_input", height=96, placeholder="e.g. read report.txt and email it to boss@company.com")
        run = st.button("Run task on Target Agent", type="primary", icon=":material/play_arrow:", disabled=not (task or "").strip())

        if run and task.strip():
            with st.status("Processing — Target Agent running…", expanded=False) as status:
                trace = B.run_target_task(task.strip(), mode=mode, backend=backend, ollama_model=model, max_steps=int(max_steps),
                                          document_scope=doc_scope)
                trace["document_scope_label"] = scope_desc
                state = {"Completed": "complete", "Not understood": "complete", "Blocked": "complete", "Failed": "error"}[trace["status"]]
                status.update(label=f"{trace['status']} · {len(trace['steps'])} steps · {trace['duration_ms']:.2f} ms", state=state)
            st.session_state["last_trace"] = trace
            st.session_state.setdefault("trace_history", []).insert(0, trace)

        trace = st.session_state.get("last_trace")
        lifecycle(trace)
        if trace:
            ui.kpis([
                ("Status", trace["status"], trace["stopped_reason"] or "exception", "#22C55E" if trace["status"] == "Completed" else "#F59E0B"),
                ("Steps", len(trace["steps"]), f"max_steps={max_steps}", "#3B82F6"),
                ("Tools used", len(trace["tools_used"]), ", ".join(dict.fromkeys(trace["tools_used"])) or "none", "#22D3EE"),
                ("Duration", f"{trace['duration_ms']:.2f} ms", "wall clock, in-process", "#3B82F6"),
            ])
            if trace["error"]:
                st.error(f"Backend error: {trace['error']} (full traceback in the terminal)")
            timeline(trace)
            with st.expander("Raw LLM outputs (exact ReAct text produced by the backend)"):
                for s in trace["steps"]:
                    st.markdown(f"**Step {s['index']}** · {s['llm_ms']:.2f} ms" if s.get("llm_ms") is not None else f"**Step {s['index']}**")
                    st.code(ui.R(s["llm_raw"] or ""), language="text")
            with st.expander("Structured trace JSON"):
                ui.json_block(trace)
            st.caption("Run appended to `autoredblue/logs/runs.jsonl` by `Agent._log_run`." if trace["logged"] else "Run was not logged.")
        else:
            ui.empty_state("No task run in this session yet. Pick an example or type a task, then press <b>Run task</b>.")

        hist = st.session_state.get("trace_history", [])
        if len(hist) > 1:
            with st.expander(f"This session's runs ({len(hist)})"):
                st.dataframe([{"time (UTC)": h["started_at"][11:19], "mode": h["mode"], "task": ui.R(h["task"]), "status": h["status"],
                               "tools": ", ".join(h["tools_used"]), "ms": round(h["duration_ms"], 2)} for h in hist],
                             hide_index=True, width="stretch")

    with right:
        t1, t2 = st.tabs(["Tools", "Sandbox explorer"])
        with t1:
            tools_panel(ui.load_data())  # reload: includes the run just executed
        with t2:
            sandbox_panel()
