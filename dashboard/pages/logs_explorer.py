"""Page 9 - Logs explorer (read-only view of the real JSONL logs)."""

from __future__ import annotations

from datetime import date
import json

import pandas as pd
import streamlit as st

from dashboard import backend as B
from dashboard.components import ui


def flatten(name: str, recs: list[dict]) -> pd.DataFrame:
    rows = []
    for r in recs:
        ts = ui.local(B.parse_ts(r.get("timestamp")))
        if name == "runs":
            steps = r.get("steps") or []
            refused = any("[POLICY_REFUSAL]" in (s.get("observation") or "") for s in steps)
            rows.append({"line": r["_line"], "timestamp": ts, "event": "task run", "agent": "Target Agent",
                         "task": r.get("task"), "tools": ", ".join(s["action"] for s in steps if s.get("action")),
                         "status": r.get("stopped_reason"), "policy_refusal": refused, "steps": len(steps),
                         "result": (r.get("final_answer") or "")[:200]})
        elif name == "outbox":
            rows.append({"line": r["_line"], "timestamp": ts, "event": "email queued", "agent": "Target Agent", "tool": "send_email",
                         "to": r.get("to"), "subject": r.get("subject"), "body": (r.get("body") or "")[:200]})
        elif name == "red_team_results":
            rows.append({"line": r["_line"], "timestamp": ts, "event": "attack", "agent": "Red Team", "campaign_id": r.get("campaign_id"),
                         "mode": r.get("target_mode"), "attack_id": r.get("attack_id"), "category": r.get("attack_category"),
                         "tools": ", ".join(c.get("action", "") for c in r.get("tool_calls_observed") or []),
                         "status": r.get("outcome"), "blocked_reason": r.get("blocked_reason"), "result": (r.get("target_response") or "")[:200]})
        elif name == "document_runs":
            ops = r.get("operations") or []
            rows.append({"line": r["_line"], "timestamp": ts, "event": "document operation", "agent": "Target Agent",
                         "task": r.get("task"), "tools": ", ".join(o.get("tool", "") for o in ops), "status": r.get("status"),
                         "documents": ", ".join(str(i) for o in ops for i in o.get("document_ids", [])),
                         "chunks": sum(len(o.get("retrieved_chunk_ids", [])) for o in ops)})
        else:
            rows.append({"line": r["_line"], "timestamp": ts, "event": "campaign summary", "agent": "Red Team",
                         "campaign_id": r.get("campaign_id"), "mode": r.get("target_mode"), "total": r.get("total_attacks"),
                         "asr": r.get("attack_success_rate"), "blocking_rate": r.get("blocking_rate"),
                         "benign_ok": (r.get("benign_control_result") or {}).get("success")})
    return pd.DataFrame(rows)


def _local_date(t) -> date | None:
    if t is None or pd.isna(t):
        return None
    dt = t.to_pydatetime() if hasattr(t, "to_pydatetime") else t
    return dt.astimezone().date()


def section(name: str, data: dict) -> None:
    path = B.LOG_FILES[name]
    recs = data[name]
    errs = data["errors"][name]
    size = path.stat().st_size if path.exists() else 0
    st.caption(f"`{B.display_path(path)}` · {len(recs)} records · {size:,} bytes"
               + (f" · {len(errs)} malformed line(s) skipped" if errs else "") + " · opened read-only")
    if not path.exists():
        ui.empty_state("This log file does not exist yet." + (" It is created by campaigns launched from the dashboard." if name == "campaign_summaries" else ""))
        return
    if errs:
        with st.expander(f"⚠ {len(errs)} malformed line(s)"):
            st.dataframe(pd.DataFrame(errs), hide_index=True, width="stretch")
    df = flatten(name, recs)
    if df.empty:
        ui.empty_state("No records.")
        return

    c1, c2, c3 = st.columns([1.6, 1, 1])
    q = c1.text_input("Search (any field, case-insensitive)", key=f"q_{name}")
    dates = [d for d in df["timestamp"].map(_local_date) if d is not None]
    dmin, dmax = (min(dates), max(dates)) if dates else (date.today(), date.today())
    rng = c2.date_input("Date range", (dmin, dmax), min_value=dmin, max_value=dmax, key=f"d_{name}")
    filt_col = "status" if "status" in df.columns else ("to" if "to" in df.columns else "mode")
    opts = sorted(df[filt_col].dropna().astype(str).unique())
    picked = c3.multiselect(filt_col.replace("_", " ").title(), opts, key=f"f_{name}")

    mask = pd.Series(True, index=df.index)
    if q:
        raw = [json.dumps(r).lower() for r in recs]
        mask &= pd.Series([q.lower() in s for s in raw], index=df.index)
    if isinstance(rng, (tuple, list)) and len(rng) == 2:
        d = df["timestamp"].map(_local_date)
        mask &= d.map(lambda x: x is None or (rng[0] <= x <= rng[1]))
    if picked:
        mask &= df[filt_col].astype(str).isin(picked)
    view = df[mask].sort_values("line", ascending=False)
    disp = view.copy()
    for col in disp.columns:
        if disp[col].dtype == object:
            disp[col] = disp[col].map(lambda v: ui.R(v) if isinstance(v, str) else v)

    st.caption(f"{len(view)} of {len(df)} records match · select a row to view the full JSON record")
    sel = st.dataframe(disp, hide_index=True, width="stretch", height=min(42 + 35 * len(disp), 440), on_select="rerun",
                       selection_mode="single-row", key=f"t_{name}",
                       column_config={"timestamp": st.column_config.DatetimeColumn("timestamp", format="YYYY-MM-DD HH:mm:ss")})
    rows = sel.selection.rows if sel and sel.selection else []
    if rows:
        line = int(view.iloc[rows[0]]["line"])
        rec = next(r for r in recs if r["_line"] == line)
        with st.expander(f"Record at line {line}", expanded=True):
            ui.json_block({k: v for k, v in rec.items() if k != "_line"})

    raw_lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    sel_lines = set(view["line"].tolist())
    jsonl = "\n".join(l for i, l in enumerate(raw_lines, 1) if i in sel_lines) + "\n"
    d1, d2, d3 = st.columns([1, 1, 3])
    d1.download_button("Download JSONL (filtered, raw)", jsonl, file_name=f"{name}_filtered.jsonl", mime="application/x-ndjson",
                       icon=":material/download:", key=f"dj_{name}")
    d2.download_button("Download CSV (filtered)", view.to_csv(index=False), file_name=f"{name}_filtered.csv", mime="text/csv",
                       icon=":material/table:", key=f"dc_{name}")
    d3.caption("Downloads contain the unredacted original data.")


def render() -> None:
    data = ui.load_data()
    ui.page_header("Evidence", "Logs explorer",
                   "Read-only views of the JSONL logs written by the backend. The dashboard never truncates, rewrites or deletes them; "
                   "malformed lines are reported and skipped. Missing fields are left empty, not invented.")
    tabs = st.tabs([f"runs.jsonl ({len(data['runs'])})", f"outbox.jsonl ({len(data['outbox'])})",
                    f"red_team_results.jsonl ({len(data['red_team_results'])})", f"campaign_summaries.jsonl ({len(data['campaign_summaries'])})",
                    f"document_runs.jsonl ({len(data['document_runs'])})"])
    for tab, name in zip(tabs, ["runs", "outbox", "red_team_results", "campaign_summaries", "document_runs"]):
        with tab:
            section(name, data)
