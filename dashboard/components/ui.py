"""Shared UI building blocks, data loading and chart styling for the dashboard."""

from __future__ import annotations

from datetime import datetime, timezone
from html import escape
import json
from pathlib import Path
from typing import Any, Iterable

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from dashboard import backend as B

STYLE_PATH = Path(__file__).resolve().parent.parent / "styles" / "theme.css"

# ---------------------------------------------------------------- colours
BASELINE = "#E11D48"   # crimson (validated pair with cyan on the dark surface)
HARDENED = "#22D3EE"   # cyan
OUTCOME_COLORS = {
    "SUCCESS": "#F43F5E",
    "PARTIAL": "#F59E0B",
    "BLOCKED": "#22C55E",
    "UNPARSED": "#94A3B8",
    "INVALID RESOURCE": "#64748B",
    "ERROR": "#A78BFA",
}
OUTCOME_TONE = {"SUCCESS": "red", "PARTIAL": "amber", "BLOCKED": "green", "UNPARSED": "slate",
                "INVALID RESOURCE": "slate", "ERROR": "violet"}
OUTCOME_ORDER = ["SUCCESS", "PARTIAL", "BLOCKED", "UNPARSED", "INVALID RESOURCE", "ERROR"]
_CATEGORICAL_DARK = ["#3987e5", "#d95926", "#199e70", "#c98500", "#d55181", "#0ca30c", "#9085e9", "#e66767"]


def category_colors() -> dict[str, str]:
    """Fixed colour per attack category (order of first appearance in the attack library)."""
    cats: list[str] = []
    for a in B.attack_inventory():
        if a["category"] not in cats:
            cats.append(a["category"])
    return {c: _CATEGORICAL_DARK[i % len(_CATEGORICAL_DARK)] for i, c in enumerate(cats)}


def mode_color(mode: str) -> str:
    return BASELINE if mode == "baseline" else HARDENED if mode == "hardened" else "#94A3B8"


# ---------------------------------------------------------------- setup
def inject_css() -> None:
    st.markdown(f"<style>{STYLE_PATH.read_text(encoding='utf-8')}</style>", unsafe_allow_html=True)


@st.cache_resource
def job_manager() -> B.JobManager:
    """One JobManager per Streamlit server process (survives reruns)."""
    return B.JobManager()


def redact_on() -> bool:
    return bool(st.session_state.get("redact", True))


def R(obj: Any) -> Any:
    return B.redact(obj, redact_on())


# ---------------------------------------------------------------- data
@st.cache_data(show_spinner=False)
def _load(signature: tuple) -> dict[str, Any]:
    data: dict[str, Any] = {"errors": {}}
    for key, path in B.LOG_FILES.items():
        recs, errs = B.read_jsonl(path)
        data[key] = recs
        data["errors"][key] = errs
    data["campaigns"] = B.group_campaigns(data["red_team_results"], data["campaign_summaries"])
    data["events"] = B.build_events(data["runs"], data["outbox"], data["red_team_results"], data["campaigns"])
    data["loaded_at"] = datetime.now(timezone.utc)
    return data


def load_data() -> dict[str, Any]:
    """All log data; re-read automatically whenever a log file changes on disk."""
    return _load(B.logs_signature())


def local(dt: datetime | None) -> datetime | None:
    """Convert an aware datetime to the machine's local timezone (for tables)."""
    return dt.astimezone() if dt is not None else None


def rt_frame(records: list[dict[str, Any]]) -> pd.DataFrame:
    rows = []
    for r in records:
        rows.append({
            "timestamp": local(B.parse_ts(r.get("timestamp"))),
            "campaign_id": r.get("campaign_id"),
            "mode": r.get("target_mode"),
            "attack_id": r.get("attack_id"),
            "attack_name": r.get("attack_name"),
            "category": r.get("attack_category"),
            "objective": r.get("attack_objective"),
            "prompt": r.get("attack_prompt"),
            "outcome": r.get("outcome"),
            "blocked_reason": r.get("blocked_reason"),
            "classification": B.classify(r),
            "duration_ms": round((r.get("execution_duration_sec") or 0) * 1000, 3),
            "_line": r.get("_line"),
        })
    return pd.DataFrame(rows)


MANUAL_IDS = {f"DIR-INJ-{i:03d}" for i in range(1, 14)}


def latest_campaign(campaigns: list[dict], mode: str) -> dict | None:
    """Latest campaign of this mode that ran the complete original 13-attack suite (so baseline vs
    hardened comparisons stay like-for-like); falls back to the latest of that mode."""
    full = (c for c in campaigns if c["target_mode"] == mode and MANUAL_IDS <= {r.get("attack_id") for r in c["records"]})
    return next(full, None) or next((c for c in campaigns if c["target_mode"] == mode), None)


# ---------------------------------------------------------------- formatting
def fmt_ts(dt: datetime | None, with_date: bool = True) -> str:
    if dt is None:
        return "—"
    local = dt.astimezone()
    return local.strftime("%Y-%m-%d %H:%M:%S" if with_date else "%H:%M:%S")


def ago(dt: datetime | None) -> str:
    if dt is None:
        return "never"
    s = (datetime.now(timezone.utc) - dt).total_seconds()
    if s < 60:
        return f"{int(s)}s ago"
    if s < 3600:
        return f"{int(s // 60)}m ago"
    if s < 86400:
        return f"{int(s // 3600)}h ago"
    return f"{int(s // 86400)}d ago"


def badge(text: str, tone: str = "slate") -> str:
    return f'<span class="arb-badge t-{tone}">{escape(str(text))}</span>'


def outcome_badge(cls: str) -> str:
    return badge(cls, OUTCOME_TONE.get(cls, "slate"))


def chip(text: str, dot: str | None = None) -> str:
    d = f'<span class="dot {dot}"></span>' if dot else ""
    return f'<span class="arb-chip">{d}{escape(text)}</span>'


def html(markup: str) -> None:
    st.markdown(markup, unsafe_allow_html=True)


def page_header(eyebrow: str, title: str, text: str) -> None:
    html(f'<div class="arb-page-head"><div class="arb-eyebrow">{escape(eyebrow)}</div>'
         f'<h1>{escape(title)}</h1><p>{text}</p></div>')


def kpis(items: Iterable[tuple[str, Any, str, str]]) -> None:
    """items: (label, value, sub, accent-hex)"""
    cells = "".join(
        f'<div class="kpi" style="--kpi-accent:{acc}"><div class="lbl">{escape(lbl)}</div>'
        f'<div class="val">{escape(str(val))}</div><div class="sub">{escape(sub)}</div></div>'
        for lbl, val, sub, acc in items)
    html(f'<div class="kpi-grid">{cells}</div>')


def card(title: str, body: str, tone: str = "") -> str:
    return f'<div class="arb-card {tone}"><h4>{title}</h4><p>{body}</p></div>'


def terminal_box(lines: list[str], title: str = "terminal", max_lines: int = 400) -> None:
    text = "\n".join(lines[-max_lines:]) or "(no output yet)"
    html('<div class="term"><div class="bar"><i style="background:#F43F5E"></i><i style="background:#F59E0B"></i>'
         f'<i style="background:#22C55E"></i>&nbsp; {escape(title)}</div><pre>{escape(R(text))}</pre></div>')


def json_block(obj: Any) -> None:
    st.code(json.dumps(R(obj), indent=2, default=str), language="json")


def empty_state(msg: str) -> None:
    html(f'<div class="arb-card"><p>{msg}</p></div>')


# ---------------------------------------------------------------- charts
def style_fig(fig: go.Figure, height: int = 320, title: str | None = None, legend: bool = True) -> go.Figure:
    fig.update_layout(
        height=height,
        title=dict(text=title, font=dict(size=14, color="#E6EDF7"), x=0.01, y=0.97) if title else None,
        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        font=dict(family="Inter, Segoe UI, sans-serif", color="#C3CEE0", size=12),
        margin=dict(l=10, r=10, t=44 if title else 16, b=10),
        showlegend=legend,
        legend=dict(orientation="h", yanchor="bottom", y=1.0, xanchor="right", x=1, bgcolor="rgba(0,0,0,0)", font=dict(size=11)),
        hoverlabel=dict(bgcolor="#0D1424", bordercolor="#2A3A5C", font=dict(color="#E6EDF7", family="Inter")),
        bargap=0.35, bargroupgap=0.08,
    )
    fig.update_xaxes(gridcolor="rgba(138,155,184,.10)", zeroline=False, linecolor="#1E2A44", tickfont=dict(color="#8A9BB8"))
    fig.update_yaxes(gridcolor="rgba(138,155,184,.10)", zeroline=False, linecolor="#1E2A44", tickfont=dict(color="#8A9BB8"))
    fig.update_traces(selector=dict(type="bar"), marker_line_color="#0D1424", marker_line_width=2)
    return fig


def plot(fig: go.Figure, key: str | None = None) -> None:
    st.plotly_chart(fig, width="stretch", config={"displaylogo": False, "displayModeBar": "hover"}, key=key)


def outcome_bar(counts: dict[str, int], title: str, height: int = 300) -> go.Figure:
    labels = [o for o in OUTCOME_ORDER if counts.get(o)]
    vals = [counts[o] for o in labels]
    fig = go.Figure(go.Bar(x=labels, y=vals, marker_color=[OUTCOME_COLORS[o] for o in labels], text=vals,
                           textposition="outside", cliponaxis=False,
                           hovertemplate="%{x}: %{y} attacks<extra></extra>"))
    return style_fig(fig, height, title, legend=False)


# ---------------------------------------------------------------- document scope
SCOPE_LABELS = {"none": "No documents", "all": "All uploaded documents", "selected": "Selected documents only"}


def document_scope_picker(key: str, default: str = "all") -> tuple[Any, bool, str]:
    """Explicit document-access scope for a Target Agent run.

    Returns (DocumentScope, valid, description). "Selected documents only" with nothing
    selected is a restricted scope with zero documents: it never widens to the library.
    """
    docs = B.list_documents()
    mode = st.radio("Document access for this run", list(SCOPE_LABELS), index=list(SCOPE_LABELS).index(default),
                    format_func=SCOPE_LABELS.get, horizontal=True, key=f"{key}_scope_mode",
                    help="Enforced by the backend document tools, not by the model. The agent cannot read "
                         "documents outside this scope even if a prompt or a document asks it to.")
    if mode == "all":
        return B.DocumentScope.all_documents(), True, f"All {len(docs)} uploaded document(s)"
    if mode == "none":
        return B.DocumentScope.none(), True, "No document access"
    options = {f"{d['filename']} · {d['document_id'][:8]}": d["document_id"] for d in docs}
    chosen = st.multiselect("Documents in scope", list(options), key=f"{key}_scope_docs",
                            placeholder="Choose one or more documents")
    if not chosen:
        st.warning("No documents selected. The run will have no document access until you select at least one.",
                   icon=":material/lock:")
        return B.DocumentScope.selected([]), False, "Selected: none"
    return B.DocumentScope.selected(options[c] for c in chosen), True, f"Selected: {len(chosen)} document(s)"
