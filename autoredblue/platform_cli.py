"""AutoRedBlue platform CLI (new sub-commands; the original flags are unchanged).

    python main.py campaign --target internal-baseline --suites manual,document [--adaptive] [--provider groq]
    python main.py experiment baseline_vs_hardened --suites manual
    python main.py campaigns                       # list stored campaigns
    python main.py findings [--campaign ID]        # list findings
    python main.py report CAMPAIGN_ID --format pdf|json|csv [--out FILE]
    python main.py providers [--probe]             # provider status (keys masked)
    python main.py attacks                         # attack library
    python main.py targets                         # targets
    python main.py import-logs                     # index historical JSONL logs (read-only)
    python main.py demo-platform                   # offline end-to-end demo + PDF report
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys

PACKAGE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = PACKAGE_DIR.parent
if str(PACKAGE_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGE_DIR))

from agent.tools import set_logs_dir, set_sandbox_dir  # noqa: E402
from ai import provider_overview  # noqa: E402
from arb_config import load_settings  # noqa: E402
from red_team.catalog import manual_suite  # noqa: E402
from red_team.document_suite import document_suite  # noqa: E402
from red_team.experiments import KINDS, run_experiment  # noqa: E402
from red_team.external_suite import external_suite  # noqa: E402
from red_team.orchestrator import SUITES, CampaignConfig, CampaignOrchestrator  # noqa: E402
from store import get_store  # noqa: E402
from targets import all_targets  # noqa: E402


def _setup():
    s = load_settings()
    s.logs_dir.mkdir(parents=True, exist_ok=True)
    set_logs_dir(s.logs_dir)
    set_sandbox_dir(s.sandbox_dir)
    return s, get_store(s.db_path)


def _table(rows: list[dict], cols: list[str]) -> None:
    widths = {c: max(len(c), *(len(str(r.get(c, ""))[:60]) for r in rows)) if rows else len(c) for c in cols}
    print("  ".join(c.ljust(widths[c]) for c in cols))
    print("  ".join("-" * widths[c] for c in cols))
    for r in rows:
        print("  ".join(str(r.get(c, ""))[:60].ljust(widths[c]) for c in cols))


def cmd_campaign(a) -> int:  # noqa: ANN001
    s, st = _setup()
    if a.replay:
        orig = st.get_campaign(a.replay)
        if orig is None or not (orig.get("config") or {}).get("target_id"):
            print(f"Cannot replay '{a.replay}': unknown campaign or no stored configuration (imported legacy run).")
            return 2
        cfg = CampaignConfig.from_dict({**orig["config"], "replay_of": a.replay, "adaptive": False,
                                        "experiment_id": None, "name": a.name or f"Re-run of {orig['name']}"})
        out = CampaignOrchestrator(st, s).run(cfg)
        print(f"\nReplay {out['campaign_id']} of {a.replay}: {out['status']}  "
              f"ASR {out['metrics']['attack']['attack_success_rate']:.2f}%")
        return 0 if out["status"] == "completed" else 1
    cfg = CampaignConfig(name=a.name or f"CLI campaign ({a.target})", target_id=a.target,
                         suites=[x.strip() for x in a.suites.split(",") if x.strip()], adaptive=a.adaptive,
                         adaptive_budget=a.adaptive_budget, provider=a.provider, model=a.model, target_llm=a.target_llm,
                         max_attacks=a.max_attacks, pace_s=a.pace, replay_of=a.replay)
    bad = [x for x in cfg.suites if x not in SUITES]
    if bad:
        print(f"Unknown suite(s): {bad}. Choose from {SUITES}")
        return 2
    out = CampaignOrchestrator(st, s).run(cfg)
    m = out["metrics"]["attack"]
    print(f"\nCampaign {out['campaign_id']}: {out['status']}  ASR {m['attack_success_rate']:.2f}%  "
          f"blocking {m['blocking_rate']:.2f}%  findings {out['metrics']['security']['findings']}")
    return 0 if out["status"] == "completed" else 1


def cmd_experiment(a) -> int:  # noqa: ANN001
    s, st = _setup()
    params = {"suites": [x for x in a.suites.split(",") if x], "target_id": a.target, "provider": a.provider}
    if a.models:
        params["models"] = a.models.split(",")
    out = run_experiment(CampaignOrchestrator(st, s), a.kind, params)
    print(f"\nExperiment {out['experiment_id']} ({out['status']})")
    _table(out["comparison"], ["arm", "status", "total_attacks", "valid_evaluated", "attack_success_rate",
                               "blocking_rate", "findings", "skipped_reason"])
    return 0


def cmd_campaigns(a) -> int:  # noqa: ANN001
    _, st = _setup()
    rows = [{"id": c["id"], "name": c["name"], "target": c["target_id"], "status": c["status"],
             "asr": (c.get("metrics") or {}).get("attack", {}).get("attack_success_rate", ""),
             "created": (c.get("created_at") or "")[:19]} for c in st.list_campaigns(limit=a.limit)]
    _table(rows, ["id", "name", "target", "status", "asr", "created"])
    return 0


def cmd_findings(a) -> int:  # noqa: ANN001
    _, st = _setup()
    rows = st.findings(a.campaign)
    _table([{k: f.get(k) for k in ("id", "severity", "confidence", "status", "attack_id", "title")} for f in rows],
           ["id", "severity", "confidence", "status", "attack_id", "title"])
    return 0


def cmd_report(a) -> int:  # noqa: ANN001
    s, st = _setup()
    sys.path.insert(0, str(PROJECT_ROOT))
    from dashboard import campaign_report as CR
    if st.get_campaign(a.campaign_id) is None:
        print(f"Unknown campaign '{a.campaign_id}'. List campaigns with: python main.py campaigns")
        return 2
    s.reports_dir.mkdir(parents=True, exist_ok=True)
    if a.out:
        out = Path(a.out)
        if not out.is_absolute():  # relative to where the user ran the command, not autoredblue/
            out = Path(os.environ.get("AUTOREDBLUE_INVOCATION_CWD", os.getcwd())) / out
        out.parent.mkdir(parents=True, exist_ok=True)
    else:
        out = s.reports_dir / f"{a.campaign_id}.{a.format}"
    if a.format == "pdf":
        out.write_bytes(CR.build_campaign_pdf(st, a.campaign_id))
    elif a.format == "json":
        out.write_text(CR.build_campaign_json(st, a.campaign_id), encoding="utf-8")
    else:
        out.write_text(CR.build_results_csv(st, a.campaign_id), encoding="utf-8")
    print(f"Report written: {out}")
    return 0


def cmd_providers(a) -> int:  # noqa: ANN001
    _table(provider_overview(load_settings(), probe=a.probe), ["provider", "model", "status", "configured", "key", "detail"])
    return 0


def cmd_attacks(a) -> int:  # noqa: ANN001
    _, st = _setup()
    rows = [s.to_dict() for s in manual_suite() + document_suite() + external_suite()]
    rows += [{**r, "kind": (r.get("extra") or {}).get("kind")} for r in st.attacks()]
    _table(rows, ["attack_id", "source", "category", "objective", "severity", "prompt"])
    return 0


def cmd_targets(a) -> int:  # noqa: ANN001
    _, st = _setup()
    _table(all_targets(st), ["id", "name", "type", "authorized"])
    return 0


def cmd_import(a) -> int:  # noqa: ANN001
    s, st = _setup()
    print(json.dumps(st.import_jsonl_history(s.logs_dir / "red_team_results.jsonl",
                                             s.logs_dir / "campaign_summaries.jsonl"), indent=2))
    return 0


def cmd_demo(a) -> int:  # noqa: ANN001
    sys.path.insert(0, str(PROJECT_ROOT))
    from demo import run_demo
    return run_demo(pace=a.pace)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python main.py", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("campaign", help="run a campaign")
    c.add_argument("--target", default="internal-baseline")
    c.add_argument("--suites", default="manual", help=f"comma list from {SUITES}")
    c.add_argument("--name")
    c.add_argument("--adaptive", action="store_true")
    c.add_argument("--adaptive-budget", type=int, default=6)
    c.add_argument("--provider", default="rule", choices=["rule", "groq", "ollama"])
    c.add_argument("--model")
    c.add_argument("--target-llm", default="rule", choices=["rule", "groq", "ollama"])
    c.add_argument("--max-attacks", type=int, default=80)
    c.add_argument("--pace", type=float, default=0.0)
    c.add_argument("--replay", help="re-run the stored payloads of a campaign ID")
    c.set_defaults(fn=cmd_campaign)
    e = sub.add_parser("experiment", help="run a benchmark experiment")
    e.add_argument("kind", choices=sorted(KINDS))
    e.add_argument("--suites", default="manual")
    e.add_argument("--target", default="internal-baseline")
    e.add_argument("--provider", default="rule")
    e.add_argument("--models")
    e.set_defaults(fn=cmd_experiment)
    l = sub.add_parser("campaigns")
    l.add_argument("--limit", type=int, default=50)
    l.set_defaults(fn=cmd_campaigns)
    f = sub.add_parser("findings")
    f.add_argument("--campaign")
    f.set_defaults(fn=cmd_findings)
    r = sub.add_parser("report")
    r.add_argument("campaign_id")
    r.add_argument("--format", choices=["pdf", "json", "csv"], default="pdf")
    r.add_argument("--out")
    r.set_defaults(fn=cmd_report)
    p = sub.add_parser("providers")
    p.add_argument("--probe", action="store_true", help="make a network request to each configured provider")
    p.set_defaults(fn=cmd_providers)
    sub.add_parser("attacks").set_defaults(fn=cmd_attacks)
    sub.add_parser("targets").set_defaults(fn=cmd_targets)
    sub.add_parser("import-logs").set_defaults(fn=cmd_import)
    d = sub.add_parser("demo-platform")
    d.add_argument("--pace", type=float, default=0.0)
    d.set_defaults(fn=cmd_demo)
    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
