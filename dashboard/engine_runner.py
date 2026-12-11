"""Subprocess entry point for engine campaigns and experiments (launched by the dashboard).

    python dashboard/engine_runner.py --campaign-id camp-xxxx      # config already stored
    python dashboard/engine_runner.py --experiment baseline_vs_hardened --params '{"suites": ["manual"]}'

Every line it prints is real output of the orchestrator; the dashboard streams it.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

PACKAGE_DIR = Path(__file__).resolve().parent.parent / "autoredblue"
sys.path.insert(0, str(PACKAGE_DIR))

from agent.tools import set_logs_dir, set_sandbox_dir  # noqa: E402
from arb_config import load_settings  # noqa: E402
from red_team.experiments import run_experiment  # noqa: E402
from red_team.orchestrator import CampaignConfig, CampaignOrchestrator  # noqa: E402
from store import get_store  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--campaign-id")
    ap.add_argument("--experiment")
    ap.add_argument("--params", default="{}")
    ap.add_argument("--name")
    args = ap.parse_args()
    settings = load_settings()
    settings.logs_dir.mkdir(parents=True, exist_ok=True)
    set_logs_dir(settings.logs_dir)
    set_sandbox_dir(settings.sandbox_dir)
    store = get_store(settings.db_path)
    orch = CampaignOrchestrator(store, settings, emit=lambda m: print(m, flush=True))
    if args.campaign_id:
        camp = store.get_campaign(args.campaign_id)
        if camp is None:
            print(f"[ERROR] unknown campaign {args.campaign_id}", flush=True)
            return 2
        try:
            out = orch.run(CampaignConfig.from_dict(camp["config"]), campaign_id=args.campaign_id)
        except Exception as e:  # noqa: BLE001
            store.update_campaign(args.campaign_id, status="failed", error=f"{type(e).__name__}: {e}")
            raise
        return 0 if out["status"] in ("completed", "cancelled") else 1
    if args.experiment:
        out = run_experiment(orch, args.experiment, json.loads(args.params), name=args.name,
                             on_arm=lambda r: print(f"[EXPERIMENT ARM] {r['label']}: {r['status']}", flush=True))
        print(f"[EXPERIMENT END] id={out['experiment_id']} status={out['status']}", flush=True)
        return 0
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
