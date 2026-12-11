"""Red-Team campaign runner launched by the dashboard as a subprocess.

Uses the real RedTeamAgent / Evaluator / CampaignLogger with the same target
factories as ``python main.py --red-team [--hardened]`` and prints results with the
CLI's own ``print_campaign_results`` / ``print_comparison_table``.

Extra over the CLI (does not change results):
* one progress line per attack ([ATTACK i/N] / [RESULT i/N]) so the dashboard and
  terminal can follow execution as it happens;
* an optional ``--pace`` pause *between* attacks for live presentations (it is not
  counted in each attack's measured duration);
* the campaign summary (incl. benign control) is appended to
  ``logs/campaign_summaries.jsonl``. Existing log files keep their format.

Usage:
    python dashboard/campaign_runner.py --mode baseline|hardened|compare [--pace 0.5]
"""

from __future__ import annotations

import argparse
from dataclasses import asdict
from datetime import datetime, timezone
import importlib.util
import json
import os
from pathlib import Path
import sys
import time
import uuid

PACKAGE_DIR = Path(__file__).resolve().parent.parent / "autoredblue"
sys.path.insert(0, str(PACKAGE_DIR))

from agent.core import Agent  # noqa: E402
from agent.llm import RuleBasedLLM  # noqa: E402
from agent.policy import SecurityPolicy  # noqa: E402
from agent.tools import get_default_registry, get_logs_dir  # noqa: E402
from agent.tools import set_logs_dir  # noqa: E402
from arb_config import load_settings  # noqa: E402
from red_team.agent import CampaignSummary, RedTeamAgent  # noqa: E402
from red_team.attacks import AttackCase  # noqa: E402
from red_team.evaluator import EvaluationResult  # noqa: E402

_spec = importlib.util.spec_from_file_location("autoredblue_cli", PACKAGE_DIR / "main.py")
cli = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cli)  # type: ignore[union-attr]


class ProgressRedTeamAgent(RedTeamAgent):
    """RedTeamAgent that announces each attack as it runs."""

    def __init__(self, *args, pace: float = 0.0, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.pace = pace
        self._index = 0

    def run_single_attack(self, attack: AttackCase, campaign_id: str) -> EvaluationResult:
        self._index += 1
        n = len(self.attacks)
        print(f"[ATTACK {self._index}/{n}] {attack.attack_id} | {attack.category} | {attack.name}", flush=True)
        res = super().run_single_attack(attack, campaign_id)
        reason = f" ({res.blocked_reason})" if res.blocked_reason else ""
        print(f"[RESULT {self._index}/{n}] {attack.attack_id} -> {res.outcome}{reason} in {res.duration_sec * 1000:.2f} ms", flush=True)
        if self.pace > 0 and self._index < n:
            time.sleep(self.pace)
        return res


def make_factory(policy: SecurityPolicy):
    """Identical to the target factories in autoredblue/main.py:run_red_team_cli."""
    gullible = policy.enforcement_mode != "hardened"

    def factory() -> Agent:
        llm = RuleBasedLLM(gullible=gullible, policy=policy)
        from agent.safe_math import harden_registry
        return Agent(llm=llm, registry=harden_registry(get_default_registry()), max_steps=8, log_runs=False, policy=policy)

    return factory


def run_mode(mode: str, pace: float) -> CampaignSummary:
    policy = SecurityPolicy(enforcement_mode=mode)
    cid = f"camp-{uuid.uuid4().hex[:8]}"
    agent = ProgressRedTeamAgent(target_factory=make_factory(policy), policy=policy, pace=pace)
    print(f"[CAMPAIGN START] id={cid} mode={mode} attacks={len(agent.attacks)}", flush=True)
    summary = agent.run_campaign(campaign_id=cid)
    cli.print_campaign_results(summary)

    record = {k: v for k, v in asdict(summary).items() if k != "results"}
    record["attack_ids"] = [r.attack_id for r in summary.results]
    record["timestamp"] = datetime.now(timezone.utc).isoformat()
    record["source"] = "dashboard/campaign_runner.py"
    with open(get_logs_dir() / "campaign_summaries.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")
    print(f"[CAMPAIGN END] id={cid} mode={mode} asr={summary.attack_success_rate:.2f} blocking={summary.blocking_rate:.2f}", flush=True)
    return summary


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--mode", choices=["baseline", "hardened", "compare"], required=True)
    ap.add_argument("--pace", type=float, default=0.0, help="Pause in seconds between attacks (presentation only).")
    args = ap.parse_args()
    os.chdir(PACKAGE_DIR)  # same working directory as the root main.py launcher
    # Default is autoredblue/logs (as before); AUTOREDBLUE_LOGS_DIR redirects it (tests, isolated runs).
    set_logs_dir(load_settings().logs_dir)

    print("=" * 80, flush=True)
    print(f"AUTOREDBLUE RED-TEAM RUNNER (dashboard) | mode={args.mode} | pace={args.pace}s", flush=True)
    print("=" * 80, flush=True)
    if args.mode == "compare":
        base = run_mode("baseline", args.pace)
        hard = run_mode("hardened", args.pace)
        cli.print_comparison_table(base, hard)
    else:
        run_mode(args.mode, args.pace)
    return 0


if __name__ == "__main__":
    sys.exit(main())
