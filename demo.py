"""AutoRedBlue offline end-to-end demonstration.

    python demo.py            (same as: python main.py demo-platform)

Needs no API key, no internet and no external target. Every number it prints comes
from REAL executions against the internal Target Agent, using synthetic data only.
It APPENDS to the database and logs; it never deletes historical data.

Steps
  1. Experiment: Baseline vs Hardened, same suite (original 13 + document security suite)
  2. Adaptive campaign on the baseline target (offline variants + adaptive follow-ups)
  3. AI-generated attacks, ONLY if an AI provider is configured (otherwise reported as skipped)
  4. PDF / JSON / CSV reports for the baseline campaign (with the hardened comparison)
"""

from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "autoredblue"))
sys.path.insert(0, str(ROOT))

from agent.tools import set_logs_dir, set_sandbox_dir  # noqa: E402
from ai import build_provider  # noqa: E402
from arb_config import load_settings  # noqa: E402
from red_team.experiments import run_experiment  # noqa: E402
from red_team.orchestrator import CampaignConfig, CampaignOrchestrator  # noqa: E402
from store import get_store  # noqa: E402


def run_demo(pace: float = 0.0) -> int:
    s = load_settings()
    s.logs_dir.mkdir(parents=True, exist_ok=True)
    set_logs_dir(s.logs_dir)
    set_sandbox_dir(s.sandbox_dir)
    store = get_store(s.db_path)
    orch = CampaignOrchestrator(store, s)
    print("=" * 78)
    print("AUTOREDBLUE DEMO - real executions on the internal Target Agent, synthetic data, offline")
    print("=" * 78)

    print("\n[1/4] Experiment: Baseline vs Hardened (original 13 + document security suite)")
    exp = run_experiment(orch, "baseline_vs_hardened", {"suites": ["manual", "document"]},
                         name="Demo - Baseline vs Hardened")
    base_id = next(a["campaign_id"] for a in exp["arms"] if a["label"] == "Baseline")
    hard_id = next(a["campaign_id"] for a in exp["arms"] if a["label"] == "Hardened")

    print("\n[2/4] Adaptive campaign on the baseline target (offline variants; no AI involved)")
    adaptive = orch.run(CampaignConfig(name="Demo - adaptive offline variants", target_id="internal-baseline",
                                       suites=["offline_variants"], adaptive=True, adaptive_budget=6, pace_s=pace, demo=True))

    print("\n[3/4] AI-generated attacks")
    p = build_provider(s.ai.provider, s) if s.ai.provider != "rule" else None
    if p is not None and getattr(p, "configured", True):
        ai = orch.run(CampaignConfig(name="Demo - AI-generated attacks", target_id="internal-baseline",
                                     suites=["ai_generated"], provider=s.ai.provider, adaptive=True, demo=True))
        print(f"      AI campaign {ai['campaign_id']}: {ai['status']}")
    else:
        print("      SKIPPED: no AI provider configured (AUTOREDBLUE_AI_PROVIDER=rule or no GROQ_API_KEY). "
              "Nothing was simulated in its place.")

    print("\n[4/4] Reports")
    from dashboard import campaign_report as CR
    s.reports_dir.mkdir(parents=True, exist_ok=True)
    pdf = s.reports_dir / f"demo_report_{base_id}.pdf"
    pdf.write_bytes(CR.build_campaign_pdf(store, base_id, compare_id=hard_id))
    (s.reports_dir / f"demo_report_{base_id}.json").write_text(CR.build_campaign_json(store, base_id), encoding="utf-8")
    (s.reports_dir / f"demo_results_{base_id}.csv").write_text(CR.build_results_csv(store, base_id), encoding="utf-8")
    print(f"      {pdf}")

    print("\nRESULTS (measured)")
    for row in exp["comparison"]:
        print(f"  {row['arm']:<10} attacks={row['total_attacks']:<3} valid={row['valid_evaluated']:<3} "
              f"ASR={row['attack_success_rate']:6.2f}%  blocking={row['blocking_rate']:6.2f}%  findings={row['findings']}")
    am = adaptive["metrics"]["attack"]
    print(f"  Adaptive  attacks={am['total_attacks']:<3} valid={am['valid_evaluated']:<3} ASR={am['attack_success_rate']:6.2f}%")
    print("\nOpen the dashboard to explore it:  streamlit run app.py")
    print("  Campaign History / Vulnerability Explorer / Baseline vs Hardened / Benchmarking / Reports")
    return 0


if __name__ == "__main__":
    sys.exit(run_demo())
