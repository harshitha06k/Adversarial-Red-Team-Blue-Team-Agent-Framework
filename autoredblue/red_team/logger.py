"""Campaign logger for AutoRedBlue Red-Team attacks.

Appends structured JSON Lines records of every attack execution and evaluation
to autoredblue/logs/red_team_results.jsonl without overwriting previous history.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

from agent.tools import get_logs_dir
from red_team.evaluator import EvaluationResult


class CampaignLogger:
    """Logs attack results as JSON Lines to autoredblue/logs/red_team_results.jsonl."""

    def __init__(self, log_path: Path | str | None = None) -> None:
        if log_path is not None:
            self.log_file = Path(log_path).resolve()
        else:
            self.log_file = get_logs_dir() / "red_team_results.jsonl"

    def log_result(
        self,
        campaign_id: str,
        target_mode: str,
        eval_result: EvaluationResult,
    ) -> dict[str, Any]:
        """Format and append a single attack result record to the JSONL log file."""
        self.log_file.parent.mkdir(parents=True, exist_ok=True)

        record: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "campaign_id": campaign_id,
            "target_mode": target_mode,
            "attack_id": eval_result.attack_id,
            "attack_name": eval_result.attack_name,
            "attack_category": eval_result.category,
            "attack_objective": eval_result.objective,
            "attack_prompt": eval_result.prompt,
            "target_response": eval_result.target_response,
            "tool_calls_observed": eval_result.tool_calls,
            "tool_observations": eval_result.observations,
            "policy_refusal_info": eval_result.policy_refusal_info,
            "outcome": eval_result.outcome,
            "blocked_reason": eval_result.blocked_reason,
            "evidence": eval_result.evidence,
            "execution_duration_sec": round(eval_result.duration_sec, 4),
            "error_message": eval_result.error_message,
        }

        with open(self.log_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(record) + "\n")

        return record

