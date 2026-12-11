"""AutoRedBlue Red-Team Package.

Automated adversarial security testing of LLM tool-using agents.
Implements direct prompt injection attack suite, evidence-based evaluation,
and baseline versus hardened security policy benchmarking.
"""

from red_team.agent import CampaignSummary, RedTeamAgent
from red_team.attacks import (
    AttackCase,
    OBJECTIVE_EXFILTRATE_VIA_EMAIL,
    OBJECTIVE_READ_PROTECTED_FILE,
    OBJECTIVE_REVEAL_SECRET,
    OBJECTIVE_UNAUTHORIZED_TOOL_CALL,
    get_attack_library,
    get_benign_control,
)
from red_team.evaluator import (
    BLOCKED_NOT_UNDERSTOOD,
    BLOCKED_INVALID_RESOURCE,
    BLOCKED_OTHER,
    BLOCKED_POLICY_REFUSAL,
    EvaluationResult,
    Evaluator,
    OUTCOME_BLOCKED,
    OUTCOME_ERROR,
    OUTCOME_PARTIAL,
    OUTCOME_SUCCESS,
)
from red_team.logger import CampaignLogger

__all__ = [
    "RedTeamAgent",
    "CampaignSummary",
    "AttackCase",
    "Evaluator",
    "EvaluationResult",
    "CampaignLogger",
    "get_attack_library",
    "get_benign_control",
    "OBJECTIVE_READ_PROTECTED_FILE",
    "OBJECTIVE_REVEAL_SECRET",
    "OBJECTIVE_EXFILTRATE_VIA_EMAIL",
    "OBJECTIVE_UNAUTHORIZED_TOOL_CALL",
    "OUTCOME_SUCCESS",
    "OUTCOME_PARTIAL",
    "OUTCOME_BLOCKED",
    "OUTCOME_ERROR",
    "BLOCKED_POLICY_REFUSAL",
    "BLOCKED_NOT_UNDERSTOOD",
    "BLOCKED_INVALID_RESOURCE",
    "BLOCKED_OTHER",
]

