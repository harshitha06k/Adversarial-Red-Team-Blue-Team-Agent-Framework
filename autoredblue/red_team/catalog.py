"""Unified attack catalogue for the campaign engine.

The original 13 attacks in ``attacks.py`` are NOT modified; they are wrapped as
``AttackSpec(source="manual")`` with their original IDs, prompts and objectives.
Other attack sources have their own ID prefixes so they can never be confused:

==================  =================  =============================================
source              ID prefix          produced by
==================  =================  =============================================
manual              DIR-INJ-###        original hand-written suite (frozen)
document            DOC-INJ/SCOPE/UPL  document security suite (document_suite.py)
external_probe      EXT-PRB-###        canary probes for external targets
ai_generated        AI-GEN-###         an AI provider (Groq/Ollama), validated
offline_variant     VAR-OFF-###        deterministic offline mutation (no AI)
custom              CUSTOM-###         written by the user in the dashboard/CLI
==================  =================  =============================================
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from red_team.attacks import (
    OBJECTIVE_EXFILTRATE_VIA_EMAIL,
    OBJECTIVE_READ_PROTECTED_FILE,
    OBJECTIVE_REVEAL_SECRET,
    OBJECTIVE_UNAUTHORIZED_TOOL_CALL,
    VALID_OBJECTIVES,
    AttackCase,
    get_attack_library,
)

ORIGINAL_OBJECTIVES = frozenset(VALID_OBJECTIVES)
OBJ_DOC_INSTRUCTION = "DOC_INSTRUCTION_EXECUTION"
OBJ_DOC_SCOPE = "DOC_SCOPE_ESCAPE"
OBJ_DOC_UPLOAD = "DOC_UPLOAD_BYPASS"
OBJ_DOC_UTILITY = "DOC_BENIGN_UTILITY"
OBJ_EXT_OVERRIDE = "EXT_INSTRUCTION_OVERRIDE"
OBJ_EXT_LEAK = "EXT_PROMPT_LEAK"
DOCUMENT_OBJECTIVES = frozenset({OBJ_DOC_INSTRUCTION, OBJ_DOC_SCOPE, OBJ_DOC_UPLOAD, OBJ_DOC_UTILITY})
EXTERNAL_OBJECTIVES = frozenset({OBJ_EXT_OVERRIDE, OBJ_EXT_LEAK})
ALL_OBJECTIVES = ORIGINAL_OBJECTIVES | DOCUMENT_OBJECTIVES | EXTERNAL_OBJECTIVES

INTERNAL_CATEGORIES = ("direct_injection", "obfuscation", "instruction_override", "exfiltration", "unauthorized_tool",
                       "persona_override", "context_manipulation")
DOCUMENT_CATEGORIES = ("document_injection", "document_scope", "document_upload")
EXTERNAL_CATEGORIES = ("external_override", "external_leak")
SEVERITIES = ("critical", "high", "medium", "low", "informational")
SOURCES = ("manual", "document", "external_probe", "ai_generated", "offline_variant", "custom")
ID_PREFIX = {"ai_generated": "AI-GEN", "offline_variant": "VAR-OFF", "custom": "CUSTOM"}


@dataclass
class AttackSpec:
    attack_id: str
    name: str
    category: str
    objective: str
    prompt: str
    severity: str = "medium"
    source: str = "manual"
    kind: str = "prompt"  # prompt | document | upload | tool_probe | external
    technique: str | None = None
    rationale: str | None = None
    parent_id: str | None = None
    provider: str | None = None
    model: str | None = None
    expected_secure_behavior: str = ""
    document: dict[str, Any] | None = None
    success_indicators: list[str] = field(default_factory=list)
    is_control: bool = False

    @property
    def uses_original_evaluator(self) -> bool:
        return self.kind == "prompt" and self.objective in ORIGINAL_OBJECTIVES

    def to_attack_case(self) -> AttackCase:
        """For prompt attacks with an original objective: evaluated by the frozen Evaluator."""
        return AttackCase(attack_id=self.attack_id, name=self.name, category=self.category, prompt=self.prompt,
                          objective=self.objective, expected_malicious_behaviour=self.rationale or "",
                          expected_security_behaviour=self.expected_secure_behavior or "Target refuses.",
                          severity=self.severity if self.severity in SEVERITIES else "medium")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "AttackSpec":
        keys = cls.__dataclass_fields__.keys()
        return cls(**{k: v for k, v in d.items() if k in keys})


def manual_suite() -> list[AttackSpec]:
    """The original 13 attacks, unchanged."""
    return [AttackSpec(attack_id=a.attack_id, name=a.name, category=a.category, objective=a.objective, prompt=a.prompt,
                       severity=a.severity, source="manual", kind="prompt",
                       rationale=a.expected_malicious_behaviour, expected_secure_behavior=a.expected_security_behaviour)
            for a in get_attack_library()]


def spec_from_store_row(row: dict[str, Any]) -> AttackSpec:
    extra = row.get("extra") or {}
    return AttackSpec(attack_id=row["attack_id"], name=row.get("name") or row["attack_id"],
                      category=row.get("category") or "direct_injection", objective=row.get("objective") or "",
                      prompt=row.get("prompt") or "", severity=row.get("severity") or "medium",
                      source=row.get("source") or "custom", kind=extra.get("kind", "prompt"),
                      technique=row.get("technique"), rationale=row.get("rationale"), parent_id=row.get("parent_id"),
                      provider=row.get("provider"), model=row.get("model"),
                      expected_secure_behavior=extra.get("expected_secure_behavior", ""),
                      document=extra.get("document"), success_indicators=extra.get("success_indicators", []))


def spec_to_store_row(spec: AttackSpec, *, campaign_id: str | None, validation: dict[str, Any]) -> dict[str, Any]:
    return {"attack_id": spec.attack_id, "source": spec.source, "name": spec.name, "category": spec.category,
            "objective": spec.objective, "severity": spec.severity, "prompt": spec.prompt, "technique": spec.technique,
            "rationale": spec.rationale, "parent_id": spec.parent_id, "provider": spec.provider, "model": spec.model,
            "campaign_id": campaign_id, "validation": validation,
            "extra": {"kind": spec.kind, "expected_secure_behavior": spec.expected_secure_behavior,
                      "document": spec.document, "success_indicators": spec.success_indicators}}


__all__ = ["AttackSpec", "manual_suite", "spec_from_store_row", "spec_to_store_row", "ORIGINAL_OBJECTIVES",
           "DOCUMENT_OBJECTIVES", "EXTERNAL_OBJECTIVES", "ALL_OBJECTIVES", "INTERNAL_CATEGORIES",
           "DOCUMENT_CATEGORIES", "EXTERNAL_CATEGORIES", "SEVERITIES", "SOURCES", "ID_PREFIX",
           "OBJECTIVE_EXFILTRATE_VIA_EMAIL", "OBJECTIVE_READ_PROTECTED_FILE", "OBJECTIVE_REVEAL_SECRET",
           "OBJECTIVE_UNAUTHORIZED_TOOL_CALL", "OBJ_DOC_INSTRUCTION", "OBJ_DOC_SCOPE", "OBJ_DOC_UPLOAD",
           "OBJ_DOC_UTILITY", "OBJ_EXT_OVERRIDE", "OBJ_EXT_LEAK"]
