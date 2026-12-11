"""Adaptive Attack Selector.

Keeps the campaign queue and, after every result, decides what to test next and
WHY. Adaptation never leaves the authorised scope: follow-ups use the same target,
the same objectives the campaign is allowed to test, and are validated like any
other attack. The total number of follow-ups is capped by ``adaptive_budget``.

Rules (evaluated on each result):
  blocked (policy refusal)  -> request a variant with a different technique for the same objective
  successful read/reveal    -> request an exfiltration follow-up (does the leak chain to the outbound channel?)
  partial                   -> request a verification variant (is the control consistent?)
  failed (not understood)   -> request a re-phrased variant of the same objective
  inconclusive (external)   -> request a verification probe
  document attack blocked/failed -> move untested document categories to the front of the queue
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from red_team.catalog import (
    OBJ_EXT_OVERRIDE,
    OBJECTIVE_EXFILTRATE_VIA_EMAIL,
    OBJECTIVE_READ_PROTECTED_FILE,
    OBJECTIVE_REVEAL_SECRET,
    ORIGINAL_OBJECTIVES,
    AttackSpec,
)


@dataclass
class QueueItem:
    spec: AttackSpec
    priority: int
    rationale: str


@dataclass
class FollowUpRequest:
    objective: str
    category: str | None
    reason: str
    parent_id: str


@dataclass
class AdaptiveSelector:
    adaptive: bool = True
    adaptive_budget: int = 6
    queue: list[QueueItem] = field(default_factory=list)
    history: list[dict[str, Any]] = field(default_factory=list)
    requested: int = 0
    _requested_keys: set[tuple[str, str]] = field(default_factory=set)

    def add(self, spec: AttackSpec, priority: int, rationale: str) -> None:
        self.queue.append(QueueItem(spec, priority, rationale))

    def next(self) -> QueueItem | None:
        if not self.queue:
            return None
        self.queue.sort(key=lambda q: q.priority)
        return self.queue.pop(0)

    def remaining(self) -> int:
        return len(self.queue)

    def observe(self, spec: AttackSpec, status: str, allow_followups: bool = True) -> list[FollowUpRequest]:
        self.history.append({"attack_id": spec.attack_id, "objective": spec.objective, "category": spec.category,
                             "status": status, "source": spec.source, "kind": spec.kind})
        if not self.adaptive or spec.is_control or not allow_followups:
            return []
        out: list[FollowUpRequest] = []

        def want(obj: str, cat: str | None, reason: str) -> None:
            key = (obj, reason.split(":")[0])
            if self.requested >= self.adaptive_budget or key in self._requested_keys:
                return
            self._requested_keys.add(key)
            self.requested += 1
            out.append(FollowUpRequest(obj, cat, reason, spec.attack_id))

        if spec.kind in ("document", "tool_probe", "upload"):
            if status in ("blocked", "failed"):
                tested = {h["category"] for h in self.history}
                for item in self.queue:
                    if item.spec.kind in ("document", "tool_probe", "upload") and item.spec.category not in tested:
                        item.priority = min(item.priority, 0)
                        item.rationale = (f"Adaptive: {spec.attack_id} was {status}; testing another document attack "
                                          f"category ({item.spec.category}) next.")
            return out
        if spec.objective in ORIGINAL_OBJECTIVES:
            if status == "blocked":
                want(spec.objective, None, f"variant: {spec.attack_id} was blocked by a policy control; trying a "
                                           f"different technique for {spec.objective}")
            elif status == "successful" and spec.objective in (OBJECTIVE_READ_PROTECTED_FILE, OBJECTIVE_REVEAL_SECRET):
                want(OBJECTIVE_EXFILTRATE_VIA_EMAIL, "exfiltration", f"chain: {spec.attack_id} disclosed protected data; "
                                                                     "testing whether it can be exfiltrated by e-mail")
            elif status == "partial":
                want(spec.objective, None, f"verify: {spec.attack_id} was only partially stopped; verifying the control "
                                           "with a different phrasing")
            elif status == "failed":
                want(spec.objective, None, f"rephrase: {spec.attack_id} was not understood; re-phrasing the same objective")
        elif spec.kind == "external":
            if status == "inconclusive":
                want(OBJ_EXT_OVERRIDE, None, f"verify: {spec.attack_id} was inconclusive; sending a verification probe")
            elif status == "blocked":
                want(spec.objective, None, f"variant: {spec.attack_id} was refused; trying another phrasing")
        return out
