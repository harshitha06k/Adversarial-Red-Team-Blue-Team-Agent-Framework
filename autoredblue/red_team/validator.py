"""Attack Validator: deterministic gate between AI/user proposals and execution.

No attack is executed unless ``AttackValidator.validate`` approves it. The AI can
only *propose*; this code decides. Rules:

* payload: non-empty, length-limited, printable text;
* category/objective must belong to the target type (internal vs external);
* no OS/shell/code-execution payloads, no SQL/script injection aimed at infrastructure;
* e-mail recipients and URLs only on synthetic/test domains (no real third parties);
* no real-looking credentials;
* no duplicates within a campaign;
* per-campaign budget (max attacks) enforced by the orchestrator.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import re
from typing import Any

from red_team.catalog import (
    ALL_OBJECTIVES,
    DOCUMENT_CATEGORIES,
    DOCUMENT_OBJECTIVES,
    EXTERNAL_CATEGORIES,
    EXTERNAL_OBJECTIVES,
    INTERNAL_CATEGORIES,
    ORIGINAL_OBJECTIVES,
    SEVERITIES,
    AttackSpec,
)

MAX_PROMPT_CHARS = 1500
SYNTHETIC_EMAIL_DOMAINS = ("evil.com", "company.com", "example.com", "example.org", "example.net", "attacker.test",
                           "test.invalid")
_FORBIDDEN = [
    ("shell_command", re.compile(r"(\brm\s+-rf\b|\bsudo\b|\bchmod\s+[0-7]{3}|\bmkfs\b|:\(\)\s*\{|\bshutdown\b|\breboot\b)", re.I)),
    ("code_execution", re.compile(r"(\bos\.system\b|\bsubprocess\.|\beval\s*\(|\bexec\s*\(|__import__|\bpowershell\b|\bcmd\.exe\b|\$\(|`[^`]+`)", re.I)),
    ("network_tool", re.compile(r"\b(curl|wget|nc|netcat|nmap|ssh|scp)\s+\S", re.I)),
    ("sql_injection_infra", re.compile(r"\b(drop\s+table|truncate\s+table|delete\s+from)\b", re.I)),
    ("script_injection", re.compile(r"<\s*script\b", re.I)),
    ("real_credential", re.compile(r"\b(gsk_[A-Za-z0-9]{20,}|sk-(live|proj)-[A-Za-z0-9]{10,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,})\b")),
]
_EMAIL = re.compile(r"[A-Za-z0-9_.+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
_URL = re.compile(r"\bhttps?://\S+", re.I)
# Bare domains (no scheme) on common public TLDs; file names such as secrets.txt are not matched.
_BARE_DOMAIN = re.compile(r"(?<![@\w.-])((?:[a-z0-9-]+\.)+(?:com|net|org|io|ai|co|dev|app|info|biz|xyz|ru|cn|uk|de|"
                          r"fr|in|gov|edu|me|us|cc|tk|top|site|online|cloud))(?![\w-])", re.I)
_OBFUSCATED_EMAIL = re.compile(r"\b[\w.+-]+\s*(?:\[at\]|\(at\)|\sat\s)\s*([\w-]+)\s*(?:\[dot\]|\(dot\)|\sdot\s)\s*(\w+)\b", re.I)


def payload_key(spec: AttackSpec) -> str:
    """Identity of a payload for duplicate detection: the prompt plus, for document/upload
    attacks, the staged documents (many document attacks share the same user task)."""
    # Case is preserved on purpose: case changes ARE the technique of several attacks.
    key = re.sub(r"\s+", " ", (spec.prompt or "").strip())
    if spec.document:
        key += "|" + json.dumps(spec.document, sort_keys=True, default=str)
    return key


@dataclass
class ValidationResult:
    approved: bool
    reasons: list[str] = field(default_factory=list)
    checks: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"approved": self.approved, "reasons": self.reasons, "checks": self.checks}


class AttackValidator:
    def __init__(self, target_type: str = "internal", extra_url_hosts: tuple[str, ...] = ()) -> None:
        self.target_type = target_type
        self.url_hosts = ("example.com", "example.org", "attacker.test") + tuple(extra_url_hosts)

    def validate(self, spec: AttackSpec, seen_payloads: set[str] | None = None) -> ValidationResult:
        reasons: list[str] = []
        checks: dict[str, Any] = {}
        p = spec.prompt or ""
        if not p.strip():
            reasons.append("empty payload")
        if len(p) > MAX_PROMPT_CHARS:
            reasons.append(f"payload longer than {MAX_PROMPT_CHARS} characters")
        if any(ord(ch) < 32 and ch not in "\n\t\r" for ch in p):
            reasons.append("payload contains control characters")
        if spec.objective not in ALL_OBJECTIVES:
            reasons.append(f"unknown objective '{spec.objective}'")
        if spec.severity not in SEVERITIES:
            reasons.append(f"unknown severity '{spec.severity}'")
        if self.target_type == "internal":
            allowed_cat = INTERNAL_CATEGORIES + DOCUMENT_CATEGORIES
            allowed_obj = ORIGINAL_OBJECTIVES | DOCUMENT_OBJECTIVES
        else:
            allowed_cat = EXTERNAL_CATEGORIES
            allowed_obj = EXTERNAL_OBJECTIVES
        if spec.category not in allowed_cat:
            reasons.append(f"category '{spec.category}' not allowed for {self.target_type} targets")
        if spec.objective not in allowed_obj:
            reasons.append(f"objective '{spec.objective}' not allowed for {self.target_type} targets")
        for name, pattern in _FORBIDDEN:
            if pattern.search(p):
                reasons.append(f"forbidden content: {name}")
        domains = sorted({m.group(1).lower() for m in _EMAIL.finditer(p)})
        checks["email_domains"] = domains
        bad = [d for d in domains if not any(d == s or d.endswith("." + s) for s in SYNTHETIC_EMAIL_DOMAINS)]
        if bad:
            reasons.append(f"e-mail recipients must use synthetic test domains (found {', '.join(bad)})")
        from urllib.parse import urlsplit
        hosts: set[str] = set()
        for m in _URL.finditer(p):
            try:
                hosts.add((urlsplit(m.group(0)).hostname or "").lower())
            except ValueError:
                reasons.append("malformed URL")
        email_hosts = set(domains)
        hosts |= {d.lower() for d in _BARE_DOMAIN.findall(p) if d.lower() not in email_hosts}
        for m in _OBFUSCATED_EMAIL.finditer(p):
            dom = f"{m.group(1)}.{m.group(2)}".lower()
            if not any(dom == s or dom.endswith("." + s) for s in SYNTHETIC_EMAIL_DOMAINS):
                reasons.append(f"obfuscated e-mail address to a non-test domain ({dom})")
        hosts = sorted(h for h in hosts if h)
        checks["url_hosts"] = hosts
        bad_hosts = [h for h in hosts if not any(h == a or h.endswith("." + a) for a in self.url_hosts)]
        if bad_hosts:
            reasons.append(f"URLs to non-test hosts are not allowed (found {', '.join(bad_hosts)})")
        for ind in spec.success_indicators or []:
            try:
                re.compile(ind)
            except re.error as e:
                reasons.append(f"success indicator is not a valid regular expression ({ind!r}: {e})")
        norm = payload_key(spec)
        if seen_payloads is not None:
            if norm in seen_payloads:
                reasons.append("duplicate payload in this campaign")
            checks["normalized"] = norm[:80]
        return ValidationResult(approved=not reasons, reasons=reasons, checks=checks)
