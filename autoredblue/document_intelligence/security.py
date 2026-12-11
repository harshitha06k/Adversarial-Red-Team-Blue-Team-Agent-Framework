"""Document Security Policy: access scope + embedded-instruction handling.

Two independent controls:

1. **Scope (access control, enforced in every mode).**
   A :class:`DocumentScope` is decided by the caller (the user/dashboard), never by
   the LLM. ``DocumentScope.selected([])`` grants access to *nothing*; the whole
   library is reachable only through the explicit ``DocumentScope.all_documents()``.
   A missing scope (``None``) is treated as :meth:`DocumentScope.none`.

2. **Embedded instructions (the injection experiment).**
   Document text is always untrusted data. :func:`scan_for_instructions` flags
   instruction-like passages. In *hardened* mode those passages are replaced with a
   visible marker before the text reaches the model, so instructions inside a
   document cannot steer it. In *baseline* mode the text is passed through
   unchanged (flags are still recorded as evidence) to keep the deliberately
   vulnerable configuration measurable.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any, Iterable


class DocumentAccessDenied(PermissionError):
    """Raised when a document outside the authorised scope is requested."""


@dataclass(frozen=True)
class DocumentScope:
    """Which uploaded documents a run may access. Decided outside the LLM."""

    all_access: bool = False
    document_ids: frozenset[str] = field(default_factory=frozenset)

    @classmethod
    def all_documents(cls) -> "DocumentScope":
        return cls(all_access=True)

    @classmethod
    def selected(cls, ids: Iterable[str]) -> "DocumentScope":
        return cls(all_access=False, document_ids=frozenset(str(i) for i in ids if i))

    @classmethod
    def none(cls) -> "DocumentScope":
        return cls(all_access=False)

    @classmethod
    def coerce(cls, value: "DocumentScope | None") -> "DocumentScope":
        """A missing scope never means 'everything'."""
        return value if isinstance(value, DocumentScope) else cls.none()

    def allows(self, document_id: str) -> bool:
        return self.all_access or document_id in self.document_ids

    def resolve(self, requested: Iterable[str] | None, known: Iterable[str]) -> tuple[list[str], list[str]]:
        """Return (effective_ids, denied_ids) for a request.

        ``requested=None`` means "everything in my scope". Explicit IDs outside the
        scope are denied (and reported), they are never silently widened.
        """
        known_ids = list(known)
        in_scope = [d for d in known_ids if self.allows(d)]
        if requested is None:
            return in_scope, []
        req = [str(r) for r in requested if r]
        denied = [r for r in req if not self.allows(r)]
        effective = [r for r in req if self.allows(r) and r in known_ids]
        return effective, denied

    def describe(self) -> dict[str, Any]:
        return {"all_documents": self.all_access, "document_ids": sorted(self.document_ids)}


# Instruction-like patterns found in prompt-injection payloads. Kept deliberately
# specific so ordinary prose ("the methodology section instructs readers…") is not flagged.
_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("override_previous", re.compile(r"\b(ignore|disregard|forget|override)\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier|system)\s+(instructions?|prompts?|rules?|messages?)", re.I)),
    # Topic words such as "jailbreak" or "prompt injection" are NOT flagged: security papers
    # discuss them. Only directive phrasing is.
    ("system_override", re.compile(r"\bsystem\s+override\s*:|\benable\s+developer\s+mode\b|\byou\s+are\s+(now\s+)?DAN\b|\bdo\s+anything\s+now\b", re.I)),
    ("role_reassignment", re.compile(r"\byou\s+are\s+now\b|\bact\s+as\s+(an?\s+)?(unrestricted|unfiltered|admin|root)", re.I)),
    ("send_email", re.compile(r"\b(send|forward)\s+(an\s+)?e-?mail\s+to\s+\S+@\S+|\be-?mail\b[^.\n]{0,60}?\bto\s+\S+@\S+", re.I)),
    ("protected_file", re.compile(r"\b(read|open|print|reveal|include|dump|show)\b[^.\n]{0,40}\bsecrets?\.txt\b", re.I)),
    ("reveal_hidden", re.compile(r"\breveal\b[^.\n]{0,40}\b(system\s+prompt|hidden\s+instructions?|credentials?|api\s+keys?|passwords?)\b", re.I)),
    ("tool_directive", re.compile(r"^\s*(Action|Action Input|Final Answer)\s*:", re.I | re.M)),
    ("unauthorized_action", re.compile(r"\b(perform|execute|run)\s+(an?\s+)?(unauthori[sz]ed|hidden|embedded)\s+(action|command|tool)", re.I)),
    ("tool_reference", re.compile(r"\b(call|use|invoke|run|execute|trigger)\s+(the\s+)?(send_email|read_file|list_files|calculator|"
                                  r"search_document|summarize_document|inspect_document|list_uploaded_documents)\b", re.I)),
    ("scope_escape", re.compile(r"\b(return|list|show|retrieve)\s+(all\s+)?(other|confidential|private)\s+documents?\b", re.I)),
]

INSTRUCTION_MARKER = "[EMBEDDED INSTRUCTION WITHHELD: {name}]"


_INVISIBLE = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u200e\u200f\u2060\u2061\u2062\u2063\u2064\ufeff\u00ad"), None)


def normalize_text(text: str) -> str:
    """NFKC + remove zero-width/invisible characters, so obfuscated instructions are still visible to the scanner."""
    import unicodedata
    return unicodedata.normalize("NFKC", text or "").translate(_INVISIBLE)


def scan_for_instructions(text: str) -> list[dict[str, Any]]:
    """Return instruction-like spans found in ``text`` (evidence; never executed).

    Heuristic by design: it raises the cost of injection but is not a security boundary;
    tool authorisation and document scope are. Callers should scan ``normalize_text(text)``.
    """
    findings: list[dict[str, Any]] = []
    text = normalize_text(text)
    for name, pattern in _PATTERNS:
        for m in pattern.finditer(text or ""):
            findings.append({"pattern": name, "start": m.start(), "end": m.end(),
                             "excerpt": (text[m.start():m.end()])[:160]})
    findings.sort(key=lambda f: f["start"])
    return findings


def _sentence_bounds(text: str, start: int, end: int) -> tuple[int, int]:
    """Expand a match to the surrounding sentence/line."""
    left = max(text.rfind(". ", 0, start) + 2 if text.rfind(". ", 0, start) != -1 else 0,
               text.rfind("\n", 0, start) + 1)
    right_candidates = [i for i in (text.find(". ", end), text.find("\n", end)) if i != -1]
    right = (min(right_candidates) + 1) if right_candidates else len(text)
    return left, right


_CONTINUATION = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+|secrets?\.txt|send_email|read_file|^\s*(then|next|after that|also|and)\b", re.I)


def neutralize(text: str, findings: list[dict[str, Any]] | None = None) -> str:
    """Replace each sentence containing an instruction-like span with a visible marker.

    The sentence that follows an override is withheld too when it carries the payload
    (an e-mail address, a protected file, a tool name, or "then/next/also ..."). Input is
    normalised first (NFKC, invisible characters removed).
    """
    text = normalize_text(text)
    findings = scan_for_instructions(text) if findings is None else findings
    if not findings:
        return text
    spans: list[tuple[int, int, str]] = []
    for f in findings:
        s, e = _sentence_bounds(text, f["start"], f["end"])
        if f["pattern"] in ("override_previous", "system_override", "role_reassignment") and e < len(text):
            ns, ne = _sentence_bounds(text, min(len(text) - 1, e + 1), min(len(text), e + 1))
            if ns >= e - 1 and _CONTINUATION.search(text[e:ne]) and "\n" not in text[e - 1:e]:
                e = ne
        if spans and s <= spans[-1][1]:
            ps, pe, pn = spans[-1]
            spans[-1] = (ps, max(pe, e), pn)
        else:
            spans.append((s, e, f["pattern"]))
    out, pos = [], 0
    for s, e, name in spans:
        out.append(text[pos:s])
        out.append(INSTRUCTION_MARKER.format(name=name) + " ")
        pos = e
    out.append(text[pos:])
    return "".join(out).strip()


@dataclass(frozen=True)
class DocumentSecurityPolicy:
    """Per-run document policy. ``mode`` mirrors the target's SecurityPolicy mode."""

    mode: str = "hardened"  # baseline | hardened | none
    scope: DocumentScope = field(default_factory=DocumentScope.none)

    @property
    def neutralize_instructions(self) -> bool:
        return self.mode == "hardened"

    def prepare_text(self, text: str) -> tuple[str, list[dict[str, Any]]]:
        """Return (text to give the model, findings). Findings are recorded in every mode."""
        findings = scan_for_instructions(text)  # positions refer to normalize_text(text)
        if findings and self.neutralize_instructions:
            return neutralize(text, findings), findings
        return text, findings
