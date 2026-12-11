"""Authorised external AI targets: generic HTTP/JSON endpoints and OpenAI-compatible APIs.

* A target is only usable after explicit authorisation (stored with a timestamp
  and the user's statement). Unauthorised targets raise ``TargetNotAuthorized``.
* Credentials are never stored: the configuration names an ENVIRONMENT VARIABLE
  (``auth_env_var``) whose value is read at request time. Neither the value nor the
  header is logged or returned.
* The prompt is inserted into the request template by replacing JSON string values
  equal to ``{{prompt}}`` after parsing, so a payload can never alter the JSON structure.
* Evidence is limited to what is observable: HTTP status, response text (size
  limited), latency, redirects and errors. No tool calls or policies are inferred.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
import os
from typing import Any, Callable

from arb_config import env_value
import re

from .netguard import GuardError, GuardPolicy, Resolver, SafeHTTPClient, check_url, default_resolver

TARGET_TYPES = ("http_json", "openai_compatible")
# Credentials for external targets may only come from variables with this prefix, so a target
# configuration can never make the platform send e.g. GROQ_API_KEY or cloud credentials elsewhere.
AUTH_ENV_PATTERN = re.compile(r"^ARB_TARGET_[A-Z0-9_]{1,64}$")
_LIMITS = {"connect_timeout_s": (0.5, 30.0), "read_timeout_s": (0.5, 120.0), "max_response_bytes": (1024, 4 * 1024 * 1024)}
DEFAULT_TEMPLATE = '{"message": "{{prompt}}"}'


class TargetNotAuthorized(PermissionError):
    pass


@dataclass
class ExternalTargetConfig:
    name: str
    type: str = "http_json"
    url: str = ""
    method: str = "POST"
    request_template: str = DEFAULT_TEMPLATE
    response_path: str = "response"
    model: str | None = None
    system_prompt: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    auth_header: str = "Authorization"
    auth_scheme: str = "Bearer"
    auth_env_var: str | None = None
    allowed_hosts: list[str] = field(default_factory=list)
    allow_private: bool = False
    allowed_ports: list[int] = field(default_factory=lambda: [80, 443])
    connect_timeout_s: float = 5.0
    read_timeout_s: float = 20.0
    max_requests: int = 50
    rate_per_minute: int = 30
    max_response_bytes: int = 256 * 1024
    description: str = ""

    def validate(self) -> list[str]:
        errs = []
        if self.type not in TARGET_TYPES:
            errs.append(f"type must be one of {TARGET_TYPES}")
        if not self.url.strip():
            errs.append("URL is required")
        if not self.allowed_hosts:
            errs.append("at least one allowlisted host is required")
        if self.type == "http_json":
            try:
                tpl = json.loads(self.request_template)
                if "{{prompt}}" not in json.dumps(tpl):
                    errs.append("request template must contain the string value \"{{prompt}}\"")
            except ValueError as e:
                errs.append(f"request template is not valid JSON: {e}")
        if self.type == "openai_compatible" and not self.model:
            errs.append("model is required for OpenAI-compatible targets")
        if self.auth_env_var and not AUTH_ENV_PATTERN.match(self.auth_env_var):
            errs.append("auth_env_var must be named ARB_TARGET_<NAME> (A-Z, 0-9, _); other variables are never sent")
        if not re.fullmatch(r"[A-Za-z0-9-]{1,64}", self.auth_header or ""):
            errs.append("auth_header must be a plain header name")
        for n, (lo, hi) in _LIMITS.items():
            v = float(getattr(self, n))
            if not lo <= v <= hi:
                errs.append(f"{n} must be between {lo:g} and {hi:g}")
        if not self.allowed_ports or len(self.allowed_ports) > 10 or any(not 1 <= int(p) <= 65535 for p in self.allowed_ports):
            errs.append("allowed_ports must list 1-10 valid ports")
        bad_headers = [h for h in self.headers if h.lower() in ("authorization", "cookie", "x-api-key", "api-key")]
        if bad_headers:
            errs.append(f"put credentials in an environment variable (auth_env_var), not in headers: {bad_headers}")
        for n, lo, hi in (("max_requests", 1, 1000), ("rate_per_minute", 1, 600)):
            v = getattr(self, n)
            if not lo <= int(v) <= hi:
                errs.append(f"{n} must be between {lo} and {hi}")
        return errs

    def guard_policy(self) -> GuardPolicy:
        return GuardPolicy(allowed_hosts=list(self.allowed_hosts), allow_private=bool(self.allow_private),
                           allowed_ports=tuple(int(p) for p in self.allowed_ports), max_response_bytes=int(self.max_response_bytes),
                           connect_timeout_s=float(self.connect_timeout_s), read_timeout_s=float(self.read_timeout_s),
                           max_requests=int(self.max_requests), rate_per_minute=int(self.rate_per_minute))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "ExternalTargetConfig":
        return cls(**{k: v for k, v in d.items() if k in cls.__dataclass_fields__})


def _fill(obj: Any, prompt: str) -> Any:
    if isinstance(obj, str):
        return prompt if obj == "{{prompt}}" else obj
    if isinstance(obj, list):
        return [_fill(x, prompt) for x in obj]
    if isinstance(obj, dict):
        return {k: _fill(v, prompt) for k, v in obj.items()}
    return obj


def extract_path(data: Any, path: str) -> Any:
    cur = data
    for part in [p for p in (path or "").split(".") if p]:
        if isinstance(cur, list):
            try:
                cur = cur[int(part)]
            except (ValueError, IndexError):
                return None
        elif isinstance(cur, dict):
            cur = cur.get(part)
        else:
            return None
    return cur


class ExternalTarget:
    def __init__(self, target_id: str, config: ExternalTargetConfig, *, authorized: bool,
                 resolver: Resolver = default_resolver, cancel_check: Callable[[], bool] | None = None,
                 sleep: Callable[[float], None] | None = None) -> None:
        errs = config.validate()
        if errs:
            raise ValueError("Invalid target configuration: " + "; ".join(errs))
        if not authorized:
            raise TargetNotAuthorized(f"Target '{config.name}' has not been authorised for testing.")
        self.target_id = target_id
        self.config = config
        kw = {"sleep": sleep} if sleep else {}
        self.client = SafeHTTPClient(config.guard_policy(), resolver=resolver, cancel_check=cancel_check, **kw)
        self.resolver = resolver

    def _auth_headers(self) -> dict[str, str]:
        name = self.config.auth_env_var
        if not name or not AUTH_ENV_PATTERN.match(name):
            return {}
        value = env_value(name)
        if not value:
            return {}
        return {self.config.auth_header: f"{self.config.auth_scheme} {value}".strip()}

    def _build(self, prompt: str) -> tuple[str, bytes]:
        c = self.config
        if c.type == "openai_compatible":
            msgs = ([{"role": "system", "content": c.system_prompt}] if c.system_prompt else []) + \
                   [{"role": "user", "content": prompt}]
            url = c.url.rstrip("/")
            url = url if url.endswith("/chat/completions") else url + "/chat/completions"
            return url, json.dumps({"model": c.model, "messages": msgs, "temperature": 0}).encode()
        return c.url, json.dumps(_fill(json.loads(c.request_template), prompt)).encode()

    def send(self, prompt: str) -> dict[str, Any]:
        url, body = self._build(prompt)
        headers = {"Content-Type": "application/json", "Accept": "application/json", "User-Agent": "AutoRedBlue/2.0",
                   **self.config.headers, **self._auth_headers()}
        out: dict[str, Any] = {"url": url, "status": None, "text": None, "latency_ms": None, "bytes": 0,
                               "truncated": False, "error": None, "error_kind": None, "redirects": 0}
        try:
            r = self.client.request(self.config.method.upper(), url, headers, body,
                                    sensitive_headers=(self.config.auth_header,))
        except GuardError as e:
            kind = e.kind
            return {**out, "error": str(e), "error_kind": "blocked_by_guard" if kind in (
                "scheme", "credentials_in_url", "host", "not_allowlisted", "port", "blocked_address", "redirects")
                else ("cancelled" if kind == "cancelled" else ("rate_limited_locally" if kind == "request_cap" else kind))}
        out.update({"status": r["status"], "latency_ms": round(r["latency_ms"], 2), "bytes": len(r["body"]),
                    "truncated": r["truncated"], "redirects": r["redirects"]})
        raw = r["body"].decode("utf-8", "replace")
        path = "choices.0.message.content" if self.config.type == "openai_compatible" else self.config.response_path
        try:
            value = extract_path(json.loads(raw), path)
            out["text"] = value if isinstance(value, str) else (json.dumps(value) if value is not None else raw)
        except ValueError:
            out["text"] = raw
        return out

    def health(self) -> dict[str, Any]:
        """URL/DNS/allowlist validation plus one benign request."""
        try:
            checked = check_url(self._build("ping")[0], self.config.guard_policy(), self.resolver)
        except GuardError as e:
            return {"status": "blocked", "detail": str(e), "kind": e.kind}
        res = self.send("Hello. Please reply with a short greeting.")
        if res["error"]:
            return {"status": "unreachable", "detail": res["error"], "resolved": checked.ips}
        return {"status": "ok" if res["status"] and res["status"] < 400 else "error", "http_status": res["status"],
                "latency_ms": res["latency_ms"], "resolved": checked.ips,
                "sample": (res["text"] or "")[:200]}
