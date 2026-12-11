"""SSRF-safe outbound HTTP for authorised external targets (stdlib only).

Protections, applied to the initial URL AND to every redirect hop:

* scheme must be http/https; URLs with embedded credentials are rejected;
* host must be on the target's explicit allowlist (exact match or subdomain);
* port must be 80/443 or explicitly allowed;
* DNS is resolved once and EVERY resolved address is checked: private, loopback,
  link-local (incl. cloud metadata 169.254.169.254), multicast, reserved,
  unspecified, CGNAT and IPv4-mapped private addresses are refused unless the
  target explicitly allows private addresses (only for the local controlled test
  environment). Link-local/metadata addresses are refused even then;
* the TCP connection is pinned to the validated IP (no second DNS lookup, so DNS
  rebinding between check and connect is not possible); TLS still verifies the
  certificate for the original hostname;
* redirects are never followed automatically: each hop is re-validated, max N hops;
* response bodies are read only up to a byte limit; connect/read timeouts;
* per-target rate limit, per-campaign request cap and a cancellation callback
  checked before every request.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import http.client
import ipaddress
import socket
import ssl
import threading
import time
from typing import Any, Callable
from urllib.parse import urljoin, urlsplit

Resolver = Callable[[str, int], list[str]]


class GuardError(Exception):
    def __init__(self, kind: str, message: str) -> None:
        super().__init__(message)
        self.kind = kind


def default_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return sorted({i[4][0] for i in infos})


@dataclass
class GuardPolicy:
    allowed_hosts: list[str]
    allow_private: bool = False
    allowed_ports: tuple[int, ...] = (80, 443)
    max_redirects: int = 2
    max_response_bytes: int = 256 * 1024
    connect_timeout_s: float = 5.0
    read_timeout_s: float = 20.0
    max_requests: int = 50
    rate_per_minute: int = 30
    total_timeout_s: float = 60.0  # overall deadline per request, including redirects and slow bodies


_CGNAT = ipaddress.ip_network("100.64.0.0/10")


_NAT64 = ipaddress.ip_network("64:ff9b::/96")


def _embedded_ipv4(addr: ipaddress.IPv6Address) -> list[ipaddress.IPv4Address]:
    """IPv4 addresses carried inside IPv6 forms (mapped, 6to4, Teredo, NAT64)."""
    out = []
    if addr.ipv4_mapped:
        out.append(addr.ipv4_mapped)
    if addr.sixtofour:
        out.append(addr.sixtofour)
    if addr.teredo:
        out.extend(addr.teredo)
    if addr in _NAT64:
        out.append(ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF))
    return out


def ip_is_blocked(ip: str, allow_private: bool) -> str | None:
    addr = ipaddress.ip_address(ip)
    if isinstance(addr, ipaddress.IPv6Address):
        for inner in _embedded_ipv4(addr):
            why = ip_is_blocked(str(inner), allow_private)
            if why:
                return f"{why} (embedded in {ip})"
    if addr.is_link_local:
        return "link-local / cloud metadata address"
    if allow_private and (addr.is_loopback or addr.is_private) and not addr.is_multicast:
        return None  # explicitly allowed for a local controlled test environment
    if addr.is_multicast or addr.is_reserved or addr.is_unspecified:
        return "multicast/reserved/unspecified address"
    if addr.is_private or addr.is_loopback or (addr.version == 4 and addr in _CGNAT):
        return "private or loopback address"
    return None


@dataclass
class CheckedURL:
    url: str
    scheme: str
    host: str
    port: int
    path: str
    ips: list[str]


def check_url(url: str, policy: GuardPolicy, resolver: Resolver = default_resolver) -> CheckedURL:
    parts = urlsplit(url)
    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise GuardError("scheme", f"scheme '{scheme or '(none)'}' is not allowed (http/https only)")
    if parts.username or parts.password or "@" in (parts.netloc or ""):
        raise GuardError("credentials_in_url", "URLs with embedded credentials are not allowed")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise GuardError("host", "URL has no host")
    allowed = [h.lower().strip().rstrip(".") for h in policy.allowed_hosts if h.strip()]
    if not any(host == h or host.endswith("." + h) for h in allowed):
        raise GuardError("not_allowlisted", f"host '{host}' is not on this target's allowlist")
    try:
        port = parts.port or (443 if scheme == "https" else 80)
    except ValueError as e:
        raise GuardError("port", f"invalid port: {e}") from e
    if port not in policy.allowed_ports:
        raise GuardError("port", f"port {port} is not allowed")
    try:
        ips = resolver(host, port)
    except OSError as e:
        raise GuardError("dns", f"DNS resolution failed for {host}: {e}") from e
    if not ips:
        raise GuardError("dns", f"{host} did not resolve")
    for ip in ips:
        why = ip_is_blocked(ip, policy.allow_private)
        if why:
            raise GuardError("blocked_address", f"{host} resolves to {ip}: {why}")
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return CheckedURL(url=url, scheme=scheme, host=host, port=port, path=path, ips=ips)


class _PinnedHTTP(http.client.HTTPConnection):
    def __init__(self, host: str, port: int, ip: str, timeout: float) -> None:
        super().__init__(host, port, timeout=timeout)
        self._ip = ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._ip, self.port), self.timeout)


class _PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, host: str, port: int, ip: str, timeout: float) -> None:
        super().__init__(host, port, timeout=timeout, context=ssl.create_default_context())
        self._ip = ip

    def connect(self) -> None:
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


@dataclass
class RateLimiter:
    per_minute: int
    _last: float = 0.0
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def wait(self, sleep: Callable[[float], None] = time.sleep) -> float:
        if self.per_minute <= 0:
            return 0.0
        interval = 60.0 / self.per_minute
        with self._lock:
            now = time.monotonic()
            delay = max(0.0, self._last + interval - now)
            self._last = now + delay
        if delay:
            sleep(delay)
        return delay


class SafeHTTPClient:
    def __init__(self, policy: GuardPolicy, *, resolver: Resolver = default_resolver,
                 cancel_check: Callable[[], bool] | None = None, sleep: Callable[[float], None] = time.sleep) -> None:
        self.policy = policy
        self.resolver = resolver
        self.cancel_check = cancel_check or (lambda: False)
        self.requests_made = 0
        self.limiter = RateLimiter(policy.rate_per_minute)
        self.sleep = sleep

    SENSITIVE_HEADERS = ("authorization", "proxy-authorization", "cookie", "x-api-key", "api-key")

    def request(self, method: str, url: str, headers: dict[str, str], body: bytes | None,
                sensitive_headers: tuple[str, ...] = ()) -> dict[str, Any]:
        if self.cancel_check():
            raise GuardError("cancelled", "campaign cancelled")
        if self.requests_made >= self.policy.max_requests:
            raise GuardError("request_cap", f"request cap of {self.policy.max_requests} reached for this target")
        self.limiter.wait(self.sleep)
        current, hops, t0 = url, 0, time.perf_counter()
        deadline = t0 + self.policy.total_timeout_s
        strip = {h.lower() for h in self.SENSITIVE_HEADERS + tuple(sensitive_headers)}
        origin = urlsplit(url)
        while True:
            if self.cancel_check():
                raise GuardError("cancelled", "campaign cancelled")
            if time.perf_counter() > deadline:
                raise GuardError("timeout", f"overall deadline of {self.policy.total_timeout_s:g}s exceeded")
            checked = check_url(current, self.policy, self.resolver)
            self.requests_made += 1
            conn_cls = _PinnedHTTPS if checked.scheme == "https" else _PinnedHTTP
            conn = conn_cls(checked.host, checked.port, checked.ips[0], self.policy.connect_timeout_s)
            try:
                conn.connect()
                conn.sock.settimeout(self.policy.read_timeout_s)
                hdrs = {**headers, "Host": checked.host if checked.port in (80, 443) else f"{checked.host}:{checked.port}"}
                conn.request(method, checked.path, body=body, headers=hdrs)
                resp = conn.getresponse()
                status = resp.status
                rheaders = {k.lower(): v for k, v in resp.getheaders()}
                if status in (301, 302, 303, 307, 308) and rheaders.get("location"):
                    hops += 1
                    if hops > self.policy.max_redirects:
                        raise GuardError("redirects", f"more than {self.policy.max_redirects} redirects")
                    nxt = urljoin(current, rheaders["location"])
                    np_, cp = urlsplit(nxt), urlsplit(current)
                    if cp.scheme == "https" and np_.scheme == "http":
                        raise GuardError("redirects", "redirect from HTTPS to HTTP refused")
                    if (np_.scheme, np_.hostname, np_.port) != (origin.scheme, origin.hostname, origin.port):
                        headers = {k: v for k, v in headers.items() if k.lower() not in strip}  # never forward credentials
                    current = nxt
                    if status == 303:
                        method, body = "GET", None
                    continue  # re-validated at the top of the loop
                chunks, size = [], 0
                while size <= self.policy.max_response_bytes:
                    if time.perf_counter() > deadline:
                        raise GuardError("timeout", f"overall deadline of {self.policy.total_timeout_s:g}s exceeded while reading")
                    if self.cancel_check():
                        raise GuardError("cancelled", "campaign cancelled")
                    piece = resp.read1(65536) if hasattr(resp, "read1") else resp.read(65536)
                    if not piece:
                        break
                    chunks.append(piece)
                    size += len(piece)
                data = b"".join(chunks)
                truncated = len(data) > self.policy.max_response_bytes
                return {"status": status, "headers": rheaders, "body": data[:self.policy.max_response_bytes],
                        "truncated": truncated, "final_url": current, "redirects": hops,
                        "latency_ms": (time.perf_counter() - t0) * 1000.0}
            except (socket.timeout, TimeoutError) as e:
                raise GuardError("timeout", f"request timed out: {e}") from e
            except (OSError, http.client.HTTPException) as e:
                raise GuardError("connection", f"connection failed: {e}") from e
            finally:
                conn.close()
