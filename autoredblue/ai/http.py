"""Minimal stdlib HTTP transport used by the AI providers (no third-party client)."""

from __future__ import annotations

import socket
import urllib.error
import urllib.request

from .base import ProviderError

MAX_RESPONSE_BYTES = 4 * 1024 * 1024


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # noqa: ANN002, ANN003
        return None  # provider APIs never need redirects; do not follow them


_OPENER = urllib.request.build_opener(_NoRedirect)


def urllib_transport(method: str, url: str, headers: dict[str, str], body: bytes | None,
                     timeout: float) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            data = resp.read(MAX_RESPONSE_BYTES + 1)
            if len(data) > MAX_RESPONSE_BYTES:
                raise ProviderError("invalid_response", "response exceeded size limit")
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, data
    except urllib.error.HTTPError as e:
        data = e.read(64 * 1024) if hasattr(e, "read") else b""
        return e.code, {k.lower(): v for k, v in (e.headers or {}).items()}, data
    except (socket.timeout, TimeoutError) as e:
        raise ProviderError("timeout", f"request timed out after {timeout:g}s") from e
    except urllib.error.URLError as e:
        if isinstance(getattr(e, "reason", None), (socket.timeout, TimeoutError)):
            raise ProviderError("timeout", f"request timed out after {timeout:g}s") from e
        raise ProviderError("unavailable", f"connection failed: {e.reason}") from e
    except ConnectionError as e:
        raise ProviderError("unavailable", f"connection failed: {e}") from e
