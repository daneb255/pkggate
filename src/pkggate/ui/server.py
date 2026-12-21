"""HTTP handlers and access control for the optional admin dashboard."""

from __future__ import annotations

import asyncio
import base64
import binascii
import math
import secrets
import time
from collections import OrderedDict, deque
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import lru_cache
from importlib.resources import files
from typing import Any

from aiohttp import web

from .. import __version__
from ..audit import AuditLogger
from ..config import Settings
from ..intel import IntelSource, describe_intel
from ..policy import PolicyEngine, policy_fingerprint

_SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": (
        "default-src 'self'; base-uri 'none'; object-src 'none'; "
        "script-src 'self'; style-src 'self'; img-src 'self'; "
        "font-src 'self'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'"
    ),
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
}
_STATIC_ASSETS = {
    "activity.js": "text/javascript",
    "app.css": "text/css",
    "app.js": "text/javascript",
    "pkggate-mark.svg": "image/svg+xml",
}


def _error(
    status: int,
    code: str,
    message: str,
    *,
    headers: dict[str, str] | None = None,
) -> web.Response:
    response_headers = dict(_SECURITY_HEADERS)
    if headers:
        response_headers.update(headers)
    return web.json_response(
        {"error": {"code": code, "message": message}},
        status=status,
        headers=response_headers,
    )


def _not_found() -> web.Response:
    return _error(404, "not_found", "Resource not found")


@dataclass
class _ClientWindow:
    requests: deque[float] = field(default_factory=deque)
    failures: deque[float] = field(default_factory=deque)


class UiSecurity:
    """Basic Auth with bounded per-client request and failure windows."""

    def __init__(
        self,
        token: str,
        *,
        request_limit: int = 120,
        failure_limit: int = 5,
        window_seconds: float = 60.0,
        max_clients: int = 1024,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if min(request_limit, failure_limit, max_clients) <= 0 or window_seconds <= 0:
            raise ValueError("UI rate-limit values must be positive")
        self._token_bytes = token.encode("utf-8")
        self._request_limit = request_limit
        self._failure_limit = failure_limit
        self._window_seconds = window_seconds
        self._max_clients = max_clients
        self._clock = clock
        self._clients: OrderedDict[str, _ClientWindow] = OrderedDict()
        self._lock = asyncio.Lock()

    async def authorize(self, request: web.Request) -> web.Response | None:
        """Return an error response, or None when the request is authorized."""
        remote = request.remote or "unknown"
        async with self._lock:
            now = self._clock()
            window = self._client_window(remote, now)
            retry_after = self._retry_after(window, now)
            if retry_after is not None:
                return _error(
                    429,
                    "rate_limited",
                    "Too many UI requests; try again later",
                    headers={"Retry-After": str(retry_after)},
                )

            window.requests.append(now)
            if not self._credentials_valid(request.headers.get("Authorization", "")):
                window.failures.append(now)
                return _error(
                    401,
                    "unauthorized",
                    "Authentication required",
                    headers={"WWW-Authenticate": 'Basic realm="pkggate admin", charset="UTF-8"'},
                )

            window.failures.clear()
            return None

    def _client_window(self, remote: str, now: float) -> _ClientWindow:
        window = self._clients.get(remote)
        if window is None:
            if len(self._clients) >= self._max_clients:
                self._clients.popitem(last=False)
            window = _ClientWindow()
            self._clients[remote] = window
        else:
            self._clients.move_to_end(remote)

        for values in (window.requests, window.failures):
            while values and now - values[0] >= self._window_seconds:
                values.popleft()
        return window

    def _retry_after(self, window: _ClientWindow, now: float) -> int | None:
        remaining: float | None = None
        for values, limit in (
            (window.requests, self._request_limit),
            (window.failures, self._failure_limit),
        ):
            if len(values) >= limit:
                available = self._window_seconds - (now - values[0])
                remaining = max(remaining or 0.0, available)
        return max(1, math.ceil(remaining)) if remaining is not None else None

    def _credentials_valid(self, header: str) -> bool:
        scheme, separator, credentials = header.partition(" ")
        if not separator or scheme.lower() != "basic":
            return False
        try:
            decoded = base64.b64decode(credentials, validate=True).decode("utf-8")
        except binascii.Error, UnicodeDecodeError, ValueError:
            return False
        username, separator, password = decoded.partition(":")
        if not separator:
            return False
        user_ok = secrets.compare_digest(username.encode("utf-8"), b"pkggate")
        token_ok = secrets.compare_digest(password.encode("utf-8"), self._token_bytes)
        return user_ok and token_ok


@lru_cache(maxsize=8)
def _static_file(filename: str) -> bytes:
    return files("pkggate.ui").joinpath("static", filename).read_bytes()


def register_ui(
    app: web.Application,
    *,
    settings: Settings,
    policy: PolicyEngine,
    audit: AuditLogger,
) -> None:
    """Register explicit UI routes before the npm catch-all route."""
    security = UiSecurity(settings.ui_token.get_secret_value()) if settings.ui_enabled else None

    async def _access(request: web.Request) -> web.Response | None:
        if security is None:
            return _not_found()
        return await security.authorize(request)

    async def _index(request: web.Request) -> web.Response:
        access = await _access(request)
        if access is not None:
            return access
        return web.Response(
            body=_static_file("index.html"),
            content_type="text/html",
            headers=_SECURITY_HEADERS,
        )

    async def _asset(request: web.Request) -> web.Response:
        access = await _access(request)
        if access is not None:
            return access
        filename = request.match_info["asset"]
        content_type = _STATIC_ASSETS.get(filename)
        if content_type is None:
            return _not_found()
        return web.Response(
            body=_static_file(filename),
            content_type=content_type,
            headers=_SECURITY_HEADERS,
        )

    async def _overview(request: web.Request) -> web.Response:
        # Lazy import to avoid circular import (app.py imports register_ui)
        from ..app import INTEL_KEY

        access = await _access(request)
        if access is not None:
            return access
        current = policy.policy
        intel: IntelSource | None = request.app.get(INTEL_KEY)
        description = describe_intel(intel)
        data: dict[str, Any] = {
            "version": __version__,
            "policy": {
                "fail_closed": current.fail_closed,
                "block_malicious": current.block_malicious,
                "min_package_age_days": current.min_package_age_days,
                "max_cvss_score": current.max_cvss_score,
                "require_repository_url": current.require_repository_url,
                "deny_lifecycle_scripts": current.deny_lifecycle_scripts,
                "sha256": policy_fingerprint(current),
            },
            "proxy": {
                "npm": True,
                "pypi": settings.pypi_enabled,
                "mirror": description["mirror"],
                "live_fallback": description["live"],
            },
            "intel": description,
            "audit": await audit.snapshot(),
        }
        return web.json_response(data, headers=_SECURITY_HEADERS)

    app.router.add_get("/-/pkggate/ui", _index)
    app.router.add_get("/-/pkggate/ui/", _index)
    app.router.add_get("/-/pkggate/ui/assets/{asset}", _asset)
    app.router.add_get("/-/pkggate/ui/api/overview", _overview)
