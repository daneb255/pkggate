"""OSV.dev threat intel client.

Queries the OSV.dev v1 query endpoint for MAL-* advisories.
https://google.github.io/osv.dev/post-v1-query/
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

import aiohttp
from cachetools import TTLCache
from cvss import CVSS2, CVSS3, CVSS4

from .._http import ResponseTooLargeError, read_bounded_body
from . import CLEAN, UNKNOWN, Verdict

log = logging.getLogger(__name__)

_DEGRADED_REASONS = frozenset({"intel_unavailable", "unknown"})


class _InvalidResponseError(ValueError):
    """The upstream JSON document does not match the expected OSV schema."""


class OsvIntel:
    """OSV.dev-based intel source.

    A package@version combination is considered malicious when OSV returns
    at least one vulnerability whose primary id starts with ``MAL-``.
    CVSS base scores are extracted from all returned advisories and stored
    on the verdict so policy rules can enforce a score threshold.
    """

    def __init__(
        self,
        api_url: str = "https://api.osv.dev/v1/query",
        timeout: float = 5.0,
        fail_closed: bool = True,
        cache_ttl: int = 3600,
        cache_size: int = 10_000,
        response_max_bytes: int = 1024 * 1024,
        status_reason: str | None = None,
    ) -> None:
        if response_max_bytes < 0:
            raise ValueError("response_max_bytes must be non-negative")
        if cache_ttl <= 0 or cache_size <= 0:
            raise ValueError("cache_ttl and cache_size must be positive")
        self._api_url = api_url
        self._timeout = aiohttp.ClientTimeout(total=timeout)
        self._fail_closed = fail_closed
        self._response_max_bytes = response_max_bytes
        self._cache_size = cache_size
        self._cache_ttl = cache_ttl
        self._status_reason = status_reason
        self._cache: TTLCache[tuple[str, str, str], Verdict] = TTLCache(
            maxsize=cache_size, ttl=cache_ttl
        )
        self._session: aiohttp.ClientSession | None = None
        self._lock = asyncio.Lock()

    async def _ensure_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            async with self._lock:
                if self._session is None or self._session.closed:
                    self._session = aiohttp.ClientSession(timeout=self._timeout)
        return self._session

    async def check(self, ecosystem: str, name: str, version: str) -> Verdict:
        key = (ecosystem, name, version)
        cached = self._cache.get(key)
        if cached is not None:
            return cached

        payload: dict[str, Any] = {
            "package": {"name": name, "ecosystem": ecosystem},
            "version": version,
        }

        try:
            session = await self._ensure_session()
            async with session.post(self._api_url, json=payload) as resp:
                if resp.status != 200:
                    log.warning("OSV returned status %s for %s@%s", resp.status, name, version)
                    return self._degraded()
                body = await read_bounded_body(resp, self._response_max_bytes)
                data = json.loads(body)
                if not isinstance(data, dict):
                    raise _InvalidResponseError("OSV response must be a JSON object")
                verdict = self._evaluate(data)
        except ResponseTooLargeError as exc:
            log.warning("OSV response too large for %s@%s: %s", name, version, exc)
            return self._degraded()
        except (TimeoutError, aiohttp.ClientError, ValueError, RecursionError) as exc:
            log.warning("OSV query failed for %s@%s: %s", name, version, exc)
            return self._degraded()

        if verdict.reason not in _DEGRADED_REASONS:
            self._cache[key] = verdict
        return verdict

    def _evaluate(self, data: dict[str, Any]) -> Verdict:
        if "vulns" not in data:
            return CLEAN
        vulns = data["vulns"]
        if not isinstance(vulns, list):
            raise _InvalidResponseError("OSV vulns must be an array")
        if not vulns:
            return CLEAN

        degraded = False
        malicious = False
        mal_id: str | None = None
        scores: list[float] = []

        for vulnerability in vulns:
            if not isinstance(vulnerability, dict):
                degraded = True
                continue
            vid = vulnerability.get("id")
            if not isinstance(vid, str) or not vid:
                degraded = True
                continue
            if vid.startswith("MAL-") and not malicious:
                malicious = True
                mal_id = vid

            if "severity" not in vulnerability:
                continue
            severities = vulnerability["severity"]
            if not isinstance(severities, list):
                degraded = True
                continue
            for severity in severities:
                if not isinstance(severity, dict):
                    degraded = True
                    continue
                severity_type = severity.get("type")
                vector = severity.get("score")
                if (
                    not isinstance(severity_type, str)
                    or severity_type not in {"CVSS_V2", "CVSS_V3", "CVSS_V4"}
                    or not isinstance(vector, str)
                    or not vector
                ):
                    degraded = True
                    continue
                score = _parse_cvss_score(severity_type, vector)
                if score is None:
                    degraded = True
                    continue
                scores.append(score)

        max_cvss = max(scores) if scores else None

        if malicious:
            return Verdict(
                malicious=True,
                reason="osv_malicious_advisory",
                advisory_id=mal_id,
                max_cvss=max_cvss,
            )
        if degraded:
            return Verdict(
                malicious=self._fail_closed,
                reason="intel_unavailable" if self._fail_closed else "unknown",
                advisory_id=mal_id,
                max_cvss=max_cvss,
            )
        return Verdict(malicious=False, reason="clean", max_cvss=max_cvss)

    def _degraded(self) -> Verdict:
        if self._fail_closed:
            return Verdict(malicious=True, reason="intel_unavailable")
        return UNKNOWN

    @property
    def cache_ttl(self) -> int:
        return self._cache_ttl

    def describe(self) -> dict[str, Any]:
        """Describe this live-only intel source.

        Intentional live mode (no status_reason) is ready. A status_reason
        such as ``mirror_startup_failed`` marks the source degraded because
        it is only serving because the preferred mirror could not start.
        """
        degraded = self._status_reason is not None
        return {
            "mode": "live",
            "mirror": False,
            "live": True,
            "ready": not degraded,
            "degraded": degraded,
            "reason": self._status_reason,
            "ecosystems": {},
        }

    def set_fail_closed(self, enabled: bool) -> None:
        self._fail_closed = enabled

    def set_cache_ttl(self, ttl: int) -> None:
        """Apply a new TTL and clear entries cached under the previous policy."""
        if ttl <= 0:
            raise ValueError("cache TTL must be positive")
        self._cache_ttl = ttl
        self._cache = TTLCache(maxsize=self._cache_size, ttl=ttl)

    async def close(self) -> None:
        if self._session is not None and not self._session.closed:
            await self._session.close()


def _parse_cvss_score(severity_type: str, vector: str) -> float | None:
    try:
        if severity_type == "CVSS_V2":
            return float(CVSS2(vector).base_score)
        if severity_type == "CVSS_V3":
            return float(CVSS3(vector).base_score)
        if severity_type == "CVSS_V4":
            return float(CVSS4(vector).base_score)
    except Exception:
        log.debug("Failed to parse CVSS vector %r (%s)", vector, severity_type)
    return None
