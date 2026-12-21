"""Composite intel source.

Tries the local OSV mirror first (fast path, zero network). On a clean
verdict, optionally falls back to the live OSV API to catch advisories
that were published after the last mirror refresh.

This addresses the zero-day gap: the mirror refresh interval is typically
an hour, but fresh malware can land on npm in minutes. A small number of
live API calls for clean-by-mirror lookups gives us both speed and coverage.
"""

from __future__ import annotations

from typing import Any

from . import UNKNOWN, Verdict
from .mirror import OsvMirror
from .osv import OsvIntel


class CompositeIntel:
    def __init__(
        self,
        mirror: OsvMirror,
        live: OsvIntel | None = None,
        live_fallback_for_clean: bool = True,
    ) -> None:
        self._mirror = mirror
        self._live = live
        self._live_fallback = live_fallback_for_clean and live is not None

    def describe(self) -> dict[str, Any]:
        """Report actual mirror ecosystem readiness and live presence.

        Any configured mirror ecosystem that is not ready makes the composite
        degraded, even when a live fallback exists — the mirror is the
        preferred fast path and its failure is operationally significant.
        """
        ecosystems = {name: self._mirror.is_ready(name) for name in sorted(self._mirror.ecosystems)}
        unready = [name for name, ready in ecosystems.items() if not ready]
        has_live = self._live is not None
        degraded = len(unready) > 0
        reason = f"mirror_not_ready:{','.join(unready)}" if degraded else None
        return {
            "mode": "mirror+live" if has_live else "mirror",
            "mirror": True,
            "live": has_live,
            "ready": not degraded,
            "degraded": degraded,
            "reason": reason,
            "ecosystems": ecosystems,
        }

    async def check(self, ecosystem: str, name: str, version: str) -> Verdict:
        if ecosystem not in self._mirror.ecosystems:
            if self._live is not None:
                return await self._live.check(ecosystem, name, version)
            return self._degraded()

        if not self._mirror.is_ready(ecosystem) and self._live is not None:
            return await self._live.check(ecosystem, name, version)

        v = await self._mirror.check(ecosystem, name, version)
        if v.reason in {"intel_unavailable", "unknown"} and self._live is not None:
            return await self._live.check(ecosystem, name, version)
        if v.malicious:
            return v
        if self._live_fallback and self._live is not None:
            return await self._live.check(ecosystem, name, version)
        return v

    def _degraded(self) -> Verdict:
        if self._mirror.fail_closed:
            return Verdict(malicious=True, reason="intel_unavailable")
        return UNKNOWN

    def set_fail_closed(self, enabled: bool) -> None:
        self._mirror.set_fail_closed(enabled)
        if self._live is not None:
            self._live.set_fail_closed(enabled)

    def set_cache_ttl(self, ttl: int) -> None:
        if self._live is not None:
            self._live.set_cache_ttl(ttl)

    async def close(self) -> None:
        try:
            await self._mirror.stop()
        finally:
            if self._live is not None:
                await self._live.close()
