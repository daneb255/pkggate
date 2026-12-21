"""Abstract threat intel interface and shared types."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol


@dataclass(frozen=True)
class Verdict:
    """Result of an intel lookup."""

    malicious: bool
    reason: str
    advisory_id: str | None = None
    max_cvss: float | None = None


CLEAN = Verdict(malicious=False, reason="clean")
UNKNOWN = Verdict(malicious=False, reason="unknown")


def _unknown_description(reason: str = "intel_missing") -> dict[str, Any]:
    """Description for a missing or unrecognised intel source."""
    return {
        "mode": "unknown",
        "mirror": False,
        "live": False,
        "ready": False,
        "degraded": True,
        "reason": reason,
        "ecosystems": {},
    }


def describe_intel(source: IntelSource | None) -> dict[str, Any]:
    """Return a stable JSON-safe description of an intel source.

    Always returns a dict with the same schema regardless of the source:
      mode:       "live" | "mirror" | "mirror+live" | "unknown"
      mirror:     bool — a local mirror is configured
      live:       bool — a live OSV API client is configured
      ready:      bool — the source can serve lookups for all configured ecosystems
      degraded:   bool — the source is not fully ready (subset of not-ready causes)
      reason:     str | None — machine-readable cause when degraded
      ecosystems: dict[str, bool] — per-ecosystem readiness for mirror-backed sources
    """
    if source is None:
        return _unknown_description()
    describe = getattr(source, "describe", None)
    if not callable(describe):
        return _unknown_description("intel_no_describe")
    try:
        result = describe()
    except Exception:
        return _unknown_description("intel_describe_failed")
    if not isinstance(result, dict):
        return _unknown_description("intel_describe_invalid")
    # Normalise to guarantee the stable schema even if a source drifts.
    return {
        "mode": result.get("mode", "unknown"),
        "mirror": bool(result.get("mirror", False)),
        "live": bool(result.get("live", False)),
        "ready": bool(result.get("ready", False)),
        "degraded": bool(result.get("degraded", True)),
        "reason": result.get("reason"),
        "ecosystems": dict(result.get("ecosystems", {})),
    }


class IntelSource(Protocol):
    """Protocol every threat intel backend must implement."""

    async def check(self, ecosystem: str, name: str, version: str) -> Verdict: ...

    async def close(self) -> None: ...

    def set_fail_closed(self, enabled: bool) -> None: ...

    def set_cache_ttl(self, ttl: int) -> None: ...

    def describe(self) -> dict[str, Any]:
        """Return a JSON-safe readiness description (see describe_intel)."""
        ...
