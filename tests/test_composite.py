"""Tests for CompositeIntel routing behaviour.

The composite wraps a mirror (sync, local) and an optional live client
(async, HTTP). We verify the routing without hitting any network.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

from pkggate.intel import CLEAN, Verdict
from pkggate.intel.composite import CompositeIntel
from pkggate.intel.mirror import OsvMirror


class _FakeLive:
    def __init__(self, verdict: Verdict | None = None) -> None:
        self._verdict = verdict if verdict is not None else CLEAN
        self.calls: list[tuple[str, str, str]] = []
        self.closed = False
        self.cache_ttl = 3600

    def set_cache_ttl(self, ttl: int) -> None:
        self.cache_ttl = ttl

    async def check(self, ecosystem: str, name: str, version: str) -> Verdict:
        self.calls.append((ecosystem, name, version))
        return self._verdict

    async def close(self) -> None:
        self.closed = True


@pytest.fixture
async def empty_mirror(tmp_path: Path) -> AsyncIterator[OsvMirror]:
    mirror = OsvMirror(db_path=tmp_path / "empty.db")
    mirror._replace("npm", [])
    mirror._replace("PyPI", [])
    yield mirror
    await mirror.stop()


@pytest.fixture
async def loaded_mirror(tmp_path: Path) -> AsyncIterator[OsvMirror]:
    m = OsvMirror(db_path=tmp_path / "loaded.db")
    m._replace(
        "npm",
        [
            {
                "id": "MAL-2024-88",
                "affected": [
                    {
                        "package": {"name": "passports-js", "ecosystem": "npm"},
                        "versions": ["0.0.1-security"],
                    }
                ],
            }
        ],
    )
    m._replace(
        "PyPI",
        [
            {
                "id": "MAL-2024-PYPI-1",
                "affected": [
                    {
                        "package": {"name": "malicious-pkg", "ecosystem": "PyPI"},
                        "versions": ["1.0.0"],
                    }
                ],
            }
        ],
    )
    yield m
    await m.stop()


@pytest.mark.asyncio
async def test_mirror_hit_short_circuits(loaded_mirror: OsvMirror) -> None:
    live = _FakeLive()
    c = CompositeIntel(loaded_mirror, live=live, live_fallback_for_clean=True)
    v = await c.check("npm", "passports-js", "0.0.1-security")
    assert v.malicious is True
    assert v.advisory_id == "MAL-2024-88"
    assert live.calls == []


@pytest.mark.asyncio
async def test_mirror_clean_with_fallback_calls_live(empty_mirror: OsvMirror) -> None:
    live = _FakeLive(Verdict(malicious=True, reason="osv_malicious_advisory", advisory_id="MAL-X"))
    c = CompositeIntel(empty_mirror, live=live, live_fallback_for_clean=True)
    v = await c.check("npm", "lodash", "4.17.21")
    assert v.malicious is True
    assert v.advisory_id == "MAL-X"
    assert live.calls == [("npm", "lodash", "4.17.21")]


@pytest.mark.asyncio
async def test_mirror_clean_without_fallback_returns_clean(empty_mirror: OsvMirror) -> None:
    live = _FakeLive(Verdict(malicious=True, reason="osv_malicious_advisory", advisory_id="MAL-X"))
    c = CompositeIntel(empty_mirror, live=live, live_fallback_for_clean=False)
    v = await c.check("npm", "lodash", "4.17.21")
    assert v.malicious is False
    assert live.calls == []


@pytest.mark.asyncio
async def test_pypi_mirror_hit_blocks(loaded_mirror: OsvMirror) -> None:
    live = _FakeLive()
    c = CompositeIntel(loaded_mirror, live=live, live_fallback_for_clean=True)
    v = await c.check("PyPI", "malicious-pkg", "1.0.0")
    assert v.malicious is True
    assert v.advisory_id == "MAL-2024-PYPI-1"
    assert live.calls == []  # mirror hit — live never called


@pytest.mark.asyncio
async def test_pypi_mirror_clean_with_fallback_calls_live(loaded_mirror: OsvMirror) -> None:
    live = _FakeLive(Verdict(malicious=True, reason="osv_malicious_advisory", advisory_id="MAL-Y"))
    c = CompositeIntel(loaded_mirror, live=live, live_fallback_for_clean=True)
    v = await c.check("PyPI", "clean-pkg", "1.0.0")
    assert v.malicious is True
    assert live.calls == [("PyPI", "clean-pkg", "1.0.0")]


@pytest.mark.asyncio
async def test_unknown_ecosystem_defers_to_live(empty_mirror: OsvMirror) -> None:
    live = _FakeLive(Verdict(malicious=True, reason="osv_malicious_advisory", advisory_id="MAL-Y"))
    c = CompositeIntel(empty_mirror, live=live)
    v = await c.check("cargo", "rand", "0.8.5")
    assert v.malicious is True
    assert live.calls == [("cargo", "rand", "0.8.5")]


@pytest.mark.asyncio
async def test_unknown_ecosystem_without_live_fails_closed(empty_mirror: OsvMirror) -> None:
    c = CompositeIntel(empty_mirror, live=None)
    v = await c.check("cargo", "rand", "0.8.5")
    assert v.malicious is True
    assert v.reason == "intel_unavailable"


@pytest.mark.asyncio
async def test_unknown_ecosystem_without_live_can_fail_open(tmp_path: Path) -> None:
    mirror = OsvMirror(db_path=tmp_path / "open.db", fail_closed=False)
    try:
        c = CompositeIntel(mirror, live=None)
        v = await c.check("cargo", "rand", "0.8.5")
        assert v.malicious is False
        assert v.reason == "unknown"
    finally:
        await mirror.stop()


@pytest.mark.asyncio
async def test_unready_mirror_uses_live_even_without_clean_fallback(
    empty_mirror: OsvMirror, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(empty_mirror, "is_ready", lambda ecosystem: False)
    live = _FakeLive(
        Verdict(malicious=True, reason="osv_malicious_advisory", advisory_id="MAL-LIVE")
    )
    c = CompositeIntel(empty_mirror, live=live, live_fallback_for_clean=False)

    verdict = await c.check("npm", "lodash", "4.17.21")

    assert verdict.advisory_id == "MAL-LIVE"
    assert live.calls == [("npm", "lodash", "4.17.21")]


@pytest.mark.asyncio
async def test_cache_ttl_is_forwarded_to_live(empty_mirror: OsvMirror) -> None:
    live = _FakeLive()
    composite = CompositeIntel(empty_mirror, live=live)

    composite.set_cache_ttl(60)

    assert live.cache_ttl == 60


@pytest.mark.asyncio
async def test_close_attempts_live_cleanup_after_mirror_failure() -> None:
    mirror = MagicMock()
    mirror.stop = AsyncMock(side_effect=RuntimeError("mirror close failed"))
    live = _FakeLive()
    composite = CompositeIntel(mirror, live=live)

    with pytest.raises(RuntimeError, match="mirror close failed"):
        await composite.close()

    assert live.closed is True


# ── describe() ────────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_describe_mirror_only_all_ready(loaded_mirror: OsvMirror) -> None:
    c = CompositeIntel(loaded_mirror, live=None)
    d = c.describe()

    assert d["mode"] == "mirror"
    assert d["mirror"] is True
    assert d["live"] is False
    assert d["ready"] is True
    assert d["degraded"] is False
    assert d["reason"] is None
    assert d["ecosystems"] == {"npm": True, "PyPI": True}


@pytest.mark.asyncio
async def test_describe_mirror_plus_live_all_ready(loaded_mirror: OsvMirror) -> None:
    live = _FakeLive()
    c = CompositeIntel(loaded_mirror, live=live)
    d = c.describe()

    assert d["mode"] == "mirror+live"
    assert d["mirror"] is True
    assert d["live"] is True
    assert d["ready"] is True
    assert d["degraded"] is False
    assert d["reason"] is None
    assert d["ecosystems"] == {"npm": True, "PyPI": True}


@pytest.mark.asyncio
async def test_describe_unready_ecosystem_is_degraded_even_with_live(
    empty_mirror: OsvMirror, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(empty_mirror, "is_ready", lambda eco: eco != "npm")
    live = _FakeLive()
    c = CompositeIntel(empty_mirror, live=live)
    d = c.describe()

    assert d["mode"] == "mirror+live"
    assert d["ready"] is False
    assert d["degraded"] is True
    assert d["reason"] == "mirror_not_ready:npm"
    assert d["ecosystems"] == {"npm": False, "PyPI": True}


@pytest.mark.asyncio
async def test_describe_all_ecosystems_unready(
    loaded_mirror: OsvMirror, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(loaded_mirror, "is_ready", lambda eco: False)
    c = CompositeIntel(loaded_mirror, live=None)
    d = c.describe()

    assert d["mode"] == "mirror"
    assert d["ready"] is False
    assert d["degraded"] is True
    assert "npm" in d["reason"]
    assert "PyPI" in d["reason"]
    assert d["ecosystems"] == {"npm": False, "PyPI": False}


@pytest.mark.asyncio
async def test_describe_result_is_json_serializable(loaded_mirror: OsvMirror) -> None:
    import json

    c = CompositeIntel(loaded_mirror, live=_FakeLive())
    d = c.describe()
    assert json.loads(json.dumps(d)) == d
