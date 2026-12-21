"""Tests for app wiring: health endpoint, intel construction, startup/cleanup."""

from __future__ import annotations

import asyncio
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from pkggate import __version__
from pkggate.app import (
    AUDIT_KEY,
    INTEL_KEY,
    NPM_KEY,
    POLICY_HOT_RELOAD_KEY,
    POLICY_KEY,
    PYPI_KEY,
    SETTINGS_KEY,
    _build_intel,
    _health,
    _policy_hot_reload_loop,
    build_app,
)
from pkggate.config import Settings
from pkggate.intel.composite import CompositeIntel
from pkggate.intel.osv import OsvIntel
from pkggate.policy import Policy, PolicyEngine, policy_fingerprint


def _settings(**overrides: object) -> Settings:
    base: dict[str, object] = {
        "mirror_enabled": False,
        "live_fallback_enabled": False,
        "pypi_enabled": False,
        "audit_log": Path("/tmp/test-audit.log"),
    }
    base.update(overrides)
    return Settings(_env_file=None, **base)  # type: ignore[arg-type]


def _mock_proxy() -> MagicMock:
    p = MagicMock()
    p.startup = AsyncMock()
    p.shutdown = AsyncMock()
    p.register = MagicMock()
    p.handle = AsyncMock()
    return p


# ── health endpoint ───────────────────────────────────────────────────────────


def _health_app(intel: object = None, policy: Policy | None = None) -> web.Application:
    """Build a minimal app with the health route and required state."""
    app = web.Application()
    app[POLICY_KEY] = PolicyEngine(policy or Policy())
    if intel is not None:
        app[INTEL_KEY] = intel  # type: ignore[assignment]
    app.router.add_get("/-/pkggate/health", _health)
    return app


class TestHealthEndpoint:
    async def test_returns_ok_when_intel_ready(self) -> None:
        intel = OsvIntel()  # intentional live mode → ready
        app = _health_app(intel=intel)
        async with TestClient(TestServer(app)) as client:
            resp = await client.get("/-/pkggate/health")
            assert resp.status == 200
            body = await resp.json()
            assert body["status"] == "ok"
            assert body["version"] == __version__
            assert body["intel"]["mode"] == "live"
            assert body["intel"]["ready"] is True
            assert body["intel"]["degraded"] is False
        await intel.close()

    async def test_returns_503_when_intel_degraded(self) -> None:
        intel = OsvIntel(status_reason="mirror_startup_failed")
        app = _health_app(intel=intel)
        async with TestClient(TestServer(app)) as client:
            resp = await client.get("/-/pkggate/health")
            assert resp.status == 503
            body = await resp.json()
            assert body["status"] == "degraded"
            assert body["intel"]["degraded"] is True
            assert body["intel"]["reason"] == "mirror_startup_failed"
        await intel.close()

    async def test_returns_503_when_intel_missing(self) -> None:
        app = _health_app(intel=None)
        async with TestClient(TestServer(app)) as client:
            resp = await client.get("/-/pkggate/health")
            assert resp.status == 503
            body = await resp.json()
            assert body["status"] == "degraded"
            assert body["intel"]["mode"] == "unknown"
            assert body["intel"]["degraded"] is True

    async def test_includes_policy_sha256(self) -> None:
        policy = Policy(min_package_age_days=7)
        intel = OsvIntel()
        app = _health_app(intel=intel, policy=policy)
        async with TestClient(TestServer(app)) as client:
            resp = await client.get("/-/pkggate/health")
            body = await resp.json()
            assert body["policy_sha256"] == policy_fingerprint(policy)
        await intel.close()

    async def test_policy_sha256_changes_with_policy(self) -> None:
        intel = OsvIntel()
        app = _health_app(intel=intel, policy=Policy(min_package_age_days=1))
        async with TestClient(TestServer(app)) as client:
            body1 = await (await client.get("/-/pkggate/health")).json()
            app[POLICY_KEY].replace_policy(Policy(min_package_age_days=99))
            body2 = await (await client.get("/-/pkggate/health")).json()
            assert body1["policy_sha256"] != body2["policy_sha256"]
        await intel.close()

    async def test_content_type_is_json(self) -> None:
        intel = OsvIntel()
        app = _health_app(intel=intel)
        async with TestClient(TestServer(app)) as client:
            resp = await client.get("/-/pkggate/health")
            assert "application/json" in resp.content_type
        await intel.close()

    async def test_intel_description_has_stable_schema(self) -> None:
        intel = OsvIntel()
        app = _health_app(intel=intel)
        async with TestClient(TestServer(app)) as client:
            body = await (await client.get("/-/pkggate/health")).json()
            intel_desc = body["intel"]
            assert set(intel_desc.keys()) == {
                "mode",
                "mirror",
                "live",
                "ready",
                "degraded",
                "reason",
                "ecosystems",
            }
        await intel.close()


# ── _build_intel ──────────────────────────────────────────────────────────────


class TestBuildIntel:
    async def test_mirror_disabled_returns_osv_intel(self) -> None:
        s = _settings(mirror_enabled=False)
        intel = await _build_intel(s, fail_closed=True)
        assert isinstance(intel, OsvIntel)
        await intel.close()

    async def test_cache_ttl_is_passed_to_live_intel(self) -> None:
        settings = _settings(mirror_enabled=False, osv_response_max_bytes=205)
        intel = await _build_intel(settings, fail_closed=True, cache_ttl=60)
        assert isinstance(intel, OsvIntel)
        assert intel.cache_ttl == 60
        assert intel._response_max_bytes == 205
        await intel.close()

    async def test_mirror_disabled_live_fallback_still_returns_osv(self) -> None:
        s = _settings(mirror_enabled=False, live_fallback_enabled=True)
        intel = await _build_intel(s, fail_closed=False)
        assert isinstance(intel, OsvIntel)
        await intel.close()

    async def test_mirror_enabled_returns_composite(self, tmp_path: Path) -> None:
        s = _settings(mirror_enabled=True, mirror_db=tmp_path / "m.db")
        with patch("pkggate.app.OsvMirror") as mock_mirror_cls:
            mock_mirror = AsyncMock()
            mock_mirror_cls.return_value = mock_mirror
            intel = await _build_intel(s, fail_closed=True)
        assert isinstance(intel, CompositeIntel)

    async def test_mirror_enabled_with_live_fallback_wires_live(self, tmp_path: Path) -> None:
        s = _settings(mirror_enabled=True, live_fallback_enabled=True, mirror_db=tmp_path / "m.db")
        with patch("pkggate.app.OsvMirror") as mock_mirror_cls:
            mock_mirror = AsyncMock()
            mock_mirror_cls.return_value = mock_mirror
            intel = await _build_intel(s, fail_closed=True)
        assert isinstance(intel, CompositeIntel)
        assert intel._live is not None

    async def test_mirror_enabled_without_live_fallback_has_no_live(self, tmp_path: Path) -> None:
        s = _settings(mirror_enabled=True, live_fallback_enabled=False, mirror_db=tmp_path / "m.db")
        with patch("pkggate.app.OsvMirror") as mock_mirror_cls:
            mock_mirror = AsyncMock()
            mock_mirror_cls.return_value = mock_mirror
            intel = await _build_intel(s, fail_closed=True)
        assert isinstance(intel, CompositeIntel)
        assert intel._live is None

    async def test_mirror_start_failure_falls_back_to_osv(self, tmp_path: Path) -> None:
        s = _settings(mirror_enabled=True, live_fallback_enabled=False, mirror_db=tmp_path / "m.db")
        with patch("pkggate.app.OsvMirror") as mock_mirror_cls:
            mock_mirror = AsyncMock()
            mock_mirror.start.side_effect = RuntimeError("network blocked")
            mock_mirror_cls.return_value = mock_mirror
            intel = await _build_intel(s, fail_closed=True)
        assert isinstance(intel, OsvIntel)
        mock_mirror.stop.assert_called_once()
        await intel.close()

    async def test_mirror_start_failure_sets_status_reason_when_no_live_fallback(
        self, tmp_path: Path
    ) -> None:
        """Even when live_fallback_enabled=false, the fallback live intel must
        carry status_reason=mirror_startup_failed so health reports degraded."""
        s = _settings(mirror_enabled=True, live_fallback_enabled=False, mirror_db=tmp_path / "m.db")
        with patch("pkggate.app.OsvMirror") as mock_mirror_cls:
            mock_mirror = AsyncMock()
            mock_mirror.start.side_effect = RuntimeError("network blocked")
            mock_mirror_cls.return_value = mock_mirror
            intel = await _build_intel(s, fail_closed=True)
        assert isinstance(intel, OsvIntel)
        d = intel.describe()
        assert d["degraded"] is True
        assert d["reason"] == "mirror_startup_failed"
        assert d["ready"] is False
        await intel.close()

    async def test_mirror_start_failure_sets_status_reason_when_live_already_built(
        self, tmp_path: Path
    ) -> None:
        """When live_fallback_enabled=true, the pre-built live intel must also
        be marked degraded after a mirror startup failure."""
        s = _settings(mirror_enabled=True, live_fallback_enabled=True, mirror_db=tmp_path / "m.db")
        with patch("pkggate.app.OsvMirror") as mock_mirror_cls:
            mock_mirror = AsyncMock()
            mock_mirror.start.side_effect = RuntimeError("disk full")
            mock_mirror_cls.return_value = mock_mirror
            intel = await _build_intel(s, fail_closed=True)
        assert isinstance(intel, OsvIntel)
        d = intel.describe()
        assert d["degraded"] is True
        assert d["reason"] == "mirror_startup_failed"
        await intel.close()

    async def test_mirror_constructor_failure_sets_status_reason(self, tmp_path: Path) -> None:
        s = _settings(mirror_enabled=True, live_fallback_enabled=False, mirror_db=tmp_path / "m.db")
        with patch("pkggate.app.OsvMirror", side_effect=OSError("permission denied")):
            intel = await _build_intel(s, fail_closed=True)
        assert isinstance(intel, OsvIntel)
        d = intel.describe()
        assert d["degraded"] is True
        assert d["reason"] == "mirror_startup_failed"
        await intel.close()

    async def test_mirror_start_failure_calls_stop_before_fallback(self, tmp_path: Path) -> None:
        s = _settings(mirror_enabled=True, live_fallback_enabled=False, mirror_db=tmp_path / "m.db")
        stop_called_before_return = []
        with patch("pkggate.app.OsvMirror") as mock_mirror_cls:
            mock_mirror = AsyncMock()
            mock_mirror.start.side_effect = RuntimeError("disk full")
            mock_mirror.stop.side_effect = lambda: stop_called_before_return.append(True)
            mock_mirror_cls.return_value = mock_mirror
            intel = await _build_intel(s, fail_closed=True)
        assert stop_called_before_return == [True]
        await intel.close()

    async def test_mirror_start_failure_with_live_already_built_reuses_it(
        self, tmp_path: Path
    ) -> None:
        # live_fallback_enabled=True → live is built *before* mirror attempt,
        # so when mirror fails, we reuse the existing live instead of building a new one.
        s = _settings(mirror_enabled=True, live_fallback_enabled=True, mirror_db=tmp_path / "m.db")
        with patch("pkggate.app.OsvMirror") as mock_mirror_cls:
            mock_mirror = AsyncMock()
            mock_mirror.start.side_effect = RuntimeError("disk full")
            mock_mirror_cls.return_value = mock_mirror
            with patch("pkggate.app.OsvIntel") as mock_osv_intel_cls:
                mock_live = MagicMock()
                mock_osv_intel_cls.return_value = mock_live
                intel = await _build_intel(s, fail_closed=True)
        # OsvIntel should only be constructed once (for the live fallback), not again after failure
        assert mock_osv_intel_cls.call_count == 1
        assert intel is mock_live

    async def test_mirror_constructor_failure_falls_back_to_osv(self, tmp_path: Path) -> None:
        s = _settings(mirror_enabled=True, mirror_db=tmp_path / "m.db")
        with patch("pkggate.app.OsvMirror", side_effect=OSError("permission denied")):
            intel = await _build_intel(s, fail_closed=True)

        assert isinstance(intel, OsvIntel)
        await intel.close()


# ── build_app ─────────────────────────────────────────────────────────────────


class TestBuildApp:
    def test_app_has_required_keys(self) -> None:
        s = _settings()
        app = build_app(s)
        assert app[SETTINGS_KEY] is s
        assert POLICY_KEY in app
        assert AUDIT_KEY in app

    def test_policy_snapshot_retries_when_file_changes_during_load(self, tmp_path: Path) -> None:
        policy_file = tmp_path / "policy.yaml"
        policy_file.write_text("min_package_age_days: 1\n", encoding="utf-8")
        from pkggate.policy.engine import load_policy as real_load_policy

        first_load = True

        def load_then_edit(path: Path) -> object:
            nonlocal first_load
            policy = real_load_policy(path)
            if first_load:
                path.write_text("min_package_age_days: 7\n", encoding="utf-8")
                first_load = False
            return policy

        with patch("pkggate.app.load_policy", side_effect=load_then_edit):
            app = build_app(_settings(policy_file=policy_file))

        assert app[POLICY_KEY].policy.min_package_age_days == 7

    def test_health_route_registered(self) -> None:
        s = _settings()
        app = build_app(s)
        routes = [r.resource.canonical for r in app.router.routes()]
        assert "/-/pkggate/health" in routes

    def test_missing_policy_file_fails_startup(self, tmp_path: Path) -> None:
        with pytest.raises(FileNotFoundError, match="policy file not found"):
            build_app(_settings(policy_file=tmp_path / "missing.yaml"))

    def test_startup_and_cleanup_hooks_registered(self) -> None:
        s = _settings()
        app = build_app(s)
        # aiohttp may add its own internal hooks; verify ours are present
        assert len(app.on_startup) >= 1
        assert len(app.on_cleanup) >= 1


# ── startup / cleanup lifecycle ───────────────────────────────────────────────

_FAKE_INTEL = MagicMock()
_FAKE_INTEL.close = AsyncMock()
_FAKE_INTEL.set_fail_closed = MagicMock()
_FAKE_INTEL.set_cache_ttl = MagicMock()
_FAKE_INTEL.describe = MagicMock(
    return_value={
        "mode": "live",
        "mirror": False,
        "live": True,
        "ready": True,
        "degraded": False,
        "reason": None,
        "ecosystems": {},
    }
)


class TestStartupLifecycle:
    async def test_startup_uses_policy_cache_ttl(self, tmp_path: Path) -> None:
        policy_file = tmp_path / "policy.yaml"
        policy_file.write_text("intel_cache_ttl: 60\n", encoding="utf-8")
        settings = _settings(
            policy_file=policy_file,
            policy_hot_reload_enabled=False,
        )
        intel = MagicMock()
        intel.close = AsyncMock()
        with (
            patch("pkggate.app.NpmProxy", return_value=_mock_proxy()),
            patch("pkggate.app._build_intel", new=AsyncMock(return_value=intel)) as build_intel,
        ):
            async with TestClient(TestServer(build_app(settings))):
                pass

        assert build_intel.await_args.kwargs["cache_ttl"] == 60

    async def test_npm_proxy_always_started(self) -> None:
        s = _settings(pypi_enabled=False)
        mock_npm = _mock_proxy()
        with (
            patch("pkggate.app.NpmProxy", return_value=mock_npm),
            patch("pkggate.app._build_intel", new=AsyncMock(return_value=_FAKE_INTEL)),
        ):
            async with TestClient(TestServer(build_app(s))) as client:
                mock_npm.startup.assert_called_once()
                assert client.app.get(NPM_KEY) is mock_npm

    async def test_npm_pass_through_setting_is_wired(self) -> None:
        s = _settings(pypi_enabled=False, npm_pass_through_enabled=True)
        with (
            patch("pkggate.app.NpmProxy", return_value=_mock_proxy()) as npm_cls,
            patch("pkggate.app._build_intel", new=AsyncMock(return_value=_FAKE_INTEL)),
        ):
            async with TestClient(TestServer(build_app(s))):
                pass

        assert npm_cls.call_args.kwargs["pass_through_enabled"] is True

    async def test_pypi_proxy_started_when_enabled(self) -> None:
        s = _settings(pypi_enabled=True)
        mock_npm = _mock_proxy()
        mock_pypi = _mock_proxy()
        with (
            patch("pkggate.app.NpmProxy", return_value=mock_npm),
            patch("pkggate.app.PyPiProxy", return_value=mock_pypi),
            patch("pkggate.app._build_intel", new=AsyncMock(return_value=_FAKE_INTEL)),
        ):
            async with TestClient(TestServer(build_app(s))) as client:
                mock_pypi.startup.assert_called_once()
                mock_pypi.register.assert_called_once_with(client.app)
                assert client.app.get(PYPI_KEY) is mock_pypi

    async def test_pypi_proxy_not_created_when_disabled(self) -> None:
        s = _settings(pypi_enabled=False)
        mock_npm = _mock_proxy()
        with (
            patch("pkggate.app.NpmProxy", return_value=mock_npm),
            patch("pkggate.app.PyPiProxy") as mock_pypi_cls,
            patch("pkggate.app._build_intel", new=AsyncMock(return_value=_FAKE_INTEL)),
        ):
            async with TestClient(TestServer(build_app(s))):
                mock_pypi_cls.assert_not_called()

    async def test_health_endpoint_reachable_after_startup(self) -> None:
        s = _settings(pypi_enabled=False)
        mock_npm = _mock_proxy()
        with (
            patch("pkggate.app.NpmProxy", return_value=mock_npm),
            patch("pkggate.app._build_intel", new=AsyncMock(return_value=_FAKE_INTEL)),
        ):
            async with TestClient(TestServer(build_app(s))) as client:
                resp = await client.get("/-/pkggate/health")
                assert resp.status == 200
                body = await resp.json()
                assert body["status"] == "ok"
                assert body["version"] == __version__
                assert "policy_sha256" in body
                assert body["intel"]["ready"] is True

    async def test_health_endpoint_degraded_after_startup_with_degraded_intel(self) -> None:
        s = _settings(pypi_enabled=False)
        mock_npm = _mock_proxy()
        degraded_intel = MagicMock()
        degraded_intel.close = AsyncMock()
        degraded_intel.set_fail_closed = MagicMock()
        degraded_intel.set_cache_ttl = MagicMock()
        degraded_intel.describe = MagicMock(
            return_value={
                "mode": "live",
                "mirror": False,
                "live": True,
                "ready": False,
                "degraded": True,
                "reason": "mirror_startup_failed",
                "ecosystems": {},
            }
        )
        with (
            patch("pkggate.app.NpmProxy", return_value=mock_npm),
            patch("pkggate.app._build_intel", new=AsyncMock(return_value=degraded_intel)),
        ):
            async with TestClient(TestServer(build_app(s))) as client:
                resp = await client.get("/-/pkggate/health")
                assert resp.status == 503
                body = await resp.json()
                assert body["status"] == "degraded"
                assert body["intel"]["reason"] == "mirror_startup_failed"

    async def test_policy_hot_reload_applies_changes_without_restart(self, tmp_path: Path) -> None:
        policy_file = tmp_path / "policy.yaml"
        policy_file.write_text("min_package_age_days: 1\n", encoding="utf-8")
        s = _settings(
            pypi_enabled=False,
            policy_file=policy_file,
            policy_hot_reload_enabled=True,
            policy_hot_reload_interval_seconds=0.05,
        )
        mock_npm = _mock_proxy()
        with (
            patch("pkggate.app.NpmProxy", return_value=mock_npm),
            patch("pkggate.app._build_intel", new=AsyncMock(return_value=_FAKE_INTEL)),
        ):
            async with TestClient(TestServer(build_app(s))) as client:
                engine = client.app[POLICY_KEY]
                assert engine.policy.min_package_age_days == 1

                policy_file.write_text("min_package_age_days: 7\n", encoding="utf-8")

                for _ in range(20):
                    if engine.policy.min_package_age_days == 7:
                        break
                    await asyncio.sleep(0.05)

                assert engine.policy.min_package_age_days == 7

    async def test_policy_hot_reload_keeps_last_good_policy_on_parse_error(
        self, tmp_path: Path
    ) -> None:
        policy_file = tmp_path / "policy.yaml"
        policy_file.write_text("min_package_age_days: 2\n", encoding="utf-8")
        s = _settings(
            pypi_enabled=False,
            policy_file=policy_file,
            policy_hot_reload_enabled=True,
            policy_hot_reload_interval_seconds=0.05,
        )
        mock_npm = _mock_proxy()
        with (
            patch("pkggate.app.NpmProxy", return_value=mock_npm),
            patch("pkggate.app._build_intel", new=AsyncMock(return_value=_FAKE_INTEL)),
        ):
            async with TestClient(TestServer(build_app(s))) as client:
                engine = client.app[POLICY_KEY]
                assert engine.policy.min_package_age_days == 2

                policy_file.write_text("min_package_age_days: [\n", encoding="utf-8")
                await asyncio.sleep(0.2)

                assert engine.policy.min_package_age_days == 2

    async def test_policy_hot_reload_keeps_last_good_policy_when_file_disappears(
        self, tmp_path: Path
    ) -> None:
        policy_file = tmp_path / "policy.yaml"
        policy_file.write_text("min_package_age_days: 2\n", encoding="utf-8")
        s = _settings(
            pypi_enabled=False,
            policy_file=policy_file,
            policy_hot_reload_enabled=True,
            policy_hot_reload_interval_seconds=0.05,
        )
        with (
            patch("pkggate.app.NpmProxy", return_value=_mock_proxy()),
            patch("pkggate.app._build_intel", new=AsyncMock(return_value=_FAKE_INTEL)),
        ):
            async with TestClient(TestServer(build_app(s))) as client:
                engine = client.app[POLICY_KEY]
                policy_file.unlink()
                await asyncio.sleep(0.2)

                assert engine.policy.min_package_age_days == 2

    async def test_policy_hot_reload_updates_intel_settings(self, tmp_path: Path) -> None:
        policy_file = tmp_path / "policy.yaml"
        policy_file.write_text("fail_closed: true\nintel_cache_ttl: 300\n", encoding="utf-8")
        s = _settings(
            pypi_enabled=False,
            policy_file=policy_file,
            policy_hot_reload_enabled=True,
            policy_hot_reload_interval_seconds=0.05,
        )
        intel = MagicMock()
        intel.close = AsyncMock()
        intel.set_fail_closed = MagicMock()
        intel.set_cache_ttl = MagicMock()
        with (
            patch("pkggate.app.NpmProxy", return_value=_mock_proxy()),
            patch("pkggate.app._build_intel", new=AsyncMock(return_value=intel)),
        ):
            async with TestClient(TestServer(build_app(s))) as client:
                engine = client.app[POLICY_KEY]
                policy_file.write_text(
                    "fail_closed: false\nintel_cache_ttl: 60\n", encoding="utf-8"
                )

                for _ in range(20):
                    if not engine.policy.fail_closed and engine.policy.intel_cache_ttl == 60:
                        break
                    await asyncio.sleep(0.05)

                assert engine.policy.fail_closed is False
                intel.set_fail_closed.assert_called_with(False)
                intel.set_cache_ttl.assert_called_with(60)

    async def test_policy_edit_during_startup_is_reconciled_before_serving(
        self, tmp_path: Path
    ) -> None:
        policy_file = tmp_path / "policy.yaml"
        policy_file.write_text("min_package_age_days: 1\nfail_closed: true\n", encoding="utf-8")
        s = _settings(
            pypi_enabled=False,
            policy_file=policy_file,
            policy_hot_reload_enabled=True,
            policy_hot_reload_interval_seconds=0.05,
        )
        intel = MagicMock()
        intel.close = AsyncMock()
        intel.set_fail_closed = MagicMock()

        async def build_then_edit(
            settings: Settings, *, fail_closed: bool, cache_ttl: int = 3600
        ) -> MagicMock:
            policy_file.write_text(
                "min_package_age_days: 7\nfail_closed: false\n", encoding="utf-8"
            )
            return intel

        with (
            patch("pkggate.app.NpmProxy", return_value=_mock_proxy()),
            patch("pkggate.app._build_intel", new=build_then_edit),
        ):
            async with TestClient(TestServer(build_app(s))) as client:
                engine = client.app[POLICY_KEY]
                assert engine.policy.min_package_age_days == 7
                assert engine.policy.fail_closed is False
                intel.set_fail_closed.assert_called_with(False)

    async def test_policy_loop_survives_signature_errors(self, tmp_path: Path) -> None:
        policy_file = tmp_path / "policy.yaml"
        policy_file.write_text("fail_closed: true\n", encoding="utf-8")
        app = build_app(_settings(policy_file=policy_file))
        with (
            patch(
                "pkggate.app._policy_file_signature",
                side_effect=PermissionError("stat denied"),
            ),
            patch(
                "pkggate.app.asyncio.sleep",
                new=AsyncMock(side_effect=asyncio.CancelledError),
            ),
        ):
            with pytest.raises(asyncio.CancelledError):
                await _policy_hot_reload_loop(app, None)


class TestCleanupLifecycle:
    async def test_intel_closed_on_cleanup(self) -> None:
        s = _settings(pypi_enabled=False)
        intel = MagicMock()
        intel.close = AsyncMock()
        intel.set_fail_closed = MagicMock()
        with (
            patch("pkggate.app.NpmProxy", return_value=_mock_proxy()),
            patch("pkggate.app._build_intel", new=AsyncMock(return_value=intel)),
        ):
            async with TestClient(TestServer(build_app(s))):
                pass

        intel.close.assert_awaited_once()

    async def test_intel_cleanup_runs_after_proxy_shutdown_failure(self) -> None:
        s = _settings(pypi_enabled=False)
        mock_npm = _mock_proxy()
        mock_npm.shutdown.side_effect = RuntimeError("proxy close failed")
        intel = MagicMock()
        intel.close = AsyncMock()
        intel.set_fail_closed = MagicMock()
        with (
            patch("pkggate.app.NpmProxy", return_value=mock_npm),
            patch("pkggate.app._build_intel", new=AsyncMock(return_value=intel)),
        ):
            with pytest.raises(RuntimeError, match="proxy close failed"):
                async with TestClient(TestServer(build_app(s))):
                    pass

        intel.close.assert_awaited_once()

    async def test_failed_watcher_task_does_not_skip_resource_cleanup(self) -> None:
        s = _settings(pypi_enabled=False, policy_hot_reload_enabled=False)
        mock_npm = _mock_proxy()
        intel = MagicMock()
        intel.close = AsyncMock()
        intel.set_fail_closed = MagicMock()

        async def fail_watcher() -> None:
            raise RuntimeError("watcher failed")

        app = build_app(s)
        app[POLICY_HOT_RELOAD_KEY] = asyncio.create_task(fail_watcher())
        with (
            patch("pkggate.app.NpmProxy", return_value=mock_npm),
            patch("pkggate.app._build_intel", new=AsyncMock(return_value=intel)),
        ):
            with pytest.raises(RuntimeError, match="watcher failed"):
                async with TestClient(TestServer(app)):
                    await asyncio.sleep(0)

        mock_npm.shutdown.assert_awaited_once()
        intel.close.assert_awaited_once()

    async def test_npm_shutdown_called_on_cleanup(self) -> None:
        s = _settings(pypi_enabled=False)
        mock_npm = _mock_proxy()
        with (
            patch("pkggate.app.NpmProxy", return_value=mock_npm),
            patch("pkggate.app._build_intel", new=AsyncMock(return_value=_FAKE_INTEL)),
        ):
            async with TestClient(TestServer(build_app(s))):
                pass
        mock_npm.shutdown.assert_called_once()

    async def test_pypi_shutdown_called_when_enabled(self) -> None:
        s = _settings(pypi_enabled=True)
        mock_npm = _mock_proxy()
        mock_pypi = _mock_proxy()
        with (
            patch("pkggate.app.NpmProxy", return_value=mock_npm),
            patch("pkggate.app.PyPiProxy", return_value=mock_pypi),
            patch("pkggate.app._build_intel", new=AsyncMock(return_value=_FAKE_INTEL)),
        ):
            async with TestClient(TestServer(build_app(s))):
                pass
        mock_pypi.shutdown.assert_called_once()
        mock_npm.shutdown.assert_called_once()

    async def test_cleanup_without_pypi_does_not_raise(self) -> None:
        s = _settings(pypi_enabled=False)
        mock_npm = _mock_proxy()
        with (
            patch("pkggate.app.NpmProxy", return_value=mock_npm),
            patch("pkggate.app._build_intel", new=AsyncMock(return_value=_FAKE_INTEL)),
        ):
            async with TestClient(TestServer(build_app(s))) as client:
                assert PYPI_KEY not in client.app
            # no exception raised during cleanup


class TestHardeningWiring:
    async def test_mirror_limits_are_passed(self, tmp_path: Path) -> None:
        settings = _settings(
            mirror_enabled=True,
            mirror_db=tmp_path / "mirror.db",
            osv_download_max_bytes=101,
            osv_member_max_bytes=102,
            osv_max_members=103,
            osv_max_compression_ratio=104.0,
        )
        with patch("pkggate.app.OsvMirror") as mirror_class:
            mirror_class.return_value = AsyncMock()
            intel = await _build_intel(settings, fail_closed=True, cache_ttl=60)

        assert isinstance(intel, CompositeIntel)
        kwargs = mirror_class.call_args.kwargs
        assert kwargs["download_max_bytes"] == 101
        assert kwargs["member_max_bytes"] == 102
        assert kwargs["max_members"] == 103
        assert kwargs["max_compression_ratio"] == 104.0
        await intel.close()

    async def test_proxy_body_limits_are_passed(self) -> None:
        settings = _settings(
            pypi_enabled=True,
            policy_hot_reload_enabled=False,
            npm_metadata_max_bytes=201,
            npm_pass_through_request_max_bytes=202,
            npm_pass_through_response_max_bytes=203,
            pypi_simple_max_bytes=204,
            osv_response_max_bytes=205,
        )
        npm = _mock_proxy()
        pypi = _mock_proxy()
        intel = MagicMock()
        intel.close = AsyncMock()
        with (
            patch("pkggate.app.NpmProxy", return_value=npm) as npm_class,
            patch("pkggate.app.PyPiProxy", return_value=pypi) as pypi_class,
            patch("pkggate.app._build_intel", new=AsyncMock(return_value=intel)),
        ):
            async with TestClient(TestServer(build_app(settings))):
                pass

        npm_kwargs = npm_class.call_args.kwargs
        assert npm_kwargs["metadata_max_bytes"] == 201
        assert npm_kwargs["pass_through_request_max_bytes"] == 202
        assert npm_kwargs["pass_through_response_max_bytes"] == 203
        assert pypi_class.call_args.kwargs["simple_max_bytes"] == 204
