"""Integration and security tests for the optional admin dashboard."""

from __future__ import annotations

import base64
import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import cast
from unittest.mock import AsyncMock, patch

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from pkggate import __version__
from pkggate.app import AUDIT_KEY, POLICY_KEY, build_app
from pkggate.config import Settings
from pkggate.intel.osv import OsvIntel
from pkggate.policy import Policy, policy_fingerprint
from pkggate.policy.rules import Decision
from pkggate.ui.server import UiSecurity

TOKEN = "0123456789abcdef0123456789abcdef"
UNICODE_TOKEN = "säcur3-pässwörd-token"
UI_PATH = "/-/pkggate/ui/"
API_PATH = "/-/pkggate/ui/api/overview"


def _auth(token: str = TOKEN, username: str = "pkggate") -> dict[str, str]:
    credentials = base64.b64encode(f"{username}:{token}".encode()).decode()
    return {"Authorization": f"Basic {credentials}"}


def _settings(tmp_path: Path, **overrides: object) -> Settings:
    base: dict[str, object] = {
        "mirror_enabled": False,
        "live_fallback_enabled": False,
        "pypi_enabled": False,
        "policy_hot_reload_enabled": False,
        "policy_file": tmp_path / "policy.yaml",
        "audit_log": tmp_path / "audit.log",
        "ui_enabled": True,
        "ui_token": TOKEN,
    }
    base.update(overrides)
    policy_file = base["policy_file"]
    assert isinstance(policy_file, Path)
    if not policy_file.exists():
        policy_file.write_text("fail_closed: true\n", encoding="utf-8")
    return Settings(_env_file=None, **base)  # type: ignore[arg-type]


@asynccontextmanager
async def _running(settings: Settings) -> AsyncIterator[tuple[TestClient, web.Application]]:
    app = build_app(settings)
    async with TestClient(TestServer(app)) as client:
        yield client, app


def _request(remote: str, headers: dict[str, str]) -> web.Request:
    return cast(web.Request, type("Request", (), {"remote": remote, "headers": headers})())


class TestUiRoutes:
    async def test_disabled_ui_is_explicit_404(self, tmp_path: Path) -> None:
        settings = _settings(tmp_path, ui_enabled=False, ui_token="")
        async with _running(settings) as (client, _):
            for path in (UI_PATH, API_PATH, "/-/pkggate/ui/assets/app.css"):
                response = await client.get(path)
                assert response.status == 404
                assert (await response.json())["error"]["code"] == "not_found"

    async def test_ui_requires_basic_auth(self, tmp_path: Path) -> None:
        async with _running(_settings(tmp_path)) as (client, _):
            response = await client.get(UI_PATH)

            assert response.status == 401
            assert response.headers["WWW-Authenticate"].startswith("Basic ")
            assert (await response.json())["error"]["code"] == "unauthorized"

    @pytest.mark.parametrize(
        "headers",
        [
            _auth(token="wrong-token-wrong-token"),
            _auth(username="admin"),
            {"Authorization": "Basic not-base64!"},
            {"Authorization": "Bearer some-token"},
        ],
    )
    async def test_ui_rejects_invalid_credentials(
        self, tmp_path: Path, headers: dict[str, str]
    ) -> None:
        async with _running(_settings(tmp_path)) as (client, _):
            response = await client.get(API_PATH, headers=headers)
            assert response.status == 401

    async def test_unicode_token_authenticates(self, tmp_path: Path) -> None:
        async with _running(_settings(tmp_path, ui_token=UNICODE_TOKEN)) as (client, _):
            response = await client.get(UI_PATH, headers=_auth(token=UNICODE_TOKEN))
            assert response.status == 200

    @pytest.mark.parametrize(
        "headers",
        [
            _auth(token="wränq-token-wränq-token"),
            _auth(username="päkgate"),
        ],
    )
    async def test_non_ascii_credentials_get_401_not_500(
        self, tmp_path: Path, headers: dict[str, str]
    ) -> None:
        async with _running(_settings(tmp_path)) as (client, _):
            response = await client.get(API_PATH, headers=headers)
            assert response.status == 401
            assert (await response.json())["error"]["code"] == "unauthorized"

    async def test_index_and_assets_are_served_with_security_headers(self, tmp_path: Path) -> None:
        async with _running(_settings(tmp_path)) as (client, _):
            response = await client.get(UI_PATH, headers=_auth())
            body = await response.text()

            assert response.status == 200
            assert response.content_type == "text/html"
            assert '<html lang="en">' in body
            assert 'id="activity-body"' in body
            assert 'id="announcer"' in body
            assert 'for="auto-refresh"' in body
            assert 'for="activity-search"' in body
            assert 'id="activity-search"' in body
            assert 'type="search"' in body
            assert 'for="activity-page-size"' in body
            assert 'id="activity-page-size"' in body
            assert 'id="activity-status"' in body
            assert 'aria-live="polite"' in body
            assert 'id="activity-previous"' in body
            assert 'id="activity-next"' in body
            assert 'id="activity-clear"' in body
            assert 'src="/-/pkggate/ui/assets/activity.js"' in body
            assert TOKEN not in body
            csp = response.headers["Content-Security-Policy"]
            assert "default-src 'self'" in csp
            assert "frame-ancestors 'none'" in csp
            assert "unsafe-inline" not in csp
            assert response.headers["X-Content-Type-Options"] == "nosniff"
            assert response.headers["Cache-Control"] == "no-store"

            for asset, content_type in (
                ("activity.js", "text/javascript"),
                ("app.css", "text/css"),
                ("app.js", "text/javascript"),
                ("pkggate-mark.svg", "image/svg+xml"),
            ):
                asset_response = await client.get(f"/-/pkggate/ui/assets/{asset}", headers=_auth())
                assert asset_response.status == 200
                assert asset_response.content_type == content_type
                assert asset_response.headers["Cache-Control"] == "no-store"

            missing = await client.get("/-/pkggate/ui/assets/missing.txt", headers=_auth())
            assert missing.status == 404

    async def test_overview_returns_policy_proxy_and_empty_audit(self, tmp_path: Path) -> None:
        intel = OsvIntel()
        with patch("pkggate.app._build_intel", new=AsyncMock(return_value=intel)):
            async with _running(_settings(tmp_path)) as (client, app):
                response = await client.get(API_PATH, headers=_auth())
                body = await response.text()
                data = json.loads(body)

                assert response.status == 200
                assert data["version"] == __version__
                assert data["policy"] == {
                    "fail_closed": True,
                    "block_malicious": True,
                    "min_package_age_days": 0,
                    "max_cvss_score": None,
                    "require_repository_url": False,
                    "deny_lifecycle_scripts": False,
                    "sha256": policy_fingerprint(app[POLICY_KEY].policy),
                }
                # proxy.mirror and proxy.live_fallback now reflect actual intel
                # description, not settings-derived claims
                assert data["proxy"] == {
                    "npm": True,
                    "pypi": False,
                    "mirror": False,
                    "live_fallback": True,
                }
                assert data["intel"] == {
                    "mode": "live",
                    "mirror": False,
                    "live": True,
                    "ready": True,
                    "degraded": False,
                    "reason": None,
                    "ecosystems": {},
                }
                assert data["audit"] == {"total": 0, "allow": 0, "block": 0, "recent": []}
                assert TOKEN not in body
                assert "upstream" not in body.lower()
        await intel.close()

    async def test_overview_reflects_degraded_intel(self, tmp_path: Path) -> None:
        intel = OsvIntel(status_reason="mirror_startup_failed")
        with patch("pkggate.app._build_intel", new=AsyncMock(return_value=intel)):
            async with _running(_settings(tmp_path)) as (client, _):
                response = await client.get(API_PATH, headers=_auth())
                data = await response.json()

                assert data["intel"]["degraded"] is True
                assert data["intel"]["reason"] == "mirror_startup_failed"
                assert data["intel"]["ready"] is False
                assert data["proxy"]["live_fallback"] is True
                assert data["proxy"]["mirror"] is False
        await intel.close()

    async def test_overview_policy_sha256_changes_on_policy_replace(self, tmp_path: Path) -> None:
        intel = OsvIntel()
        with patch("pkggate.app._build_intel", new=AsyncMock(return_value=intel)):
            async with _running(_settings(tmp_path)) as (client, app):
                first = await (await client.get(API_PATH, headers=_auth())).json()
                app[POLICY_KEY].replace_policy(Policy(min_package_age_days=30))
                second = await (await client.get(API_PATH, headers=_auth())).json()
                assert first["policy"]["sha256"] != second["policy"]["sha256"]
                assert second["policy"]["sha256"] == policy_fingerprint(app[POLICY_KEY].policy)
        await intel.close()

    async def test_overview_reflects_policy_and_audit_changes(self, tmp_path: Path) -> None:
        async with _running(_settings(tmp_path)) as (client, app):
            app[POLICY_KEY].replace_policy(Policy(min_package_age_days=14))
            await app[AUDIT_KEY].log(
                ecosystem="npm",
                name="lodash",
                version="4.17.21",
                decision=Decision.pass_(),
                request_kind="metadata",
                client_ip="127.0.0.1",
            )
            await app[AUDIT_KEY].log(
                ecosystem="npm",
                name="evil-package",
                version="1.0.0",
                decision=Decision.deny("denylist", "test block"),
                request_kind="tarball",
                client_ip="127.0.0.2",
            )

            response = await client.get(API_PATH, headers=_auth())
            data = await response.json()

            assert data["policy"]["min_package_age_days"] == 14
            assert data["audit"]["total"] == 2
            assert data["audit"]["allow"] == 1
            assert data["audit"]["block"] == 1
            assert data["audit"]["recent"][0]["package"] == "evil-package"
            assert data["audit"]["recent"][0]["action"] == "block"
            assert all("client_ip" not in event for event in data["audit"]["recent"])


class TestUiSecurity:
    async def test_unicode_token_authenticates(self) -> None:
        security = UiSecurity(UNICODE_TOKEN)
        assert await security.authorize(_request("192.0.2.1", _auth(token=UNICODE_TOKEN))) is None

    async def test_non_ascii_failures_are_counted_toward_rate_limit(self) -> None:
        now = 100.0
        security = UiSecurity(
            TOKEN,
            request_limit=100,
            failure_limit=1,
            window_seconds=60,
            clock=lambda: now,
        )

        first = await security.authorize(
            _request("192.0.2.1", _auth(token="wränq-token-wränq-token"))
        )
        second = await security.authorize(
            _request("192.0.2.1", _auth(token="wränq-token-wränq-token"))
        )

        assert first is not None and first.status == 401
        assert second is not None and second.status == 429

    async def test_failed_logins_are_rate_limited(self) -> None:
        now = 100.0
        security = UiSecurity(
            TOKEN,
            request_limit=100,
            failure_limit=1,
            window_seconds=60,
            clock=lambda: now,
        )

        first = await security.authorize(_request("192.0.2.1", _auth(token="wrong")))
        second = await security.authorize(_request("192.0.2.1", _auth(token="wrong")))

        assert first is not None and first.status == 401
        assert second is not None and second.status == 429
        assert second.headers["Retry-After"] == "60"

        now += 61
        allowed = await security.authorize(_request("192.0.2.1", _auth()))
        assert allowed is None

    async def test_requests_are_rate_limited_per_client(self) -> None:
        security = UiSecurity(TOKEN, request_limit=2, failure_limit=5, window_seconds=60)

        first = await security.authorize(_request("192.0.2.1", _auth()))
        second = await security.authorize(_request("192.0.2.1", _auth()))
        third = await security.authorize(_request("192.0.2.1", _auth()))
        other = await security.authorize(_request("192.0.2.2", _auth()))

        assert first is None
        assert second is None
        assert third is not None and third.status == 429
        assert other is None

    async def test_rate_limit_state_is_bounded(self) -> None:
        security = UiSecurity(
            TOKEN,
            request_limit=100,
            failure_limit=5,
            window_seconds=60,
            max_clients=2,
        )

        for remote in ("192.0.2.1", "192.0.2.2", "192.0.2.3"):
            assert await security.authorize(_request(remote, _auth())) is None

        assert len(security._clients) == 2


class TestUiConfiguration:
    def test_ui_is_disabled_by_default(self) -> None:
        settings = Settings(_env_file=None)
        assert settings.ui_enabled is False
        assert settings.ui_token.get_secret_value() == ""

    @pytest.mark.parametrize("token", ["", "short"])
    def test_enabled_ui_requires_a_strong_token(self, token: str) -> None:
        with pytest.raises(ValueError, match="ui_token"):
            Settings(_env_file=None, ui_enabled=True, ui_token=token)

    def test_token_is_masked_in_repr(self) -> None:
        settings = Settings(_env_file=None, ui_enabled=True, ui_token=TOKEN)
        assert TOKEN not in repr(settings)
        assert settings.ui_token.get_secret_value() == TOKEN
