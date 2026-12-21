"""Tests for configuration loading."""

import os
from pathlib import Path

import pytest

from pkggate.config import Settings


def _clear_pkggate_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in list(os.environ):
        if key.startswith("PKGGATE_"):
            monkeypatch.delenv(key)


class TestSettingsDefaults:
    def test_defaults(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _clear_pkggate_env(monkeypatch)

        s = Settings(_env_file=None)

        assert s.host == "127.0.0.1"
        assert s.port == 8080
        assert s.upstream_npm == "https://registry.npmjs.org"
        assert s.mirror_enabled is True
        assert s.live_fallback_enabled is False
        assert s.policy_hot_reload_enabled is True
        assert s.policy_hot_reload_interval_seconds == 1.0
        assert s.npm_pass_through_enabled is False

    def test_npm_pass_through_can_be_explicitly_enabled(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _clear_pkggate_env(monkeypatch)
        monkeypatch.setenv("PKGGATE_NPM_PASS_THROUGH_ENABLED", "true")

        settings = Settings(_env_file=None)

        assert settings.npm_pass_through_enabled is True

    def test_env_override(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _clear_pkggate_env(monkeypatch)
        monkeypatch.setenv("PKGGATE_PORT", "9000")
        monkeypatch.setenv("PKGGATE_HOST", "0.0.0.0")

        s = Settings(_env_file=None)

        assert s.port == 9000
        assert s.host == "0.0.0.0"

    def test_explicitly_disabled_env_file_ignores_ambient_file(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _clear_pkggate_env(monkeypatch)
        (tmp_path / ".env").write_text("PKGGATE_HOST=0.0.0.0\n", encoding="utf-8")
        monkeypatch.chdir(tmp_path)

        s = Settings(_env_file=None)

        assert s.host == "127.0.0.1"


class TestPathResolution:
    def test_policy_file_path(self) -> None:
        s = Settings(_env_file=None)
        assert isinstance(s.policy_file, Path)
        assert s.policy_file.name == "policy.yaml"

    def test_audit_log_path(self) -> None:
        s = Settings(_env_file=None)
        assert isinstance(s.audit_log, Path)
        assert s.audit_log.name == "audit.log"


class TestUiSettings:
    def test_ui_defaults_to_disabled(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _clear_pkggate_env(monkeypatch)

        settings = Settings(_env_file=None)

        assert settings.ui_enabled is False
        assert settings.ui_token.get_secret_value() == ""

    def test_ui_token_can_come_from_environment(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _clear_pkggate_env(monkeypatch)
        token = "0123456789abcdef0123456789abcdef"
        monkeypatch.setenv("PKGGATE_UI_ENABLED", "true")
        monkeypatch.setenv("PKGGATE_UI_TOKEN", token)

        settings = Settings(_env_file=None)

        assert settings.ui_enabled is True
        assert settings.ui_token.get_secret_value() == token
        assert token not in repr(settings)


class TestResourceLimitSettings:
    @pytest.mark.parametrize(
        "field_name",
        [
            "osv_response_max_bytes",
            "osv_download_max_bytes",
            "osv_member_max_bytes",
            "osv_max_members",
            "osv_max_compression_ratio",
            "osv_total_record_max_bytes",
            "pypi_simple_max_bytes",
            "pypi_max_buffer_bytes",
            "npm_metadata_max_bytes",
            "npm_max_buffer_bytes",
            "npm_pass_through_request_max_bytes",
            "npm_pass_through_response_max_bytes",
            "policy_hot_reload_interval_seconds",
            "mirror_refresh_seconds",
            "upstream_timeout_seconds",
            "intel_timeout_seconds",
        ],
    )
    @pytest.mark.parametrize("value", [0, -1])
    def test_limits_must_be_positive(self, field_name: str, value: int) -> None:
        with pytest.raises(ValueError, match=field_name):
            Settings(_env_file=None, **{field_name: value})

    @pytest.mark.parametrize(
        "field_name",
        [
            "policy_hot_reload_interval_seconds",
            "upstream_timeout_seconds",
            "intel_timeout_seconds",
        ],
    )
    @pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf")])
    def test_time_values_must_be_finite(self, field_name: str, value: float) -> None:
        with pytest.raises(ValueError, match=field_name):
            Settings(_env_file=None, **{field_name: value})

    @pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf")])
    def test_compression_ratio_must_be_finite(self, value: float) -> None:
        with pytest.raises(ValueError, match="osv_max_compression_ratio"):
            Settings(_env_file=None, osv_max_compression_ratio=value)
