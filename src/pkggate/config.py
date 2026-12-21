"""Runtime configuration loaded from environment variables."""

from __future__ import annotations

import math
from pathlib import Path
from typing import Self

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="PKGGATE_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    host: str = "127.0.0.1"
    port: int = 8080

    upstream_npm: str = "https://registry.npmjs.org"
    osv_api: str = "https://api.osv.dev/v1/query"
    osv_response_max_bytes: int = 1024 * 1024
    osv_bundle_npm: str = "https://storage.googleapis.com/osv-vulnerabilities/npm/all.zip"
    osv_bundle_pypi: str = "https://storage.googleapis.com/osv-vulnerabilities/PyPI/all.zip"

    policy_file: Path = Field(default=Path("config/policy.yaml"))
    audit_log: Path = Field(default=Path("audit.log"))
    policy_hot_reload_enabled: bool = True
    policy_hot_reload_interval_seconds: float = 1.0

    # Mirror storage and refresh
    mirror_db: Path = Field(default=Path("mirror.db"))
    mirror_refresh_seconds: int = 3600
    mirror_enabled: bool = True
    # Fall back to the live API when the mirror reports clean.
    live_fallback_enabled: bool = False
    osv_download_max_bytes: int = 2 * 1024**3
    osv_member_max_bytes: int = 64 * 1024**2
    osv_max_members: int = 1_000_000
    osv_max_compression_ratio: float = 1000.0
    osv_total_record_max_bytes: int = 2 * 1024**3
    # PyPI proxy
    pypi_enabled: bool = True
    pypi_upstream_simple: str = "https://pypi.org/simple/"
    pypi_upstream_files: str = "https://files.pythonhosted.org/"
    pypi_public_base_url: str = "http://127.0.0.1:8080"
    pypi_verify_integrity: bool = True
    pypi_max_buffer_bytes: int = 200 * 1024 * 1024
    pypi_simple_max_bytes: int = 16 * 1024 * 1024
    # npm proxy
    npm_public_base_url: str = "http://127.0.0.1:8080"
    npm_pass_through_enabled: bool = False
    npm_verify_integrity: bool = True
    npm_max_buffer_bytes: int = 200 * 1024 * 1024
    npm_metadata_max_bytes: int = 16 * 1024 * 1024
    npm_pass_through_request_max_bytes: int = 1024 * 1024
    npm_pass_through_response_max_bytes: int = 16 * 1024 * 1024

    # Optional read-only admin dashboard
    ui_enabled: bool = False
    ui_token: SecretStr = SecretStr("")

    # HTTP client tuning
    upstream_timeout_seconds: float = 30.0
    intel_timeout_seconds: float = 5.0

    @model_validator(mode="after")
    def _validate_settings(self) -> Self:
        if self.ui_enabled and len(self.ui_token.get_secret_value()) < 16:
            raise ValueError("ui_token must be at least 16 characters when ui_enabled=true")
        for field_name in (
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
        ):
            value = getattr(self, field_name)
            if value <= 0 or (isinstance(value, float) and not math.isfinite(value)):
                raise ValueError(f"{field_name} must be finite and positive")
        return self
