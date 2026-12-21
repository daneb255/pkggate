"""Individual policy rules.

Each rule inspects the context and returns a Decision. The engine aggregates
them in order; the first DENY wins.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlparse

from ..intel import Verdict


@dataclass(frozen=True)
class Decision:
    allow: bool
    rule: str
    reason: str
    source: str | None = None

    @classmethod
    def deny(cls, rule: str, reason: str, source: str | None = None) -> Decision:
        return cls(allow=False, rule=rule, reason=reason, source=source)

    @classmethod
    def pass_(cls, rule: str = "default", reason: str = "no_rule_matched") -> Decision:
        return cls(allow=True, rule=rule, reason=reason)


@dataclass
class EvalContext:
    """Everything a rule might want to inspect."""

    name: str
    version: str
    ecosystem: str
    # May be None for tarball-only requests; populated when metadata is available.
    version_manifest: dict[str, Any] | None = None
    # Intel verdict from an external source (OSV etc.).
    intel: Verdict | None = None


# --- rule implementations ---------------------------------------------------


def rule_denylist(ctx: EvalContext, entries: list[str]) -> Decision | None:
    for entry in entries:
        if _matches(entry, ctx.name, ctx.version):
            return Decision.deny("denylist", f"explicit denylist entry: {entry}")
    return None


def rule_allowlist(ctx: EvalContext, entries: list[str]) -> Decision | None:
    """Allowlist short-circuits *to allow*, bypassing further rules."""
    for entry in entries:
        if _matches(entry, ctx.name, ctx.version):
            return Decision.pass_("allowlist", f"explicit allowlist entry: {entry}")
    return None


def rule_block_malicious(ctx: EvalContext) -> Decision | None:
    if ctx.intel and ctx.intel.malicious:
        return Decision.deny(
            "block_malicious",
            ctx.intel.reason,
            source=ctx.intel.advisory_id,
        )
    return None


def rule_fail_closed(ctx: EvalContext) -> Decision | None:
    """Deny unavailable intel independently of the optional malicious rule."""
    if ctx.intel is None:
        return Decision.deny("fail_closed", "threat intel is unavailable")
    if ctx.intel.reason in {"intel_unavailable", "unknown"}:
        return Decision.deny(
            "fail_closed",
            ctx.intel.reason,
            source=ctx.intel.advisory_id,
        )
    return None


def rule_block_cvss(ctx: EvalContext, max_score: float) -> Decision | None:
    if ctx.intel is None or ctx.intel.max_cvss is None:
        return None
    if ctx.intel.max_cvss >= max_score:
        return Decision.deny(
            "block_cvss_score",
            f"CVSS score {ctx.intel.max_cvss:.1f} meets or exceeds threshold {max_score:.1f}",
            source=ctx.intel.advisory_id,
        )
    return None


def rule_min_package_age(ctx: EvalContext, min_days: int) -> Decision | None:
    if min_days <= 0:
        return None
    if ctx.version_manifest is None:
        return Decision.deny("min_package_age_days", "package manifest is unavailable")

    # npm manifests carry a top-level "time" map on the package doc, not on the
    # per-version manifest. The proxy stitches this in before evaluation.
    published_at = ctx.version_manifest.get("_published_at")
    if not isinstance(published_at, str) or not published_at:
        return Decision.deny("min_package_age_days", "publication time is unavailable")
    try:
        ts = datetime.fromisoformat(published_at.replace("Z", "+00:00"))
        if ts.tzinfo is None:
            raise ValueError("publication time has no timezone")
        age = datetime.now(UTC) - ts
    except TypeError, ValueError:
        return Decision.deny("min_package_age_days", "publication time is invalid")
    if age < timedelta(days=min_days):
        return Decision.deny(
            "min_package_age_days",
            f"version published {age.days}d ago, minimum is {min_days}d",
        )
    return None


def rule_deny_lifecycle_scripts(ctx: EvalContext) -> Decision | None:
    if ctx.version_manifest is None:
        return Decision.deny("deny_lifecycle_scripts", "package manifest is unavailable")
    if ctx.version_manifest.get("_metadata_complete") is False:
        return Decision.deny("deny_lifecycle_scripts", "lifecycle metadata is unavailable")
    scripts = ctx.version_manifest.get("scripts", {})
    if not isinstance(scripts, dict):
        return Decision.deny("deny_lifecycle_scripts", "lifecycle metadata is invalid")
    hooks = {"preinstall", "install", "postinstall"}
    hit = hooks & scripts.keys()
    if hit:
        return Decision.deny(
            "deny_lifecycle_scripts",
            f"declares lifecycle scripts: {sorted(hit)}",
        )
    return None


def rule_require_repository_url(ctx: EvalContext) -> Decision | None:
    if ctx.version_manifest is None:
        return Decision.deny("require_repository_url", "package manifest is unavailable")
    if ctx.version_manifest.get("_metadata_complete") is False:
        return Decision.deny("require_repository_url", "repository metadata is unavailable")
    repo = ctx.version_manifest.get("repository")
    url = repo.get("url") if isinstance(repo, dict) else repo
    if not isinstance(url, str) or not url:
        return Decision.deny(
            "require_repository_url",
            "no repository URL declared in package manifest",
        )
    try:
        parsed = urlparse(url)
    except ValueError:
        parsed = None
    allowed_schemes = {"http", "https", "git", "git+http", "git+https", "git+ssh", "ssh"}
    if parsed is None or parsed.scheme.lower() not in allowed_schemes or not parsed.netloc:
        return Decision.deny("require_repository_url", "repository URL is invalid")
    return None


# --- helpers ----------------------------------------------------------------


_SCOPED_NAME = re.compile(r"^@[^/@\s]+/[^/@\s]+$")
_UNSCOPED_NAME = re.compile(r"^[^/@\s<>=~|^,]+$")
_WILDCARD_VERSION = re.compile(r"(?:^|\.)[xX](?:\.|$)")


def parse_package_entry(entry: str) -> tuple[str, str | None]:
    """Parse and validate ``name``, ``name@version`` or ``name@*``."""
    if not isinstance(entry, str) or not entry or any(char.isspace() for char in entry):
        raise ValueError("entry must be a non-empty string without whitespace")

    at_idx = entry.find("@", 1)  # skip the leading '@' of scoped npm names
    name = entry if at_idx == -1 else entry[:at_idx]
    version = None if at_idx == -1 else entry[at_idx + 1 :]

    if not (_SCOPED_NAME.fullmatch(name) or _UNSCOPED_NAME.fullmatch(name)):
        raise ValueError(f"invalid package name: {name!r}")
    if version is not None:
        if not version:
            raise ValueError("version must not be empty")
        if version != "*" and (
            any(char in version for char in "<>=~^|,@/")
            or "*" in version
            or _WILDCARD_VERSION.search(version)
        ):
            raise ValueError(f"invalid exact version or wildcard: {version!r}")
    return name, version


def _matches(entry: str, name: str, version: str) -> bool:
    """Match a validated package entry against a package identity."""
    try:
        entry_name, entry_version = parse_package_entry(entry)
    except ValueError:
        return False
    return entry_name == name and (entry_version is None or entry_version in {"*", version})
