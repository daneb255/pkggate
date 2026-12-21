"""Policy engine: loads config and evaluates rules in order."""

from __future__ import annotations

import dataclasses
import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from . import rules
from .rules import Decision, EvalContext

SUPPORTED_ECOSYSTEMS = frozenset({"npm", "PyPI"})


def policy_fingerprint(policy: Policy) -> str:
    """Return the SHA-256 hex digest of the canonical JSON form of *policy*.

    Uses ``dataclasses.asdict`` so the effective policy — including any
    ecosystem overrides already merged into the dataclass — is fingerprinted
    without re-reading the source file. Key order is normalised via
    ``sort_keys=True`` so semantically identical policies always produce
    the same fingerprint.
    """
    canonical = json.dumps(
        dataclasses.asdict(policy),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass
class EcosystemPolicy:
    """Per-ecosystem rule overrides.

    Each field is Optional — ``None`` means "inherit from the global policy".
    Scalar fields replace the global value; list fields (allowlist/denylist)
    are *additive*: ecosystem entries are appended to the global list so that
    global bans are never accidentally bypassed.
    """

    block_malicious: bool | None = None
    min_package_age_days: int | None = None
    require_repository_url: bool | None = None
    deny_lifecycle_scripts: bool | None = None
    max_cvss_score: float | None = None
    allowlist: list[str] = field(default_factory=list)
    denylist: list[str] = field(default_factory=list)

    def apply_to(self, base: Policy) -> Policy:
        """Return a new Policy with these overrides merged in."""
        return dataclasses.replace(
            base,
            block_malicious=(
                self.block_malicious if self.block_malicious is not None else base.block_malicious
            ),
            min_package_age_days=(
                self.min_package_age_days
                if self.min_package_age_days is not None
                else base.min_package_age_days
            ),
            require_repository_url=(
                self.require_repository_url
                if self.require_repository_url is not None
                else base.require_repository_url
            ),
            deny_lifecycle_scripts=(
                self.deny_lifecycle_scripts
                if self.deny_lifecycle_scripts is not None
                else base.deny_lifecycle_scripts
            ),
            max_cvss_score=(
                self.max_cvss_score if self.max_cvss_score is not None else base.max_cvss_score
            ),
            allowlist=base.allowlist + self.allowlist,
            denylist=base.denylist + self.denylist,
            ecosystems={},  # do not recurse
        )


@dataclass
class Policy:
    block_malicious: bool = True
    min_package_age_days: int = 0
    require_repository_url: bool = False
    deny_lifecycle_scripts: bool = False
    max_cvss_score: float | None = None
    allowlist: list[str] = field(default_factory=list)
    denylist: list[str] = field(default_factory=list)
    fail_closed: bool = True
    intel_cache_ttl: int = 3600
    ecosystems: dict[str, EcosystemPolicy] = field(default_factory=dict)


def _parse_ecosystem_overrides(raw: object) -> dict[str, EcosystemPolicy]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ValueError("ecosystems must be a mapping")
    known = EcosystemPolicy.__dataclass_fields__.keys()
    result: dict[str, EcosystemPolicy] = {}
    for eco, values in raw.items():
        if not isinstance(eco, str) or not isinstance(values, dict):
            raise ValueError("each ecosystem override must be a mapping")
        if eco not in SUPPORTED_ECOSYSTEMS:
            expected = ", ".join(sorted(SUPPORTED_ECOSYSTEMS))
            raise ValueError(f"unsupported ecosystem {eco!r}; expected one of: {expected}")
        unknown = set(values) - known
        if unknown:
            raise ValueError(f"unknown options for ecosystem {eco}: {sorted(unknown)}")
        override = EcosystemPolicy(**values)
        _validate_ecosystem_override(override, eco)
        result[eco] = override
    return result


def _validate_bool(value: object, field: str, *, optional: bool = False) -> None:
    if optional and value is None:
        return
    if type(value) is not bool:
        raise ValueError(f"{field} must be a boolean")


def _validate_age(value: object, field: str, *, optional: bool = False) -> None:
    if optional and value is None:
        return
    if type(value) is not int or value < 0:
        raise ValueError(f"{field} must be a non-negative integer")


def _validate_cvss(value: object, field: str) -> None:
    if value is None:
        return
    if isinstance(value, bool) or not isinstance(value, int | float) or not 0 <= value <= 10:
        raise ValueError(f"{field} must be a number between 0 and 10 or null")


def _validate_list(value: object, field: str) -> None:
    if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
        raise ValueError(f"{field} must be a list of non-empty strings")
    for item in value:
        try:
            rules.parse_package_entry(item)
        except ValueError as exc:
            raise ValueError(f"{field} contains invalid entry {item!r}: {exc}") from exc


def _validate_ecosystem_override(policy: EcosystemPolicy, ecosystem: str) -> None:
    prefix = f"ecosystems.{ecosystem}"
    for field_name in (
        "block_malicious",
        "require_repository_url",
        "deny_lifecycle_scripts",
    ):
        _validate_bool(getattr(policy, field_name), f"{prefix}.{field_name}", optional=True)
    _validate_age(
        policy.min_package_age_days,
        f"{prefix}.min_package_age_days",
        optional=True,
    )
    _validate_cvss(policy.max_cvss_score, f"{prefix}.max_cvss_score")
    _validate_list(policy.allowlist, f"{prefix}.allowlist")
    _validate_list(policy.denylist, f"{prefix}.denylist")


def _validate_policy(policy: Policy) -> None:
    _validate_bool(policy.block_malicious, "block_malicious")
    _validate_age(policy.min_package_age_days, "min_package_age_days")
    _validate_bool(policy.require_repository_url, "require_repository_url")
    _validate_bool(policy.deny_lifecycle_scripts, "deny_lifecycle_scripts")
    _validate_cvss(policy.max_cvss_score, "max_cvss_score")
    _validate_list(policy.allowlist, "allowlist")
    _validate_list(policy.denylist, "denylist")
    _validate_bool(policy.fail_closed, "fail_closed")
    if type(policy.intel_cache_ttl) is not int or policy.intel_cache_ttl <= 0:
        raise ValueError("intel_cache_ttl must be a positive integer")


def load_policy(path: Path) -> Policy:
    try:
        with path.open("r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
    except FileNotFoundError as exc:
        raise FileNotFoundError(f"policy file not found: {path}") from exc
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ValueError("policy document must be a mapping")

    known = set(Policy.__dataclass_fields__)
    unknown = set(data) - known
    if unknown:
        raise ValueError(f"unknown policy options: {sorted(unknown)}")
    ecosystems = _parse_ecosystem_overrides(data.get("ecosystems"))
    clean = {k: v for k, v in data.items() if k != "ecosystems"}
    policy = Policy(**clean, ecosystems=ecosystems)
    _validate_policy(policy)
    return policy


class PolicyEngine:
    """Evaluates an EvalContext against a Policy.

    Order of evaluation (after ecosystem overrides are merged):
      1. denylist (hard block, cannot be bypassed)
      2. allowlist (short-circuits remaining rules)
      3. block_malicious (intel verdict)
      4. fail_closed (intel availability)
      5. block_cvss_score (CVSS threshold from intel)
      6. min_package_age_days
      7. require_repository_url
      8. deny_lifecycle_scripts
    """

    def __init__(self, policy: Policy) -> None:
        self._policy = policy

    @property
    def policy(self) -> Policy:
        return self._policy

    def replace_policy(self, policy: Policy) -> None:
        """Atomically replace the active policy for subsequent evaluations."""
        self._policy = policy

    def manifest_required(self, ecosystem: str) -> bool:
        """Return whether any active rule needs version-manifest metadata."""
        policy = self._policy
        override = policy.ecosystems.get(ecosystem)
        if override is not None:
            policy = override.apply_to(policy)
        return (
            policy.min_package_age_days > 0
            or policy.require_repository_url
            or policy.deny_lifecycle_scripts
        )

    def evaluate(self, ctx: EvalContext) -> Decision:
        p = self._policy
        eco = p.ecosystems.get(ctx.ecosystem)
        if eco is not None:
            p = eco.apply_to(p)

        if p.denylist:
            d = rules.rule_denylist(ctx, p.denylist)
            if d is not None:
                return d

        if p.allowlist:
            d = rules.rule_allowlist(ctx, p.allowlist)
            if d is not None:
                return d

        if p.block_malicious:
            d = rules.rule_block_malicious(ctx)
            if d is not None:
                return d

        if p.fail_closed:
            d = rules.rule_fail_closed(ctx)
            if d is not None:
                return d

        if p.max_cvss_score is not None:
            d = rules.rule_block_cvss(ctx, p.max_cvss_score)
            if d is not None:
                return d

        if p.min_package_age_days > 0:
            d = rules.rule_min_package_age(ctx, p.min_package_age_days)
            if d is not None:
                return d

        if p.require_repository_url:
            d = rules.rule_require_repository_url(ctx)
            if d is not None:
                return d

        if p.deny_lifecycle_scripts:
            d = rules.rule_deny_lifecycle_scripts(ctx)
            if d is not None:
                return d

        return Decision.pass_()
