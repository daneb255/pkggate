"""Tests for policy engine and rules."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from pkggate.intel import CLEAN, Verdict
from pkggate.policy import EcosystemPolicy, Policy, PolicyEngine, policy_fingerprint
from pkggate.policy.rules import EvalContext


def _ctx(**kwargs) -> EvalContext:
    """Create a test context with defaults."""
    defaults = dict(
        name="lodash",
        version="4.17.21",
        ecosystem="npm",
        intel=CLEAN,
    )
    defaults.update(kwargs)
    return EvalContext(**defaults)


class TestMalicious:
    """Test block_malicious rule."""

    def test_blocks_on_malicious_intel(self) -> None:
        """Malicious packages should be blocked."""
        v = Verdict(malicious=True, reason="osv_malicious_advisory", advisory_id="MAL-2024-1")
        engine = PolicyEngine(Policy(block_malicious=True))
        d = engine.evaluate(_ctx(intel=v))
        assert not d.allow
        assert d.rule == "block_malicious"
        assert d.source == "MAL-2024-1"

    def test_passes_on_clean(self) -> None:
        """Clean packages should pass."""
        engine = PolicyEngine(Policy(block_malicious=True))
        d = engine.evaluate(_ctx())
        assert d.allow


class TestPackageAge:
    """Test min_package_age_days rule."""

    def test_blocks_new_packages(self) -> None:
        """Packages younger than min_age should be blocked."""
        now = datetime.now(UTC)
        published = now - timedelta(days=2)

        manifest = {
            "_published_at": published.isoformat().replace("+00:00", "Z"),
        }

        engine = PolicyEngine(Policy(min_package_age_days=7))
        d = engine.evaluate(_ctx(version_manifest=manifest))
        assert not d.allow
        assert d.rule == "min_package_age_days"

    def test_allows_old_packages(self) -> None:
        """Packages older than min_age should pass."""
        now = datetime.now(UTC)
        published = now - timedelta(days=30)

        manifest = {
            "_published_at": published.isoformat().replace("+00:00", "Z"),
        }

        engine = PolicyEngine(Policy(min_package_age_days=7))
        d = engine.evaluate(_ctx(version_manifest=manifest))
        assert d.allow

    @pytest.mark.parametrize("manifest", [None, {}, {"_published_at": "not-a-date"}])
    def test_blocks_when_publication_time_cannot_be_verified(self, manifest: object) -> None:
        engine = PolicyEngine(Policy(min_package_age_days=7))

        decision = engine.evaluate(_ctx(version_manifest=manifest))

        assert not decision.allow
        assert decision.rule == "min_package_age_days"


class TestRepositoryUrl:
    """Test require_repository_url rule."""

    def test_blocks_without_repo(self) -> None:
        """Packages without repo URL should be blocked when required."""
        manifest = {"repository": None}
        engine = PolicyEngine(Policy(require_repository_url=True))
        d = engine.evaluate(_ctx(version_manifest=manifest))
        assert not d.allow
        assert d.rule == "require_repository_url"

    def test_allows_with_repo(self) -> None:
        """Packages with repo URL should pass."""
        manifest = {"repository": "https://github.com/lodash/lodash"}
        engine = PolicyEngine(Policy(require_repository_url=True))
        d = engine.evaluate(_ctx(version_manifest=manifest))
        assert d.allow

    @pytest.mark.parametrize(
        "manifest",
        [
            None,
            {},
            {"repository": "not a URL"},
            {"repository": 42},
            {"repository": "ftp://example.com/repo.git"},
            {"repository": {"url": "https:///missing-host"}},
        ],
    )
    def test_blocks_when_repository_url_is_missing_or_invalid(self, manifest: object) -> None:
        engine = PolicyEngine(Policy(require_repository_url=True))

        decision = engine.evaluate(_ctx(version_manifest=manifest))

        assert not decision.allow
        assert decision.rule == "require_repository_url"

    def test_allows_common_git_repository_url(self) -> None:
        engine = PolicyEngine(Policy(require_repository_url=True))
        manifest = {"repository": {"url": "git+https://github.com/lodash/lodash.git"}}

        assert engine.evaluate(_ctx(version_manifest=manifest)).allow


class TestLifecycleScripts:
    """Test deny_lifecycle_scripts rule."""

    def test_blocks_with_postinstall(self) -> None:
        """Packages with postinstall scripts should be blocked."""
        manifest = {"scripts": {"postinstall": "node install.js"}}
        engine = PolicyEngine(Policy(deny_lifecycle_scripts=True))
        d = engine.evaluate(_ctx(version_manifest=manifest))
        assert not d.allow
        assert d.rule == "deny_lifecycle_scripts"

    def test_allows_without_scripts(self) -> None:
        """Packages without scripts should pass."""
        manifest = {"scripts": {"build": "tsc", "test": "jest"}}
        engine = PolicyEngine(Policy(deny_lifecycle_scripts=True))
        d = engine.evaluate(_ctx(version_manifest=manifest))
        assert d.allow

    def test_blocks_when_manifest_is_unavailable(self) -> None:
        engine = PolicyEngine(Policy(deny_lifecycle_scripts=True))

        decision = engine.evaluate(_ctx(version_manifest=None))

        assert not decision.allow
        assert decision.rule == "deny_lifecycle_scripts"

    @pytest.mark.parametrize("scripts", [None, [], "", 0, False])
    def test_blocks_when_lifecycle_metadata_has_invalid_falsy_type(self, scripts: object) -> None:
        engine = PolicyEngine(Policy(deny_lifecycle_scripts=True))

        decision = engine.evaluate(_ctx(version_manifest={"scripts": scripts}))

        assert not decision.allow
        assert decision.rule == "deny_lifecycle_scripts"


class TestLists:
    """Test allowlist/denylist rules."""

    def test_allowlist_short_circuits(self) -> None:
        """Allowlisted packages pass even if other rules would block."""
        v = Verdict(malicious=True, reason="test", advisory_id="MAL-2024-1")
        policy = Policy(
            block_malicious=True,
            allowlist=["lodash@*"],
        )
        engine = PolicyEngine(policy)
        d = engine.evaluate(_ctx(intel=v))
        assert d.allow
        assert d.rule == "allowlist"

    def test_denylist_blocks(self) -> None:
        """Denylisted packages are blocked."""
        policy = Policy(denylist=["evil-lib@*"])
        engine = PolicyEngine(policy)
        d = engine.evaluate(_ctx(name="evil-lib", version="1.0.0"))
        assert not d.allow
        assert d.rule == "denylist"


class TestOrdering:
    """Test rule evaluation order."""

    def test_allowlist_before_malicious(self) -> None:
        """Allowlist should be checked before malicious."""
        v = Verdict(malicious=True, reason="test", advisory_id="MAL-2024-1")
        policy = Policy(
            block_malicious=True,
            allowlist=["lodash@*"],
        )
        engine = PolicyEngine(policy)
        d = engine.evaluate(_ctx(intel=v))
        # Allowlist comes first, so should allow
        assert d.allow
        assert d.rule == "allowlist"

    def test_denylist_before_allowlist(self) -> None:
        """Denylist should override allowlist."""
        policy = Policy(
            allowlist=["evil-lib@*"],
            denylist=["evil-lib@*"],
        )
        engine = PolicyEngine(policy)
        d = engine.evaluate(_ctx(name="evil-lib", version="1.0.0"))
        # Denylist is checked first, so it wins over allowlist
        assert not d.allow
        assert d.rule == "denylist"


class TestScopedPackageMatching:
    """Test that scoped npm packages work in allow/deny lists."""

    def test_scoped_exact_version_denylist(self) -> None:
        policy = Policy(denylist=["@aws-sdk/client-s3@2.0.0"])
        engine = PolicyEngine(policy)
        assert not engine.evaluate(_ctx(name="@aws-sdk/client-s3", version="2.0.0")).allow
        assert engine.evaluate(_ctx(name="@aws-sdk/client-s3", version="2.0.1")).allow

    def test_scoped_wildcard_denylist(self) -> None:
        policy = Policy(denylist=["@aws-sdk/client-s3@*"])
        engine = PolicyEngine(policy)
        assert not engine.evaluate(_ctx(name="@aws-sdk/client-s3", version="2.0.0")).allow
        assert not engine.evaluate(_ctx(name="@aws-sdk/client-s3", version="99.0.0")).allow

    def test_scoped_name_only_denylist(self) -> None:
        policy = Policy(denylist=["@aws-sdk/client-s3"])
        engine = PolicyEngine(policy)
        assert not engine.evaluate(_ctx(name="@aws-sdk/client-s3", version="2.0.0")).allow

    def test_scoped_allowlist_overrides_malicious(self) -> None:
        v = Verdict(malicious=True, reason="test", advisory_id="MAL-1")
        policy = Policy(block_malicious=True, allowlist=["@scope/trusted@*"])
        engine = PolicyEngine(policy)
        assert engine.evaluate(_ctx(name="@scope/trusted", version="1.0.0", intel=v)).allow


class TestCvssBlocking:
    """Test block_cvss_score rule."""

    def test_blocks_when_score_meets_threshold(self) -> None:
        v = Verdict(malicious=False, reason="clean", max_cvss=9.8)
        engine = PolicyEngine(Policy(max_cvss_score=9.0))
        d = engine.evaluate(_ctx(intel=v))
        assert not d.allow
        assert d.rule == "block_cvss_score"

    def test_blocks_when_score_equals_threshold(self) -> None:
        v = Verdict(malicious=False, reason="clean", max_cvss=7.0)
        engine = PolicyEngine(Policy(max_cvss_score=7.0))
        d = engine.evaluate(_ctx(intel=v))
        assert not d.allow
        assert d.rule == "block_cvss_score"

    def test_allows_when_score_below_threshold(self) -> None:
        v = Verdict(malicious=False, reason="clean", max_cvss=6.9)
        engine = PolicyEngine(Policy(max_cvss_score=7.0))
        d = engine.evaluate(_ctx(intel=v))
        assert d.allow

    def test_allows_when_no_cvss_in_verdict(self) -> None:
        engine = PolicyEngine(Policy(max_cvss_score=7.0))
        d = engine.evaluate(_ctx(intel=CLEAN))
        assert d.allow

    def test_skipped_when_max_cvss_score_not_configured(self) -> None:
        v = Verdict(malicious=False, reason="clean", max_cvss=10.0)
        engine = PolicyEngine(Policy(max_cvss_score=None))
        d = engine.evaluate(_ctx(intel=v))
        assert d.allow

    def test_allowlist_bypasses_cvss_block(self) -> None:
        v = Verdict(malicious=False, reason="clean", max_cvss=9.8)
        policy = Policy(max_cvss_score=7.0, allowlist=["lodash@*"])
        engine = PolicyEngine(policy)
        d = engine.evaluate(_ctx(intel=v))
        assert d.allow
        assert d.rule == "allowlist"

    def test_ecosystem_override_sets_threshold(self) -> None:
        v = Verdict(malicious=False, reason="clean", max_cvss=8.0)
        policy = Policy(
            max_cvss_score=9.0,
            ecosystems={"npm": EcosystemPolicy(max_cvss_score=7.0)},
        )
        engine = PolicyEngine(policy)
        # npm override (7.0) triggers; 8.0 >= 7.0 → blocked
        assert not engine.evaluate(_ctx(ecosystem="npm", intel=v)).allow
        # PyPI uses global (9.0); 8.0 < 9.0 → allowed
        assert engine.evaluate(_ctx(ecosystem="PyPI", intel=v)).allow


class TestEcosystemOverrides:
    """Per-ecosystem policy overrides."""

    def test_scalar_override_replaces_global(self) -> None:
        # Global blocks lifecycle scripts; npm overrides to allow them.
        policy = Policy(
            deny_lifecycle_scripts=True,
            ecosystems={"npm": EcosystemPolicy(deny_lifecycle_scripts=False)},
        )
        engine = PolicyEngine(policy)
        manifest = {"scripts": {"postinstall": "bad.sh"}}
        # npm: override kicks in → allowed
        assert engine.evaluate(_ctx(ecosystem="npm", version_manifest=manifest)).allow
        # PyPI: no override → global rule fires → blocked
        assert not engine.evaluate(_ctx(ecosystem="PyPI", version_manifest=manifest)).allow

    def test_none_scalar_inherits_global(self) -> None:
        # EcosystemPolicy with no overrides set should behave identically to global.
        policy = Policy(
            block_malicious=True,
            ecosystems={"npm": EcosystemPolicy()},
        )
        engine = PolicyEngine(policy)
        v = Verdict(malicious=True, reason="test", advisory_id="MAL-X")
        assert not engine.evaluate(_ctx(ecosystem="npm", intel=v)).allow

    def test_denylist_is_additive(self) -> None:
        # Global bans pkg-a; npm additionally bans pkg-b.
        policy = Policy(
            denylist=["pkg-a@*"],
            ecosystems={"npm": EcosystemPolicy(denylist=["pkg-b@*"])},
        )
        engine = PolicyEngine(policy)
        # Both blocked under npm.
        assert not engine.evaluate(_ctx(name="pkg-a", version="1.0.0", ecosystem="npm")).allow
        assert not engine.evaluate(_ctx(name="pkg-b", version="1.0.0", ecosystem="npm")).allow
        # Under PyPI, only global denylist applies — pkg-b is allowed.
        assert not engine.evaluate(_ctx(name="pkg-a", version="1.0.0", ecosystem="PyPI")).allow
        assert engine.evaluate(_ctx(name="pkg-b", version="1.0.0", ecosystem="PyPI")).allow

    def test_allowlist_is_additive(self) -> None:
        # Global allowlist has pkg-a; npm additionally allows pkg-b.
        v = Verdict(malicious=True, reason="test", advisory_id="MAL-Y")
        policy = Policy(
            block_malicious=True,
            allowlist=["pkg-a@*"],
            ecosystems={"npm": EcosystemPolicy(allowlist=["pkg-b@*"])},
        )
        engine = PolicyEngine(policy)
        # Both allowed under npm.
        assert engine.evaluate(_ctx(name="pkg-a", version="1.0.0", ecosystem="npm", intel=v)).allow
        assert engine.evaluate(_ctx(name="pkg-b", version="1.0.0", ecosystem="npm", intel=v)).allow
        # Under PyPI, only global allowlist applies — pkg-b is blocked.
        assert engine.evaluate(_ctx(name="pkg-a", version="1.0.0", ecosystem="PyPI", intel=v)).allow
        assert not engine.evaluate(
            _ctx(name="pkg-b", version="1.0.0", ecosystem="PyPI", intel=v)
        ).allow

    def test_unknown_ecosystem_uses_global(self) -> None:
        policy = Policy(
            block_malicious=True,
            ecosystems={"npm": EcosystemPolicy(block_malicious=False)},
        )
        engine = PolicyEngine(policy)
        v = Verdict(malicious=True, reason="test", advisory_id="MAL-Z")
        # Cargo has no override → global applies → blocked.
        assert not engine.evaluate(_ctx(ecosystem="cargo", intel=v)).allow

    def test_load_policy_parses_ecosystems(self, tmp_path: Path) -> None:
        yaml_text = """\
block_malicious: true
min_package_age_days: 7
ecosystems:
  npm:
    min_package_age_days: 3
    deny_lifecycle_scripts: true
  PyPI:
    min_package_age_days: 1
"""
        p = tmp_path / "policy.yaml"
        p.write_text(yaml_text)
        from pkggate.policy.engine import load_policy

        policy = load_policy(p)
        assert policy.min_package_age_days == 7
        assert policy.ecosystems["npm"].min_package_age_days == 3
        assert policy.ecosystems["npm"].deny_lifecycle_scripts is True
        assert policy.ecosystems["PyPI"].min_package_age_days == 1


class TestFailClosed:
    @pytest.mark.parametrize(
        "policy",
        [
            Policy(block_malicious=False, min_package_age_days=7),
            Policy(block_malicious=False, max_cvss_score=7.0),
        ],
    )
    @pytest.mark.parametrize(
        "intel",
        [
            None,
            Verdict(malicious=False, reason="unknown"),
            Verdict(malicious=True, reason="intel_unavailable"),
        ],
    )
    def test_unavailable_intel_denies_even_without_malicious_rule(
        self, policy: Policy, intel: Verdict | None
    ) -> None:
        engine = PolicyEngine(policy)

        decision = engine.evaluate(_ctx(intel=intel))

        assert not decision.allow
        assert decision.rule == "fail_closed"

    def test_allowlist_still_precedes_fail_closed(self) -> None:
        engine = PolicyEngine(Policy(block_malicious=False, allowlist=["lodash@*"]))

        decision = engine.evaluate(_ctx(intel=None))

        assert decision.allow
        assert decision.rule == "allowlist"


class TestPolicyValidation:
    @pytest.mark.parametrize(
        "yaml_text",
        [
            "unknown_option: true\n",
            "min_package_age_days: -1\n",
            "min_package_age_days: seven\n",
            "max_cvss_score: 10.1\n",
            "max_cvss_score: high\n",
            "allowlist: not-a-list\n",
            "denylist: [42]\n",
            "fail_closed: sometimes\n",
            "ecosystems:\n  npm:\n    unknown_option: true\n",
            "ecosystems:\n  npm:\n    min_package_age_days: -2\n",
            "ecosystems:\n  npM:\n    min_package_age_days: 0\n",
            "ecosystems:\n  cargo:\n    min_package_age_days: 0\n",
            "allowlist:\n  - lodash@>=4.0.0\n",
            "denylist:\n  - '@scope/pkg@^1.0.0'\n",
            "denylist:\n  - 'bad name'\n",
            "allowlist:\n  - foo@1.0@2.0\n",
            "denylist:\n  - foo@1.x\n",
        ],
    )
    def test_load_policy_rejects_unknown_or_invalid_values(
        self, tmp_path: Path, yaml_text: str
    ) -> None:
        path = tmp_path / "policy.yaml"
        path.write_text(yaml_text, encoding="utf-8")
        from pkggate.policy.engine import load_policy

        with pytest.raises(ValueError):
            load_policy(path)

    @pytest.mark.parametrize(
        "yaml_text", ["- just\n- a\n- list\n", "[]\n", "false\n", "0\n", '""\n']
    )
    def test_load_policy_rejects_non_mapping_document(self, tmp_path: Path, yaml_text: str) -> None:
        path = tmp_path / "policy.yaml"
        path.write_text(yaml_text, encoding="utf-8")
        from pkggate.policy.engine import load_policy

        with pytest.raises(ValueError, match="mapping"):
            load_policy(path)

    def test_load_policy_rejects_missing_file(self, tmp_path: Path) -> None:
        from pkggate.policy.engine import load_policy

        with pytest.raises(FileNotFoundError, match="policy file not found"):
            load_policy(tmp_path / "missing.yaml")

    @pytest.mark.parametrize(
        "entries",
        [
            ["lodash", "lodash@4.17.21", "lodash@*"],
            ["@scope/pkg", "@scope/pkg@1.0.0", "@scope/pkg@*"],
            ["pkg@1.0.0-beta.1", "pkg@1.0!2.0+local"],
        ],
    )
    def test_load_policy_accepts_supported_package_entries(
        self, tmp_path: Path, entries: list[str]
    ) -> None:
        import yaml

        from pkggate.policy.engine import load_policy

        path = tmp_path / "policy.yaml"
        path.write_text(yaml.safe_dump({"allowlist": entries, "denylist": entries}))

        policy = load_policy(path)

        assert policy.allowlist == entries
        assert policy.denylist == entries


# ── policy_fingerprint ────────────────────────────────────────────────────────


class TestPolicyFingerprint:
    def test_returns_64_char_hex_string(self) -> None:
        fp = policy_fingerprint(Policy())
        assert isinstance(fp, str)
        assert len(fp) == 64
        assert all(c in "0123456789abcdef" for c in fp)

    def test_identical_policies_have_identical_fingerprints(self) -> None:
        a = policy_fingerprint(Policy(min_package_age_days=7))
        b = policy_fingerprint(Policy(min_package_age_days=7))
        assert a == b

    def test_different_policies_have_different_fingerprints(self) -> None:
        a = policy_fingerprint(Policy(min_package_age_days=7))
        b = policy_fingerprint(Policy(min_package_age_days=14))
        assert a != b

    def test_ecosystem_overrides_affect_fingerprint(self) -> None:
        base = Policy()
        with_override = Policy(ecosystems={"npm": EcosystemPolicy(min_package_age_days=3)})
        assert policy_fingerprint(base) != policy_fingerprint(with_override)

    def test_allowlist_changes_fingerprint(self) -> None:
        a = policy_fingerprint(Policy(allowlist=["lodash@*"]))
        b = policy_fingerprint(Policy(allowlist=["react@*"]))
        c = policy_fingerprint(Policy(allowlist=[]))
        assert a != b
        assert a != c
        assert b != c

    def test_fail_closed_changes_fingerprint(self) -> None:
        a = policy_fingerprint(Policy(fail_closed=True))
        b = policy_fingerprint(Policy(fail_closed=False))
        assert a != b

    def test_fingerprint_is_deterministic_across_calls(self) -> None:
        policy = Policy(
            block_malicious=True,
            min_package_age_days=7,
            max_cvss_score=8.5,
            allowlist=["lodash@*", "react@*"],
            denylist=["evil@*"],
            fail_closed=False,
            intel_cache_ttl=120,
            ecosystems={"npm": EcosystemPolicy(deny_lifecycle_scripts=True)},
        )
        fingerprints = {policy_fingerprint(policy) for _ in range(10)}
        assert len(fingerprints) == 1
