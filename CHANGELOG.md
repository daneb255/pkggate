# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Evidence-labeled threat model covering assets, trust boundaries, STRIDE-style threats, deployment assumptions, residual risks and prioritized validation in `docs/threat-model.md`.
- Reproducible public compatibility benchmarks with real npm/pip clients, isolated caches, npm lockfile and pip hash-pinned requirements coverage, a bounded malicious-package check, sanitized JSON evidence and a published methodology in `docs/benchmarks.md`. Run with `make benchmark` against a local instance.
- Health and dashboard now report actual intel mode/readiness plus an effective-policy SHA-256 fingerprint; degraded intel returns HTTP 503 instead of a misleading static healthy response.
- Recent decisions now provides accessible client-side search and pagination over the existing 50-event snapshot, without reading older audit data or issuing additional API requests.

### Breaking

- Unknown npm routes now fail closed with 404 and canonical metadata/tarball routes accept only GET/HEAD. Legacy pass-through requires explicit `PKGGATE_NPM_PASS_THROUGH_ENABLED=true` because it bypasses filtering and can serve untrusted active content.
- npm now rejects ambiguous encoded identities, non-SemVer tarball versions and filenames not anchored to the package basename. Metadata documents and every manifest must match the requested package/version identity; legacy nonstandard packages can therefore require a compatibility review.
- Transformed npm metadata no longer accepts client conditional headers or inherits upstream cache validators, because those validators identify different, unfiltered bytes.

### Changed

- The OSV mirror now serves persisted snapshots younger than `PKGGATE_MIRROR_REFRESH_SECONDS` directly from disk at startup instead of re-downloading the full bundles before listening; missing or stale snapshots are still refreshed before serving, each ecosystem is re-downloaded in the background once its snapshot becomes stale, and a failed startup refresh no longer discards servable persisted snapshots. A schema wipe also clears refresh metadata so a rebuilt snapshot is never mistaken for fresh.
- The docs workflow now uses `actions/checkout` v7.0.1, `actions/upload-pages-artifact` v5.0.1 and `actions/deploy-pages` v5.0.1, all pinned to full commit SHAs.
- The Docker workflow now uses `docker/setup-buildx-action` v4.4.1 and `docker/metadata-action` v6.2.0, also pinned to full commit SHAs.
- The runtime image now uses Python 3.15.3 with a matching `PYTHONPATH`; a build-time import check prevents broken interpreter/module-path combinations.

### Fixed

- npm and PyPI upstream redirects are rejected with controlled errors instead of being followed, including metadata prefetch for direct npm tarballs. npm request/response headers now use explicit allowlists, preventing credentials, cookies and redirect targets from crossing the proxy boundary; client compression negotiation is replaced with upstream `Accept-Encoding: identity`.
- Encoded npm path differentials and numeric-prerelease misparsing are fixed by canonical raw-route checks, component-built upstream URLs, strict SemVer parsing and exact document/manifest identity checks. Rewritten URLs round-trip through the same parser, including build metadata, permitted name characters and upper/lowercase percent hex.
- PyPI HEAD responses preserve GET entity headers without corrupting persistent connections, unsupported methods and malformed/unimplemented Simple prefixes cannot fall through to npm, and both proxies use dummy cookie jars so upstream cookies are never replayed across clients.
- Public base URLs reject credentials, invalid ports, params, queries and fragments. Artifact connection/truncation failures now produce controlled 502 responses before headers are sent or abort an already-started stream; artifact caps, intervals and timeouts require finite positive values in Settings and proxy constructors.

- Structurally invalid MAL records now abort the mirror transaction and mark the ecosystem unready instead of being mis-iterated into a false clean verdict; failed direct updates roll back and cannot leave an older snapshot ready.
- Dashboard authentication compares UTF-8 bytes, so Unicode tokens work and non-ASCII credentials return 401 rather than 500 while still counting toward failure rate limits.
- Benchmark clients now disable global/user npm and pip configuration, credential-bearing base URLs are rejected, common authorization/token patterns are redacted, truncated reads never exceed their documented bound, and reports include health, changed-file and optional Docker image evidence.
- PyPI Simple responses no longer advertise unproxied PEP 658 core-metadata sidecars. pip now falls back to the gated, hash-verified wheel instead of receiving a 403 for `.whl.metadata`; direct sidecar requests remain fail-closed.
- `fail_closed` now evaluates independently between `block_malicious` and `max_cvss_score`; disabling malicious blocking can no longer bypass unavailable-intel denial. Valid `MAL-*` evidence and CVSS scores survive malformed neighboring OSV entries regardless of order, and fail-open degradation keeps parsed `max_cvss` scores.
- Mirror lookups use a single SQLite read transaction plus a per-ecosystem generation counter; a read overtaken by a concurrent refresh degrades instead of returning a stale clean verdict, while positive malicious evidence still wins the race.
- Bundle parsing runs in a worker thread through a bounded JSONL spool with an aggregate record byte budget (`PKGGATE_OSV_TOTAL_RECORD_MAX_BYTES`, default 2 GiB), so large bundles neither block the event loop nor materialize as an in-memory list. Non-finite compression-ratio settings are rejected.
- npm tarball rewrites validate and strip upstream URL path prefixes, so registries mounted under a sub-path and public reverse-proxy prefixes keep working; versions with unproxyable URLs are still removed.

## [0.2.0] - 2026-12-21

### Added

- Optional read-only admin dashboard with Basic Auth, bounded rate limits, strict security headers and in-memory audit metrics; disabled by default and requiring a strong token when enabled.
- `PKGGATE_NPM_PUBLIC_BASE_URL` configures the external base used for npm tarball rewrites.

### Breaking

- Policy files now reject unknown keys, invalid types and out-of-range values instead of silently ignoring them.
- Startup now fails when the policy file is missing; unknown ecosystem overrides and malformed/range package-list entries are rejected instead of remaining ineffective.
- Active age, repository and lifecycle rules fail closed when their required metadata is unavailable.
- npm tarballs verify `dist.integrity`/`shasum` by default; direct tarball requests fetch and cache version metadata when required.
- PyPI files must match a Simple-index entry by project, version and exact path. Unknown identities, unproxyable URLs and missing hashes no longer fail open.
- The derived OSV mirror schema is now v4 and is rebuilt automatically from public bundles.

### Fixed

- Partial mirror failures no longer discard healthy ecosystems; only total startup failure triggers live-only mode, and unknown ecosystems without live intel now honor fail-closed instead of returning clean.
- OSV bundle downloads stream to bounded temporary files with download, member-count, member-size and compression-ratio limits; malformed MAL records are no longer silently skipped.
- Malformed OSV/npm/PyPI JSON and schemas now produce controlled degraded/502 responses, and metadata, pass-through and live-OSV bodies have configurable byte caps.
- `intel_cache_ttl` now configures the live OSV cache at startup and hot reload; changing it clears entries cached under the previous policy. CVSS v4 scores are supported.
- npm `dist.tarball` URLs are now rewritten through pkggate after host/package/version validation; unproxyable URLs remove the affected version instead of allowing clients to bypass the tarball gate.
- Full mirror refreshes replace stale snapshots and no longer duplicate ranges; PEP 440 and disjoint OSV intervals are evaluated correctly.
- Failed mirror ecosystems are marked unready and use live intel or fail closed instead of returning stale clean verdicts.
- Direct npm tarballs enforce manifest-dependent policies; `latest` fallback uses semver precedence.
- PyPI integrity verification, `upload-time` age checks and direct-file index binding close several proxy bypasses.
- Policy hot reload keeps the last valid file when the path disappears, updates the intel client's `fail_closed` setting and reconciles edits made during startup before serving.
- Mirror checks evaluate all ranges before degrading, post-stop access and in-flight ready updates cannot revive a closed mirror, and mirror/proxy cleanup is failure-contained.
- Policy loading uses a stable file snapshot; watcher stat/parse failures are retryable and failed watcher tasks cannot skip resource cleanup.
- Tests close SQLite connections and ignore ambient `.env` files and shell overrides, eliminating order-dependent descriptor exhaustion.
- Replaced incompatible `aioresponses` mocks with a local aiohttp test server for current-aiohttp compatibility.
- Docker builds now include the declared `LICENSE` file; `.dockerignore` excludes secrets, VCS data and local environments from the build context.
- Container audit-log instructions now read `/app/data/audit.log` instead of incorrectly using Docker stdout logs.

### Changed

- Replaced deprecated Safety checks with pip-audit; CI security scans and coverage are blocking gates.
- Raised minimum `aiohttp` to 3.14.4 and `pydantic-settings` to 2.14.2 after dependency auditing; removed unused `structlog` and obsolete test dependencies. A fresh development environment reports no known vulnerabilities.
- Release workflow verifies both version locations, installs the exact wheel downloaded from TestPyPI and compares its `direct_url.json` SHA-256 with the wheel bytes. Image SBOMs and a second Trivy gate scan the pushed digest, the Syft installer is SHA-256-verified, and all third-party Actions are pinned to full commit SHAs.
- Compose binds to localhost by default, live OSV fallback is opt-in, and the container includes a health check.
- README, configuration reference, architecture, audit schema and project URLs were updated.

### Known limitations

- The local mirror indexes `MAL-*` advisories only. CVSS thresholds require `PKGGATE_LIVE_FALLBACK_ENABLED=true` and are disabled in the shipped policy.
- High configured resource limits can still consume substantial disk, memory and network capacity; size them for the deployment.

## [0.1.7] - 2026-05-15

### Added

- **CVSS score blocking** — new `max_cvss_score` policy rule blocks packages whose
  highest known CVSS base score meets or exceeds a configurable threshold.
  - Set `max_cvss_score: 9.0` in `policy.yaml` to block critical-severity CVEs,
    or `7.0` to also block high-severity CVEs.
  - Scores are extracted from OSV `severity` fields (CVSS v2 and v3 vectors) using
    the new `cvss` library dependency; the maximum score across all returned
    advisories is stored on the intel verdict and evaluated independently of the
    `block_malicious` rule.
  - Rule fires after `block_malicious` and can be overridden per ecosystem via the
    `ecosystems:` block, or bypassed via the `allowlist`.
  - `null` (default) disables CVSS-based blocking entirely, preserving existing
    behaviour for deployments that have not set the option.

- **TestPyPI publish + smoke-test stage** in the release workflow (`release.yml`).
  - `publish-testpypi` job uploads the built wheel to TestPyPI using OIDC trusted
    publishing before any production release.
  - `smoke-test` job installs from TestPyPI on Python 3.14 and imports core modules
    (`Settings`, `PolicyEngine`, `OsvIntel`) to verify the wheel is complete.
  - `publish-pypi` now gates on `smoke-test` instead of `build`, so the production
    package is only released after the TestPyPI install is verified.

- **`test` job** added to the release workflow — runs `ruff check` + `pytest` on
  Python 3.14 before the build step; a failing test now blocks the entire release
  pipeline.

### Changed

- `OsvIntel._evaluate` now scans the `severity` array of every OSV advisory (not
  just `MAL-*` entries) and records the highest CVSS base score on the returned
  `Verdict`. Non-malicious verdicts with CVSS data are returned as
  `Verdict(malicious=False, reason="clean", max_cvss=<score>)` instead of the
  module-level `CLEAN` sentinel.

- `Verdict` dataclass gains a `max_cvss: float | None` field (default `None`),
  which is backward-compatible with existing call sites that do not inspect it.

- `Policy` and `EcosystemPolicy` gain a `max_cvss_score: float | None` field
  parsed from `policy.yaml`; existing config files without the key are unaffected.

### New Dependencies

- Added `cvss>=3.2` — CVSS v2/v3 vector parsing for numeric base-score extraction.

---

## [0.1.6] - 2026-05-10

### Added

- Configuration hot reload for policy changes without restarting the application.
  - New settings: `policy_hot_reload_enabled` and
    `policy_hot_reload_interval_seconds`.
  - Background watcher reloads `policy.yaml` at runtime when file contents change.

### Changed

- `PolicyEngine` now supports runtime policy replacement via `replace_policy(...)`.

### Fixed

- On invalid policy updates, pkggate now keeps the last known-good policy active.

---

## [0.1.5] - 2026-05-09

### Added

- Incremental OSV mirror updates to reduce bandwidth and refresh time.
  - New configuration options: `mirror_incremental_enabled` (default: true)
    and `mirror_full_refresh_interval` (default: 168 refreshes ≈ weekly).
  - Mirror now tracks refresh metadata (`ecosystem_refresh` table):
    `last_refresh_time` and `refresh_count` to enable delta refresh scheduling.
  - Incremental updates merge new advisories into the existing mirror instead
    of replacing the entire dataset; full bundle refresh runs periodically.

- Automated fallback to full bundle download when incremental refresh fails.

### Changed

- Mirror schema bumped to v3 to support incremental refresh metadata.

### Fixed

- Added tests for incremental refresh behavior and metadata tracking.

---

## [0.1.4] - 2026-05-09

### Added

- End-to-end load tests (`tests/test_e2e.py`) — 13 tests that spin up the full
  pkggate application (`build_app()`) alongside real fake upstream servers for npm
  and PyPI, then fire `CONCURRENCY=50` simultaneous requests to verify correctness
  under load with no internal proxy mocking
  - `TestNpmLoadE2E` (6 tests): concurrent metadata filtering, tarball pass-through,
    malicious tarball gate (upstream never contacted), mixed clean/malicious
    in-flight requests with no decision cross-contamination, scoped package handling
  - `TestPyPiLoadE2E` (5 tests): concurrent Simple API index filtering (PEP 691),
    malicious file stripping, file gate with SHA-256 integrity verification under
    load, mixed clean/malicious index requests simultaneously
  - `TestMixedLoadE2E` (2 tests): npm and PyPI traffic interleaved with no
    interference between ecosystems; health endpoint stays responsive under load
  - Stack helper (`_build_stack`) pre-allocates the pkggate port via `unused_port()`
    so `pypi_public_base_url` is known before startup, enabling correct URL
    rewriting through the proxy without any post-startup patching

---

## [0.1.3] - 2026-05-09

### Added

- CycloneDX SBOM generation for the PyPI package in the release workflow
  - Built wheel is installed into an isolated venv to capture runtime dependencies only (excludes build/CI tooling)
  - `cyclonedx-py environment` produces `sbom.cdx.json` in CycloneDX JSON format
  - SBOM is uploaded as a build artifact and attached to the GitHub Release with the label `CycloneDX SBOM (PyPI package)`
- GitHub Release now uploads wheel, sdist, and SBOM explicitly (replaces `dist/*` glob) to prevent the SBOM from being pushed to PyPI

---

## [0.1.2] - 2026-05-09

### Added

- Test suite for `app.py` — previously the core application factory had no coverage
  - `TestHealthEndpoint`: verifies `GET /-/pkggate/health` returns `{"status": "ok"}` with correct content type
  - `TestBuildIntel`: covers all intel-source construction paths (mirror on/off, live fallback, mirror start failure with graceful fallback and `stop()` call)
  - `TestBuildApp`: verifies app keys (`settings`, `policy`, `audit`), health route registration, and startup/cleanup hook wiring
  - `TestStartupLifecycle`: confirms `NpmProxy` always starts, `PyPiProxy` only when `pypi_enabled=True`, and health endpoint is reachable post-startup
  - `TestCleanupLifecycle`: confirms `shutdown()` is called on both proxies and cleanup is safe when PyPI is disabled

---

## [0.1.0] - 2026-05-07

**Status:** Early Preview Release

### Added - Core Features

#### Registry Proxy

- **npm registry proxy** with transparent threat detection
- **PyPI Simple API support** (PEP 691 compliant)
- Upstream registry failover support
- Request/response filtering and rewriting

#### Threat Intelligence

- **Local OSV mirror** for offline vulnerability lookups (SQLite-based)
- **Composite Intel source** combining mirror + live API
- Configurable refresh intervals (default: hourly)
- Live API fallback for packages published after mirror sync
- Ecosystem partitioning (npm, PyPI with extensible design)

#### Policy Engine

- Pluggable rule-based policy evaluation framework
- **block_malicious** — Block OSV MAL-* advisories
- **min_package_age_days** — Typosquat mitigation (configurable per ecosystem)
- **require_repository_url** — Reject packages without repo link
- **deny_lifecycle_scripts** — Block postinstall/preinstall scripts
- **allowlist/denylist** — Explicit overrides (name or `name@version`, `*` wildcard supported)
- **fail_closed** — Deny on threat intel unavailability

#### Audit & Compliance

- JSON Lines audit logging (`audit.log`)
- Per-decision audit entries with:
  - Timestamp, action (allow/block), package name/version
  - Triggered rule, advisory ID, source
- SIEM-ready format (integrates with any log aggregator)

#### DevOps & Deployment

- **Docker multi-stage build** for minimal runtime images
- **Non-root container user** (pkggate UID 1000)
- Environment variable configuration (pydantic-settings)
- Health check endpoint (`GET /-/pkggate/health`)
- `docker-compose.yml` for single-command deployment

### Added - Tooling & CI/CD

#### GitHub Actions Workflows

- **CI Pipeline** (`ci.yml`)
  - Matrix testing (Python 3.11, 3.12)
  - Ruff linting & formatting checks
  - MyPy type checking
  - Pytest unit tests with coverage
  - Codecov integration

- **Security Scanning** (`security.yml`)
  - Bandit for Python code security
  - Safety for dependency vulnerabilities
  - Weekly scheduled runs
  - PR comment summaries

- **Docker Build & SBOM** (`docker.yml`)
  - Multi-arch Docker image builds (linux/amd64, linux/arm64)
  - Trivy vulnerability scanning (SARIF output)
  - CycloneDX SBOM generation (dependencies)
  - Syft SBOM generation (container layers)
  - GitHub Container Registry push on tags

#### Dependency Management

- **Dependabot configuration** for automated PRs:
  - Python dependencies (weekly)
  - GitHub Actions (weekly)
  - Docker base images (weekly)

#### Development Tools

- **Pre-commit hooks** (Ruff, MyPy, Bandit, trailing whitespace, YAML validation)
- **Makefile** with 15+ convenience commands
- **Development documentation** (CONTRIBUTING.md, SECURITY.md, CODE_OF_CONDUCT.md)

### Configuration

#### pyproject.toml

- Modern PEP 621 project configuration
- Setuptools build backend with wheel support
- Development dependencies (pytest, ruff, mypy, bandit, safety, cyclonedx-bom)
- Tool configurations:
  - Ruff: line length 100, Python 3.11 target
  - MyPy: strict_optional, warn_return_any
  - Pytest: asyncio mode auto, tests/ discovery

#### config/policy.yaml

- YAML-based policy configuration
- Documented with inline examples
- Per-ecosystem rule overrides
- Allowlist/denylist support

#### Docker & Environment

- Multi-stage Dockerfile (builder + runtime)
- docker-compose.yml with volume mounts for config/logs
- `.env.example` with all configurable variables

### Documentation

#### Core Documentation

- **README.md** (200+ lines)
  - Project motivation & feature overview
  - Architecture diagram
  - Quick start (Docker, npm, pip setup)
  - Configuration reference
  - PyPI support details
  - Contributing guidelines

- **CONTRIBUTING.md** (160+ lines)
  - Development setup (venv, pip install)
  - Code quality tools (Ruff, MyPy, Pytest)
  - Security scanning (Bandit, Safety)
  - Docker development workflow
  - CI/CD pipeline explanation
  - Pull request workflow
  - Release process

- **SECURITY.md**
  - Vulnerability reporting process
  - Security considerations for deployment
  - Known limitations
  - Security roadmap

- **CODE_OF_CONDUCT.md**
  - Contributor Covenant v2.0
  - Standards, enforcement, reporting

- **.github/README.md**
  - Workflow documentation
  - Local development setup
  - Deployment guide
  - Troubleshooting

### Dependencies

#### Core Dependencies

- `aiohttp>=3.9` — Async HTTP proxy implementation
- `pydantic>=2.5` — Data validation (policy, settings)
- `pydantic-settings>=2.1` — Environment configuration
- `pyyaml>=6.0` — Policy file parsing
- `structlog>=24.1` — Structured logging
- `cachetools>=5.3` — Thread-safe caching for intel
- `packaging>=23.0` — Version parsing for age calculations

#### Development Dependencies

- `pytest>=8.0` — Unit testing framework
- `pytest-asyncio>=0.23` — Async test support
- `pytest-cov>=5.0` — Coverage reporting
- `aioresponses>=0.7` — Mock HTTP responses
- `ruff>=0.3` — Fast Python linter & formatter
- `mypy>=1.8` — Static type checking
- `bandit>=1.7` — Security static analysis
- `safety>=2.3` — Dependency vulnerability audit
- `cyclonedx-bom>=4.0` — SBOM generation

### Known Limitations

1. **No Authentication**
   - All clients have equal access
   - Deploy behind reverse proxy with auth (nginx, HAProxy)
   - Future: API key support planned

2. **No Native TLS**
   - Unencrypted by default
   - Use reverse proxy with mTLS for security
   - Future: Native TLS planned

3. **Limited PyPI Support**
   - OSV mirror primarily focused on npm
   - For PyPI: enable `PKGGATE_LIVE_FALLBACK_ENABLED=true`
   - Future: Full PyPI mirror planned

4. **Single Node Only**
   - No clustering/high-availability
   - SQLite database not suitable for multi-instance
   - Future: Distributed architecture planned

5. **No UI**
   - Audit log accessible only via logs
   - Future: Admin UI with visualization planned

---

## Links

- [Current roadmap](docs/roadmap.md)
- [Contributing](CONTRIBUTING.md)
- [Security policy](SECURITY.md)
- [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
- [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
