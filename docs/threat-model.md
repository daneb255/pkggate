# Threat Model

This document describes the security boundaries, assets, threats and residual risks of the current pkggate source tree. It is an engineering threat model, not a penetration-test report or a guarantee that the system is secure.

**Assessment date:** 2026-12-21  
**Source:** working-tree revision `bbc94e4` with uncommitted changes  
**Evidence:** static code/configuration review plus the local test and benchmark runs described below. No production deployment, host, reverse proxy, runtime log or secret was inspected.

## Evidence labels

| Label | Meaning |
| --- | --- |
| **Tested** | A direct test or real-client benchmark was executed successfully in the current working tree. |
| **Implemented** | A control exists in code/configuration, but the stated scenario was not dynamically proven. |
| **External** | Safety depends on the deployer, host, container runtime or reverse proxy. |
| **Unconfirmed** | A plausible attack or compatibility scenario that still needs exploit-level validation. |
| **Gap** | No sufficient control or validation was found for the stated risk. |

The local gate on the assessment date comprised **609 passing Python tests**, **91.87% coverage**, **7 passing dashboard JavaScript tests**, a real Chromium interaction smoke test, Ruff, MyPy, pre-commit/Bandit, pip-audit, build/Twine, strict MkDocs and actionlint. Public real-client benchmark methodology and target-specific evidence are linked in [Compatibility Benchmarks](benchmarks.md); the raw report records image, policy and working-tree hashes. These results apply to the assessed working tree, not to an unverified released artifact.

## 1. Scope and security objectives

In scope are the npm and PyPI proxies, policy engine and hot reload, local OSV mirror and live fallback, integrity checks, audit log, optional dashboard, container configuration, and CI/release definitions.

The main security objectives are:

1. **SO-1 — Delivery control:** do not deliver known-malicious or policy-violating metadata or artifacts through pkggate.
2. **SO-2 — Second gate:** re-evaluate policy on direct artifact requests, not only during metadata browsing.
3. **SO-3 — Fail closed:** reject unavailable required identity, intelligence, publication or integrity data unless explicitly configured otherwise.
4. **SO-4 — Artifact integrity:** detect modification before delivering bytes.
5. **SO-5 — Intel integrity and freshness:** avoid stale or malformed intelligence becoming a false clean verdict.
6. **SO-6 — Sensitive data:** protect dashboard credentials, dependency activity, client IPs and audit evidence.
7. **SO-7 — Availability:** bound remote and upstream-driven resource exhaustion.
8. **SO-8 — Supply chain:** preserve policy, dependency, container and release integrity.

Out of scope are clients that bypass pkggate, pre-populated package-manager caches, malicious behavior executed after an allowed install, and compromise of the host kernel, container runtime, registries, OSV, CI provider or reverse proxy.

## 2. Assets and actors

| ID | Asset | Required properties |
| --- | --- | --- |
| A1 | Registry metadata, artifact bytes and allow/block decisions | Integrity, correctness, availability |
| A2 | Policy file, active rules, allow/deny lists and reload state | Integrity, authorized modification |
| A3 | OSV mirror, advisory mappings, freshness and live results | Integrity, freshness, availability |
| A4 | JSONL audit records and dashboard metrics | Confidentiality, integrity, completeness |
| A5 | Dashboard token, UI/API and browser session | Confidentiality, integrity, availability |
| A6 | Memory, disk, network, connections and worker capacity | Availability |
| A7 | Package names, versions, dependency activity and client IPs | Privacy |
| A8 | Client/reverse-proxy credentials and sensitive headers | Confidentiality |
| A9 | Dependencies, container filesystem, releases and build pipeline | Integrity, provenance |

Actors include legitimate developer/CI clients, malicious remote clients, malicious package publishers, compromised upstreams, OSV and bundle services, network attackers, dashboard administrators, local operators, low-privilege local users, reverse proxies, and dependency/base-image/CI maintainers. Package clients and upstream response content are treated as untrusted; operators and external identity providers are trusted within the boundaries below.

## 3. Trust boundaries

| ID | Boundary | Trust assumption |
| --- | --- | --- |
| TB-1 | Package clients → pkggate HTTP router | Clients are untrusted and unauthenticated. Localhost binding or an external access-control layer is required. |
| TB-2 | pkggate → npm/PyPI registries | Registry identity, publication times and hash claims are trusted inputs; response content is still parsed as untrusted data. |
| TB-3 | pkggate → OSV/bundle services | Advisory correctness is trusted. Live queries disclose package identities across a privacy boundary. |
| TB-4 | pkggate → policy, audit, SQLite and temporary files | Local filesystem integrity and permissions are assumed. |
| TB-5 | Browser → dashboard and package proxy | Dashboard and pass-through content share an HTTP origin unless deployment separates them. |
| TB-6 | Operator/environment/policy → pkggate | Configuration is trusted; mistakes or malicious changes can redirect traffic or weaken policy. |
| TB-7 | Source/dependencies/CI → container and releases | Build inputs and outputs require integrity and provenance controls. |

## 4. Default posture

| Area | Current default |
| --- | --- |
| Listen address | Source `127.0.0.1`; container `0.0.0.0`; Compose publishes only `127.0.0.1:8080`. |
| Package-client identity | None. Package routes have no authentication or authorization. |
| Client transport | Plain HTTP; TLS requires an external reverse proxy. |
| Core policy | `fail_closed: true`, `block_malicious: true`, seven-day minimum age. |
| Optional rules | CVSS, repository URL and lifecycle-script rules disabled; allow/deny lists empty. |
| npm legacy pass-through | Disabled; noncanonical routes return 404 and canonical metadata/tarball routes accept only GET/HEAD. |
| Artifact integrity | npm and PyPI verification enabled. |
| Intelligence | Local mirror enabled, live fallback disabled, hourly full refresh. Total mirror startup failure selects live-only OSV. |
| Dashboard | Disabled; when enabled, Basic Auth with a token of at least 16 characters and rate limits. |
| Audit | Best-effort JSONL append; write errors do not fail package requests. |
| Container | Multi-stage image and non-root UID 1000; Compose mounts configuration read-only. |

## 5. Threat register

Risk ratings are conditional engineering judgments, not measured incident probabilities. “High” indicates potential policy bypass, sensitive-data exposure or service exhaustion under the stated conditions.

| ID | Threat and assets | Existing controls and evidence | Residual risk / required validation |
| --- | --- | --- | --- |
| **TM-01** | **Unauthenticated proxy use or open relay** against A1/A6/A7/A8. Any reachable client can consume canonical package routes; optional npm pass-through increases exposure when enabled. | **Implemented/External:** source and Compose localhost defaults in `config.py` and `docker-compose.yml`; `SECURITY.md` requires a trusted network or reverse proxy. `tests/test_npm.py` covers default-deny routes, method restrictions and explicit opt-in pass-through. | **Gap; high when non-localhost.** No package-client identity, authorization or package-route rate limit exists. `Makefile docker-run` publishes on all interfaces. Validate every documented exposure path. |
| **TM-02** | **Route or parser differential bypasses filtering** against A1/A2/A3. Alternate metadata routes, encoded paths, methods or direct artifact links might avoid canonical gates. | **Tested:** encoded npm identity rejection, component-built upstream URLs, exact document/manifest identity, complete numeric-prerelease SemVer, default-deny routes/methods, PyPI exact index binding and PyPI method/root isolation in `tests/test_npm.py`, `tests/test_utils.py`, `tests/test_pypi.py` and `tests/test_e2e.py`. **Implemented:** noncanonical npm routes return 404 unless pass-through is explicitly enabled; tarball rewriting is validated. | **Unconfirmed; high potential.** Fake-upstream tests do not prove every real-registry route or encoding differential. Strict identity checks can reject legacy non-SemVer versions or custom tarball filenames. Optional pass-through deliberately bypasses filtering and must remain disabled. A real-registry compatibility/route matrix is still required. |
| **TM-03** | **Upstream impersonation, redirects or sensitive-header leakage** against A1/A3/A7/A8. | **Tested:** npm and PyPI redirects are not followed or forwarded; direct prefetch fails closed; npm explicit header allowlists block credentials, cookies and `Location`; both proxies use dummy cookie jars; public base URLs reject userinfo and ambiguous components; transformed npm metadata drops invalid validators and conditional forwarding; compression uses `identity` with gzip verification. **Implemented:** HTTPS upstream defaults and artifact hash checks. | **Medium.** Compromised registries and trusted upstream hash claims remain outside pkggate's control. Real-registry redirect/TLS behavior is not exhaustively tested, and optional pass-through increases active-content risk. |
| **TM-04** | **Artifact/metadata modification or false integrity assurance** against A1/A3. | **Tested:** npm SRI and PyPI SHA-256 verification, missing-claim rejection and mismatch tests in `tests/test_integrity.py`, `tests/test_npm.py` and `tests/test_pypi.py`. | **Medium.** Hashes detect inconsistency, not malicious authorship or a compromised upstream. No artifact signatures, independent provenance or trusted timestamps are verified; legacy SHA-1 and upstream publication times retain weaker trust properties. |
| **TM-05** | **Unauthorized policy modification or unsafe hot reload** against A1/A2/A3. | **Tested:** strict parsing, missing-file startup failure, last-known-good reloads and atomic replacement in `tests/test_policy.py` and `tests/test_app.py`. Compose mounts configuration read-only. | **Gap; high against a local writer.** No signed policy or enforced file mode exists. Startup uses a stable file snapshot, while the recurring reload loop calls `load_policy` directly. Continuous-write, rename, symlink and reload-race behavior remains untested. |
| **TM-06** | **Intel poisoning, stale clean verdicts or privacy disclosure** against A1/A3/A7. | **Tested:** snapshot replacement, parameterized SQLite, readiness/generation checks, structural MAL field-type validation with rollback/unready behavior, and live-schema handling in `tests/test_mirror.py`, `tests/test_osv.py` and `tests/test_composite.py`. Health marks `mirror_startup_failed` as degraded. | **Medium/high.** Feeds are not signature-verified; refresh and cache TTLs create detection windows. Only `MAL-*` records are mirrored. Total mirror startup failure still selects live OSV even when live fallback is false, disclosing package identities, although health/UI now expose the degraded fallback. Semantic completeness, real-feed normalization, withdrawn records and outbound-failure privacy need validation. |
| **TM-07** | **Audit modification, loss or misleading stage outcomes** against A4/A7. | **Implemented:** a lock around JSONL append in `audit/logger.py`. **Tested:** bounded dashboard snapshots and failed-write behavior in `tests/test_audit.py`; concurrent-writer/interleaving behavior is not directly tested. Records include package, version, rule, reason, source, request kind and client IP. | **Gap; high for forensic reliance.** Writes are best-effort with no tamper evidence, encryption, rotation, explicit mode, `fsync` or inter-process lock. A policy-stage allow can be followed by a later integrity/streaming block; there is no correlated final-delivery disposition. |
| **TM-08** | **Dashboard credential theft, replay, rate-limit evasion or same-origin active content** against A4/A5/A6/A7. | **Tested:** disabled default, token-length validation, constant-time UTF-8 byte comparison, Unicode credentials, non-ASCII failure counting, bounded rate-limit state, strict UI headers and token/IP omission in `tests/test_ui.py`. UI rendering uses `textContent`. | **High over cleartext HTTP; medium behind TLS.** Token length does not guarantee entropy. Per-peer limits are process-local. Explicitly enabled npm pass-through can serve active content on the same origin without the UI CSP; browser exploitability is **unconfirmed**. |
| **TM-09** | **Cleartext traffic exposes or modifies package activity and credentials** against A1/A5/A7/A8. | **Implemented/External:** localhost defaults and TLS reverse-proxy guidance in `SECURITY.md`, `README.md` and `docs/dashboard.md`. | **External gap; high on untrusted networks.** No native TLS exists. Basic Auth credentials are reusable on every UI request. Validate the actual reverse-proxy and header configuration. |
| **TM-10** | **Health or dashboard status creates false assurance during degraded protection** against A3/A4/A5/A6. | **Tested:** health returns version, effective-policy SHA-256 and actual intel description, with HTTP 200 only when ready and 503 when degraded. UI uses actual intel presence/readiness in `tests/test_app.py`, `tests/test_ui.py` and `tests/test_composite.py`. | **Medium residual.** Live readiness means a client is configured, not that a remote OSV probe succeeded. Effective ecosystem overrides and freshness timestamps are not yet displayed; remote availability and override presentation still need validation. |
| **TM-11** | **Request, lookup, audit or archive amplification exhausts resources** against A3/A4/A6/A9. | **Tested:** bounded bodies, artifact/archive caps and worker-thread bundle spooling in `tests/test_http.py`, `tests/test_mirror.py` and proxy tests. **Implemented:** upstream timeouts and count-bounded caches; timeout behavior and cache max-size/eviction are not directly tested. | **Gap; high.** Package routes have no rate limit, global concurrency limit, overall metadata deadline or global memory/disk/connection quota. Defaults still permit large concurrent buffers and archives; the 50,000-entry npm manifest cache is not byte-bounded. Small-cap tests are not production-load evidence. Verified PyPI HEAD requests still download and hash the complete upstream artifact before returning headers. |
| **TM-12** | **Slow clients or invalid timing/limit configuration exhaust workers or cause busy loops** against A6. | **Implemented:** upstream timeouts in `config.py`. **Tested:** zero, negative, NaN and infinite values are rejected for artifact caps, intervals and timeouts in `tests/test_config.py`, `tests/test_npm.py` and `tests/test_pypi.py`; connection/truncation failures have controlled pre-header 502 or explicit stream abort behavior. | **Gap; medium/high.** No inbound header/body deadline, global connection cap or production-default slow-client stress evidence was found. Upstream timeout behavior under real network stalls remains to be validated. |
| **TM-13** | **Broad allowlists or CVSS configuration create false assurance** against A1/A2/A3. | **Tested:** denylist precedence and allowlist short-circuit behavior in `tests/test_policy.py`; live CVSS v2/v3/v4 parsing in `tests/test_osv.py`. Shipped CVSS threshold is `null`. | **High under misconfiguration.** Name-only allowlist entries bypass malicious intel, fail-closed, CVSS, age, repository and lifecycle rules; integrity does not prove safety. `rule_block_cvss` does not deny when no score exists, and startup does not reject a threshold without live intel. |
| **TM-14** | **Compromised process modifies active policy or writable deployment state** against A2/A4/A6/A9. | **Implemented/External:** non-root `USER pkggate`, multi-stage build and `.dockerignore`. Compose separates data and mounts `./config:/app/config:ro`. | **Gap; high for plain container runs.** `Dockerfile` recursively chowns `/app`, including baked configuration, to the runtime user. Provided configuration does not set read-only rootfs, capability dropping, `no-new-privileges`, seccomp or resource limits. Compare plain Docker, Compose and source deployments. |
| **TM-15** | **Dependency, base-image, build or release supply-chain compromise** against A9/A1/A6. | **Implemented:** full-SHA Action pins, blocking test/security workflows, Trivy, pip-audit, Bandit, SBOMs, OIDC publishing and release smoke tests in `.github/workflows/`. | **Medium/high.** Workflow definitions are not evidence of successful runs. `python:3.14-slim` and `latest` are mutable, dependencies use ranges without a lock file, and signed SLSA/in-toto provenance remains planned. Verify current scans, digests, dependency review and artifact provenance. |
| **TM-16** | **Clients bypass pkggate through direct registry access or warm caches** against A1/A3/A7. | **External:** examples instruct users to clear npm/pip caches; the benchmark uses isolated caches. | **External gap; high if proxy use is not exclusive.** pkggate cannot govern direct registry connections or previously cached content. Deployment and CI policy must enforce proxy use and cache handling. |

### Resolved during the benchmark and adversarial reviews

- **PEP 658 metadata sidecars:** the first real pip run requested a `.whl.metadata` URL derived from the artifact URL, while pkggate gated only the artifact. Filtered Simple entries now remove `core-metadata` and `data-dist-info-metadata`, so clients use the gated, hash-verified wheel. Direct sidecar requests still fail closed. This is **tested** by `TestSimpleIndex.test_disables_unproxied_core_metadata_sidecars` and the real-client benchmark; see [Compatibility Benchmarks](benchmarks.md).
- **Malformed MAL field types:** structural validation now aborts the snapshot transaction and marks the ecosystem unready instead of iterating wrong types into a false clean verdict. Rollback and fail-closed degradation are **tested** in `TestStructuralValidation`. Semantic completeness and unsupported range semantics remain open validation work.
- **Unicode dashboard credentials:** authentication now compares UTF-8 bytes, so valid Unicode tokens work and malformed non-ASCII credentials produce 401 rather than 500 while still counting toward rate limits. This is **tested** in `tests/test_ui.py`.
- **Actual readiness and target evidence:** health/UI now expose actual intel mode/readiness and an effective-policy fingerprint. Benchmark clients use isolated npm/pip configuration, credential-bearing base URLs are rejected, common secret patterns are redacted, response reads have exact bounds, and reports include health, changed-file hash and optional Docker image evidence.
- **Default-deny HTTP forwarding:** noncanonical npm routes and non-GET/HEAD canonical methods are rejected without upstream contact; legacy pass-through is opt-in. npm/PyPI redirects are not followed, sensitive headers use explicit npm allowlists, and direct-tarball metadata redirects have a controlled `upstream_redirect` response. These cases are **tested** in `TestRouteHardening`, `TestHeaderAllowlists` and `TestRedirectHardening`; real-registry differentials remain open validation work.
- **Canonical identity and request boundaries:** encoded npm path differentials, canonical URL round-trips, numeric prereleases, metadata identity mismatches, PyPI HEAD framing/entity headers, method/malformed-prefix fallthrough, cookie replay, credential-bearing public bases, invalid resource limits and artifact truncation now have focused regression tests in `TestCanonicalIdentity`, `TestRequestBoundaries`, `TestArtifactStreaming` and `TestConstructorResourceLimits`. Strict legacy-package compatibility and real-network stalls remain validation items.


## 6. Deployment assumptions

The residual-risk assessment assumes all of the following. If any assumption is false, risk can increase materially:

1. A single-process deployment; caches, locks, rate limits and mirror coordination are process-local.
2. Exclusive proxy use, with old package-manager caches cleared or otherwise controlled.
3. Localhost binding or an external firewall/reverse proxy providing client authentication and authorization.
4. External TLS and sensitive-header hygiene on untrusted networks.
5. Trusted environment values, upstream URLs, policy files, bundle URLs, paths and dashboard tokens.
6. Read-only active configuration, including equivalent OS-level protection outside Compose.
7. Protected audit/SQLite/temporary storage with appropriate permissions, encryption, rotation, retention and monitoring.
8. Capacity sized for configured per-request/archive limits and concurrency.
9. Authentic registry/OSV data over verified HTTPS and accurate system time.
10. Dashboard disabled unless needed; otherwise a high-entropy token plus localhost or HTTPS and additional access controls.
11. External handling of durable, complete and tamper-evident audit requirements.
12. Python 3.14+ and compatible dependencies, container runtime and architecture.
13. Legacy npm pass-through remains disabled; enabling it requires a separate trust assessment because noncanonical content bypasses package filtering and may share the dashboard origin.

## 7. Prioritized validation and hardening

| Priority | Action | Threat IDs | Required evidence |
| --- | --- | --- | --- |
| P0 | Add global request/concurrency/memory/disk/time budgets. | TM-11, TM-12 | Production-default stress and slow-client tests hold their budgets. |
| P0 | Make active configuration read-only in every deployment example and add container runtime hardening. | TM-01, TM-05, TM-14 | Runtime identity cannot modify policy; only required data paths are writable. |
| P1 | Build a real-registry route/method/encoding/redirect and legacy-identity compatibility matrix for npm and PyPI. | TM-02, TM-03 | Every artifact-bearing route is filtered and re-gated or rejected; no direct upstream artifact URL leaks; accepted legacy names, SemVer forms and tarball filenames are explicit. |
| P1 | Correlate audit events with final delivery outcomes and add durable/tamper-evident shipping options. | TM-07 | One request has an unambiguous final disposition; loss or alteration is detectable. |
| P1 | Validate real OSV normalization, withdrawn records, range semantics, freshness and outbound privacy under every failure mode. | TM-06 | No unsupported identity mapping returns false clean; live disclosure matches documented policy. |
| P1 | Test authenticated dashboard behavior alongside malicious pass-through active content. | TM-08 | Proxy content cannot act with dashboard authority. |
| P1 | Add dependency locking, base-image digest pinning and signed release provenance; commission an independent review. | TM-15 | Reproducible, verifiable release evidence and an independent report exist. |

## 8. Limitations

- This is not an independent security review or penetration test.
- Test success establishes only the executed cases; fake upstreams do not prove every real registry behavior.
- Unconfirmed route, redirect and browser scenarios are assurance gaps, not claimed end-to-end exploits.
- Resource tests use small caps and concurrency checks; they do not establish production-default capacity.
- Audit records are stage decisions, not a guaranteed final-delivery ledger.
- External registry, OSV, host, runtime, reverse-proxy and CI compromise require deployment-specific analysis.
- Published package/image versions may differ from this working tree; repeat the assessment for each release.
