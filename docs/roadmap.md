# Roadmap

pkggate is an early-stage prototype. Priorities are driven by correctness and security evidence rather than fixed dates.

## Recently shipped

- Strict policy validation and last-known-good hot reload.
- Full-snapshot OSV refreshes with readiness tracking, PEP 440 and disjoint-range handling.
- Bounded bundle streaming, partial-failure isolation and fail-closed unknown ecosystems.
- Snapshot-consistent mirror reads (read transaction + generation counter) and worker-thread bundle parsing with aggregate byte budgets.
- Evidence-labeled threat model and reproducible real-client compatibility benchmarks with public raw results.
- Bounded HTTP bodies, malformed-upstream handling and dynamic intel-cache TTL.
- npm metadata/policy enforcement, proxy-rewritten tarball URLs and integrity verification on direct requests.
- PyPI exact index binding, SHA-256 verification and `upload-time` age checks.
- Read-only admin dashboard with token auth, rate limits and bounded audit metrics.
- Blocking CI security/coverage gates, multi-architecture GHCR images, PyPI releases and package/image SBOMs.

## Near-term hardening

- Optional local CVSS/advisory storage to reduce dependence on live OSV queries.
- Independent security review and validation of the threats documented in the threat model.
- Authenticated proxy clients and first-class TLS/reverse-proxy deployment guidance.
- OpenTelemetry/Prometheus exporter and persistent or shared dashboard metrics.
- Helm chart and additional `systemd`/Nomad examples.

## Ecosystem expansion

New ecosystems require both an adapter and explicit application registration; there is no dynamic plugin loader yet.

| Ecosystem | Status |
| --- | --- |
| npm | Supported |
| PyPI | Supported |
| Cargo | Planned |
| Maven | Planned |
| RubyGems | Planned |
| Go modules | Planned |

## Threat intelligence

- Additional opt-in intel sources and custom feeds.
- High-availability/deployments with shared or external mirror storage.
- SLSA provenance and in-toto attestations for release artifacts.

See [Contributing](contributing.md) if you want to work on one of these items.
