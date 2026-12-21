# pkggate

> Block known-malicious packages before they reach `node_modules` or `site-packages`.

pkggate is a self-hosted npm and PyPI proxy with a local [OSV.dev](https://osv.dev/) mirror, strict policy checks, artifact integrity verification and JSON Lines audit logs.

## Quick start

```bash
docker compose up --build
```

Then route installs through the proxy:

```bash
npm install --registry=http://127.0.0.1:8080/ express
pip install --index-url=http://127.0.0.1:8080/simple/ requests
curl http://127.0.0.1:8080/-/pkggate/health
```

The first start downloads the public OSV bundles. Compose binds to localhost; the provided container runs as a non-root user.

## Security model

- npm metadata and tarball gates enforce intel and policy, including on direct tarball requests.
- PyPI files are bound to an exact Simple-index entry and verified against its SHA-256 claim.
- npm `dist.integrity`/`shasum` and PyPI hashes are verified before delivery by default.
- Unknown identities, unproxyable URLs and missing required metadata or hashes fail closed.
- Policy files are strictly validated; hot reload keeps the last known-good configuration.

The local mirror contains `MAL-*` advisories only. CVSS thresholds require the live OSV API and are disabled in the shipped policy. Live fallback reveals looked-up package names to OSV.dev.

## Documentation

- [Installation](installation.md) — Docker, Compose and source installs.
- [Quick Start](quickstart.md) — npm, pip and audit-log examples.
- [Configuration](configuration.md) — every environment variable and default.
- [Policy Engine](policy.md) — rules, precedence and fail-closed behavior.
- [Threat Intelligence](threat-intel.md) — mirror freshness, live fallback and CVSS limitations.
- [Architecture](architecture.md) — request flows and integrity gates.
- [Threat Model](threat-model.md) — assets, trust boundaries, threats and residual risks.
- [Compatibility Benchmarks](benchmarks.md) — real npm/pip client evidence and raw results.
- [Audit Log](audit-log.md) — event schema and SIEM examples.

!!! warning "Early preview"
    APIs, configuration keys and on-disk formats may change. Pin versions, review the [changelog](https://github.com/daneb255/pkggate/blob/main/CHANGELOG.md) and test policy changes before production use.
