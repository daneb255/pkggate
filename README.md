# pkggate

<img src="docs/assets/pkggate-mark.svg" width="96" alt="pkggate logo" align="right">

> Block known-malicious packages before they reach `node_modules` or `site-packages`.

Self-hosted npm & PyPI firewall with a local OSV.dev mirror, policy rules, integrity checks and JSONL audit logs. MIT licensed.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Status: Early preview](https://img.shields.io/badge/status-early--preview-orange.svg)](docs/roadmap.md)

## Run

### Local build

```bash
docker compose up --build
```

### Prebuilt image

```bash
docker run --rm \
  -p 127.0.0.1:8080:8080 \
  -v pkggate-data:/app/data \
  ghcr.io/daneb255/pkggate:latest
```

The first start downloads the public npm and PyPI OSV bundles. Compose binds to localhost by default.

## Use

```bash
# npm (clear the local cache once if packages were installed before)
npm install --registry=http://127.0.0.1:8080/ express

# pip
pip install --index-url=http://127.0.0.1:8080/simple/ requests

# health check
curl http://127.0.0.1:8080/-/pkggate/health
```

Source installs require **Python 3.14+** and the included `config/policy.yaml`: `pip install -e ".[dev]" && make run`. A missing policy file fails startup; later disappearance keeps the last valid policy.

## Dashboard

An optional read-only dashboard shows policy, proxy mode and recent allow/block decisions:

```bash
export PKGGATE_UI_ENABLED=true
export PKGGATE_UI_TOKEN="$(openssl rand -hex 32)"
make run
```

Open `http://127.0.0.1:8080/-/pkggate/ui/` with username `pkggate` and the generated token as password. It is disabled by default; use localhost or HTTPS. See the [dashboard guide](docs/dashboard.md).

## Protection

- Filters npm metadata, rewrites `dist.tarball` through pkggate and rechecks downloads; direct requests fetch the required version metadata.
- Rejects noncanonical npm routes by default and never follows upstream redirects; legacy pass-through is opt-in and header forwarding uses explicit allowlists.
- Filters PyPI Simple-index entries and binds every file to its exact index path, version and SHA-256 claim.
- Verifies npm `dist.integrity`/`shasum` and PyPI SHA-256 hashes before delivery.
- Supports malicious-advisory, package-age, repository, lifecycle-script, CVSS and allow/deny rules.
- By default, fails closed on unknown file identities, missing required metadata and unavailable integrity claims.

CVSS scores require the **live OSV API**. Set `PKGGATE_LIVE_FALLBACK_ENABLED=true` and configure `max_cvss_score`; this shares looked-up package names with OSV.dev. The local mirror itself stores `MAL-*` advisories only.

## Docs

[Documentation site](https://daneb255.github.io/pkggate/) · [Quick start](docs/quickstart.md) · [Dashboard](docs/dashboard.md) · [Configuration](docs/configuration.md) · [Policies](docs/policy.md) · [Architecture](docs/architecture.md) · [Threat model](docs/threat-model.md) · [Benchmarks](docs/benchmarks.md) · [Audit log](docs/audit-log.md)

## Status

Early preview: APIs and on-disk formats may change. **Source is 0.2.0; PyPI and the latest tag are 0.1.7** until the next release. See the [roadmap](docs/roadmap.md) and [changelog](CHANGELOG.md).

## Contributing & security

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately via [SECURITY.md](SECURITY.md), not public issues.

## License

[MIT](LICENSE)
