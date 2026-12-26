# Configuration

Settings come from environment variables prefixed with `PKGGATE_` and, when present, a local `.env` file. The repository root contains a complete `.env.example`. All byte caps, refresh intervals and timeouts must be finite and positive.

## Server and upstream

| Variable | Default | Purpose |
| --- | --- | --- |
| `PKGGATE_HOST` | `127.0.0.1` | Listen address; containers override this to `0.0.0.0`. |
| `PKGGATE_PORT` | `8080` | Listen port. |
| `PKGGATE_UPSTREAM_NPM` | `https://registry.npmjs.org` | Upstream npm registry. |
| `PKGGATE_UPSTREAM_TIMEOUT_SECONDS` | `30.0` | Upstream HTTP timeout in seconds. |
| `PKGGATE_INTEL_TIMEOUT_SECONDS` | `5.0` | Live OSV query timeout in seconds. |

## OSV mirror and live fallback

| Variable | Default | Purpose |
| --- | --- | --- |
| `PKGGATE_MIRROR_ENABLED` | `true` | Enable the local SQLite OSV mirror. |
| `PKGGATE_MIRROR_DB` | `mirror.db` | Mirror database path. |
| `PKGGATE_MIRROR_REFRESH_SECONDS` | `3600` | Full-bundle refresh interval; younger persisted snapshots are served at startup and re-downloaded only once stale. |
| `PKGGATE_OSV_BUNDLE_NPM` | Public GCS npm `all.zip` URL | npm bundle source. |
| `PKGGATE_OSV_BUNDLE_PYPI` | Public GCS PyPI `all.zip` URL | PyPI bundle source. |
| `PKGGATE_LIVE_FALLBACK_ENABLED` | `false` | Query live OSV for clean or unready mirror results. |
| `PKGGATE_OSV_API` | `https://api.osv.dev/v1/query` | Live OSV endpoint. |
| `PKGGATE_OSV_RESPONSE_MAX_BYTES` | `1048576` | Maximum live OSV JSON response size (1 MiB). |
| `PKGGATE_OSV_DOWNLOAD_MAX_BYTES` | `2147483648` | Maximum bytes streamed per bundle download (2 GiB). |
| `PKGGATE_OSV_MEMBER_MAX_BYTES` | `67108864` | Maximum uncompressed size per zip member (64 MiB). |
| `PKGGATE_OSV_MAX_MEMBERS` | `1000000` | Maximum zip members per bundle. |
| `PKGGATE_OSV_MAX_COMPRESSION_RATIO` | `1000.0` | Maximum uncompressed/compressed ratio per member. |
| `PKGGATE_OSV_TOTAL_RECORD_MAX_BYTES` | `2147483648` | Aggregate uncompressed bytes across all parsed MAL records per bundle (2 GiB). |

Live fallback reveals looked-up package names to OSV.dev. It is also required for CVSS scores because the local mirror stores `MAL-*` advisories only.

## Policy and audit

| Variable | Default | Purpose |
| --- | --- | --- |
| `PKGGATE_POLICY_FILE` | `config/policy.yaml` | YAML policy path. |
| `PKGGATE_POLICY_HOT_RELOAD_ENABLED` | `true` | Watch and reload policy changes. |
| `PKGGATE_POLICY_HOT_RELOAD_INTERVAL_SECONDS` | `1.0` | Policy signature check interval. |
| `PKGGATE_AUDIT_LOG` | `audit.log` | JSON Lines audit path; parent directories are created. |

A missing policy file fails startup. Invalid reloads and a policy file that disappears after a successful load leave the last known-good policy active.

## npm proxy

| Variable | Default | Purpose |
| --- | --- | --- |
| `PKGGATE_NPM_PUBLIC_BASE_URL` | `http://127.0.0.1:8080` | Absolute HTTP(S) external base used to rewrite `dist.tarball` URLs; credentials, params, queries and fragments are rejected. |
| `PKGGATE_NPM_VERIFY_INTEGRITY` | `true` | Require and verify `dist.integrity` or legacy `shasum`. |
| `PKGGATE_NPM_MAX_BUFFER_BYTES` | `209715200` | Maximum tarball size buffered for verification (200 MiB). |
| `PKGGATE_NPM_METADATA_MAX_BYTES` | `16777216` | Maximum npm metadata/prefetch response size (16 MiB). |
| `PKGGATE_NPM_PASS_THROUGH_ENABLED` | `false` | Allow unknown npm routes to be proxied. Disabled by default because pass-through bypasses filtering and can serve untrusted active content; enable only for a documented compatibility requirement. |
| `PKGGATE_NPM_PASS_THROUGH_REQUEST_MAX_BYTES` | `1048576` | Maximum buffered pass-through request body (1 MiB). |
| `PKGGATE_NPM_PASS_THROUGH_RESPONSE_MAX_BYTES` | `16777216` | Maximum buffered pass-through response body (16 MiB). |

Direct tarball requests fetch version metadata when integrity or a manifest-dependent policy requires it. Existing `dist.tarball` URLs must match the upstream host, package and version; unproxyable URLs remove the affected version instead of leaking a direct upstream link. Raw and decoded routes must identify the same canonical package, tarball filenames are anchored to the package basename with complete SemVer versions, and upstream document/manifest identities must match exactly. Ambiguous encodings and nonstandard legacy identities fail closed.

## PyPI proxy

| Variable | Default | Purpose |
| --- | --- | --- |
| `PKGGATE_PYPI_ENABLED` | `true` | Enable PyPI routes. |
| `PKGGATE_PYPI_UPSTREAM_SIMPLE` | `https://pypi.org/simple/` | Upstream Simple index. |
| `PKGGATE_PYPI_UPSTREAM_FILES` | `https://files.pythonhosted.org/` | Upstream file server. |
| `PKGGATE_PYPI_PUBLIC_BASE_URL` | `http://127.0.0.1:8080` | Absolute HTTP(S) base used to rewrite file links; must be reachable by clients and rejects credentials, params, queries and fragments. |
| `PKGGATE_PYPI_VERIFY_INTEGRITY` | `true` | Require and verify the Simple-index SHA-256 claim. |
| `PKGGATE_PYPI_MAX_BUFFER_BYTES` | `209715200` | Maximum file size buffered for verification (200 MiB). |
| `PKGGATE_PYPI_SIMPLE_MAX_BYTES` | `16777216` | Maximum Simple-index/prefetch response size (16 MiB). |

## Admin dashboard

| Variable | Default | Purpose |
| --- | --- | --- |
| `PKGGATE_UI_ENABLED` | `false` | Enable the read-only dashboard and overview API. |
| `PKGGATE_UI_TOKEN` | empty | Basic Auth password for user `pkggate`; at least 16 characters are required when enabled. Generate with `openssl rand -hex 32`. |

The dashboard is available at `/-/pkggate/ui/`; its API is `/-/pkggate/ui/api/overview`. Use localhost or HTTPS because Basic Auth credentials are sent on every request. See [Admin Dashboard](dashboard.md) for rate limits and data boundaries.

## Compose example

```yaml
services:
  pkggate:
    image: ghcr.io/daneb255/pkggate:latest
    ports:
      - "127.0.0.1:8080:8080"
    environment:
      PKGGATE_MIRROR_REFRESH_SECONDS: "1800"
      PKGGATE_LIVE_FALLBACK_ENABLED: "false"
      PKGGATE_PYPI_PUBLIC_BASE_URL: "http://127.0.0.1:8080"
    volumes:
      - ./config:/app/config:ro
      - pkggate-data:/app/data

volumes:
  pkggate-data:
```
