# Architecture

pkggate is an aiohttp proxy between package managers and upstream registries. Threat intel, policy and artifact integrity are evaluated before metadata or bytes are returned.

## Components

| Component | Path | Responsibility |
| --- | --- | --- |
| Application wiring | `src/pkggate/app.py` | Routes, startup/cleanup, intel ownership and policy hot reload. |
| npm proxy | `src/pkggate/proxy/npm.py` | Metadata filtering, tarball policy and npm integrity gates. |
| PyPI proxy | `src/pkggate/proxy/pypi.py` | PEP 691 filtering, exact index binding and SHA-256 verification. |
| Policy engine | `src/pkggate/policy/` | Strict YAML loading, rule precedence and ecosystem overrides. |
| Threat intel | `src/pkggate/intel/` | Full-snapshot OSV mirror, live client and composite routing. |
| Audit logger | `src/pkggate/audit/` | Locked JSON Lines decision records and bounded dashboard snapshots. |
| Admin dashboard | `src/pkggate/ui/` | Optional read-only HTML UI, overview API, Basic Auth and rate limits. |

## npm flow

1. `GET /<pkg>` fetches upstream metadata and evaluates every version.
2. Denied versions are removed from `versions`, `time` and matching `dist-tags`; a replacement `latest` uses semver precedence.
3. Existing `dist.tarball` URLs are rewritten through `PKGGATE_NPM_PUBLIC_BASE_URL` after validating upstream host, package and version. Unproxyable URLs remove the affected version rather than leaking a direct upstream link.
4. Complete version manifests are cached for subsequent tarball requests.
5. `GET /<pkg>/-/<file>.tgz` re-evaluates intel and policy. Direct requests fetch metadata when integrity or a manifest-dependent rule requires it.
6. By default the tarball is buffered within the configured cap and verified against `dist.integrity` or legacy `shasum` before delivery.

Missing required metadata or integrity claims are rejected instead of bypassing the gate. Unknown or noncanonical npm routes return 404 without an upstream request unless `PKGGATE_NPM_PASS_THROUGH_ENABLED=true` is explicitly set; canonical metadata and tarball routes accept only GET/HEAD. Raw routes must be either the literal decoded identity or the exact canonical encoding emitted by pkggate (percent-hex case included), upstream URLs are rebuilt from validated package/SemVer components, and document/manifest names and versions must match exactly. Upstream redirects are rejected rather than followed, and request/response headers use explicit allowlists so credentials, cookies and redirect targets are not forwarded. Client compression negotiation is not relayed; upstream requests use `Accept-Encoding: identity`. Conditional headers and upstream validators are not applied to transformed metadata. Upstream cookies are never stored or replayed.

## PyPI flow

1. `GET /simple/<project>/` fetches the PEP 691 JSON index.
2. Every entry must have a parseable filename matching the project and a URL that can be proxied through `/packages/`.
3. Intel and policy run per file. `upload-time` feeds the package-age rule; denied entries are removed, while missing hashes are rejected at the download gate.
4. Surviving entries are cached by **exact upstream path** together with project, version, SHA-256 and publication time, then rewritten through pkggate. Optional PEP 658 `core-metadata`/`data-dist-info-metadata` sidecar advertisements are removed because those sidecars are not proxied; clients fall back to the gated artifact, and direct sidecar requests fail closed.
5. `GET /packages/<path>` repeats intel and policy. On a cache miss, pkggate prefetches the Simple index and requires an entry matching project, version and exact path.
6. The file is downloaded within the buffer cap and verified against the indexed SHA-256 claim before delivery.

Unknown identities, wrong-project filenames, unproxyable URLs, missing index bindings and missing hashes do not fail open. PyPI upstream redirects are rejected with a controlled 502 instead of being followed; direct-file prefetch also fails closed on a redirect. HEAD responses carry no body and preserve GET entity headers, unsupported methods and malformed/unimplemented Simple prefixes cannot fall through to npm, and upstream cookies are never stored or replayed. Artifact failures return controlled 502 responses before headers are sent or abort an already-started stream. Verified PyPI GET/HEAD responses use `application/octet-stream`; verified HEAD downloads and hashes the complete artifact before returning headers.

## Intel and policy lifecycle

The mirror stores full `MAL-*` snapshots. Refreshes stream bundles to bounded temporary files, parse them in a worker thread through a JSONL spool (aggregate byte budget included), replace stale data, track readiness per ecosystem and preserve disjoint/range-type semantics. Lookups use one SQLite read transaction plus a per-ecosystem generation counter, so a read overtaken by a concurrent commit degrades instead of returning a stale clean verdict. Partial failures leave healthy ecosystems ready; only total startup failure selects live-only mode. The composite source can route unready or clean results to live OSV and honors fail-closed for unknown ecosystems. CVSS v2/v3/v4 data is available only from live responses.

Policy reloads are strictly validated. Invalid updates and a temporarily missing file keep the last known-good policy. Successful reloads atomically replace the engine policy and update the intel client's `fail_closed` setting.

## Extending

A new ecosystem requires a proxy module **and** explicit route/startup registration in `app.py`; there is no dynamic plugin loader. Adapters should map ecosystem versions and artifact hashes onto the common intel and policy interfaces, then add regression tests for metadata and direct-file gates.
