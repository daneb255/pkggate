# Threat Intelligence

pkggate uses [OSV.dev](https://osv.dev/) through a local full-bundle mirror, with an optional live API fallback.

## Local mirror

At startup pkggate downloads the npm and PyPI `all.zip` bundles from Google Cloud Storage, extracts `MAL-*` advisories and indexes exact versions and ranges in SQLite. Snapshots persist in the mirror database: an ecosystem whose persisted snapshot is younger than `PKGGATE_MIRROR_REFRESH_SECONDS` (default: one hour) is served from disk immediately, and a background task re-downloads each full snapshot once it becomes stale. Only missing or stale snapshots are downloaded before the proxy starts serving.

Each refresh **replaces** the ecosystem snapshot. Withdrawn advisories disappear and identical refreshes do not duplicate range rows. The derived schema is rebuilt automatically when its version changes.

Range handling respects the OSV range type:

- `SEMVER` uses semantic-version precedence, including prereleases.
- PyPI `ECOSYSTEM` ranges use PEP 440 via `packaging.version`.
- Disjoint `introduced`/`fixed`/`last_affected` intervals remain separate.
- Invalid versions or boundaries produce a degraded verdict instead of a false clean result.

!!! note "Resource limits"
    Bundles are streamed to a bounded temporary file instead of being buffered in memory. Defaults cap each download at 2 GiB, each zip member at 64 MiB, archives at 1,000,000 members, compression ratio at 1000:1 and the aggregate uncompressed size of all parsed MAL records at 2 GiB per bundle. Malformed MAL JSON or exceeded limits mark the affected ecosystem unready instead of silently skipping evidence. Configure these with `PKGGATE_OSV_DOWNLOAD_MAX_BYTES`, `PKGGATE_OSV_MEMBER_MAX_BYTES`, `PKGGATE_OSV_MAX_MEMBERS`, `PKGGATE_OSV_MAX_COMPRESSION_RATIO` and `PKGGATE_OSV_TOTAL_RECORD_MAX_BYTES`.

Zip parsing and JSON decoding run in a worker thread and stream records through a temporary JSONL spool into the SQLite writer transaction. Large bundles therefore neither block the event loop nor materialize as an in-memory list.

## Failure and freshness behavior

- If only some bundles fail during initial startup or a later refresh, successful ecosystems remain usable; each failed ecosystem is marked **unready**.
- Only a total bundle failure during initial startup triggers the live-only fallback, and only when no persisted snapshot is servable; a failed refresh of stale ecosystems never discards fresh persisted snapshots.
- A schema wipe clears refresh metadata together with the snapshots, so a rebuilt (empty) snapshot is never mistaken for fresh at startup.
- An unready ecosystem uses live OSV when a live client is available. Otherwise `fail_closed: true` blocks the lookup and `false` returns an unknown/allow verdict.
- Invalid range data follows the same degraded path rather than silently reporting clean.

Lookups run in a single SQLite read transaction so exact-version and range queries share one snapshot. Every refresh bumps a per-ecosystem generation; a read whose snapshot was overtaken by a concurrent commit re-checks the generation and returns a degraded verdict instead of a stale `clean`. Positive malicious evidence from a real snapshot still wins during such a race (the safe direction).

With a ready mirror and live fallback disabled, per-version intel lookups make **no outbound OSV calls**. Upstream registry downloads still occur as required by the proxy.

## Live fallback and CVSS

Set:

```bash
PKGGATE_LIVE_FALLBACK_ENABLED=true
```

The live client is then queried for versions the mirror considers clean and for unready/degraded mirror results. Versions already known to be malicious short-circuit without a live call.

Live OSV responses can include `MAL-*`, `GHSA-*`, `CVE-*` and other advisories. CVSS v2/v3/v4 vectors are parsed and the highest base score is stored on the verdict. `max_cvss_score` evaluates that score independently of `block_malicious`. Responses are limited by `PKGGATE_OSV_RESPONSE_MAX_BYTES` (1 MiB by default), and successful verdicts are cached for `intel_cache_ttl` seconds; malformed or oversized responses follow the degraded path and are not cached.

!!! warning "Privacy and default configuration"
    Live fallback reveals looked-up package names and versions to OSV.dev. The local mirror does not store non-MAL advisories or CVSS scores, so a CVSS threshold is ineffective without live intel. The shipped `config/policy.yaml` therefore sets `max_cvss_score: null`.
