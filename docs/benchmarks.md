# Compatibility Benchmarks

pkggate publishes a reproducible, point-in-time compatibility check using **real npm and pip clients** against a running proxy and public package metadata. The raw machine-readable evidence is linked below; the test implementation and its unit tests are in the repository.

- [Raw benchmark report](assets/compatibility-benchmark.json)
- Runner: [`scripts/compatibility_benchmark.py`](https://github.com/daneb255/pkggate/blob/main/scripts/compatibility_benchmark.py)
- Runner tests: [`tests/test_compatibility_benchmark.py`](https://github.com/daneb255/pkggate/blob/main/tests/test_compatibility_benchmark.py)

## Latest published run

**2026-12-21 · Python 3.14.4 · npm 11.20.0 · pip 26.3.1 · Darwin arm64**

The target was local Docker image `sha256:e049f12beedfe755807f3d9284aaef644c2daf7ec0af6caee7ce1c14dfcf40a2`, built from working-tree revision `bbc94e4` with uncommitted changes (`dirty: true`). The raw schema-2 report records the full image ID, effective policy fingerprint `7e3f5d3f4b8ce46b193ec7a5a458d36240e368e07cf10e7d921ac2eca3273b7f`, actual live-intel health document and a hash of the changed working-tree files. The shipped policy was used with the local mirror disabled, so threat intelligence came from the live OSV API. A different mirror snapshot, image or policy can change later results.

| Case | Client flow | Result | Evidence |
| --- | --- | --- | --- |
| `npm_clean_install` | `npm install left-pad@1.3.0` | **Allowed** | Requested version installed; lifecycle scripts disabled. |
| `npm_lockfile_ci` | `npm ci` with lockfile version 3 | **Allowed** | `resolved` points through pkggate and retains `dist.integrity`. |
| `pypi_clean_download` | `pip download tomli==2.2.1` | **Allowed** | Wheel URL rewritten; SHA-256 matches the Simple-index claim. |
| `pypi_hash_locked_download` | `pip download --require-hashes` | **Allowed** | Hash-pinned requirements install path works with the same verified wheel. |
| `npm_malicious_version_blocked` | `passports-js@0.0.1-security` | **Blocked** | Version remains visible upstream but not through pkggate; direct tarball returns 403 with `MAL-2024-8868`. |

**Summary: 5/5 cases passed. Four clean cases were allowed, one malicious case was blocked, with zero errors and zero inconclusive cases.**

These are sample observations, **not statistically representative false-positive or false-negative rates**. A clean allow shows only that this client flow worked for this package/version at this time. A malicious block shows only that this advisory and artifact path were enforced at this time.

## Reproduce

Start pkggate on `127.0.0.1:8080` with the shipped `config/policy.yaml`, then run:

```bash
make benchmark
```

The command writes `docs/assets/compatibility-benchmark.json` and exits nonzero on a failed case or an inconclusive security case. To target another instance or output path:

```bash
python3 scripts/compatibility_benchmark.py \
  --base-url http://127.0.0.1:8080 \
  --output /tmp/pkggate-benchmark.json \
  --timeout 180
```

For a local Docker target, add `--container pkggate-local` to record the image ID and a whitelist of non-secret configuration values. The runner requires a health document with actual intel details and a `policy_sha256` fingerprint; older health responses are rejected instead of being published as sufficient evidence.

For a fast live-intel run, start the container with `PKGGATE_MIRROR_ENABLED=false`. This sends looked-up package names and versions to OSV.dev. A **ready** local mirror avoids live lookups during normal operation, but makes results dependent on bundle freshness and requires a large initial download. **Current limitation:** a total mirror startup failure still falls back to live OSV even when `live_fallback_enabled=false`. Health now reports this as `degraded` with HTTP 503 and the UI shows the actual intel mode; the benchmark rejects such a target instead of publishing it as healthy. The benchmark itself also performs a read-only `npm view` against the public npm registry to prove that the malicious reference version still exists upstream.

## Safety and isolation

- Temporary `HOME`, npm cache and pip cache prevent warm local caches from bypassing the proxy. Every npm invocation also receives empty user/global npmrc files; pip uses `--isolated` and `PIP_CONFIG_FILE=os.devnull` so host configuration cannot add credentials or extra indexes.
- npm runs with `--ignore-scripts`; no package lifecycle script is executed.
- pip performs wheel-only downloads with `--only-binary=:all:`; no source build or package installation is used for the PyPI cases.
- The malicious npm case never installs the package. It compares public metadata and reads at most 64 KiB of the direct response. If the proxy unexpectedly allows the tarball, the connection is closed after that bounded read.
- Report errors are sanitized for temporary paths, home directories, URL userinfo and common authorization/token patterns. Base URLs containing credentials are rejected before a report can be written. The raw report also records the full health/intel document, effective policy fingerprint, changed-file hash and, with `--container`, the Docker image ID plus a whitelist of non-secret configuration values.

## What is not covered

- No general false-positive/false-negative rate, performance baseline, load test or production-capacity claim is made. Durations in the JSON are observational only.
- npm lockfile version 3 and hash-pinned pip requirements are covered; pnpm, Yarn, Poetry, uv and every other lockfile format are not.
- Public PyPI MAL candidates were already removed or quarantined upstream during preparation. An upstream 404/empty index is **inconclusive**, not evidence of a pkggate block, so no live PyPI malicious rate is published. Deterministic npm and PyPI artifact-gate tests remain in `tests/test_e2e.py`.
- Registry routes, redirects, caches and client behavior can change. Record the timestamp, source revision and target configuration with every new run.

## Compatibility issue found and fixed

The first real pip run exposed a PEP 658 compatibility bug: pip requested a `.whl.metadata` sidecar derived from the artifact URL, while pkggate only gated the artifact itself. pkggate now removes the optional `core-metadata` and `data-dist-info-metadata` advertisements from filtered Simple entries. Clients therefore use the gated, hash-verified wheel; direct sidecar requests still fail closed. The regression test is `TestSimpleIndex.test_disables_unproxied_core_metadata_sidecars` in `tests/test_pypi.py`.
