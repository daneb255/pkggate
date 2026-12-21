# Policy Engine

Policies live in `config/policy.yaml` and are hot-reloaded by default. Unknown keys, invalid types, negative ages, unsupported ecosystem names, malformed package-list entries and CVSS values outside `0..10` are rejected. A missing policy file fails startup instead of silently weakening the rules. Invalid reloads and a file that disappears later keep the last known-good policy.

## Evaluation order

1. `denylist`
2. `allowlist`
3. `block_malicious`
4. `fail_closed` (intel availability)
5. `max_cvss_score`
6. `min_package_age_days`
7. `require_repository_url`
8. `deny_lifecycle_scripts`

The first matching decision wins. **Denylist always overrides allowlist.** Allowlist bypasses subsequent rules, not the denylist. `fail_closed` sits between `block_malicious` and `max_cvss_score`, so unavailable intel cannot be bypassed by disabling `block_malicious` while a CVSS threshold or another metadata rule is active.

## Fail-closed behavior

```yaml
fail_closed: true
```

With `true`, unavailable threat intel blocks the request. Active metadata-dependent rules also block when their required data is missing or invalid; they never silently pass. With `false`, unavailable intel can produce an unknown/allow verdict. The secure default is `true`.

Degraded intel never erases valid evidence: when an OSV response mixes well-formed and malformed advisories, valid `MAL-*` IDs and CVSS scores still produce a malicious verdict regardless of entry order. Fail-open degradation returns `unknown` but keeps any parsed `max_cvss` score, so a configured CVSS threshold still applies.

## Intel cache

```yaml
intel_cache_ttl: 3600
```

Sets the live OSV response-cache TTL in seconds. It has no effect on the local SQLite mirror. Startup passes the value to the live client; a hot reload applies a new TTL and clears entries cached under the previous policy so stale authorisation data is not retained.

## Rules

### `block_malicious`

```yaml
block_malicious: true
```

Blocks versions with an OSV `MAL-*` advisory.

### `max_cvss_score`

```yaml
max_cvss_score: null  # disabled in the shipped policy
```

Blocks when the highest live-OSV CVSS v2/v3/v4 base score meets or exceeds the threshold. This rule is independent of `block_malicious`.

!!! warning "Live API required"
    The local mirror stores `MAL-*` advisories only and does not provide CVSS scores. Set `PKGGATE_LIVE_FALLBACK_ENABLED=true` before configuring a threshold. Live queries reveal looked-up packages to OSV.dev.

### `min_package_age_days`

```yaml
min_package_age_days: 7
```

Blocks releases younger than N days. npm uses registry `time`; PyPI uses the Simple-index `upload-time`. Direct artifact requests use cached or prefetched metadata. Missing or invalid publication data blocks when this rule is active.

### `require_repository_url`

```yaml
require_repository_url: false
```

Requires a valid HTTP(S), Git or SSH repository URL in npm version metadata. PyPI Simple API does not expose repository metadata, so enabling this rule blocks PyPI artifacts rather than assuming compliance.

### `deny_lifecycle_scripts`

```yaml
deny_lifecycle_scripts: false
```

Blocks npm `preinstall`, `install` and `postinstall` scripts. PyPI Simple API does not expose equivalent metadata, so enabling this rule blocks PyPI artifacts.

## Package lists

```yaml
allowlist:
  - my-internal-package@1.0.0
  - '@trusted-vendor/library'

denylist:
  - malicious-package@*
  - abandoned-lib@2.0.0
```

Supported forms are `name`, `name@version` and `name@*`, including scoped npm names such as `@scope/pkg@1.0.0`. Range operators and wildcards such as `@>=2.0.0`, `@^1.0.0` and `@1.x` are **not** supported and are rejected at load time. Denylist entries win over allowlist entries.

## Ecosystem overrides

```yaml
ecosystems:
  npm:
    deny_lifecycle_scripts: false
    min_package_age_days: 7
```

Scalar overrides replace global values; `null` inherits. Allowlist and denylist entries are additive. Only `npm` and `PyPI` overrides are accepted; unknown names such as `npM` are rejected instead of remaining ineffective. Overrides are strictly validated like global options.

## Starter configuration

The shipped `config/policy.yaml` enables malicious blocking and a seven-day age window, disables CVSS/repository/lifecycle rules, and keeps both lists empty. Review it against your compatibility and privacy requirements before deployment.
