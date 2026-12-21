# Audit Log

pkggate writes one JSON object per line for each intel/policy decision. The default source path is `audit.log`; the provided container and Compose file use `/app/data/audit.log`. Parent directories are created automatically.

The optional dashboard keeps a separate in-memory snapshot of successful writes since process start: total allow/block counters and the latest 50 events, without client IPs. It never reads the growing audit file for overview requests.

## Event schema

```json
{
  "ts": "2026-12-21T16:00:00Z",
  "action": "block",
  "ecosystem": "npm",
  "package": "passports-js",
  "version": "0.0.1-security",
  "rule": "block_malicious",
  "reason": "osv_malicious_advisory",
  "source": "MAL-2024-88",
  "request_kind": "tarball",
  "client_ip": "127.0.0.1"
}
```

| Field | Description |
| --- | --- |
| `ts` | UTC ISO 8601 timestamp. |
| `action` | `allow` or `block`. |
| `ecosystem` | `npm` or `PyPI`. |
| `package`, `version` | Requested package identity. |
| `rule` | Triggering rule; allows commonly use `default` or `allowlist`, not `null`. |
| `reason` | Machine-readable explanation. |
| `source` | Advisory ID, list entry or metadata source; may be `null`. |
| `request_kind` | `metadata`, `tarball`, `simple_index` or `file`. |
| `client_ip` | Direct client address; may be `null`. |

!!! note "Delivery limitation"
    Audit write errors are logged but do not fail the package request. Monitor disk space and log-shipping health when audit evidence is required.

## Inspect

```bash
# Source install
tail -f audit.log | jq .

# Container
docker exec your-container-name tail -f /app/data/audit.log

# Docker Compose
docker compose exec pkggate tail -f /app/data/audit.log
```

Filter blocks:

```bash
jq 'select(.action == "block")' audit.log
```

Count blocks by rule:

```bash
jq -r 'select(.action == "block") | .rule' audit.log | sort | uniq -c | sort -rn
```

## SIEM paths

Use `/app/data/audit.log` for the provided container, or the configured `PKGGATE_AUDIT_LOG` path. Example Filebeat input:

```yaml
filebeat.inputs:
  - type: filestream
    paths:
      - /app/data/audit.log
    parsers:
      - ndjson:
          target: pkggate
```

pkggate does not rotate or encrypt the audit log. Use your host or orchestrator's rotation, access-control and encryption facilities; the log reveals dependency activity and client IPs.
