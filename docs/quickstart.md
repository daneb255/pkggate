# Quick Start

## 1. Start pkggate

=== "Compose"

    ```bash
    docker compose up --build
    ```

=== "Prebuilt image"

    ```bash
    docker run --rm \
      -p 127.0.0.1:8080:8080 \
      -v pkggate-data:/app/data \
      ghcr.io/daneb255/pkggate:latest
    ```

=== "Source (Python 3.14+)"

    ```bash
    pip install -e ".[dev]"
    make run
    ```

The first start downloads the public npm and PyPI OSV bundles. Wait for startup to finish before installing packages.

## 2. Route npm through pkggate

```bash
# Clear once if npm previously cached packages outside the proxy.
npm cache clean --force
npm install --registry=http://127.0.0.1:8080/ express
```

To persist the registry for a project, set `registry=http://127.0.0.1:8080/` in its `.npmrc`.

## 3. Route pip through pkggate

```bash
pip install --index-url=http://127.0.0.1:8080/simple/ requests
```

Or set `global.index-url` in `pip.conf`:

```ini
[global]
index-url = http://127.0.0.1:8080/simple/
```

## 4. Verify

```bash
curl http://127.0.0.1:8080/-/pkggate/health
```

Expected response: `{"status":"ok"}`.

Inspect decisions in `audit.log` for source installs or `/app/data/audit.log` in the container:

```bash
jq 'select(.action == "block")' audit.log
```

Every event includes `ecosystem`, `package`, `version`, `rule`, `reason`, `source`, `request_kind` and `client_ip`. See [Audit Log](audit-log.md) for the complete schema.

## GitHub Actions example

```yaml
services:
  pkggate:
    image: ghcr.io/daneb255/pkggate:latest
    ports:
      - 8080:8080

steps:
  - uses: actions/checkout@v6

  - name: Wait for pkggate
    run: curl --fail --retry 30 --retry-connrefused --retry-delay 2 \
      http://127.0.0.1:8080/-/pkggate/health

  - name: Install npm dependencies through pkggate
    env:
      npm_config_registry: http://127.0.0.1:8080/
    run: npm ci

  - name: Install Python dependencies through pkggate
    env:
      PIP_INDEX_URL: http://127.0.0.1:8080/simple/
    run: pip install -r requirements.txt
```

Use separate jobs or remove the irrelevant install step for your ecosystem. The service is ephemeral; mount a volume if you need to retain its audit log or mirror.

## Next steps

- [Configuration](configuration.md) — all environment variables.
- [Policy Engine](policy.md) — rules and fail-closed behavior.
- [Threat Intelligence](threat-intel.md) — mirror freshness and live-CVSS privacy trade-off.
