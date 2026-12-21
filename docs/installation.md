# Installation

pkggate runs with Docker, Docker Compose or directly from source. Python **3.14+** is required for source installs.

## Docker Compose (local build)

```bash
docker compose up --build
```

The included Compose file builds the local image, binds to `127.0.0.1:8080`, mounts `config/` read-only and persists audit/mirror data in the `pkggate_data` volume.

## Prebuilt Docker image

```bash
docker run --rm \
  -p 127.0.0.1:8080:8080 \
  -v pkggate-data:/app/data \
  -v $(pwd)/config:/app/config:ro \
  ghcr.io/daneb255/pkggate:latest
```

Container paths:

| Purpose | Path |
| --- | --- |
| Policy | `/app/config/policy.yaml` |
| Audit log | `/app/data/audit.log` |
| OSV mirror | `/app/data/mirror.db` |

The image includes a health check for `/-/pkggate/health`. Its initial start period allows time for the first OSV bundle download.

## From source

```bash
git clone https://github.com/daneb255/pkggate.git
cd pkggate
python3.14 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
make run
```

`make run` is equivalent to `python -m pkggate`. Configuration is read from `.env` when present; see `.env.example` in the repository root for all settings. `config/policy.yaml` is required at startup; a missing file is an error rather than an implicit default policy. If the file disappears during runtime, the last valid policy remains active.

## Verify

```bash
curl http://127.0.0.1:8080/-/pkggate/health
```

Expected response:

```json
{"status":"ok"}
```

Continue with the [Quick Start](quickstart.md) to route npm and pip through pkggate.
