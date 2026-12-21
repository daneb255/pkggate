# Contributing to pkggate

## Development setup

Requirements: **Python 3.14+**, Git, optionally Docker and Node.js for the dashboard JavaScript tests.

```bash
git clone https://github.com/daneb255/pkggate.git
cd pkggate
python3.14 -m venv .venv
source .venv/bin/activate
make install-dev
```

The development extra includes tests, Ruff, MyPy, Bandit, pip-audit, build/twine, MkDocs Material and pre-commit.

## Checks

```bash
make lint        # Ruff lint
make format      # apply Ruff formatting
make type-check  # MyPy
make test        # Python tests
make test-ui     # dashboard JavaScript tests (Node.js)
make test-cov    # tests plus coverage
make security    # Bandit + pip-audit
make docs        # strict MkDocs build
make build       # wheel and source distribution
make all         # lint, types, Python/JavaScript tests and security
```

CI requires Ruff lint/format, MyPy, all Python and dashboard JavaScript tests and at least 80% Python coverage. Bandit and pip-audit are blocking security gates.

Add regression tests for every bug fix, especially for direct artifact requests, missing metadata, invalid policy files and mirror refresh failures. Tests must not read a developer's real `.env` or leak SQLite connections.

Pre-commit is optional but recommended:

```bash
pre-commit install
pre-commit run --all-files
```

## Pull requests

1. Create a feature branch and make a focused change.
2. Follow [Conventional Commits](https://www.conventionalcommits.org/), for example `fix: enforce npm tarball integrity`.
3. Run the relevant checks and explain behavior/compatibility impact in the PR.
4. Request review after CI is green.

See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) for community rules and [SECURITY.md](SECURITY.md) for private vulnerability reports.

## Release process

1. Update `pyproject.toml`, `src/pkggate/__init__.py` and `CHANGELOG.md` to the same version.
2. Run `make all`, `make docs` and `make build`.
3. Create and push an annotated tag, for example:

   ```bash
   git tag -a v0.2.0 -m "Release v0.2.0"
   git push origin v0.2.0
   ```

4. The release workflow verifies both version locations, builds distributions and a package SBOM, publishes to TestPyPI, smoke-tests the exact tag version, then publishes to PyPI and creates the GitHub Release.
5. The Docker workflow publishes the multi-architecture image and uploads its SBOM as a workflow artifact.

Workflow details are in [.github/workflows/README.md](.github/workflows/README.md).
