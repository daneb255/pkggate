# Contributing

Contributions are welcome: bug reports, regression tests, policy improvements, documentation, deployment examples and new ecosystem adapters.

## Get started

Use **Python 3.14+**:

```bash
pip install -e ".[dev]"
make all
make docs
```

The full developer guide, release checklist and CI description are in [CONTRIBUTING.md](https://github.com/daneb255/pkggate/blob/main/CONTRIBUTING.md).

## Good first contributions

- Reproduce a proxy bypass or refresh bug and add a failing regression test.
- Improve error messages for strict policy validation.
- Add deployment examples for Kubernetes, Nomad or `systemd`.
- Work on streaming OSV bundle limits or optional local CVSS storage.
- Propose an ecosystem adapter together with its application route registration and direct-file tests.

Follow [Conventional Commits](https://www.conventionalcommits.org/) and the [Code of Conduct](https://github.com/daneb255/pkggate/blob/main/CODE_OF_CONDUCT.md). Report security vulnerabilities privately via [SECURITY.md](https://github.com/daneb255/pkggate/blob/main/SECURITY.md), not public issues.
