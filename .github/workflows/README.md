# GitHub Actions

Automation for pkggate. All workflows use Python 3.14, matching `pyproject.toml`.

## Workflows

| Workflow | Purpose |
| --- | --- |
| [`ci.yml`](ci.yml) | Ruff lint/format for `src`, `tests` and `scripts`, MyPy for `src` and `scripts`, tests and an 80% coverage gate on pushes and pull requests. |
| [`security.yml`](security.yml) | Bandit and pip-audit as blocking gates; JSON reports are uploaded as artifacts. |
| [`docker.yml`](docker.yml) | Multi-architecture GHCR image, Trivy gates before and after push, and a hash-pinned Syft image SBOM on tags, scanned by the exact pushed digest (`image@sha256:...`) captured from the build job. |
| [`release.yml`](release.yml) | Tag/version verification, distribution build, package SBOM, TestPyPI smoke test, PyPI publish and GitHub Release. |
| [`docs.yml`](docs.yml) | Strict MkDocs build and GitHub Pages deployment from `main`. |

Dependabot configuration lives in [`../dependabot.yml`](../dependabot.yml).

## Supply-chain hardening

- Every third-party GitHub Action in these workflows is pinned to a full commit SHA, with the original version kept as a comment (for example `actions/checkout@<sha> # v7.0.1`). SHAs were resolved with `git ls-remote` (peeled commit for annotated tags). Update pins deliberately, together with Dependabot PRs.
- The release smoke test proves the exact TestPyPI artifact: it downloads the tag's wheel with `pip download --no-deps` using only the TestPyPI index, installs that local wheel while resolving dependencies from PyPI, verifies version/imports, and compares the `direct_url.json` SHA-256 with the downloaded wheel bytes.
- The Docker image SBOM and the second Trivy gate scan the pushed image by digest (`registry/image@sha256:...`) exposed as the `build` job's `image-digest` output, never a mutable tag.
- The Syft installer is downloaded to a file and verified against a pinned SHA-256 before execution; the workflow no longer uses an unverified `curl | sh` pipe.

## Local equivalents

```bash
make install-dev
make lint
make type-check
make test-cov
make security
make docs
make benchmark  # requires pkggate running on 127.0.0.1:8080; uses public registries
```

Pre-commit hooks are defined in [`../../.pre-commit-config.yaml`](../../.pre-commit-config.yaml):

```bash
pre-commit install
pre-commit run --all-files
```

## Release checklist

1. Update `pyproject.toml`, `src/pkggate/__init__.py` and `CHANGELOG.md` to the same version.
2. Run `make all` and `make build`.
3. Create and push an annotated tag, for example `git tag -a v0.2.0 -m "Release v0.2.0"` followed by `git push origin v0.2.0`.
4. The tag workflow verifies both version locations before publishing. PyPI uses OIDC trusted publishing; no long-lived PyPI token is required.

The Docker workflow uploads the image SBOM as a workflow artifact. The release workflow owns GitHub Release creation and attaches the wheel, source distribution and Python package SBOM.

See also: [project README](../../README.md) · [contributing](../../CONTRIBUTING.md) · [security](../../SECURITY.md).
