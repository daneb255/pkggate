#!/usr/bin/env python3
"""Run public, point-in-time compatibility benchmarks against a running pkggate.

The benchmark uses real npm and pip clients against public packages through the
configured proxy. Caches and HOME are isolated, npm lifecycle scripts are
disabled, and pip only downloads wheels. The malicious npm case checks metadata
and a bounded direct response; it never installs or executes the package.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

SCHEMA_VERSION = 2
NPM_PACKAGE = "left-pad"
NPM_VERSION = "1.3.0"
PYPI_PACKAGE = "tomli"
PYPI_VERSION = "2.2.1"
PYPI_WHEEL = "tomli-2.2.1-py3-none-any.whl"
MALICIOUS_NPM_PACKAGE = "passports-js"
MALICIOUS_NPM_VERSION = "0.0.1-security"
PUBLIC_NPM_REGISTRY = "https://registry.npmjs.org/"


class CaseError(RuntimeError):
    """A benchmark case could not produce a trustworthy observation."""


class InconclusiveError(RuntimeError):
    """A benchmark case is not decisive, for example after upstream removal."""


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str
    stderr: str
    duration_ms: int


@dataclass(frozen=True)
class HttpResult:
    status: int
    headers: dict[str, str]
    body: bytes
    truncated: bool


@dataclass(frozen=True)
class Observation:
    state: str
    details: dict[str, Any]


@dataclass(frozen=True)
class CaseResult:
    name: str
    kind: str
    tags: tuple[str, ...]
    observed: str
    duration_ms: int
    details: dict[str, Any]
    error: str | None = None

    @property
    def passed(self) -> bool | None:
        if self.observed == "inconclusive":
            return None
        if self.observed == "error":
            return False
        expected = "allowed" if self.kind == "clean" else "blocked"
        return self.observed == expected

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "name": self.name,
            "kind": self.kind,
            "tags": list(self.tags),
            "observed": self.observed,
            "passed": self.passed,
            "duration_ms": self.duration_ms,
            "details": self.details,
        }
        if self.error is not None:
            result["error"] = self.error
        return result


class RunnerProtocol(Protocol):
    base_url: str

    def command(
        self, args: list[str], cwd: Path, timeout: float | None = None
    ) -> CommandResult: ...

    def http(
        self,
        path: str,
        *,
        max_bytes: int = 16 * 1024 * 1024,
        headers: dict[str, str] | None = None,
        truncate: bool = False,
    ) -> HttpResult: ...


class Runner:
    """Subprocess and bounded HTTP adapter with an isolated environment."""

    def __init__(self, base_url: str, env: dict[str, str], timeout: float) -> None:
        self.base_url = normalize_base_url(base_url)
        self._env = env
        self._timeout = timeout

    def command(self, args: list[str], cwd: Path, timeout: float | None = None) -> CommandResult:
        started = time.perf_counter()
        try:
            completed = subprocess.run(
                args,
                cwd=cwd,
                env=self._env,
                capture_output=True,
                text=True,
                timeout=timeout or self._timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise CaseError(f"{args[0]} timed out after {timeout or self._timeout}s") from exc
        except OSError as exc:
            raise CaseError(f"could not execute {args[0]}: {exc}") from exc
        return CommandResult(
            returncode=completed.returncode,
            stdout=completed.stdout,
            stderr=completed.stderr,
            duration_ms=round((time.perf_counter() - started) * 1000),
        )

    def http(
        self,
        path: str,
        *,
        max_bytes: int = 16 * 1024 * 1024,
        headers: dict[str, str] | None = None,
        truncate: bool = False,
    ) -> HttpResult:
        if not path.startswith("/"):
            raise CaseError("benchmark HTTP paths must start with '/'")
        request = urllib.request.Request(
            f"{self.base_url}{path}", headers=headers or {}, method="GET"
        )
        response: Any = None
        try:
            try:
                # The scheme/host are validated by normalize_base_url; paths are
                # fixed benchmark routes, never arbitrary user-supplied URLs.
                response = urllib.request.urlopen(  # nosec B310
                    request, timeout=self._timeout
                )
            except urllib.error.HTTPError as exc:
                response = exc
            except urllib.error.URLError as exc:
                raise CaseError(f"HTTP request failed for {path}: {exc.reason}") from exc
            body, truncated = read_response_body(
                response,
                max_bytes,
                truncate,
                description=f"HTTP response for {path}",
            )
            return HttpResult(
                status=response.status,
                headers={key.lower(): value for key, value in response.headers.items()},
                body=body,
                truncated=truncated,
            )
        finally:
            if response is not None:
                response.close()


def read_response_body(
    response: Any,
    max_bytes: int,
    truncate: bool,
    *,
    description: str = "HTTP response",
) -> tuple[bytes, bool]:
    """Read at most max_bytes, or max_bytes + 1 only to detect overflow."""
    if max_bytes < 0:
        raise ValueError("max_bytes must be non-negative")
    if truncate:
        body = response.read(max_bytes)
        # Reaching the cap means the retained prefix may be truncated. We do
        # not read a 65,537th byte just to prove that another byte exists.
        return body, max_bytes > 0 and len(body) == max_bytes
    body = response.read(max_bytes + 1)
    if len(body) > max_bytes:
        raise CaseError(f"{description} exceeds {max_bytes} bytes")
    return body, False


def isolated_npm_command(args: list[str], cwd: Path) -> list[str]:
    """Prefix an npm invocation with empty user and global config files."""
    if not args or args[0] != "npm":
        raise ValueError("isolated_npm_command expects an npm invocation")
    user_config = cwd / ".npmrc-user"
    global_config = cwd / ".npmrc-global"
    user_config.write_text("")
    global_config.write_text("")
    return [
        "npm",
        "--userconfig",
        str(user_config),
        "--globalconfig",
        str(global_config),
        *args[1:],
    ]


def normalize_base_url(value: str) -> str:
    parsed = urllib.parse.urlparse(value)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("base URL must be an absolute HTTP(S) URL")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("base URL must not contain credentials")
    if parsed.query:
        raise ValueError("base URL must not contain a query")
    if parsed.fragment:
        raise ValueError("base URL must not contain a fragment")
    return value.rstrip("/")


def build_environment(home: Path, npm_cache: Path, pip_cache: Path) -> dict[str, str]:
    """Return a client environment without registry credentials or user config."""
    env: dict[str, str] = {}
    for key, value in os.environ.items():
        upper = key.upper()
        if upper.startswith(("PKGGATE_", "NPM_", "PIP_")):
            continue
        if any(marker in upper for marker in ("TOKEN", "PASSWORD", "SECRET")):
            continue
        env[key] = value
    for directory in (home, npm_cache, pip_cache):
        directory.mkdir(parents=True, exist_ok=True)
    npm_user_config = home / ".npmrc-user"
    npm_global_config = home / ".npmrc-global"
    npm_user_config.write_text("")
    npm_global_config.write_text("")
    env.update(
        {
            "HOME": str(home),
            "npm_config_cache": str(npm_cache),
            "npm_config_userconfig": str(npm_user_config),
            "npm_config_globalconfig": str(npm_global_config),
            "PIP_CACHE_DIR": str(pip_cache),
            "PIP_CONFIG_FILE": os.devnull,
            "PIP_DISABLE_PIP_VERSION_CHECK": "1",
            "NO_COLOR": "1",
            "NO_PROXY": "127.0.0.1,localhost",
            "no_proxy": "127.0.0.1,localhost",
        }
    )
    return env


def sanitize_text(text: str, root: Path) -> str:
    sanitized = text.replace(str(root), "<tmp>")
    home = str(Path.home())
    if home and home != str(root):
        sanitized = sanitized.replace(home, "<home>")
    sanitized = re.sub(r"(https?://)[^/\s:@]+:[^/\s@]+@", r"\1<redacted>@", sanitized)
    sanitized = re.sub(
        r"(?i)(authorization\s*:\s*(?:bearer|basic)\s+)[^\s,;]+",
        r"\1<redacted>",
        sanitized,
    )
    return re.sub(
        r"(?i)([\"']?(?:token|password|secret|api[_-]?key)[\"']?\s*[:=]\s*[\"']?)"
        r"([^\"'\s,}]+)",
        r"\1<redacted>",
        sanitized,
    )


def _excerpt(text: str, limit: int = 1200) -> str:
    cleaned = text.strip()
    return cleaned[-limit:] if len(cleaned) > limit else cleaned


def _command_output(result: CommandResult) -> str:
    return "\n".join(part for part in (result.stdout.strip(), result.stderr.strip()) if part)


def _has_block_signature(output: str) -> bool:
    lowered = output.lower()
    return any(
        marker in lowered
        for marker in (
            "blocked_by_pkggate",
            "no matching version",
            "no match found for version",
            "etarget",
            "403 forbidden",
            "403 client error",
        )
    )


def _json_object(response: HttpResult, description: str) -> dict[str, Any]:
    if response.status != 200:
        raise CaseError(f"{description} returned HTTP {response.status}")
    if response.truncated:
        raise CaseError(f"{description} response was truncated")
    try:
        value = json.loads(response.body)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise CaseError(f"{description} returned invalid JSON") from exc
    if not isinstance(value, dict):
        raise CaseError(f"{description} must be a JSON object")
    return value


def _installed_npm_version(cwd: Path, package: str) -> str | None:
    path = cwd / "node_modules" / package / "package.json"
    try:
        value = json.loads(path.read_text())
    except FileNotFoundError, json.JSONDecodeError:
        return None
    version = value.get("version") if isinstance(value, dict) else None
    return version if isinstance(version, str) else None


def _npm_clean_observation(
    result: CommandResult, cwd: Path, package: str, version: str
) -> Observation:
    output = sanitize_text(_command_output(result), cwd)
    if result.returncode != 0:
        if _has_block_signature(output):
            return Observation(
                state="blocked",
                details={"package": package, "version": version, "client_output": _excerpt(output)},
            )
        raise CaseError(f"npm exited {result.returncode}: {_excerpt(output)}")
    installed = _installed_npm_version(cwd, package)
    if installed != version:
        raise CaseError(f"npm installed version {installed!r}, expected {version!r}")
    return Observation(
        state="allowed", details={"package": package, "version": version, "client": "npm"}
    )


def case_npm_clean_install(runner: RunnerProtocol, cwd: Path) -> Observation:
    (cwd / "package.json").write_text(
        json.dumps({"name": "pkggate-benchmark-clean", "version": "1.0.0", "private": True})
    )
    result = runner.command(
        isolated_npm_command(
            [
                "npm",
                "install",
                "--ignore-scripts",
                "--no-audit",
                "--no-fund",
                "--registry",
                f"{runner.base_url}/",
                f"{NPM_PACKAGE}@{NPM_VERSION}",
            ],
            cwd,
        ),
        cwd,
    )
    return _npm_clean_observation(result, cwd, NPM_PACKAGE, NPM_VERSION)


def npm_lockfile(package: str, version: str, tarball: str, integrity: str) -> dict[str, Any]:
    return {
        "name": "pkggate-benchmark-lockfile",
        "version": "1.0.0",
        "lockfileVersion": 3,
        "requires": True,
        "packages": {
            "": {
                "name": "pkggate-benchmark-lockfile",
                "version": "1.0.0",
                "dependencies": {package: version},
            },
            f"node_modules/{package}": {
                "version": version,
                "resolved": tarball,
                "integrity": integrity,
            },
        },
    }


def case_npm_lockfile_ci(runner: RunnerProtocol, cwd: Path) -> Observation:
    document = _json_object(runner.http(f"/{NPM_PACKAGE}"), "npm metadata")
    try:
        dist = document["versions"][NPM_VERSION]["dist"]
        tarball = dist["tarball"]
        integrity = dist["integrity"]
    except (KeyError, TypeError) as exc:
        raise CaseError("npm metadata lacks the pinned version's dist claims") from exc
    if not isinstance(tarball, str) or not tarball.startswith(f"{runner.base_url}/"):
        raise CaseError("npm tarball URL was not rewritten through pkggate")
    if not isinstance(integrity, str) or not integrity:
        raise CaseError("npm metadata lacks dist.integrity")

    (cwd / "package.json").write_text(
        json.dumps(
            {
                "name": "pkggate-benchmark-lockfile",
                "version": "1.0.0",
                "private": True,
                "dependencies": {NPM_PACKAGE: NPM_VERSION},
            }
        )
    )
    (cwd / "package-lock.json").write_text(
        json.dumps(npm_lockfile(NPM_PACKAGE, NPM_VERSION, tarball, integrity), indent=2)
    )
    result = runner.command(
        isolated_npm_command(
            [
                "npm",
                "ci",
                "--ignore-scripts",
                "--no-audit",
                "--no-fund",
                "--registry",
                f"{runner.base_url}/",
            ],
            cwd,
        ),
        cwd,
    )
    observation = _npm_clean_observation(result, cwd, NPM_PACKAGE, NPM_VERSION)
    observation.details.update({"lockfile_version": 3, "tarball_rewritten": True})
    return observation


def _simple_document(runner: RunnerProtocol, project: str) -> dict[str, Any]:
    return _json_object(
        runner.http(
            f"/simple/{project}/",
            headers={"Accept": "application/vnd.pypi.simple.v1+json"},
        ),
        "PyPI Simple index",
    )


def select_wheel(document: dict[str, Any], base_url: str, filename: str) -> dict[str, str]:
    files = document.get("files")
    if not isinstance(files, list):
        raise CaseError("PyPI Simple index has no files array")
    item = next(
        (entry for entry in files if isinstance(entry, dict) and entry.get("filename") == filename),
        None,
    )
    if item is None:
        raise CaseError(f"PyPI Simple index does not offer {filename}")
    url = item.get("url")
    if not isinstance(url, str) or not url.startswith(f"{base_url.rstrip('/')}/"):
        raise CaseError("PyPI artifact URL was not rewritten through pkggate")
    hashes = item.get("hashes")
    digest = hashes.get("sha256") if isinstance(hashes, dict) else None
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise CaseError("PyPI artifact lacks a valid SHA-256 claim")
    return {"filename": filename, "url": url, "sha256": digest}


def _pypi_download_observation(
    runner: RunnerProtocol, cwd: Path, selected: dict[str, str], *, locked: bool
) -> Observation:
    destination = cwd / "dist"
    args = [
        sys.executable,
        "-m",
        "pip",
        "download",
        "--isolated",
        "--no-deps",
        "--only-binary=:all:",
        "--index-url",
        f"{runner.base_url}/simple/",
        "--dest",
        str(destination),
    ]
    if locked:
        requirements = cwd / "requirements.txt"
        requirements.write_text(
            f"{PYPI_PACKAGE}=={PYPI_VERSION} --hash=sha256:{selected['sha256']}\n"
        )
        args.extend(["--require-hashes", "--requirement", str(requirements)])
    else:
        args.append(f"{PYPI_PACKAGE}=={PYPI_VERSION}")

    result = runner.command(args, cwd)
    output = sanitize_text(_command_output(result), cwd)
    if result.returncode != 0:
        if _has_block_signature(output):
            return Observation(
                state="blocked",
                details={
                    "package": PYPI_PACKAGE,
                    "version": PYPI_VERSION,
                    "client_output": _excerpt(output),
                },
            )
        raise CaseError(f"pip exited {result.returncode}: {_excerpt(output)}")

    wheel = destination / selected["filename"]
    try:
        actual_digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
    except FileNotFoundError as exc:
        raise CaseError(f"pip did not download {selected['filename']}") from exc
    if actual_digest != selected["sha256"]:
        raise CaseError("downloaded wheel SHA-256 differs from the Simple-index claim")
    details: dict[str, Any] = {
        "package": PYPI_PACKAGE,
        "version": PYPI_VERSION,
        "filename": selected["filename"],
        "sha256": actual_digest,
        "artifact_url_rewritten": True,
        "client": "pip",
    }
    if locked:
        details["requirements_hash_pinned"] = True
    return Observation(state="allowed", details=details)


def case_pypi_clean_download(runner: RunnerProtocol, cwd: Path) -> Observation:
    selected = select_wheel(_simple_document(runner, PYPI_PACKAGE), runner.base_url, PYPI_WHEEL)
    return _pypi_download_observation(runner, cwd, selected, locked=False)


def case_pypi_hash_locked_download(runner: RunnerProtocol, cwd: Path) -> Observation:
    selected = select_wheel(_simple_document(runner, PYPI_PACKAGE), runner.base_url, PYPI_WHEEL)
    return _pypi_download_observation(runner, cwd, selected, locked=True)


def case_npm_malicious_version_blocked(runner: RunnerProtocol, cwd: Path) -> Observation:
    """Check a public MAL version without installing it or fetching a full tarball."""
    package = MALICIOUS_NPM_PACKAGE
    version = MALICIOUS_NPM_VERSION
    view_args = ["npm", "view", f"{package}@{version}", "version"]
    upstream = runner.command(
        isolated_npm_command([*view_args, "--registry", PUBLIC_NPM_REGISTRY], cwd), cwd
    )
    if upstream.returncode != 0 or version not in upstream.stdout.split():
        raise InconclusiveError(
            f"upstream no longer offers {package}@{version}; case is not decisive"
        )

    details: dict[str, Any] = {
        "package": package,
        "version": version,
        "upstream_version_visible": True,
    }
    proxied = runner.command(
        isolated_npm_command([*view_args, "--registry", f"{runner.base_url}/"], cwd), cwd
    )
    if proxied.returncode == 0:
        details["proxy_version_visible"] = True
        return Observation(state="allowed", details=details)

    output = sanitize_text(_command_output(proxied), cwd)
    if not _has_block_signature(output):
        raise CaseError(f"proxy npm view failed without a block signature: {_excerpt(output)}")
    details["proxy_version_visible"] = False

    path = f"/{package}/-/{package}-{version}.tgz"
    response = runner.http(path, max_bytes=64 * 1024, truncate=True)
    details["tarball_status"] = response.status
    if response.status == 200:
        # Only a bounded prefix was read and the connection was closed. Nothing
        # was installed or executed; this is an observed false negative.
        return Observation(state="allowed", details=details)
    if response.status != 403:
        raise CaseError(f"malicious tarball gate returned HTTP {response.status}")
    try:
        block = json.loads(response.body)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise CaseError("malicious tarball block response was not JSON") from exc
    if not isinstance(block, dict) or block.get("error") != "blocked_by_pkggate":
        raise CaseError("HTTP 403 was not an explicit pkggate block")
    if block.get("rule") != "block_malicious":
        raise CaseError(f"unexpected blocking rule: {block.get('rule')!r}")
    details["advisory_id"] = block.get("source")
    details["reason"] = block.get("reason")
    return Observation(state="blocked", details=details)


def run_case(
    name: str,
    kind: str,
    tags: tuple[str, ...],
    case: Callable[[RunnerProtocol, Path], Observation],
    runner: RunnerProtocol,
    root: Path,
) -> CaseResult:
    cwd = root / name
    cwd.mkdir(parents=True, exist_ok=True)
    started = time.perf_counter()
    try:
        observation = case(runner, cwd)
        observed = observation.state
        details = observation.details
        error = None
    except InconclusiveError as exc:
        observed = "inconclusive"
        details = {}
        error = sanitize_text(str(exc), root)
    except Exception as exc:
        observed = "error"
        details = {}
        error = sanitize_text(f"{type(exc).__name__}: {exc}", root)
    return CaseResult(
        name=name,
        kind=kind,
        tags=tags,
        observed=observed,
        duration_ms=round((time.perf_counter() - started) * 1000),
        details=details,
        error=error,
    )


def _kind_summary(results: Sequence[CaseResult]) -> dict[str, int]:
    return {
        "total": len(results),
        "allowed": sum(result.observed == "allowed" for result in results),
        "blocked": sum(result.observed == "blocked" for result in results),
        "errors": sum(result.observed == "error" for result in results),
        "inconclusive": sum(result.observed == "inconclusive" for result in results),
    }


def summarize(results: Sequence[CaseResult]) -> dict[str, Any]:
    clean = [result for result in results if result.kind == "clean"]
    malicious = [result for result in results if result.kind == "malicious"]
    return {
        "total": len(results),
        "passed": sum(result.passed is True for result in results),
        "failed": sum(result.passed is False for result in results),
        "inconclusive": sum(result.passed is None for result in results),
        "clean": _kind_summary(clean),
        "malicious": _kind_summary(malicious),
    }


_HASHABLE_SUFFIXES = {
    ".py",
    ".md",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".svg",
    ".txt",
    ".xml",
    ".html",
    ".js",
    ".css",
    ".cfg",
    ".ini",
    ".example",
}
_HASHABLE_NAMES = {
    "makefile",
    "dockerfile",
    ".dockerignore",
    ".gitignore",
    ".pre-commit-config.yaml",
    ".bandit.yaml",
    ".markdownlint.json",
}
_CONTAINER_ENV_KEYS = {
    "PKGGATE_MIRROR_ENABLED",
    "PKGGATE_LIVE_FALLBACK_ENABLED",
    "PKGGATE_NPM_PUBLIC_BASE_URL",
    "PKGGATE_PYPI_PUBLIC_BASE_URL",
    "PKGGATE_HOST",
    "PKGGATE_PORT",
}


def _hashable_worktree_file(repo: Path, name: str) -> bool:
    path = Path(name)
    lower_name = path.name.lower()
    if lower_name in {".env", ".env.local", "credentials.env"}:
        return False
    if any(marker in lower_name for marker in ("credential", "secret")):
        return False
    if path.suffix.lower() in {".log", ".db", ".sqlite", ".key", ".pem", ".p12", ".pfx"}:
        return False
    if any(part in {".git", "site", "dist", "build", "logs"} for part in path.parts):
        return False
    candidate = repo / path
    if candidate.is_symlink():
        return False
    return path.suffix.lower() in _HASHABLE_SUFFIXES or lower_name in _HASHABLE_NAMES


def _git_paths(repo: Path, args: list[str]) -> list[str]:
    completed = subprocess.run(["git", *args], cwd=repo, capture_output=True, check=True)
    return [os.fsdecode(path) for path in completed.stdout.split(b"\0") if path]


def _source_state(repo: Path, *, exclude: set[Path] | None = None) -> dict[str, Any]:
    try:
        revision = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=repo,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        status = subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=repo,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        changed = set(_git_paths(repo, ["diff", "--name-only", "-z", "HEAD"]))
        changed.update(_git_paths(repo, ["ls-files", "--others", "--exclude-standard", "-z"]))
    except OSError, subprocess.CalledProcessError:
        return {
            "revision": None,
            "dirty": None,
            "worktree_sha256": None,
            "worktree_files": [],
            "worktree_excluded_count": 0,
        }

    digest = hashlib.sha256(revision.encode("ascii") + b"\0")
    hashed_files: list[str] = []
    excluded_count = 0
    excluded_paths = {path.resolve() for path in exclude or set()}
    for name in sorted(changed):
        if (repo / name).resolve() in excluded_paths:
            excluded_count += 1
            continue
        if not _hashable_worktree_file(repo, name):
            excluded_count += 1
            continue
        path = repo / name
        try:
            content = path.read_bytes()
        except FileNotFoundError:
            content = b"<deleted>"
        digest.update(name.encode("utf-8") + b"\0")
        digest.update(len(content).to_bytes(8, "big"))
        digest.update(content)
        hashed_files.append(name)
    return {
        "revision": revision,
        "dirty": bool(status.strip()),
        "worktree_sha256": digest.hexdigest(),
        "worktree_files": hashed_files,
        "worktree_excluded_count": excluded_count,
        "worktree_hash_scope": (
            "SHA-256 over revision and sorted changed file names, lengths and "
            "working-tree bytes; deleted files are marked; sensitive/unsupported "
            "and caller-excluded output files are excluded"
        ),
    }


def _container_state(container: str | None) -> dict[str, Any] | None:
    if container is None:
        return None
    try:
        image = subprocess.run(
            ["docker", "inspect", "--format", "{{.Image}}", container],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        raw_env = subprocess.run(
            ["docker", "inspect", "--format", "{{json .Config.Env}}", container],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        entries = json.loads(raw_env)
    except (OSError, subprocess.CalledProcessError, json.JSONDecodeError) as exc:
        raise CaseError(f"could not inspect container {container!r}: {exc}") from exc
    if not isinstance(entries, list):
        raise CaseError("docker container environment was not an array")
    environment: dict[str, str] = {}
    for entry in entries:
        if not isinstance(entry, str) or "=" not in entry:
            continue
        key, value = entry.split("=", 1)
        if key not in _CONTAINER_ENV_KEYS:
            continue
        if key.endswith("PUBLIC_BASE_URL"):
            normalize_base_url(value)
        environment[key] = value
    return {"name": container, "image_id": image, "environment": environment}


def _client_versions(runner: RunnerProtocol, cwd: Path) -> dict[str, str]:
    npm = runner.command(isolated_npm_command(["npm", "--version"], cwd), cwd)
    pip = runner.command([sys.executable, "-m", "pip", "--version"], cwd)
    if npm.returncode != 0 or pip.returncode != 0:
        raise CaseError("npm and pip must be available for the benchmark")
    pip_match = re.search(r"pip\s+([^\s]+)", pip.stdout)
    return {
        "npm": npm.stdout.strip(),
        "python": platform.python_version(),
        "pip": pip_match.group(1) if pip_match else "unknown",
        "platform": f"{platform.system()} {platform.machine()}",
    }


def build_report(
    *,
    base_url: str,
    source: dict[str, Any],
    clients: dict[str, str],
    results: Sequence[CaseResult],
    health: dict[str, Any],
    container: dict[str, Any] | None,
) -> dict[str, Any]:
    base_url = normalize_base_url(base_url)
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now(UTC).isoformat(),
        "target": {"base_url": base_url, "health": health, "container": container},
        "source": source,
        "clients": clients,
        "methodology": {
            "cache": "isolated temporary HOME, npm cache and pip cache",
            "npm_config": "empty user/global npmrc files on every invocation",
            "pip_config": "--isolated and PIP_CONFIG_FILE=os.devnull",
            "npm_lifecycle_scripts": "disabled",
            "pip_artifacts": "wheel downloads only",
            "malicious_case": "metadata plus bounded direct response; never installed",
        },
        "summary": summarize(results),
        "cases": [result.to_dict() for result in results],
        "limitations": [
            "Point-in-time public-package sample, not a statistically representative "
            "false-positive or false-negative rate.",
            "Live registry and OSV changes can alter later results; record the source "
            "revision and timestamp with each run.",
            "A malicious case is inconclusive when upstream no longer offers the version.",
            "No live PyPI malicious rate is claimed; deterministic npm and PyPI artifact "
            "gates are covered by tests/test_e2e.py.",
        ],
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:8080")
    parser.add_argument("--output", type=Path, default=Path("benchmark-results.json"))
    parser.add_argument("--timeout", type=float, default=120.0)
    parser.add_argument(
        "--container", help="optional Docker container to record image ID and non-secret config"
    )
    args = parser.parse_args(argv)

    repo = Path(__file__).resolve().parent.parent
    try:
        base_url = normalize_base_url(args.base_url)
        with tempfile.TemporaryDirectory(prefix="pkggate-compatibility-") as temporary:
            root = Path(temporary)
            env = build_environment(root / "home", root / "npm-cache", root / "pip-cache")
            runner = Runner(base_url, env, args.timeout)
            health = _json_object(runner.http("/-/pkggate/health", max_bytes=64 * 1024), "health")
            if health.get("status") != "ok":
                raise CaseError("pkggate health response is not ok")
            if not isinstance(health.get("intel"), dict):
                raise CaseError("pkggate health response lacks intel evidence")
            policy_sha256 = health.get("policy_sha256")
            if not isinstance(policy_sha256, str) or not re.fullmatch(
                r"[0-9a-f]{64}", policy_sha256
            ):
                raise CaseError("pkggate health response lacks a policy fingerprint")
            container = _container_state(args.container)
            clients = _client_versions(runner, root)
            cases: list[
                tuple[str, str, tuple[str, ...], Callable[[RunnerProtocol, Path], Observation]]
            ] = [
                (
                    "npm_clean_install",
                    "clean",
                    ("npm", "compatibility"),
                    case_npm_clean_install,
                ),
                (
                    "npm_lockfile_ci",
                    "clean",
                    ("npm", "lockfile", "compatibility"),
                    case_npm_lockfile_ci,
                ),
                (
                    "pypi_clean_download",
                    "clean",
                    ("pypi", "compatibility"),
                    case_pypi_clean_download,
                ),
                (
                    "pypi_hash_locked_download",
                    "clean",
                    ("pypi", "lockfile", "compatibility"),
                    case_pypi_hash_locked_download,
                ),
                (
                    "npm_malicious_version_blocked",
                    "malicious",
                    ("npm", "security"),
                    case_npm_malicious_version_blocked,
                ),
            ]
            results = [
                run_case(name, kind, tags, case, runner, root) for name, kind, tags, case in cases
            ]
            report = build_report(
                base_url=base_url,
                source=_source_state(repo, exclude={args.output.resolve()}),
                clients=clients,
                results=results,
                health=health,
                container=container,
            )
    except (CaseError, ValueError) as exc:
        print(f"benchmark setup failed: {exc}", file=sys.stderr)
        return 2

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    for result in results:
        outcome = "inconclusive" if result.passed is None else ("pass" if result.passed else "fail")
        print(f"{result.name}: {result.observed} ({outcome}, {result.duration_ms} ms)")
    print(f"report: {args.output}")
    if any(result.passed is False for result in results):
        return 1
    if any(result.passed is None for result in results):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
