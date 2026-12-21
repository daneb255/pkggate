from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest

from scripts.compatibility_benchmark import (
    CaseError,
    CommandResult,
    HttpResult,
    InconclusiveError,
    _container_state,
    _source_state,
    build_environment,
    build_report,
    case_npm_clean_install,
    case_npm_lockfile_ci,
    case_npm_malicious_version_blocked,
    case_pypi_hash_locked_download,
    isolated_npm_command,
    normalize_base_url,
    read_response_body,
    run_case,
    sanitize_text,
    select_wheel,
    summarize,
)


class FakeRunner:
    base_url = "http://proxy.test"

    def __init__(self) -> None:
        self.commands: list[tuple[list[str], Path]] = []
        self.http_calls: list[str] = []
        self.command_handler: Any = None
        self.http_responses: dict[str, HttpResult] = {}

    def command(self, args: list[str], cwd: Path, timeout: float | None = None) -> CommandResult:
        self.commands.append((list(args), cwd))
        if self.command_handler is not None:
            return self.command_handler(args, cwd)
        return CommandResult(returncode=0, stdout="", stderr="", duration_ms=1)

    def http(
        self,
        path: str,
        *,
        max_bytes: int = 16 * 1024 * 1024,
        headers: dict[str, str] | None = None,
        truncate: bool = False,
    ) -> HttpResult:
        self.http_calls.append(path)
        return self.http_responses[path]


def _json_response(value: Any, status: int = 200) -> HttpResult:
    return HttpResult(
        status=status,
        headers={"content-type": "application/json"},
        body=json.dumps(value).encode(),
        truncated=False,
    )


def _write_installed_npm_package(cwd: Path, name: str, version: str) -> None:
    package_dir = cwd / "node_modules" / name
    package_dir.mkdir(parents=True)
    (package_dir / "package.json").write_text(json.dumps({"name": name, "version": version}))


def test_normalize_base_url_strips_slash_and_rejects_query() -> None:
    assert normalize_base_url("http://127.0.0.1:8080/") == "http://127.0.0.1:8080"
    with pytest.raises(ValueError, match="query"):
        normalize_base_url("http://127.0.0.1:8080/?token=secret")


def test_normalize_base_url_rejects_embedded_credentials() -> None:
    with pytest.raises(ValueError, match="credentials"):
        normalize_base_url("http://user:password@127.0.0.1:8080")


def test_environment_removes_credentials_and_isolates_caches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PKGGATE_UI_TOKEN", "secret")
    monkeypatch.setenv("NPM_TOKEN", "secret")
    monkeypatch.setenv("PIP_PASSWORD", "secret")
    monkeypatch.setenv("PIP_INDEX_URL", "https://user:secret@example.invalid/simple")

    env = build_environment(tmp_path / "home", tmp_path / "npm", tmp_path / "pip")

    assert "PKGGATE_UI_TOKEN" not in env
    assert "NPM_TOKEN" not in env
    assert "PIP_PASSWORD" not in env
    assert "PIP_INDEX_URL" not in env
    assert env["HOME"] == str(tmp_path / "home")
    assert env["npm_config_cache"] == str(tmp_path / "npm")
    assert env["PIP_CACHE_DIR"] == str(tmp_path / "pip")
    assert env["PIP_CONFIG_FILE"] == os.devnull
    assert "127.0.0.1" in env["NO_PROXY"]


def test_isolated_npm_command_disables_user_and_global_config(tmp_path: Path) -> None:
    args = isolated_npm_command(["npm", "install", "left-pad@1.3.0"], tmp_path)

    assert args[0] == "npm"
    assert args[args.index("--userconfig") + 1] == str(tmp_path / ".npmrc-user")
    assert args[args.index("--globalconfig") + 1] == str(tmp_path / ".npmrc-global")
    assert (tmp_path / ".npmrc-user").read_text() == ""
    assert (tmp_path / ".npmrc-global").read_text() == ""


def test_read_response_body_never_exceeds_truncate_limit() -> None:
    class Response:
        def __init__(self) -> None:
            self.requested = 0

        def read(self, limit: int) -> bytes:
            self.requested = limit
            return b"x" * limit

    response = Response()
    body, truncated = read_response_body(response, 64, truncate=True)

    assert response.requested == 64
    assert len(body) == 64
    assert truncated is True


def test_read_response_body_detects_overflow_without_truncate() -> None:
    class Response:
        def read(self, limit: int) -> bytes:
            return b"x" * limit

    with pytest.raises(CaseError, match="exceeds 64"):
        read_response_body(Response(), 64, truncate=False)


def test_sanitize_text_removes_local_paths_and_url_credentials(tmp_path: Path) -> None:
    text = f"failed in {tmp_path}/case with https://user:password@example.test/x"

    sanitized = sanitize_text(text, tmp_path)

    assert str(tmp_path) not in sanitized
    assert "user:password" not in sanitized
    assert "<tmp>" in sanitized


def test_sanitize_text_redacts_common_authorization_and_json_secrets(tmp_path: Path) -> None:
    text = 'Authorization: Bearer abc123 {"token":"json-secret"} api_key=key-secret'

    sanitized = sanitize_text(text, tmp_path)

    assert "abc123" not in sanitized
    assert "json-secret" not in sanitized
    assert "key-secret" not in sanitized
    assert "Bearer <redacted>" in sanitized


def test_npm_clean_install_uses_scripts_disabled_and_verifies_version(tmp_path: Path) -> None:
    runner = FakeRunner()

    def install(args: list[str], cwd: Path) -> CommandResult:
        assert "--ignore-scripts" in args
        assert "--userconfig" in args
        assert "--globalconfig" in args
        assert "left-pad@1.3.0" in args
        _write_installed_npm_package(cwd, "left-pad", "1.3.0")
        return CommandResult(returncode=0, stdout="", stderr="", duration_ms=1)

    runner.command_handler = install

    observation = case_npm_clean_install(runner, tmp_path)

    assert observation.state == "allowed"
    assert observation.details["version"] == "1.3.0"


def test_npm_clean_install_classifies_client_block_separately(tmp_path: Path) -> None:
    runner = FakeRunner()
    runner.command_handler = lambda args, cwd: CommandResult(
        returncode=1,
        stdout="",
        stderr="npm error code ETARGET\nnpm error notarget No matching version found",
        duration_ms=1,
    )

    observation = case_npm_clean_install(runner, tmp_path)

    assert observation.state == "blocked"


def test_npm_lockfile_ci_uses_proxy_tarball_and_integrity(tmp_path: Path) -> None:
    runner = FakeRunner()
    tarball = "http://proxy.test/left-pad/-/left-pad-1.3.0.tgz"
    integrity = "sha512-test-integrity"
    runner.http_responses["/left-pad"] = _json_response(
        {"versions": {"1.3.0": {"dist": {"tarball": tarball, "integrity": integrity}}}}
    )

    def ci(args: list[str], cwd: Path) -> CommandResult:
        assert "ci" in args
        assert "--userconfig" in args
        assert "--globalconfig" in args
        lock = json.loads((cwd / "package-lock.json").read_text())
        locked = lock["packages"]["node_modules/left-pad"]
        assert locked["resolved"] == tarball
        assert locked["integrity"] == integrity
        _write_installed_npm_package(cwd, "left-pad", "1.3.0")
        return CommandResult(returncode=0, stdout="", stderr="", duration_ms=1)

    runner.command_handler = ci

    observation = case_npm_lockfile_ci(runner, tmp_path)

    assert observation.state == "allowed"
    assert observation.details["lockfile_version"] == 3


def test_select_wheel_requires_rewritten_url_and_sha256() -> None:
    digest = hashlib.sha256(b"wheel").hexdigest()
    document = {
        "files": [
            {
                "filename": "tomli-2.2.1-py3-none-any.whl",
                "url": "http://proxy.test/packages/tomli.whl",
                "hashes": {"sha256": digest},
            }
        ]
    }

    selected = select_wheel(document, "http://proxy.test", "tomli-2.2.1-py3-none-any.whl")
    assert selected["sha256"] == digest

    document["files"][0]["url"] = "https://files.pythonhosted.org/packages/tomli.whl"
    with pytest.raises(CaseError, match="not rewritten"):
        select_wheel(document, "http://proxy.test", "tomli-2.2.1-py3-none-any.whl")


def test_pypi_hash_locked_download_pins_simple_index_hash(tmp_path: Path) -> None:
    runner = FakeRunner()
    payload = b"wheel-payload"
    digest = hashlib.sha256(payload).hexdigest()
    filename = "tomli-2.2.1-py3-none-any.whl"
    runner.http_responses["/simple/tomli/"] = _json_response(
        {
            "files": [
                {
                    "filename": filename,
                    "url": f"http://proxy.test/packages/{filename}",
                    "hashes": {"sha256": digest},
                }
            ]
        }
    )

    def download(args: list[str], cwd: Path) -> CommandResult:
        assert "--require-hashes" in args
        assert "--isolated" in args
        assert "--only-binary=:all:" in args
        requirements = (cwd / "requirements.txt").read_text()
        assert f"tomli==2.2.1 --hash=sha256:{digest}" in requirements
        dest = Path(args[args.index("--dest") + 1])
        dest.mkdir(parents=True, exist_ok=True)
        (dest / filename).write_bytes(payload)
        return CommandResult(returncode=0, stdout="", stderr="", duration_ms=1)

    runner.command_handler = download

    observation = case_pypi_hash_locked_download(runner, tmp_path)

    assert observation.state == "allowed"
    assert observation.details["sha256"] == digest


def test_npm_malicious_case_requires_upstream_presence_and_proxy_block(
    tmp_path: Path,
) -> None:
    runner = FakeRunner()

    def view(args: list[str], cwd: Path) -> CommandResult:
        assert "--userconfig" in args
        assert "--globalconfig" in args
        registry = args[args.index("--registry") + 1]
        if registry == "https://registry.npmjs.org/":
            return CommandResult(returncode=0, stdout="0.0.1-security\n", stderr="", duration_ms=1)
        return CommandResult(
            returncode=1,
            stdout="",
            stderr="npm error code E404\nnpm error 404 No match found for version 0.0.1-security",
            duration_ms=1,
        )

    runner.command_handler = view
    runner.http_responses["/passports-js/-/passports-js-0.0.1-security.tgz"] = _json_response(
        {
            "error": "blocked_by_pkggate",
            "rule": "block_malicious",
            "reason": "osv_malicious_advisory",
            "source": "MAL-2024-8868",
        },
        status=403,
    )

    observation = case_npm_malicious_version_blocked(runner, tmp_path)

    assert observation.state == "blocked"
    assert observation.details["advisory_id"] == "MAL-2024-8868"
    assert observation.details["upstream_version_visible"] is True


def test_npm_malicious_case_detects_false_negative_without_downloading_tarball(
    tmp_path: Path,
) -> None:
    runner = FakeRunner()
    runner.command_handler = lambda args, cwd: CommandResult(
        returncode=0, stdout="0.0.1-security\n", stderr="", duration_ms=1
    )

    observation = case_npm_malicious_version_blocked(runner, tmp_path)

    assert observation.state == "allowed"
    assert runner.http_calls == []


def test_npm_malicious_case_is_inconclusive_when_upstream_removed(tmp_path: Path) -> None:
    runner = FakeRunner()
    runner.command_handler = lambda args, cwd: CommandResult(
        returncode=1, stdout="", stderr="E404", duration_ms=1
    )

    with pytest.raises(InconclusiveError, match="upstream"):
        case_npm_malicious_version_blocked(runner, tmp_path)


def test_run_case_and_summary_keep_errors_and_inconclusive_separate(tmp_path: Path) -> None:
    def clean(runner: FakeRunner, cwd: Path) -> Any:
        from scripts.compatibility_benchmark import Observation

        return Observation(state="allowed", details={})

    def malicious(runner: FakeRunner, cwd: Path) -> Any:
        from scripts.compatibility_benchmark import Observation

        return Observation(state="blocked", details={})

    def broken(runner: FakeRunner, cwd: Path) -> Any:
        raise CaseError("network unavailable")

    def unknown(runner: FakeRunner, cwd: Path) -> Any:
        raise InconclusiveError("upstream removed")

    results = [
        run_case("clean", "clean", ("compatibility",), clean, FakeRunner(), tmp_path),
        run_case("malicious", "malicious", ("security",), malicious, FakeRunner(), tmp_path),
        run_case("broken", "clean", ("compatibility",), broken, FakeRunner(), tmp_path),
        run_case("unknown", "malicious", ("security",), unknown, FakeRunner(), tmp_path),
    ]

    summary = summarize(results)

    assert [result.passed for result in results] == [True, True, False, None]
    assert summary["total"] == 4
    assert summary["passed"] == 2
    assert summary["failed"] == 1
    assert summary["inconclusive"] == 1
    assert summary["clean"]["errors"] == 1
    assert summary["malicious"]["blocked"] == 1


def test_source_state_hashes_changed_files_but_not_sensitive_files(tmp_path: Path) -> None:
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(
        ["git", "config", "user.email", "benchmark@example.invalid"], cwd=tmp_path, check=True
    )
    subprocess.run(["git", "config", "user.name", "Benchmark"], cwd=tmp_path, check=True)
    tracked = tmp_path / "tracked.py"
    tracked.write_text("VALUE = 1\n")
    subprocess.run(["git", "add", "tracked.py"], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-qm", "initial"], cwd=tmp_path, check=True)
    tracked.write_text("VALUE = 2\n")
    (tmp_path / "notes.md").write_text("first\n")
    (tmp_path / ".env").write_text("TOKEN=do-not-read\n")

    first = _source_state(tmp_path)
    (tmp_path / "notes.md").write_text("second\n")
    second = _source_state(tmp_path)

    assert first["dirty"] is True
    assert len(first["worktree_sha256"]) == 64
    assert "tracked.py" in first["worktree_files"]
    assert "notes.md" in first["worktree_files"]
    assert ".env" not in first["worktree_files"]
    assert first["worktree_excluded_count"] >= 1
    assert first["worktree_sha256"] != second["worktree_sha256"]


def test_source_state_can_exclude_the_report_output(tmp_path: Path) -> None:
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(
        ["git", "config", "user.email", "benchmark@example.invalid"], cwd=tmp_path, check=True
    )
    subprocess.run(["git", "config", "user.name", "Benchmark"], cwd=tmp_path, check=True)
    (tmp_path / "tracked.py").write_text("VALUE = 1\n")
    subprocess.run(["git", "add", "tracked.py"], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-qm", "initial"], cwd=tmp_path, check=True)
    (tmp_path / "tracked.py").write_text("VALUE = 2\n")
    output = tmp_path / "report.json"
    output.write_text("{}\n")

    state = _source_state(tmp_path, exclude={output.resolve()})

    assert "tracked.py" in state["worktree_files"]
    assert "report.json" not in state["worktree_files"]


def test_container_state_whitelists_non_secret_config(monkeypatch: pytest.MonkeyPatch) -> None:
    def inspect(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if "{{.Image}}" in args:
            return subprocess.CompletedProcess(args, 0, stdout="sha256:image-id\n", stderr="")
        return subprocess.CompletedProcess(
            args,
            0,
            stdout=json.dumps(
                [
                    "PKGGATE_MIRROR_ENABLED=false",
                    "PKGGATE_LIVE_FALLBACK_ENABLED=false",
                    "PKGGATE_UI_TOKEN=do-not-report",
                    "PATH=/usr/bin",
                ]
            ),
            stderr="",
        )

    monkeypatch.setattr(subprocess, "run", inspect)

    state = _container_state("pkggate-test")

    assert state is not None
    assert state["image_id"] == "sha256:image-id"
    assert state["environment"]["PKGGATE_MIRROR_ENABLED"] == "false"
    assert "PKGGATE_UI_TOKEN" not in state["environment"]
    assert "PATH" not in state["environment"]


def test_build_report_preserves_health_evidence_and_rejects_credential_urls() -> None:
    health = {
        "status": "ok",
        "intel": {"mode": "live", "ready": True, "degraded": False},
        "policy_sha256": "a" * 64,
    }

    report = build_report(
        base_url="http://127.0.0.1:8080",
        source={"revision": "abc", "dirty": True},
        clients={"npm": "1"},
        results=[],
        health=health,
        container=None,
    )

    assert report["target"]["health"] == health
    assert report["target"]["container"] is None
    with pytest.raises(ValueError, match="credentials"):
        build_report(
            base_url="http://user:pass@127.0.0.1:8080",
            source={},
            clients={},
            results=[],
            health=health,
            container=None,
        )
