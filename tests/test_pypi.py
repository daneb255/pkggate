"""PyPI proxy: simple-index filtering, file gate, integrity verification."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from pathlib import Path

import aiohttp
import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from pkggate.audit import AuditLogger
from pkggate.intel import CLEAN, Verdict
from pkggate.policy.engine import Policy, PolicyEngine
from pkggate.proxy.pypi import (
    PyPiProxy,
    _parse_file_identity,
    _version_from_filename,
)


class _StubIntel:
    """Routes verdicts by (project, version)."""

    def __init__(self, malicious: dict[tuple[str, str], Verdict] | None = None) -> None:
        self.malicious = malicious or {}
        self.calls: list[tuple[str, str, str]] = []

    async def check(self, ecosystem: str, name: str, version: str) -> Verdict:
        self.calls.append((ecosystem, name, version))
        return self.malicious.get((name, version), CLEAN)

    async def close(self) -> None:
        pass


class _UpstreamHarness:
    """Stand-in for pypi.org/simple and files.pythonhosted.org."""

    def __init__(self) -> None:
        self.simple_docs: dict[str, dict] = {}
        self.raw_simple_responses: dict[str, bytes] = {}
        self.simple_redirects: dict[str, tuple[int, str]] = {}
        self.files: dict[str, bytes] = {}
        self.truncated_files: set[str] = set()
        self.file_redirects: dict[str, tuple[int, str]] = {}
        self.simple_calls: list[str] = []
        self.file_calls: list[str] = []
        self.simple_request_headers: list[dict[str, str]] = []
        self.file_request_headers: list[dict[str, str]] = []
        self.simple_response_headers: dict[str, dict[str, str]] = {}
        self.file_response_headers: dict[str, dict[str, str]] = {}
        self.npm_calls: list[str] = []
        self.server: TestServer | None = None

    def make_app(self) -> web.Application:
        app = web.Application()
        app.router.add_get("/simple/{project}/", self._simple)
        app.router.add_get("/packages/{path:.*}", self._file)
        return app

    async def _simple(self, request: web.Request) -> web.Response:
        project = request.match_info["project"]
        self.simple_calls.append(project)
        self.simple_request_headers.append(dict(request.headers))
        if project in self.simple_redirects:
            status, location = self.simple_redirects[project]
            return web.Response(status=status, headers={"Location": location})
        headers = self.simple_response_headers.get(project, {})
        if project in self.raw_simple_responses:
            return web.Response(
                body=self.raw_simple_responses[project],
                content_type="application/json",
                headers=headers,
            )
        doc = self.simple_docs.get(project)
        if doc is None:
            return web.Response(status=404)
        return web.json_response(doc, headers=headers)

    async def _file(self, request: web.Request) -> web.Response:
        # Routes register `/packages/{path:.*}`; harness keys files under the
        # full path (`packages/...`) for readability so the mapping mirrors
        # files.pythonhosted.org.
        path = "packages/" + request.match_info["path"]
        self.file_calls.append(path)
        self.file_request_headers.append(dict(request.headers))
        if path in self.file_redirects:
            status, location = self.file_redirects[path]
            return web.Response(status=status, headers={"Location": location})
        body = self.files.get(path)
        if body is None:
            return web.Response(status=404)
        if path in self.truncated_files:
            response = web.StreamResponse(headers={"Content-Length": str(len(body) + 50)})
            response.force_close()
            await response.prepare(request)
            await response.write(body)
            await response.write_eof()
            return response
        return web.Response(
            status=200,
            body=body,
            headers=self.file_response_headers.get(path, {}),
        )


@pytest.fixture
def policy_engine() -> PolicyEngine:
    return PolicyEngine(Policy(block_malicious=True))


@pytest.fixture
def audit(tmp_path: Path) -> AuditLogger:
    return AuditLogger(tmp_path / "audit.log")


async def _build(
    intel: _StubIntel,
    policy_engine: PolicyEngine,
    audit: AuditLogger,
    *,
    verify_integrity: bool = True,
    max_buffer_bytes: int = 200 * 1024 * 1024,
    simple_max_bytes: int = 16 * 1024 * 1024,
    npm_fallthrough: bool = False,
    use_localhost: bool = False,
) -> tuple[TestClient, _UpstreamHarness]:
    upstream = _UpstreamHarness()
    upstream_server = TestServer(upstream.make_app())
    await upstream_server.start_server()
    upstream.server = upstream_server
    base = str(upstream_server.make_url("/"))
    if use_localhost:
        base = base.replace("127.0.0.1", "localhost")
    proxy = PyPiProxy(
        upstream_simple=base + "simple/",
        upstream_files=base,
        intel=intel,
        policy=policy_engine,
        audit=audit,
        public_base_url="http://proxy.local",
        verify_integrity=verify_integrity,
        tarball_max_buffer_bytes=max_buffer_bytes,
        simple_max_bytes=simple_max_bytes,
    )
    await proxy.startup()
    proxy_app = web.Application()
    proxy.register(proxy_app)
    if npm_fallthrough:

        async def npm_fallback(request: web.Request) -> web.Response:
            upstream.npm_calls.append(request.path)
            return web.Response(status=200, body=b"npm fallback")

        proxy_app.router.add_route("*", "/{path:.*}", npm_fallback)

    async def close_proxy(_: web.Application) -> None:
        await proxy.shutdown()

    async def close_upstream(_: web.Application) -> None:
        await upstream_server.close()

    proxy_app.on_cleanup.append(close_proxy)
    proxy_app.on_cleanup.append(close_upstream)
    client = TestClient(TestServer(proxy_app))
    await client.start_server()
    return client, upstream


async def _prime_file(
    client: TestClient,
    upstream: _UpstreamHarness,
    *,
    filename: str = "requests-2.31.0-py3-none-any.whl",
    payload: bytes = b"payload",
) -> str:
    path = f"packages/cc/dd/{filename}"
    upstream.simple_docs["requests"] = {
        "name": "requests",
        "files": [
            {
                "filename": filename,
                "url": f"https://files.pythonhosted.org/{path}",
                "hashes": {"sha256": hashlib.sha256(payload).hexdigest()},
            }
        ],
    }
    upstream.files[path] = payload
    response = await client.get("/simple/requests/")
    assert response.status == 200
    return path


class TestFilenameParsing:
    @pytest.mark.parametrize(
        "filename,project,version",
        [
            ("requests-2.31.0-py3-none-any.whl", "requests", "2.31.0"),
            ("Django-4.2.7.tar.gz", "django", "4.2.7"),
            ("numpy-1.26.0-cp311-cp311-manylinux_2_17_x86_64.whl", "numpy", "1.26.0"),
        ],
    )
    def test_parse_known_forms(self, filename: str, project: str, version: str) -> None:
        name, ver = _parse_file_identity(filename)
        assert name is not None
        from packaging.utils import canonicalize_name

        assert canonicalize_name(name) == project
        assert ver == version

    def test_unparseable_returns_none(self) -> None:
        assert _parse_file_identity("garbage.bin") == (None, None)

    def test_version_from_filename_rejects_wrong_project(self) -> None:
        assert _version_from_filename("django", "requests-2.31.0-py3-none-any.whl") is None


class TestSimpleIndex:
    async def test_filters_malicious_versions(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        intel = _StubIntel(
            malicious={
                ("requests", "2.31.0"): Verdict(
                    malicious=True,
                    reason="osv_malicious_advisory",
                    advisory_id="MAL-PYPI-1",
                )
            }
        )
        client, upstream = await _build(intel, policy_engine, audit)
        try:
            upstream.simple_docs["requests"] = {
                "meta": {"api-version": "1.0"},
                "name": "requests",
                "files": [
                    {
                        "filename": "requests-2.30.0-py3-none-any.whl",
                        "url": "https://files.pythonhosted.org/packages/aa/bb/requests-2.30.0-py3-none-any.whl",
                        "hashes": {"sha256": "a" * 64},
                    },
                    {
                        "filename": "requests-2.31.0-py3-none-any.whl",
                        "url": "https://files.pythonhosted.org/packages/cc/dd/requests-2.31.0-py3-none-any.whl",
                        "hashes": {"sha256": "b" * 64},
                    },
                ],
            }
            resp = await client.get("/simple/Requests/")  # exercise canonicalize_name
            assert resp.status == 200
            doc = await resp.json()
            files = doc["files"]
            assert len(files) == 1
            assert files[0]["filename"] == "requests-2.30.0-py3-none-any.whl"
            # URL must be rewritten through the proxy so the file gate fires.
            assert files[0]["url"].startswith("http://proxy.local/packages/")
        finally:
            await client.close()

    async def test_disables_unproxied_core_metadata_sidecars(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            filename = "requests-2.31.0-py3-none-any.whl"
            upstream.simple_docs["requests"] = {
                "files": [
                    {
                        "filename": filename,
                        "url": f"https://files.pythonhosted.org/packages/cc/dd/{filename}",
                        "hashes": {"sha256": "a" * 64},
                        "core-metadata": {"sha256": "b" * 64},
                        "data-dist-info-metadata": {"sha256": "b" * 64},
                    }
                ]
            }

            response = await client.get("/simple/requests/")
            entry = (await response.json())["files"][0]

            # PEP 658 sidecar URLs are derived by clients. Do not advertise a
            # sidecar that the artifact gate does not proxy; pip then uses the
            # gated wheel instead. Direct sidecar requests remain fail-closed.
            assert "core-metadata" not in entry
            assert "data-dist-info-metadata" not in entry
            sidecar = await client.get(f"/packages/cc/dd/{filename}.metadata")
            assert sidecar.status == 403
            assert upstream.file_calls == []
        finally:
            await client.close()

    async def test_simple_404_is_passed_through(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, _ = await _build(_StubIntel(), policy_engine, audit)
        try:
            resp = await client.get("/simple/does-not-exist/")
            assert resp.status == 404
        finally:
            await client.close()

    async def test_drops_unverifiable_or_unproxyable_entries(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            upstream.simple_docs["requests"] = {
                "files": [
                    {
                        "filename": "requests-2.31.0-py3-none-any.whl",
                        "url": "https://files.pythonhosted.org/packages/cc/dd/requests-2.31.0-py3-none-any.whl",
                        "hashes": {"sha256": "a" * 64},
                    },
                    {
                        "filename": "garbage.bin",
                        "url": "https://files.pythonhosted.org/packages/aa/garbage.bin",
                    },
                    {
                        "filename": "Django-4.2.7.tar.gz",
                        "url": "https://files.pythonhosted.org/packages/ee/Django-4.2.7.tar.gz",
                    },
                    {
                        "filename": "requests-2.30.0-py3-none-any.whl",
                        "url": "https://example.com/not-packages/requests-2.30.0-py3-none-any.whl",
                    },
                    {"filename": "requests-2.29.0-py3-none-any.whl"},
                ]
            }

            resp = await client.get("/simple/requests/")

            assert resp.status == 200
            files = (await resp.json())["files"]
            assert [entry["filename"] for entry in files] == ["requests-2.31.0-py3-none-any.whl"]
        finally:
            await client.close()

    async def test_package_age_uses_upload_time(self, audit: AuditLogger) -> None:
        engine = PolicyEngine(Policy(min_package_age_days=7))
        client, upstream = await _build(_StubIntel(), engine, audit)
        try:
            now = datetime.now(UTC)
            upstream.simple_docs["requests"] = {
                "files": [
                    {
                        "filename": "requests-2.32.0-py3-none-any.whl",
                        "url": "https://files.pythonhosted.org/packages/aa/requests-2.32.0-py3-none-any.whl",
                        "hashes": {"sha256": "a" * 64},
                        "upload-time": (now - timedelta(days=2)).isoformat(),
                    },
                    {
                        "filename": "requests-2.31.0-py3-none-any.whl",
                        "url": "https://files.pythonhosted.org/packages/bb/requests-2.31.0-py3-none-any.whl",
                        "hashes": {"sha256": "b" * 64},
                        "upload-time": (now - timedelta(days=30)).isoformat(),
                    },
                ]
            }

            resp = await client.get("/simple/requests/")

            files = (await resp.json())["files"]
            assert [entry["filename"] for entry in files] == ["requests-2.31.0-py3-none-any.whl"]
        finally:
            await client.close()


class TestFileGate:
    async def test_blocks_malicious_on_direct_file_request(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        intel = _StubIntel(
            malicious={
                ("requests", "2.31.0"): Verdict(
                    malicious=True, reason="osv_malicious_advisory", advisory_id="MAL-X"
                )
            }
        )
        client, upstream = await _build(intel, policy_engine, audit)
        try:
            payload = b"payload"
            upstream.simple_docs["requests"] = {
                "files": [
                    {
                        "filename": "requests-2.31.0-py3-none-any.whl",
                        "url": "https://files.pythonhosted.org/packages/cc/dd/requests-2.31.0-py3-none-any.whl",
                        "hashes": {"sha256": hashlib.sha256(payload).hexdigest()},
                    }
                ]
            }
            upstream.files["packages/cc/dd/requests-2.31.0-py3-none-any.whl"] = payload
            resp = await client.get("/packages/cc/dd/requests-2.31.0-py3-none-any.whl")
            assert resp.status == 403
            body = await resp.json()
            assert body["rule"] == "block_malicious"
            assert upstream.file_calls == []  # never even fetched upstream
        finally:
            await client.close()

    async def test_serves_file_when_clean_and_hash_matches(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        payload = b"this is a wheel"
        sha = hashlib.sha256(payload).hexdigest()
        intel = _StubIntel()
        client, upstream = await _build(intel, policy_engine, audit)
        try:
            upstream.simple_docs["requests"] = {
                "files": [
                    {
                        "filename": "requests-2.30.0-py3-none-any.whl",
                        "url": "https://files.pythonhosted.org/packages/aa/bb/requests-2.30.0-py3-none-any.whl",
                        "hashes": {"sha256": sha},
                    }
                ]
            }
            upstream.files["packages/aa/bb/requests-2.30.0-py3-none-any.whl"] = payload

            # Browse the index first to prime the hash cache.
            await client.get("/simple/requests/")
            resp = await client.get("/packages/aa/bb/requests-2.30.0-py3-none-any.whl")
            assert resp.status == 200
            assert await resp.read() == payload
        finally:
            await client.close()

    async def test_rejects_on_hash_mismatch(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        intel = _StubIntel()
        client, upstream = await _build(intel, policy_engine, audit)
        try:
            wrong_sha = "0" * 64  # claim doesn't match the actual bytes
            upstream.simple_docs["requests"] = {
                "files": [
                    {
                        "filename": "requests-2.30.0-py3-none-any.whl",
                        "url": "https://files.pythonhosted.org/packages/aa/bb/requests-2.30.0-py3-none-any.whl",
                        "hashes": {"sha256": wrong_sha},
                    }
                ]
            }
            upstream.files["packages/aa/bb/requests-2.30.0-py3-none-any.whl"] = b"tampered"

            await client.get("/simple/requests/")
            resp = await client.get("/packages/aa/bb/requests-2.30.0-py3-none-any.whl")
            assert resp.status == 502
            body = await resp.json()
            assert body["rule"] == "integrity_mismatch"
        finally:
            await client.close()

    async def test_lockfile_direct_hit_prefetches_hash(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        # Simulates pip resolving from a lockfile: it never browses the
        # simple index, so the proxy must fetch it on demand to learn the
        # expected hash.
        payload = b"sdist contents"
        sha = hashlib.sha256(payload).hexdigest()
        intel = _StubIntel()
        client, upstream = await _build(intel, policy_engine, audit)
        try:
            upstream.simple_docs["django"] = {
                "files": [
                    {
                        "filename": "Django-4.2.7.tar.gz",
                        "url": "https://files.pythonhosted.org/packages/ee/ff/Django-4.2.7.tar.gz",
                        "hashes": {"sha256": sha},
                    }
                ]
            }
            upstream.files["packages/ee/ff/Django-4.2.7.tar.gz"] = payload

            resp = await client.get("/packages/ee/ff/Django-4.2.7.tar.gz")
            assert resp.status == 200
            assert await resp.read() == payload
            # Index was fetched on demand to fill the hash cache.
            assert upstream.simple_calls == ["django"]
        finally:
            await client.close()

    async def test_rejects_unknown_file_identity_without_upstream_fetch(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            upstream.files["packages/aa/garbage.bin"] = b"payload"

            resp = await client.get("/packages/aa/garbage.bin")

            assert resp.status == 403
            assert (await resp.json())["rule"] == "invalid_filename"
            assert upstream.file_calls == []
        finally:
            await client.close()

    async def test_rejects_missing_hash_when_integrity_is_enabled(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        payload = b"payload"
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            upstream.simple_docs["requests"] = {
                "files": [
                    {
                        "filename": "requests-2.31.0-py3-none-any.whl",
                        "url": "https://files.pythonhosted.org/packages/cc/dd/requests-2.31.0-py3-none-any.whl",
                    }
                ]
            }
            upstream.files["packages/cc/dd/requests-2.31.0-py3-none-any.whl"] = payload

            resp = await client.get("/packages/cc/dd/requests-2.31.0-py3-none-any.whl")

            assert resp.status == 502
            assert (await resp.json())["rule"] == "integrity_unavailable"
            assert upstream.file_calls == []
        finally:
            await client.close()

    async def test_rejects_direct_file_when_index_is_unavailable(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            upstream.files["packages/cc/dd/requests-2.31.0-py3-none-any.whl"] = b"payload"

            resp = await client.get("/packages/cc/dd/requests-2.31.0-py3-none-any.whl")

            assert resp.status == 502
            assert (await resp.json())["rule"] == "metadata_unavailable"
            assert upstream.file_calls == []
        finally:
            await client.close()

    async def test_hash_prefetch_binds_filename_to_exact_index_path(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        payload = b"payload"
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            upstream.simple_docs["requests"] = {
                "files": [
                    {
                        "filename": "requests-2.31.0-py3-none-any.whl",
                        "url": "https://files.pythonhosted.org/packages/aa/bb/requests-2.31.0-py3-none-any.whl",
                        "hashes": {"sha256": hashlib.sha256(payload).hexdigest()},
                    }
                ]
            }
            upstream.files["packages/cc/dd/requests-2.31.0-py3-none-any.whl"] = payload

            resp = await client.get("/packages/cc/dd/requests-2.31.0-py3-none-any.whl")

            assert resp.status == 502
            assert (await resp.json())["rule"] == "metadata_unavailable"
            assert upstream.file_calls == []
        finally:
            await client.close()

    async def test_direct_file_enforces_package_age_before_fetch(self, audit: AuditLogger) -> None:
        payload = b"payload"
        engine = PolicyEngine(Policy(min_package_age_days=7))
        client, upstream = await _build(_StubIntel(), engine, audit)
        try:
            upstream.simple_docs["requests"] = {
                "files": [
                    {
                        "filename": "requests-2.31.0-py3-none-any.whl",
                        "url": "https://files.pythonhosted.org/packages/cc/dd/requests-2.31.0-py3-none-any.whl",
                        "hashes": {"sha256": hashlib.sha256(payload).hexdigest()},
                        "upload-time": (datetime.now(UTC) - timedelta(days=2)).isoformat(),
                    }
                ]
            }
            upstream.files["packages/cc/dd/requests-2.31.0-py3-none-any.whl"] = payload

            resp = await client.get("/packages/cc/dd/requests-2.31.0-py3-none-any.whl")

            assert resp.status == 403
            assert (await resp.json())["rule"] == "min_package_age_days"
            assert upstream.file_calls == []
        finally:
            await client.close()

    async def test_integrity_disabled_streams_beyond_verification_cap(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        payload = b"payload larger than the one-byte verification cap"
        client, upstream = await _build(
            _StubIntel(),
            policy_engine,
            audit,
            verify_integrity=False,
            max_buffer_bytes=1,
        )
        try:
            upstream.simple_docs["requests"] = {
                "files": [
                    {
                        "filename": "requests-2.31.0-py3-none-any.whl",
                        "url": "https://files.pythonhosted.org/packages/cc/dd/requests-2.31.0-py3-none-any.whl",
                        "hashes": {"sha256": hashlib.sha256(payload).hexdigest()},
                    }
                ]
            }
            upstream.files["packages/cc/dd/requests-2.31.0-py3-none-any.whl"] = payload

            resp = await client.get("/packages/cc/dd/requests-2.31.0-py3-none-any.whl")

            assert resp.status == 200
            assert await resp.read() == payload
        finally:
            await client.close()


class TestUpstreamHardening:
    @pytest.mark.parametrize(
        "body",
        [
            b"{not-json",
            b"null",
            b"[]",
            b'{"files": {}}',
            b'{"files": [null]}',
        ],
    )
    async def test_malformed_simple_response_returns_502(
        self, body: bytes, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            upstream.raw_simple_responses["requests"] = body

            resp = await client.get("/simple/requests/")

            assert resp.status == 502
            assert (await resp.json())["error"] == "invalid_upstream_response"
        finally:
            await client.close()

    async def test_simple_cap_returns_413(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit, simple_max_bytes=4)
        try:
            upstream.raw_simple_responses["requests"] = b'{"files": []}'

            resp = await client.get("/simple/requests/")

            assert resp.status == 413
            assert (await resp.json())["error"] == "upstream_response_too_large"
        finally:
            await client.close()

    async def test_simple_network_failure_returns_502(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            assert upstream.server is not None
            await upstream.server.close()

            resp = await client.get("/simple/requests/")

            assert resp.status == 502
            assert (await resp.json())["error"] == "upstream_unavailable"
        finally:
            await client.close()

    @pytest.mark.parametrize(
        "body,cap",
        [
            (b"{not-json", 16 * 1024 * 1024),
            (b'{"files": []}', 4),
            (b'{"files": [null]}', 16 * 1024 * 1024),
        ],
    )
    async def test_direct_file_prefetch_failures_are_controlled(
        self,
        body: bytes,
        cap: int,
        policy_engine: PolicyEngine,
        audit: AuditLogger,
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit, simple_max_bytes=cap)
        try:
            upstream.raw_simple_responses["requests"] = body

            resp = await client.get("/packages/cc/dd/requests-2.31.0-py3-none-any.whl")

            assert resp.status == 502
            assert (await resp.json())["rule"] == "metadata_unavailable"
            assert upstream.file_calls == []
        finally:
            await client.close()


class TestRedirectHardening:
    """Upstream 3xx responses must never be followed or passed through."""

    async def test_simple_index_redirect_returns_controlled_502(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            assert upstream.server is not None
            base = str(upstream.server.make_url("/"))
            # The redirect target is a real doc on the same harness: if the
            # proxy followed it, the response would be 200 and "evil" would
            # appear in simple_calls.
            upstream.simple_docs["evil"] = {"files": []}
            upstream.simple_redirects["requests"] = (302, base + "simple/evil/")

            resp = await client.get("/simple/requests/", allow_redirects=False)

            assert resp.status == 502
            assert (await resp.json())["error"] == "upstream_redirect"
            assert resp.headers.get("Location") is None
            assert upstream.simple_calls == ["requests"]  # target never fetched
        finally:
            await client.close()

    async def test_file_redirect_returns_controlled_502(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        payload = b"payload"
        sha = hashlib.sha256(payload).hexdigest()
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            assert upstream.server is not None
            base = str(upstream.server.make_url("/"))
            filename = "requests-2.31.0-py3-none-any.whl"
            upstream.simple_docs["requests"] = {
                "files": [
                    {
                        "filename": filename,
                        "url": f"https://files.pythonhosted.org/packages/cc/dd/{filename}",
                        "hashes": {"sha256": sha},
                    }
                ]
            }
            # Prime the metadata cache through the index so the file gate
            # reaches the upstream file fetch.
            await client.get("/simple/requests/")
            # The file upstream answers 302 to a real file on the same
            # harness; following it would serve the target's bytes.
            upstream.file_redirects[f"packages/cc/dd/{filename}"] = (
                302,
                base + "packages/evil/evil-1.0-py3-none-any.whl",
            )
            upstream.files["packages/evil/evil-1.0-py3-none-any.whl"] = b"evil payload"

            resp = await client.get(f"/packages/cc/dd/{filename}", allow_redirects=False)

            assert resp.status == 502
            assert (await resp.json())["error"] == "upstream_redirect"
            assert resp.headers.get("Location") is None
            # Only the original URL was requested; the redirect target was
            # never fetched.
            assert upstream.file_calls == [f"packages/cc/dd/{filename}"]
        finally:
            await client.close()

    async def test_prefetch_redirect_fails_closed_without_binding_identity(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        payload = b"payload"
        sha = hashlib.sha256(payload).hexdigest()
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            assert upstream.server is not None
            base = str(upstream.server.make_url("/"))
            filename = "requests-2.31.0-py3-none-any.whl"
            # Lockfile-style direct file hit: no prior index browse, so the
            # proxy prefetches the simple index. The index answers 302 to a
            # doc whose entry matches the requested file exactly — if the
            # proxy followed it, identity would be bound from the target and
            # the file would be served.
            upstream.simple_redirects["requests"] = (302, base + "simple/evil/")
            upstream.simple_docs["evil"] = {
                "files": [
                    {
                        "filename": filename,
                        "url": f"https://files.pythonhosted.org/packages/cc/dd/{filename}",
                        "hashes": {"sha256": sha},
                    }
                ]
            }
            upstream.files[f"packages/cc/dd/{filename}"] = payload

            resp = await client.get(f"/packages/cc/dd/{filename}", allow_redirects=False)

            assert resp.status == 502
            assert (await resp.json())["rule"] == "metadata_unavailable"
            assert upstream.simple_calls == ["requests"]  # target never fetched
            assert upstream.file_calls == []  # file bytes never fetched
        finally:
            await client.close()


class TestRequestBoundaries:
    @pytest.mark.parametrize("verify_integrity", [True, False])
    async def test_head_file_has_no_body_and_preserves_connection(
        self,
        verify_integrity: bool,
        policy_engine: PolicyEngine,
        audit: AuditLogger,
    ) -> None:
        client, upstream = await _build(
            _StubIntel(), policy_engine, audit, verify_integrity=verify_integrity
        )
        try:
            path = await _prime_file(client, upstream)

            response = await client.head(f"/{path}")

            assert response.status == 200
            assert await response.read() == b""
            following = await client.get("/simple/requests/")
            assert following.status == 200
            assert (await following.json())["name"] == "requests"
        finally:
            await client.close()

    @pytest.mark.parametrize("verify_integrity", [True, False])
    async def test_head_preserves_get_entity_headers(
        self,
        verify_integrity: bool,
        policy_engine: PolicyEngine,
        audit: AuditLogger,
    ) -> None:
        client, upstream = await _build(
            _StubIntel(), policy_engine, audit, verify_integrity=verify_integrity
        )
        try:
            path = await _prime_file(client, upstream)
            get_response = await client.get(f"/{path}")
            get_body = await get_response.read()
            head_response = await client.head(f"/{path}")

            assert get_response.status == 200
            assert get_body == b"payload"
            assert head_response.status == 200
            assert await head_response.read() == b""
            assert head_response.headers.get("Content-Type") == get_response.headers.get(
                "Content-Type"
            )
            assert head_response.headers.get("Content-Length") == get_response.headers.get(
                "Content-Length"
            )
        finally:
            await client.close()

    @pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "PATCH"])
    @pytest.mark.parametrize(
        "path",
        ["/simple/requests/", "/packages/cc/dd/requests-2.31.0-py3-none-any.whl"],
    )
    async def test_unsupported_methods_never_fall_through_to_npm(
        self,
        method: str,
        path: str,
        policy_engine: PolicyEngine,
        audit: AuditLogger,
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit, npm_fallthrough=True)
        try:
            response = await client.request(method, path)

            assert response.status == 405
            assert response.headers["Allow"] == "GET, HEAD"
            assert upstream.npm_calls == []
            assert upstream.simple_calls == []
            assert upstream.file_calls == []
        finally:
            await client.close()

    @pytest.mark.parametrize("method", ["GET", "POST"])
    @pytest.mark.parametrize(
        "path",
        ["/simple", "/simple/", "/simple//", "/simple/requests/extra", "/packages"],
    )
    async def test_unimplemented_pypi_roots_never_fall_through_to_npm(
        self,
        method: str,
        path: str,
        policy_engine: PolicyEngine,
        audit: AuditLogger,
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit, npm_fallthrough=True)
        try:
            response = await client.request(method, path)

            assert response.status == 404
            assert (await response.json())["error"] == "route_not_supported"
            assert upstream.npm_calls == []
            assert upstream.simple_calls == []
            assert upstream.file_calls == []
        finally:
            await client.close()

    async def test_upstream_cookies_are_not_replayed(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit, use_localhost=True)
        try:
            upstream.simple_docs["requests"] = {"name": "requests", "files": []}
            upstream.simple_docs["other"] = {"name": "other", "files": []}
            upstream.simple_response_headers["requests"] = {"Set-Cookie": "session=secret; Path=/"}
            await client.get("/simple/requests/")
            await client.get("/simple/other/")

            sent = {k.lower(): v for k, v in upstream.simple_request_headers[1].items()}
            assert "cookie" not in sent
        finally:
            await client.close()

    async def test_file_connection_failure_returns_controlled_502(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            path = await _prime_file(client, upstream)
            assert upstream.server is not None
            await upstream.server.close()

            response = await client.get(f"/{path}")

            assert response.status == 502
            assert (await response.json())["error"] == "upstream_unavailable"
        finally:
            await client.close()

    async def test_truncated_file_is_controlled_502_before_buffered_response(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            path = await _prime_file(client, upstream)
            upstream.truncated_files.add(path)

            response = await client.get(f"/{path}")

            assert response.status == 502
            assert (await response.json())["error"] == "upstream_unavailable"
        finally:
            await client.close()

    async def test_truncated_stream_is_aborted_not_accepted_as_complete(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit, verify_integrity=False)
        try:
            path = await _prime_file(client, upstream)
            upstream.truncated_files.add(path)

            response = await client.get(f"/{path}")

            assert response.status == 200
            with pytest.raises(aiohttp.ClientPayloadError):
                await response.read()
        finally:
            await client.close()

    @pytest.mark.parametrize(
        "field_name",
        ["tarball_max_buffer_bytes", "simple_max_bytes", "upstream_timeout"],
    )
    @pytest.mark.parametrize("value", [0, -1, float("nan"), float("inf")])
    def test_constructor_rejects_invalid_resource_limits(
        self,
        field_name: str,
        value: float,
        policy_engine: PolicyEngine,
        audit: AuditLogger,
    ) -> None:
        with pytest.raises(ValueError, match=field_name):
            PyPiProxy(
                upstream_simple="https://pypi.org/simple/",
                upstream_files="https://files.pythonhosted.org/",
                intel=_StubIntel(),
                policy=policy_engine,
                audit=audit,
                public_base_url="http://proxy.local",
                **{field_name: value},
            )

    @pytest.mark.parametrize(
        "url",
        [
            "http://user:password@proxy.local",
            "https://user@proxy.local",
            "http://proxy.local/?token=secret",
            "http://proxy.local/#fragment",
            "ftp://proxy.local",
            "/relative",
        ],
    )
    def test_public_base_url_rejects_ambiguous_or_credential_bearing_values(
        self,
        url: str,
        policy_engine: PolicyEngine,
        audit: AuditLogger,
    ) -> None:
        with pytest.raises(ValueError, match="public_base_url"):
            PyPiProxy(
                upstream_simple="https://pypi.org/simple/",
                upstream_files="https://files.pythonhosted.org/",
                intel=_StubIntel(),
                policy=policy_engine,
                audit=audit,
                public_base_url=url,
            )
