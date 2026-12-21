"""npm proxy: metadata filtering, tarball gate, pass-through."""

from __future__ import annotations

import base64
import gzip
import hashlib
from datetime import UTC, datetime, timedelta
from pathlib import Path

import aiohttp
import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from yarl import URL

from pkggate.audit import AuditLogger
from pkggate.intel import CLEAN, Verdict
from pkggate.policy.engine import Policy, PolicyEngine
from pkggate.proxy.npm import NpmProxy


def _manifest(
    name: str, version: str, payload: bytes | None = None, **extra: object
) -> dict[str, object]:
    manifest: dict[str, object] = {"name": name, "version": version, **extra}
    if payload is not None:
        digest = hashlib.sha512(payload).digest()
        manifest["dist"] = {"integrity": f"sha512-{base64.b64encode(digest).decode('ascii')}"}
    return manifest


def _metadata_doc(name: str, versions: dict[str, dict[str, object]]) -> dict[str, object]:
    return {"name": name, "versions": versions, "time": {}, "dist-tags": {}}


class _StubIntel:
    def __init__(self, malicious: dict[tuple[str, str], Verdict] | None = None) -> None:
        self.malicious = malicious or {}
        self.calls: list[tuple[str, str, str]] = []

    async def check(self, ecosystem: str, name: str, version: str) -> Verdict:
        self.calls.append((ecosystem, name, version))
        return self.malicious.get((name, version), CLEAN)

    async def close(self) -> None:
        pass


class _UpstreamHarness:
    """Minimal npm registry stand-in."""

    def __init__(self) -> None:
        self.packages: dict[str, dict] = {}
        self.tarballs: dict[str, bytes] = {}
        self.truncated_tarballs: set[str] = set()
        self.raw_responses: dict[str, bytes] = {}
        self.redirects: dict[str, tuple[int, str]] = {}
        self.response_headers: dict[str, dict[str, str]] = {}
        self.response_status: dict[str, int] = {}
        self.request_bodies: list[bytes] = []
        self.request_headers: list[dict[str, str]] = []
        self.calls: list[str] = []
        self.raw_calls: list[str] = []
        self.base = ""
        self.server: TestServer | None = None

    def make_app(self, prefix: str = "") -> web.Application:
        app = web.Application()
        app.router.add_route("*", f"{prefix}/{{path:.*}}", self._handler)
        return app

    async def _handler(self, request: web.Request) -> web.Response:
        path = request.match_info["path"]
        self.calls.append(path)
        self.raw_calls.append(request.rel_url.raw_path)
        self.request_headers.append({k: v for k, v in request.headers.items()})
        if request.can_read_body:
            self.request_bodies.append(await request.read())
        if path in self.redirects:
            status, location = self.redirects[path]
            return web.Response(status=status, headers={"Location": location})
        if path in self.raw_responses:
            extra = self.response_headers.get(path, {})
            return web.Response(
                status=self.response_status.get(path, 200),
                body=self.raw_responses[path],
                content_type="application/json",
                headers=extra,
            )
        if "/-/" in path:
            body = self.tarballs.get(path)
            if body is None:
                return web.Response(status=404)
            extra = self.response_headers.get(path, {})
            if path in self.truncated_tarballs:
                response = web.StreamResponse(headers={"Content-Length": str(len(body) + 50)})
                response.force_close()
                await response.prepare(request)
                await response.write(body)
                await response.write_eof()
                return response
            return web.Response(
                status=200,
                body=body,
                content_type="application/octet-stream",
                headers=extra,
            )
        doc = self.packages.get(path.rstrip("/"))
        if doc is None:
            return web.Response(status=404, body=b"Not found", content_type="application/json")
        extra = self.response_headers.get(path.rstrip("/"), {})
        return web.json_response(doc, headers=extra)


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
    verify_integrity: bool = False,
    public_base_url: str = "http://pkggate.test",
    upstream_prefix: str = "",
    upstream_host: str | None = None,
    public_route_prefix: str = "",
    metadata_max_bytes: int = 16 * 1024 * 1024,
    pass_through_request_max_bytes: int = 1024 * 1024,
    pass_through_response_max_bytes: int = 16 * 1024 * 1024,
    pass_through_enabled: bool = False,
) -> tuple[TestClient, _UpstreamHarness]:
    upstream = _UpstreamHarness()
    upstream_server = TestServer(upstream.make_app(upstream_prefix))
    await upstream_server.start_server()
    upstream.server = upstream_server
    base = str(upstream_server.make_url(f"{upstream_prefix}/")).rstrip("/")
    if upstream_host is not None:
        base = base.replace("127.0.0.1", upstream_host, 1)
    upstream.base = base
    proxy = NpmProxy(
        upstream=base,
        intel=intel,
        policy=policy_engine,
        audit=audit,
        public_base_url=public_base_url,
        metadata_max_bytes=metadata_max_bytes,
        pass_through_request_max_bytes=pass_through_request_max_bytes,
        pass_through_response_max_bytes=pass_through_response_max_bytes,
        pass_through_enabled=pass_through_enabled,
    )
    proxy._verify_integrity = verify_integrity  # type: ignore[attr-defined]
    await proxy.startup()
    proxy_app = web.Application()
    proxy_app.router.add_route("*", f"{public_route_prefix}/{{path:.*}}", proxy.handle)

    async def close_proxy(_: web.Application) -> None:
        await proxy.shutdown()

    async def close_upstream(_: web.Application) -> None:
        await upstream_server.close()

    proxy_app.on_cleanup.append(close_proxy)
    proxy_app.on_cleanup.append(close_upstream)
    client = TestClient(TestServer(proxy_app))
    await client.start_server()
    return client, upstream


async def _prime_tarball(
    client: TestClient,
    upstream: _UpstreamHarness,
    *,
    payload: bytes = b"payload",
) -> str:
    path = "pkg/-/pkg-1.0.0.tgz"
    upstream.packages["pkg"] = _metadata_doc("pkg", {"1.0.0": _manifest("pkg", "1.0.0", payload)})
    upstream.tarballs[path] = payload
    response = await client.get("/pkg")
    assert response.status == 200
    return path


class TestMetadataFiltering:
    async def test_filters_malicious_version(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        intel = _StubIntel(
            malicious={
                ("lodash", "4.17.20"): Verdict(
                    malicious=True, reason="osv_malicious_advisory", advisory_id="MAL-1"
                )
            }
        )
        client, upstream = await _build(intel, policy_engine, audit)
        try:
            upstream.packages["lodash"] = {
                "name": "lodash",
                "versions": {
                    "4.17.20": {"name": "lodash", "version": "4.17.20"},
                    "4.17.21": {"name": "lodash", "version": "4.17.21"},
                },
                "time": {
                    "4.17.20": "2021-01-01T00:00:00Z",
                    "4.17.21": "2021-06-01T00:00:00Z",
                },
                "dist-tags": {"latest": "4.17.21"},
            }
            resp = await client.get("/lodash")
            assert resp.status == 200
            doc = await resp.json()
            assert "4.17.20" not in doc["versions"]
            assert "4.17.21" in doc["versions"]
            assert "4.17.20" not in doc["time"]
            assert doc["dist-tags"]["latest"] == "4.17.21"
            assert resp.headers.get("x-pkggate-blocked-versions") == "1"
        finally:
            await client.close()

    async def test_latest_tag_updated_when_blocked(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        intel = _StubIntel(
            malicious={
                ("pkg", "2.0.0"): Verdict(
                    malicious=True, reason="osv_malicious_advisory", advisory_id="MAL-2"
                )
            }
        )
        client, upstream = await _build(intel, policy_engine, audit)
        try:
            upstream.packages["pkg"] = {
                "name": "pkg",
                "versions": {
                    "1.0.0": _manifest("pkg", "1.0.0"),
                    "2.0.0": _manifest("pkg", "2.0.0"),
                },
                "time": {},
                "dist-tags": {"latest": "2.0.0"},
            }
            resp = await client.get("/pkg")
            assert resp.status == 200
            doc = await resp.json()
            assert "2.0.0" not in doc["versions"]
            assert doc["dist-tags"].get("latest") == "1.0.0"
        finally:
            await client.close()

    async def test_latest_fallback_uses_semver_not_lexicographic_order(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        intel = _StubIntel(
            malicious={
                ("pkg", "2.0.0"): Verdict(
                    malicious=True, reason="osv_malicious_advisory", advisory_id="MAL-2"
                )
            }
        )
        client, upstream = await _build(intel, policy_engine, audit)
        try:
            upstream.packages["pkg"] = {
                "name": "pkg",
                "versions": {
                    "1.9.0": _manifest("pkg", "1.9.0"),
                    "1.10.0": _manifest("pkg", "1.10.0"),
                    "2.0.0": _manifest("pkg", "2.0.0"),
                },
                "time": {},
                "dist-tags": {"latest": "2.0.0"},
            }

            resp = await client.get("/pkg")

            doc = await resp.json()
            assert doc["dist-tags"]["latest"] == "1.10.0"
        finally:
            await client.close()

    async def test_all_versions_clean_passes_through(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            upstream.packages["lodash"] = {
                "name": "lodash",
                "versions": {"4.17.21": _manifest("lodash", "4.17.21")},
                "time": {},
                "dist-tags": {"latest": "4.17.21"},
            }
            resp = await client.get("/lodash")
            assert resp.status == 200
            doc = await resp.json()
            assert "4.17.21" in doc["versions"]
            assert resp.headers.get("x-pkggate-blocked-versions") == "0"
        finally:
            await client.close()

    async def test_rewrites_tarball_url_when_all_versions_are_clean(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            upstream.packages["lodash"] = {
                "name": "lodash",
                "versions": {
                    "4.17.21": {
                        "name": "lodash",
                        "version": "4.17.21",
                        "dist": {"tarball": f"{upstream.base}/lodash/-/lodash-4.17.21.tgz"},
                    }
                },
                "time": {},
                "dist-tags": {"latest": "4.17.21"},
            }

            response = await client.get("/lodash")
            doc = await response.json()

            assert response.headers["x-pkggate-blocked-versions"] == "0"
            assert doc["versions"]["4.17.21"]["dist"]["tarball"] == (
                "http://pkggate.test/lodash/-/lodash-4.17.21.tgz"
            )
        finally:
            await client.close()

    async def test_rewrites_scoped_package_tarball_url(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            upstream.packages["@scope/lib"] = {
                "name": "@scope/lib",
                "versions": {
                    "1.2.3": _manifest(
                        "@scope/lib",
                        "1.2.3",
                        dist={"tarball": f"{upstream.base}/@scope/lib/-/lib-1.2.3.tgz"},
                    )
                },
                "time": {},
                "dist-tags": {"latest": "1.2.3"},
            }

            response = await client.get("/@scope/lib")
            doc = await response.json()

            assert doc["versions"]["1.2.3"]["dist"]["tarball"] == (
                "http://pkggate.test/@scope/lib/-/lib-1.2.3.tgz"
            )
        finally:
            await client.close()

    async def test_removes_versions_with_unproxyable_tarball_urls(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            for tarball_url in (
                "https://evil.example/lodash/-/lodash-4.17.21.tgz",
                f"{upstream.base}/lodash/-/lodash-9.9.9.tgz",
                "not-a-url",
            ):
                upstream.packages["lodash"] = {
                    "name": "lodash",
                    "versions": {
                        "4.17.21": _manifest("lodash", "4.17.21", dist={"tarball": tarball_url}),
                    },
                    "time": {},
                    "dist-tags": {"latest": "4.17.21"},
                }

                response = await client.get("/lodash")
                doc = await response.json()

                assert response.status == 200
                assert "4.17.21" not in doc["versions"]
                assert response.headers["x-pkggate-blocked-versions"] == "1"
        finally:
            await client.close()

    async def test_rewrite_supports_upstream_and_public_path_prefixes(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(
            _StubIntel(),
            policy_engine,
            audit,
            verify_integrity=True,
            public_base_url="http://pkggate.test/pkggate",
            upstream_prefix="/npm",
            public_route_prefix="/pkggate",
        )
        try:
            payload = b"prefixed tarball"
            manifest = _manifest("lodash", "4.17.21", payload)
            manifest["dist"]["tarball"] = f"{upstream.base}/lodash/-/lodash-4.17.21.tgz"  # type: ignore[index]
            upstream.packages["lodash"] = {
                "name": "lodash",
                "versions": {"4.17.21": manifest},
                "time": {},
                "dist-tags": {"latest": "4.17.21"},
            }
            upstream.tarballs["lodash/-/lodash-4.17.21.tgz"] = payload

            metadata_response = await client.get("/pkggate/lodash")
            metadata = await metadata_response.json()
            rewritten = metadata["versions"]["4.17.21"]["dist"]["tarball"]

            assert rewritten == "http://pkggate.test/pkggate/lodash/-/lodash-4.17.21.tgz"
            response = await client.get("/pkggate/lodash/-/lodash-4.17.21.tgz")
            assert response.status == 200
            assert await response.read() == payload
        finally:
            await client.close()

    async def test_rewritten_tarball_url_uses_the_proxy_gate(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        intel = _StubIntel()
        client, upstream = await _build(intel, policy_engine, audit, verify_integrity=True)
        try:
            payload = b"valid tarball contents"
            manifest = _manifest("lodash", "4.17.21", payload)
            manifest["dist"]["tarball"] = f"{upstream.base}/lodash/-/lodash-4.17.21.tgz"  # type: ignore[index]
            upstream.packages["lodash"] = {
                "name": "lodash",
                "versions": {"4.17.21": manifest},
                "time": {},
                "dist-tags": {"latest": "4.17.21"},
            }
            upstream.tarballs["lodash/-/lodash-4.17.21.tgz"] = payload

            metadata_response = await client.get("/lodash")
            metadata = await metadata_response.json()
            rewritten = metadata["versions"]["4.17.21"]["dist"]["tarball"]
            path = rewritten.removeprefix("http://pkggate.test")

            allowed = await client.get(path)
            assert allowed.status == 200
            assert await allowed.read() == payload

            intel.malicious[("lodash", "4.17.21")] = Verdict(
                malicious=True, reason="osv_malicious_advisory", advisory_id="MAL-1"
            )
            blocked = await client.get(path)
            assert blocked.status == 403
            assert (await blocked.json())["rule"] == "block_malicious"
        finally:
            await client.close()

    async def test_metadata_404_passed_through(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, _ = await _build(_StubIntel(), policy_engine, audit)
        try:
            resp = await client.get("/does-not-exist")
            assert resp.status == 404
        finally:
            await client.close()


class TestTarballGate:
    async def test_blocks_malicious_before_upstream_fetch(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        intel = _StubIntel(
            malicious={
                ("evil-pkg", "1.0.0"): Verdict(
                    malicious=True, reason="osv_malicious_advisory", advisory_id="MAL-3"
                )
            }
        )
        client, upstream = await _build(intel, policy_engine, audit)
        try:
            upstream.tarballs["evil-pkg/-/evil-pkg-1.0.0.tgz"] = b"bad payload"
            resp = await client.get("/evil-pkg/-/evil-pkg-1.0.0.tgz")
            assert resp.status == 403
            body = await resp.json()
            assert body["rule"] == "block_malicious"
            assert body["package"] == "evil-pkg"
            assert upstream.calls == []
        finally:
            await client.close()

    async def test_serves_clean_tarball(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        payload = b"valid tarball contents"
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            upstream.tarballs["lodash/-/lodash-4.17.21.tgz"] = payload
            resp = await client.get("/lodash/-/lodash-4.17.21.tgz")
            assert resp.status == 200
            assert await resp.read() == payload
        finally:
            await client.close()

    async def test_scoped_package_tarball_blocked(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        intel = _StubIntel(
            malicious={
                ("@aws-sdk/client-s3", "3.0.0"): Verdict(
                    malicious=True, reason="osv_malicious_advisory", advisory_id="MAL-4"
                )
            }
        )
        client, upstream = await _build(intel, policy_engine, audit)
        try:
            upstream.tarballs["@aws-sdk/client-s3/-/client-s3-3.0.0.tgz"] = b"payload"
            resp = await client.get("/@aws-sdk/client-s3/-/client-s3-3.0.0.tgz")
            assert resp.status == 403
            assert upstream.calls == []
        finally:
            await client.close()

    async def test_scoped_package_tarball_served_when_clean(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        payload = b"scoped package bytes"
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            upstream.tarballs["@scope/lib/-/lib-1.2.3.tgz"] = payload
            resp = await client.get("/@scope/lib/-/lib-1.2.3.tgz")
            assert resp.status == 200
            assert await resp.read() == payload
        finally:
            await client.close()


class TestDirectTarballMetadataAndIntegrity:
    async def test_direct_tarball_uses_manifest_for_age_policy(self, audit: AuditLogger) -> None:
        payload = b"valid tarball"
        engine = PolicyEngine(Policy(min_package_age_days=7))
        client, upstream = await _build(_StubIntel(), engine, audit)
        try:
            upstream.packages["pkg"] = {
                "name": "pkg",
                "versions": {"1.0.0": _manifest("pkg", "1.0.0")},
                "time": {"1.0.0": (datetime.now(UTC) - timedelta(days=30)).isoformat()},
                "dist-tags": {"latest": "1.0.0"},
            }
            upstream.tarballs["pkg/-/pkg-1.0.0.tgz"] = payload

            resp = await client.get("/pkg/-/pkg-1.0.0.tgz")

            assert resp.status == 200
            assert await resp.read() == payload
            assert upstream.calls == ["pkg", "pkg/-/pkg-1.0.0.tgz"]
        finally:
            await client.close()

    async def test_direct_tarball_blocks_young_version_after_metadata_fetch(
        self, audit: AuditLogger
    ) -> None:
        engine = PolicyEngine(Policy(min_package_age_days=7))
        client, upstream = await _build(_StubIntel(), engine, audit)
        try:
            upstream.packages["pkg"] = {
                "name": "pkg",
                "versions": {"1.0.0": _manifest("pkg", "1.0.0")},
                "time": {"1.0.0": (datetime.now(UTC) - timedelta(days=2)).isoformat()},
                "dist-tags": {"latest": "1.0.0"},
            }
            upstream.tarballs["pkg/-/pkg-1.0.0.tgz"] = b"payload"

            resp = await client.get("/pkg/-/pkg-1.0.0.tgz")

            assert resp.status == 403
            assert (await resp.json())["rule"] == "min_package_age_days"
            assert upstream.calls == ["pkg"]
        finally:
            await client.close()

    async def test_allowlist_short_circuits_metadata_requirement_when_integrity_is_off(
        self, audit: AuditLogger
    ) -> None:
        payload = b"allowed payload"
        engine = PolicyEngine(Policy(min_package_age_days=7, allowlist=["pkg@*"]))
        client, upstream = await _build(_StubIntel(), engine, audit)
        try:
            upstream.tarballs["pkg/-/pkg-1.0.0.tgz"] = payload

            resp = await client.get("/pkg/-/pkg-1.0.0.tgz")

            assert resp.status == 200
            assert await resp.read() == payload
        finally:
            await client.close()

    async def test_denylist_still_wins_when_metadata_is_unavailable(
        self, audit: AuditLogger
    ) -> None:
        engine = PolicyEngine(Policy(min_package_age_days=7, denylist=["pkg@*"]))
        client, upstream = await _build(_StubIntel(), engine, audit)
        try:
            upstream.tarballs["pkg/-/pkg-1.0.0.tgz"] = b"payload"

            resp = await client.get("/pkg/-/pkg-1.0.0.tgz")

            assert resp.status == 403
            assert (await resp.json())["rule"] == "denylist"
        finally:
            await client.close()

    async def test_integrity_mismatch_is_rejected(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit, verify_integrity=True)
        try:
            upstream.packages["pkg"] = {
                "name": "pkg",
                "versions": {"1.0.0": _manifest("pkg", "1.0.0", b"good payload")},
                "time": {},
                "dist-tags": {"latest": "1.0.0"},
            }
            upstream.tarballs["pkg/-/pkg-1.0.0.tgz"] = b"tampered payload"

            resp = await client.get("/pkg/-/pkg-1.0.0.tgz")

            assert resp.status == 502
            assert (await resp.json())["rule"] == "integrity_mismatch"
        finally:
            await client.close()

    async def test_missing_integrity_claim_is_rejected(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit, verify_integrity=True)
        try:
            upstream.packages["pkg"] = {
                "name": "pkg",
                "versions": {"1.0.0": _manifest("pkg", "1.0.0")},
                "time": {},
                "dist-tags": {"latest": "1.0.0"},
            }
            upstream.tarballs["pkg/-/pkg-1.0.0.tgz"] = b"payload"

            resp = await client.get("/pkg/-/pkg-1.0.0.tgz")

            assert resp.status == 502
            assert (await resp.json())["rule"] == "integrity_unavailable"
            assert upstream.calls == ["pkg"]
        finally:
            await client.close()

    async def test_missing_metadata_is_rejected_when_integrity_is_enabled(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit, verify_integrity=True)
        try:
            upstream.tarballs["pkg/-/pkg-1.0.0.tgz"] = b"payload"

            resp = await client.get("/pkg/-/pkg-1.0.0.tgz")

            assert resp.status == 502
            assert (await resp.json())["rule"] == "metadata_unavailable"
            assert upstream.calls == ["pkg"]
        finally:
            await client.close()

    async def test_valid_integrity_is_served(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        payload = b"good payload"
        client, upstream = await _build(_StubIntel(), policy_engine, audit, verify_integrity=True)
        try:
            upstream.packages["pkg"] = {
                "name": "pkg",
                "versions": {"1.0.0": _manifest("pkg", "1.0.0", payload)},
                "time": {},
                "dist-tags": {"latest": "1.0.0"},
            }
            upstream.tarballs["pkg/-/pkg-1.0.0.tgz"] = payload

            resp = await client.get("/pkg/-/pkg-1.0.0.tgz")

            assert resp.status == 200
            assert await resp.read() == payload
        finally:
            await client.close()


class TestPassThrough:
    async def test_non_package_path_forwarded(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(
            _StubIntel(), policy_engine, audit, pass_through_enabled=True
        )
        try:
            resp = await client.get("/-/ping")
            assert resp.status == 404
            assert upstream.calls == ["-/ping"]
        finally:
            await client.close()

    async def test_pass_through_disabled_by_default(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            resp = await client.get("/-/ping")
            assert resp.status == 404
            assert (await resp.json())["error"] == "route_not_supported"
            assert upstream.calls == []
        finally:
            await client.close()


class TestUpstreamHardening:
    @pytest.mark.parametrize(
        "body",
        [
            b"{not-json",
            b"[]",
            b'{"versions": []}',
            b'{"versions": {}, "time": []}',
            b'{"versions": {}, "dist-tags": []}',
        ],
    )
    async def test_malformed_metadata_returns_502(
        self, body: bytes, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            upstream.raw_responses["pkg"] = body

            resp = await client.get("/pkg")

            assert resp.status == 502
            assert (await resp.json())["error"] == "invalid_upstream_response"
        finally:
            await client.close()

    async def test_metadata_cap_returns_413(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit, metadata_max_bytes=4)
        try:
            upstream.raw_responses["pkg"] = b'{"versions": {}}'

            resp = await client.get("/pkg")

            assert resp.status == 413
            assert (await resp.json())["error"] == "upstream_response_too_large"
        finally:
            await client.close()

    async def test_direct_tarball_metadata_cap_is_controlled(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(
            _StubIntel(),
            policy_engine,
            audit,
            verify_integrity=True,
            metadata_max_bytes=4,
        )
        try:
            upstream.raw_responses["pkg"] = b'{"versions": {}}'

            resp = await client.get("/pkg/-/pkg-1.0.0.tgz")

            assert resp.status == 502
            assert (await resp.json())["rule"] == "metadata_unavailable"
        finally:
            await client.close()

    async def test_pass_through_response_cap_returns_413(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(
            _StubIntel(),
            policy_engine,
            audit,
            pass_through_response_max_bytes=3,
            pass_through_enabled=True,
        )
        try:
            upstream.raw_responses["-/ping"] = b"too large"

            resp = await client.get("/-/ping")

            assert resp.status == 413
            assert (await resp.json())["error"] == "upstream_response_too_large"
        finally:
            await client.close()

    async def test_pass_through_request_cap_returns_413_before_upstream(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(
            _StubIntel(),
            policy_engine,
            audit,
            pass_through_request_max_bytes=3,
            pass_through_enabled=True,
        )
        try:
            resp = await client.post("/-/submit", data=b"too large")

            assert resp.status == 413
            assert (await resp.json())["error"] == "request_too_large"
            assert upstream.calls == []
        finally:
            await client.close()

    @pytest.mark.parametrize(
        ("path", "pass_through_enabled"),
        [("/pkg", False), ("/-/ping", True)],
    )
    async def test_upstream_network_failure_returns_502(
        self,
        path: str,
        pass_through_enabled: bool,
        policy_engine: PolicyEngine,
        audit: AuditLogger,
    ) -> None:
        client, upstream = await _build(
            _StubIntel(),
            policy_engine,
            audit,
            pass_through_enabled=pass_through_enabled,
        )
        try:
            assert upstream.server is not None
            await upstream.server.close()

            resp = await client.get(path)

            assert resp.status == 502
            assert (await resp.json())["error"] == "upstream_unavailable"
        finally:
            await client.close()


class TestRouteHardening:
    """Default-deny routing: only canonical metadata/tarball routes are served."""

    @pytest.mark.parametrize(
        "path",
        [
            "/-/ping",
            "/-/search",
            "/-/v1/search",
            "/pkg/-/file.tgz",  # version must start with a digit
            "/pkg/-/file-1.0.0.tar.gz",  # wrong extension
            "/pkg/extra/segment",
            "/@scope",  # scope without package name
            "/@scope/pkg/extra",
            "/pkg//-/pkg-1.0.0.tgz",  # double slash
            "/@scope/pkg/-/file.tgz",  # version must start with a digit
        ],
    )
    async def test_noncanonical_routes_return_404_without_upstream(
        self, path: str, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            resp = await client.get(path)
            assert resp.status == 404
            assert (await resp.json())["error"] == "route_not_supported"
            assert upstream.calls == []
        finally:
            await client.close()

    @pytest.mark.parametrize("path", ["/-/ping", "/-/search", "/-/v1/search"])
    async def test_noncanonical_write_methods_return_404_without_upstream(
        self, path: str, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            resp = await client.post(path)
            assert resp.status == 404
            assert (await resp.json())["error"] == "route_not_supported"
            assert upstream.calls == []
        finally:
            await client.close()

    @pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "PATCH"])
    async def test_write_methods_on_metadata_return_405(
        self, method: str, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            upstream.packages["pkg"] = {
                "name": "pkg",
                "versions": {"1.0.0": _manifest("pkg", "1.0.0")},
                "time": {},
                "dist-tags": {"latest": "1.0.0"},
            }
            resp = await client.request(method, "/pkg")
            assert resp.status == 405
            assert resp.headers.get("Allow") == "GET, HEAD"
            assert upstream.calls == []
        finally:
            await client.close()

    @pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "PATCH"])
    async def test_write_methods_on_tarball_return_405(
        self, method: str, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            upstream.tarballs["pkg/-/pkg-1.0.0.tgz"] = b"payload"
            resp = await client.request(method, "/pkg/-/pkg-1.0.0.tgz")
            assert resp.status == 405
            assert resp.headers.get("Allow") == "GET, HEAD"
            assert upstream.calls == []
        finally:
            await client.close()

    async def test_head_on_metadata_is_allowed(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            upstream.packages["pkg"] = {
                "name": "pkg",
                "versions": {"1.0.0": _manifest("pkg", "1.0.0")},
                "time": {},
                "dist-tags": {"latest": "1.0.0"},
            }
            resp = await client.head("/pkg")
            assert resp.status == 200
        finally:
            await client.close()

    async def test_head_on_tarball_is_allowed(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            upstream.tarballs["pkg/-/pkg-1.0.0.tgz"] = b"payload"
            resp = await client.head("/pkg/-/pkg-1.0.0.tgz")
            assert resp.status == 200
        finally:
            await client.close()

    async def test_canonical_metadata_route_passes_through_upstream_404(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        """A canonical metadata path for a nonexistent package reaches upstream."""
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            resp = await client.get("/nonexistent-package")
            assert resp.status == 404
            assert upstream.calls == ["nonexistent-package"]
        finally:
            await client.close()


class TestHeaderAllowlists:
    """Explicit allowlists replace denylisting for request/response headers."""

    async def test_sensitive_request_headers_not_forwarded(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            upstream.packages["pkg"] = {
                "name": "pkg",
                "versions": {"1.0.0": _manifest("pkg", "1.0.0")},
                "time": {},
                "dist-tags": {"latest": "1.0.0"},
            }
            await client.get(
                "/pkg",
                headers={
                    "Authorization": "Bearer secret-token",
                    "Cookie": "session=abc123",
                    "X-Api-Key": "super-secret-key",
                    "Accept": "application/json",
                    "User-Agent": "npm/10.0.0",
                },
            )
            assert len(upstream.request_headers) == 1
            sent = {k.lower(): v for k, v in upstream.request_headers[0].items()}
            assert "authorization" not in sent
            assert "cookie" not in sent
            assert "x-api-key" not in sent
            assert sent.get("accept") == "application/json"
            assert sent.get("user-agent") == "npm/10.0.0"
        finally:
            await client.close()

    async def test_sensitive_request_headers_not_forwarded_on_tarball(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            upstream.tarballs["pkg/-/pkg-1.0.0.tgz"] = b"payload"
            await client.get(
                "/pkg/-/pkg-1.0.0.tgz",
                headers={
                    "Authorization": "Bearer secret-token",
                    "Cookie": "session=abc123",
                },
            )
            tarball_headers = {k.lower(): v for h in upstream.request_headers for k, v in h.items()}
            assert "authorization" not in tarball_headers
            assert "cookie" not in tarball_headers
        finally:
            await client.close()

    async def test_sensitive_headers_and_upstream_metadata_validators_not_returned(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            upstream.packages["pkg"] = {
                "name": "pkg",
                "versions": {"1.0.0": _manifest("pkg", "1.0.0")},
                "time": {},
                "dist-tags": {"latest": "1.0.0"},
            }
            upstream.response_headers["pkg"] = {
                "Set-Cookie": "session=evil",
                "X-Api-Key": "leaked",
                "ETag": '"abc123"',
                "Last-Modified": "Wed, 01 Jan 2025 00:00:00 GMT",
                "Cache-Control": "max-age=3600",
                "Expires": "Wed, 01 Jan 2025 01:00:00 GMT",
            }
            resp = await client.get("/pkg")
            assert resp.status == 200
            assert "Set-Cookie" not in resp.headers
            assert "X-Api-Key" not in resp.headers
            assert "ETag" not in resp.headers
            assert "Last-Modified" not in resp.headers
            assert "Cache-Control" not in resp.headers
            assert "Expires" not in resp.headers
        finally:
            await client.close()

    async def test_content_length_and_content_encoding_not_forwarded(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            upstream.tarballs["pkg/-/pkg-1.0.0.tgz"] = b"payload"
            upstream.response_headers["pkg/-/pkg-1.0.0.tgz"] = {
                "Content-Encoding": "gzip",
            }
            resp = await client.get("/pkg/-/pkg-1.0.0.tgz")
            assert resp.status == 200
            assert "Content-Encoding" not in resp.headers
        finally:
            await client.close()

    async def test_client_compression_negotiation_is_not_forwarded(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            path = "pkg/-/pkg-1.0.0.tgz"
            upstream.tarballs[path] = b"payload"

            await client.get(f"/{path}", headers={"Accept-Encoding": "br, gzip"})

            sent = {k.lower(): v for h in upstream.request_headers for k, v in h.items()}
            assert sent.get("accept-encoding") == "identity"
        finally:
            await client.close()

    async def test_gzip_body_is_decompressed_when_encoding_header_is_not_forwarded(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            payload = b"payload" * 100
            path = "pkg/-/pkg-1.0.0.tgz"
            upstream.tarballs[path] = gzip.compress(payload)
            upstream.response_headers[path] = {"Content-Encoding": "gzip"}

            resp = await client.get(f"/{path}")

            assert resp.status == 200
            assert await resp.read() == payload
            assert "Content-Encoding" not in resp.headers
        finally:
            await client.close()

    async def test_sensitive_headers_not_forwarded_in_pass_through(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(
            _StubIntel(), policy_engine, audit, pass_through_enabled=True
        )
        try:
            upstream.raw_responses["-/ping"] = b"{}"
            upstream.response_headers["-/ping"] = {
                "Set-Cookie": "session=evil",
                "Authorization": "Bearer leaked",
            }
            resp = await client.get(
                "/-/ping",
                headers={
                    "Authorization": "Bearer secret",
                    "Cookie": "session=abc",
                    "X-Api-Key": "key",
                },
            )
            sent = {k.lower(): v for k, v in upstream.request_headers[0].items()}
            assert "authorization" not in sent
            assert "cookie" not in sent
            assert "x-api-key" not in sent
            assert "Set-Cookie" not in resp.headers
            assert "Authorization" not in resp.headers
        finally:
            await client.close()


class TestRedirectHardening:
    """All 3xx upstream responses become controlled 502 upstream_redirect."""

    @pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
    async def test_metadata_redirect_returns_502(
        self, status: int, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            upstream.redirects["pkg"] = (status, "https://evil.example/redirect")
            resp = await client.get("/pkg")
            assert resp.status == 502
            assert (await resp.json())["error"] == "upstream_redirect"
            assert "Location" not in resp.headers
        finally:
            await client.close()

    @pytest.mark.parametrize("status", [301, 302, 307, 308])
    async def test_tarball_redirect_returns_502(
        self, status: int, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            upstream.redirects["pkg/-/pkg-1.0.0.tgz"] = (
                status,
                "https://evil.example/tarball",
            )
            resp = await client.get("/pkg/-/pkg-1.0.0.tgz")
            assert resp.status == 502
            assert (await resp.json())["error"] == "upstream_redirect"
            assert "Location" not in resp.headers
        finally:
            await client.close()

    @pytest.mark.parametrize("status", [301, 302, 307, 308])
    async def test_pass_through_redirect_returns_502(
        self, status: int, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(
            _StubIntel(), policy_engine, audit, pass_through_enabled=True
        )
        try:
            upstream.redirects["-/ping"] = (status, "https://evil.example/ping")
            resp = await client.get("/-/ping")
            assert resp.status == 502
            assert (await resp.json())["error"] == "upstream_redirect"
            assert "Location" not in resp.headers
        finally:
            await client.close()

    async def test_direct_tarball_metadata_redirect_returns_controlled_error(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit, verify_integrity=True)
        try:
            upstream.redirects["pkg"] = (302, "/other-package")
            upstream.packages["other-package"] = {
                "name": "other-package",
                "versions": {"1.0.0": _manifest("other-package", "1.0.0")},
                "time": {},
                "dist-tags": {"latest": "1.0.0"},
            }

            resp = await client.get("/pkg/-/pkg-1.0.0.tgz")

            assert resp.status == 502
            assert (await resp.json())["error"] == "upstream_redirect"
            assert "Location" not in resp.headers
            assert "other-package" not in upstream.calls
            assert "pkg/-/pkg-1.0.0.tgz" not in upstream.calls
        finally:
            await client.close()

    async def test_redirect_not_followed(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            upstream.redirects["pkg"] = (302, "/other-package")
            upstream.packages["other-package"] = {
                "name": "other-package",
                "versions": {"1.0.0": _manifest("other-package", "1.0.0")},
                "time": {},
                "dist-tags": {"latest": "1.0.0"},
            }
            resp = await client.get("/pkg")
            assert resp.status == 502
            assert (await resp.json())["error"] == "upstream_redirect"
            # The redirect target must NOT have been fetched.
            assert "other-package" not in upstream.calls
        finally:
            await client.close()


class TestCanonicalIdentity:
    @pytest.mark.parametrize("path", ["/evil%2Dpkg", "/%65vil-pkg", "/evil%252Dpkg"])
    async def test_encoded_metadata_identity_is_rejected_before_upstream(
        self, path: str, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            upstream.packages["evil-pkg"] = _metadata_doc(
                "evil-pkg", {"1.0.0": _manifest("evil-pkg", "1.0.0")}
            )

            resp = await client.get(URL(path, encoded=True))

            assert resp.status == 404
            assert (await resp.json())["error"] == "route_not_supported"
            assert upstream.calls == []
        finally:
            await client.close()

    @pytest.mark.parametrize(
        "path",
        [
            "/evil%2Dpkg/-/evil%2Dpkg-1.0.0.tgz",
            "/%65vil-pkg/-/evil-pkg-1.0.0.tgz",
            "/evil%252Dpkg/-/evil%252Dpkg-1.0.0.tgz",
        ],
    )
    async def test_encoded_tarball_identity_is_rejected_before_upstream(
        self, path: str, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            upstream.tarballs["evil-pkg/-/evil-pkg-1.0.0.tgz"] = b"payload"

            resp = await client.get(URL(path, encoded=True))

            assert resp.status == 404
            assert (await resp.json())["error"] == "route_not_supported"
            assert upstream.calls == []
        finally:
            await client.close()

    @pytest.mark.parametrize("path", ["/@scope%2Flib", "/@scope%2flib"])
    async def test_standard_encoded_scoped_metadata_uses_canonical_upstream_url(
        self, path: str, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            upstream.packages["@scope/lib"] = _metadata_doc(
                "@scope/lib", {"1.2.3": _manifest("@scope/lib", "1.2.3")}
            )

            resp = await client.get(URL(path, encoded=True))

            assert resp.status == 200
            assert (await resp.json())["name"] == "@scope/lib"
            assert upstream.calls == ["@scope/lib"]
            assert upstream.raw_calls == ["/@scope%2Flib"]
        finally:
            await client.close()

    @pytest.mark.parametrize(
        "mismatch", ["document", "manifest_name", "manifest_version", "missing_manifest_id"]
    )
    async def test_metadata_document_and_manifest_identity_must_match_request(
        self, mismatch: str, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            manifest = _manifest("pkg", "1.0.0")
            doc_name = "pkg"
            if mismatch == "document":
                doc_name = "other-pkg"
            elif mismatch == "manifest_name":
                manifest["name"] = "other-pkg"
            elif mismatch == "manifest_version":
                manifest["version"] = "2.0.0"
            else:
                del manifest["name"]
                del manifest["version"]
            upstream.packages["pkg"] = _metadata_doc(doc_name, {"1.0.0": manifest})

            resp = await client.get("/pkg")

            assert resp.status == 502
            assert (await resp.json())["error"] == "invalid_upstream_response"
        finally:
            await client.close()

    @pytest.mark.parametrize(
        "mismatch", ["document", "manifest_name", "manifest_version", "missing_manifest_id"]
    )
    async def test_direct_tarball_rejects_mismatched_fetched_identity(
        self, mismatch: str, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        payload = b"payload"
        client, upstream = await _build(_StubIntel(), policy_engine, audit, verify_integrity=True)
        try:
            manifest = _manifest("pkg", "1.0.0", payload)
            doc_name = "pkg"
            if mismatch == "document":
                doc_name = "other-pkg"
            elif mismatch == "manifest_name":
                manifest["name"] = "other-pkg"
            elif mismatch == "manifest_version":
                manifest["version"] = "2.0.0"
            else:
                del manifest["name"]
                del manifest["version"]
            upstream.packages["pkg"] = _metadata_doc(doc_name, {"1.0.0": manifest})
            upstream.tarballs["pkg/-/pkg-1.0.0.tgz"] = payload

            resp = await client.get("/pkg/-/pkg-1.0.0.tgz")

            assert resp.status == 502
            assert (await resp.json())["rule"] == "metadata_unavailable"
            assert upstream.calls == ["pkg"]
        finally:
            await client.close()

    @pytest.mark.parametrize(
        ("name", "version"),
        [
            ("pkg", "1.0.0+build.5"),
            ("pkg!*'()-._~", "1.0.0"),
            ("@scope/pkg", "1.0.0+build.5"),
        ],
    )
    async def test_rewritten_tarball_url_round_trips_through_canonical_parser(
        self,
        name: str,
        version: str,
        policy_engine: PolicyEngine,
        audit: AuditLogger,
    ) -> None:
        payload = b"payload"
        client, upstream = await _build(_StubIntel(), policy_engine, audit, verify_integrity=True)
        try:
            basename = name.rsplit("/", 1)[-1]
            path = f"{name}/-/{basename}-{version}.tgz"
            manifest = _manifest(name, version, payload)
            manifest["dist"] = {
                **manifest["dist"],
                "tarball": f"{upstream.base}/{path}",
            }
            upstream.packages[name] = _metadata_doc(name, {version: manifest})
            upstream.tarballs[path] = payload

            metadata_response = await client.get(f"/{name}")

            assert metadata_response.status == 200
            document = await metadata_response.json()
            rewritten = document["versions"][version]["dist"]["tarball"]
            raw_path = URL(rewritten).raw_path
            download = await client.get(URL(raw_path, encoded=True))
            assert download.status == 200
            assert await download.read() == payload
        finally:
            await client.close()

    async def test_numeric_prerelease_is_the_policy_identity(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        intel = _StubIntel(
            malicious={
                ("pkg", "1.0.0-1"): Verdict(
                    malicious=True, reason="osv_malicious_advisory", advisory_id="MAL-5"
                )
            }
        )
        client, upstream = await _build(intel, policy_engine, audit)
        try:
            upstream.tarballs["pkg/-/pkg-1.0.0-1.tgz"] = b"payload"

            resp = await client.get("/pkg/-/pkg-1.0.0-1.tgz")

            assert resp.status == 403
            body = await resp.json()
            assert body["version"] == "1.0.0-1"
            assert body["rule"] == "block_malicious"
            assert upstream.calls == []
        finally:
            await client.close()


class TestUpstreamCookieIsolation:
    async def test_upstream_set_cookie_is_not_replayed_on_sequential_request(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(
            _StubIntel(), policy_engine, audit, upstream_host="localhost"
        )
        try:
            upstream.packages["pkg"] = _metadata_doc("pkg", {"1.0.0": _manifest("pkg", "1.0.0")})
            upstream.response_headers["pkg"] = {"Set-Cookie": "session=evil; Path=/"}

            first = await client.get("/pkg")
            second = await client.get("/pkg")

            assert first.status == 200
            assert second.status == 200
            assert len(upstream.request_headers) == 2
            for headers in upstream.request_headers:
                sent = {k.lower(): v for k, v in headers.items()}
                assert "cookie" not in sent
        finally:
            await client.close()


class TestPublicBaseUrlValidation:
    @pytest.mark.parametrize(
        "url",
        [
            "https://user:pass@pkggate.test",
            "https://pkggate.test/?token=value",
            "https://pkggate.test/#fragment",
            "https://pkggate.test?",
            "https://pkggate.test#",
            "https://pkggate.test:invalid",
            "https://pkggate.test/;param",
            "ftp://pkggate.test",
            "/relative",
        ],
    )
    def test_rejects_credentials_query_and_fragment(
        self,
        url: str,
        policy_engine: PolicyEngine,
        audit: AuditLogger,
    ) -> None:
        with pytest.raises(ValueError, match="public_base_url"):
            NpmProxy(
                upstream="https://registry.npmjs.org",
                intel=_StubIntel(),
                policy=policy_engine,
                audit=audit,
                public_base_url=url,
            )


class TestMetadataCacheHardening:
    async def test_conditional_request_headers_are_not_forwarded(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            upstream.packages["pkg"] = _metadata_doc("pkg", {"1.0.0": _manifest("pkg", "1.0.0")})

            resp = await client.get(
                "/pkg",
                headers={
                    "If-None-Match": '"upstream-validator"',
                    "If-Modified-Since": "Wed, 01 Jan 2025 00:00:00 GMT",
                },
            )

            assert resp.status == 200
            sent = {k.lower(): v for k, v in upstream.request_headers[0].items()}
            assert "if-none-match" not in sent
            assert "if-modified-since" not in sent
        finally:
            await client.close()

    async def test_upstream_304_is_not_mislabeled_as_redirect(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit)
        try:
            upstream.raw_responses["pkg"] = b""
            upstream.response_status["pkg"] = 304

            resp = await client.get("/pkg")

            assert resp.status == 304
            assert "Location" not in resp.headers
        finally:
            await client.close()


class TestConstructorResourceLimits:
    @pytest.mark.parametrize(
        "field_name",
        [
            "tarball_max_buffer_bytes",
            "metadata_max_bytes",
            "pass_through_request_max_bytes",
            "pass_through_response_max_bytes",
            "upstream_timeout",
        ],
    )
    @pytest.mark.parametrize("value", [0, -1, float("nan"), float("inf")])
    def test_rejects_invalid_resource_limits(
        self,
        field_name: str,
        value: float,
        policy_engine: PolicyEngine,
        audit: AuditLogger,
    ) -> None:
        with pytest.raises(ValueError, match=field_name):
            NpmProxy(
                upstream="https://registry.npmjs.org",
                intel=_StubIntel(),
                policy=policy_engine,
                audit=audit,
                **{field_name: value},
            )


class TestArtifactStreaming:
    @pytest.mark.parametrize("verify_integrity", [True, False])
    async def test_connection_failure_returns_controlled_502(
        self,
        verify_integrity: bool,
        policy_engine: PolicyEngine,
        audit: AuditLogger,
    ) -> None:
        client, upstream = await _build(
            _StubIntel(), policy_engine, audit, verify_integrity=verify_integrity
        )
        try:
            path = await _prime_tarball(client, upstream)
            assert upstream.server is not None
            await upstream.server.close()

            response = await client.get(f"/{path}")

            assert response.status == 502
            assert (await response.json())["error"] == "upstream_unavailable"
        finally:
            await client.close()

    async def test_truncated_tarball_is_controlled_502_before_buffered_response(
        self, policy_engine: PolicyEngine, audit: AuditLogger
    ) -> None:
        client, upstream = await _build(_StubIntel(), policy_engine, audit, verify_integrity=True)
        try:
            path = await _prime_tarball(client, upstream)
            upstream.truncated_tarballs.add(path)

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
            path = await _prime_tarball(client, upstream)
            upstream.truncated_tarballs.add(path)

            response = await client.get(f"/{path}")

            assert response.status == 200
            with pytest.raises(aiohttp.ClientPayloadError):
                await response.read()
        finally:
            await client.close()
