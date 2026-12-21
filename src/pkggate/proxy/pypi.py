"""PyPI proxy.

pip talks to the PEP 503 / PEP 691 "Simple repository" API. We expose two
routes:

1. ``GET /simple/<project>/`` — fetched from the upstream simple index in
   PEP 691 JSON form. Each file entry encodes a project version in its
   filename; we run intel + policy per version, drop denied files, rewrite
   surviving file URLs through this proxy so the second gate can fire, and
   harvest the SHA-256 hash from the response for later integrity checks.

2. ``GET /packages/<path>`` — the actual file fetch. We re-evaluate policy
   for the file's version (last gate before bytes leave the proxy) and
   verify the SHA-256 hash against the simple-index claim. Lockfile-driven
   installs that hit this route without first browsing the index trigger a
   one-shot lookup of the parent project's index to populate the hash cache.

The OSV ecosystem string is "PyPI" (case-sensitive — that's what OSV uses).
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

import aiohttp
from aiohttp import web
from cachetools import TTLCache
from packaging.utils import (
    InvalidSdistFilename,
    InvalidWheelFilename,
    canonicalize_name,
    parse_sdist_filename,
    parse_wheel_filename,
)

from .._http import ResponseTooLargeError, read_bounded_body
from ..audit import AuditLogger
from ..intel import IntelSource
from ..policy import PolicyEngine
from ..policy.rules import Decision, EvalContext

log = logging.getLogger(__name__)

ECOSYSTEM = "PyPI"

_SIMPLE_ACCEPT = "application/vnd.pypi.simple.v1+json"


@dataclass(frozen=True)
class _FileMetadata:
    project: str
    version: str
    sha256: str | None
    published_at: str | None


class PyPiProxy:
    """PyPI Simple-API proxy with policy and integrity gates."""

    def __init__(
        self,
        *,
        upstream_simple: str,
        upstream_files: str,
        intel: IntelSource,
        policy: PolicyEngine,
        audit: AuditLogger,
        public_base_url: str,
        upstream_timeout: float = 30.0,
        verify_integrity: bool = True,
        tarball_max_buffer_bytes: int = 200 * 1024 * 1024,
        simple_max_bytes: int = 16 * 1024 * 1024,
    ) -> None:
        for name, value in (
            ("tarball_max_buffer_bytes", tarball_max_buffer_bytes),
            ("simple_max_bytes", simple_max_bytes),
            ("upstream_timeout", upstream_timeout),
        ):
            if value <= 0 or (isinstance(value, float) and not math.isfinite(value)):
                raise ValueError(f"{name} must be finite and positive")
        self._upstream_simple = upstream_simple.rstrip("/") + "/"
        self._upstream_files = upstream_files.rstrip("/") + "/"
        self._intel = intel
        self._policy = policy
        self._audit = audit
        try:
            parsed_base = urlparse(public_base_url)
            _ = parsed_base.port
        except ValueError as exc:
            raise ValueError("public_base_url must be an absolute HTTP(S) URL") from exc
        if (
            parsed_base.scheme not in {"http", "https"}
            or not parsed_base.netloc
            or parsed_base.username is not None
            or parsed_base.password is not None
            or parsed_base.params
            or parsed_base.query
            or parsed_base.fragment
        ):
            raise ValueError(
                "public_base_url must be absolute HTTP(S) without credentials, "
                "params, query or fragment"
            )
        self._public_base = public_base_url.rstrip("/")
        self._timeout = aiohttp.ClientTimeout(total=upstream_timeout)
        self._verify_integrity = verify_integrity
        self._tarball_max_bytes = tarball_max_buffer_bytes
        self._simple_max_bytes = simple_max_bytes
        self._session: aiohttp.ClientSession | None = None
        # Exact upstream path -> metadata bound to a simple-index entry.
        self._file_cache: TTLCache[str, _FileMetadata] = TTLCache(maxsize=50_000, ttl=24 * 3600)

    async def startup(self) -> None:
        self._session = aiohttp.ClientSession(
            timeout=self._timeout,
            cookie_jar=aiohttp.DummyCookieJar(),
        )

    async def shutdown(self) -> None:
        if self._session is not None:
            await self._session.close()

    def register(self, app: web.Application) -> None:
        for path in ("/simple", "/simple/", "/packages"):
            app.router.add_route("*", path, self._not_found)
        for path, handler in (
            ("/simple/{project}", self.handle_simple),
            ("/simple/{project}/", self.handle_simple),
            ("/packages/{path:.*}", self.handle_file),
        ):
            app.router.add_get(path, handler)
            # Reserve PyPI prefixes for every method so the npm catch-all can
            # never receive an unsupported PyPI request, even in pass-through mode.
            app.router.add_route("*", path, self._method_not_allowed)
        app.router.add_route("*", "/simple/{tail:.*}", self._not_found)

    @staticmethod
    async def _method_not_allowed(_: web.Request) -> web.Response:
        return web.json_response(
            {"error": "method_not_allowed"},
            status=405,
            headers={"Allow": "GET, HEAD"},
        )

    @staticmethod
    async def _not_found(_: web.Request) -> web.Response:
        return web.json_response({"error": "route_not_supported"}, status=404)

    async def _audit_decision(
        self,
        *,
        project: str,
        version: str,
        decision: Decision,
        request_kind: str,
        client_ip: str | None,
    ) -> None:
        await self._audit.log(
            ecosystem=ECOSYSTEM,
            name=project,
            version=version,
            decision=decision,
            request_kind=request_kind,
            client_ip=client_ip,
        )

    # -- simple index --------------------------------------------------------

    async def handle_simple(self, request: web.Request) -> web.Response:
        project = canonicalize_name(request.match_info["project"])
        url = f"{self._upstream_simple}{project}/"
        assert self._session is not None
        try:
            async with self._session.get(
                url, headers={"accept": _SIMPLE_ACCEPT}, allow_redirects=False
            ) as resp:
                if 300 <= resp.status < 400:
                    # Never follow or forward upstream redirects: the Location
                    # target is untrusted and bypassed every gate above.
                    log.warning(
                        "pypi simple upstream redirect for %s: status=%d", project, resp.status
                    )
                    return _error_response("upstream_redirect", status=502)
                body = await read_bounded_body(resp, self._simple_max_bytes)
                if resp.status != 200:
                    return web.Response(
                        status=resp.status,
                        body=body,
                        headers={"content-type": resp.headers.get("content-type", "text/plain")},
                    )
                doc = _parse_simple(body)
        except ResponseTooLargeError as exc:
            log.warning("pypi simple response too large for %s: %s", project, exc)
            return _error_response("upstream_response_too_large", status=413)
        except (TimeoutError, aiohttp.ClientError) as exc:
            log.warning("pypi simple fetch failed for %s: %s", project, exc)
            return _error_response("upstream_unavailable", status=502)
        except (ValueError, RecursionError) as exc:
            log.warning("pypi returned invalid simple metadata for %s: %s", project, exc)
            return _error_response("invalid_upstream_response", status=502)

        filtered = await self._filter_simple(doc, project, request.remote)
        return web.Response(
            body=json.dumps(filtered).encode("utf-8"),
            content_type=_SIMPLE_ACCEPT,
        )

    async def _filter_simple(
        self, doc: dict[str, Any], project: str, client_ip: str | None
    ) -> dict[str, Any]:
        files: list[dict[str, Any]] = list(doc.get("files") or [])
        kept: list[dict[str, Any]] = []

        for entry in files:
            filename = entry.get("filename")
            version = (
                _version_from_filename(project, filename) if isinstance(filename, str) else None
            )
            if version is None:
                decision = Decision.deny(
                    "invalid_filename", "file identity does not match the requested project"
                )
                await self._audit_decision(
                    project=project,
                    version=filename if isinstance(filename, str) else "unknown",
                    decision=decision,
                    request_kind="simple_index",
                    client_ip=client_ip,
                )
                continue

            original = entry.get("url")
            path = _file_path(original) if isinstance(original, str) else None
            if path is None or not isinstance(original, str):
                decision = Decision.deny(
                    "invalid_file_url", "file URL cannot be proxied through pkggate"
                )
                await self._audit_decision(
                    project=project,
                    version=version,
                    decision=decision,
                    request_kind="simple_index",
                    client_ip=client_ip,
                )
                continue

            metadata = _metadata_from_entry(project, entry)
            if metadata is None:
                continue
            verdict = await self._intel.check(ECOSYSTEM, project, version)
            decision = self._policy.evaluate(
                EvalContext(
                    name=project,
                    version=version,
                    ecosystem=ECOSYSTEM,
                    version_manifest=_manifest_from_metadata(metadata),
                    intel=verdict,
                )
            )
            await self._audit_decision(
                project=project,
                version=version,
                decision=decision,
                request_kind="simple_index",
                client_ip=client_ip,
            )
            if not decision.allow:
                _log_block(ECOSYSTEM, project, version, decision)
                continue

            self._file_cache[path] = metadata
            rewritten = self._rewrite_file_url(original)
            if rewritten is None:
                continue
            entry = dict(entry)
            entry["url"] = rewritten
            # PEP 658 clients derive `.metadata` sidecar URLs from the artifact
            # URL. We do not proxy those sidecars, so do not advertise them:
            # clients fall back to the gated, hash-verified artifact instead.
            # Direct sidecar requests still fail closed during filename parsing.
            entry.pop("core-metadata", None)
            entry.pop("data-dist-info-metadata", None)
            kept.append(entry)

        blocked = len(files) - len(kept)
        if blocked:
            log.info(
                "BLOCK  [PyPI] simple %s: %d of %d file(s) removed",
                project,
                blocked,
                len(files),
            )
        out = dict(doc)
        out["files"] = kept
        return out

    def _rewrite_file_url(self, url: str) -> str | None:
        """Map an upstream file URL onto our /packages/ route.

        URLs from files.pythonhosted.org look like
        ``https://files.pythonhosted.org/packages/<hash>/<filename>``. We keep
        the path tail and serve via ``{public_base}/packages/<hash>/<filename>``
        so the second gate fires.
        """
        path = _file_path(url)
        if path is None:
            return None
        return f"{self._public_base}/{path}"

    # -- file fetch ----------------------------------------------------------

    async def handle_file(self, request: web.Request) -> web.StreamResponse:
        path = request.match_info["path"]
        full_path = "packages/" + path
        filename = path.rsplit("/", 1)[-1]
        client_ip = request.remote

        project, version = _parse_file_identity(filename)
        if project is None or version is None:
            decision = Decision.deny(
                "invalid_filename", "project and version cannot be parsed from the filename"
            )
            await self._audit_decision(
                project=filename,
                version="unknown",
                decision=decision,
                request_kind="file",
                client_ip=client_ip,
            )
            return _block_response(filename, "unknown", decision)

        project = canonicalize_name(project)
        metadata = self._file_cache.get(full_path)
        if metadata is None:
            await self._prefetch_file_metadata(project, version, full_path)
            metadata = self._file_cache.get(full_path)
        if metadata is None:
            decision = Decision.deny(
                "metadata_unavailable",
                "file is not bound to a matching simple-index entry",
            )
            await self._audit_decision(
                project=project,
                version=version,
                decision=decision,
                request_kind="file",
                client_ip=client_ip,
            )
            return _block_response(project, version, decision, status=502)

        verdict = await self._intel.check(ECOSYSTEM, project, version)
        decision = self._policy.evaluate(
            EvalContext(
                name=project,
                version=version,
                ecosystem=ECOSYSTEM,
                version_manifest=_manifest_from_metadata(metadata),
                intel=verdict,
            )
        )
        await self._audit_decision(
            project=project,
            version=version,
            decision=decision,
            request_kind="file",
            client_ip=client_ip,
        )
        if not decision.allow:
            _log_block(ECOSYSTEM, project, version, decision)
            return _block_response(project, version, decision)

        if self._verify_integrity and metadata.sha256 is None:
            decision = Decision.deny(
                "integrity_unavailable", "simple index provides no SHA-256 hash for this file"
            )
            await self._audit_decision(
                project=project,
                version=version,
                decision=decision,
                request_kind="file",
                client_ip=client_ip,
            )
            return _block_response(project, version, decision, status=502)

        log.info("ALLOW  [PyPI] file %s@%s", project, version)
        return await self._stream_file(
            request,
            full_path,
            expected_sha256=metadata.sha256 if self._verify_integrity else None,
            project=project,
            version=version,
            client_ip=client_ip,
        )

    async def _prefetch_file_metadata(self, project: str, version: str, full_path: str) -> None:
        """Bind a direct file request to its exact simple-index entry."""
        url = f"{self._upstream_simple}{project}/"
        assert self._session is not None
        try:
            async with self._session.get(
                url, headers={"accept": _SIMPLE_ACCEPT}, allow_redirects=False
            ) as resp:
                if resp.status != 200:
                    # 3xx included: fail closed rather than binding identity
                    # from an untrusted redirect target.
                    if 300 <= resp.status < 400:
                        log.warning(
                            "pypi metadata prefetch redirect for %s: status=%d",
                            project,
                            resp.status,
                        )
                    return
                body = await read_bounded_body(resp, self._simple_max_bytes)
                doc = _parse_simple(body)
        except ResponseTooLargeError as exc:
            log.warning("pypi metadata prefetch too large for %s: %s", project, exc)
            return
        except (TimeoutError, aiohttp.ClientError, ValueError, RecursionError) as exc:
            log.warning("pypi metadata prefetch failed for %s: %s", project, exc)
            return

        for entry in doc["files"]:
            metadata = _metadata_from_entry(project, entry)
            if metadata is None or metadata.version != version:
                continue
            original = entry.get("url")
            if not isinstance(original, str) or _file_path(original) != full_path:
                continue
            self._file_cache[full_path] = metadata
            return

    async def _stream_file(
        self,
        request: web.Request,
        path: str,
        *,
        expected_sha256: str | None,
        project: str | None = None,
        version: str | None = None,
        client_ip: str | None = None,
    ) -> web.StreamResponse:
        if self._verify_integrity and expected_sha256 is None:
            decision = Decision.deny(
                "integrity_unavailable", "no trusted SHA-256 claim is available"
            )
            if project and version:
                await self._audit_decision(
                    project=project,
                    version=version,
                    decision=decision,
                    request_kind="file",
                    client_ip=client_ip,
                )
            return _block_response(project or "unknown", version or "unknown", decision, status=502)

        url = f"{self._upstream_files}{path}"
        assert self._session is not None
        streaming: web.StreamResponse | None = None
        try:
            async with self._session.get(url, allow_redirects=False) as upstream:
                if 300 <= upstream.status < 400:
                    # Never follow or forward upstream redirects; the target has
                    # not been bound to a simple-index entry or hash-verified.
                    log.warning(
                        "pypi file upstream redirect for %s: status=%d", path, upstream.status
                    )
                    return _error_response("upstream_redirect", status=502)
                if upstream.status != 200:
                    body = await read_bounded_body(upstream, self._tarball_max_bytes)
                    return web.Response(status=upstream.status, body=body)

                if not self._verify_integrity:
                    headers = {
                        "content-type": upstream.headers.get(
                            "content-type", "application/octet-stream"
                        )
                    }
                    if request.method == "HEAD":
                        return web.Response(status=200, headers=headers)
                    streaming = web.StreamResponse(status=200, headers=headers)
                    await streaming.prepare(request)
                    async for chunk in upstream.content.iter_chunked(64 * 1024):
                        await streaming.write(chunk)
                    await streaming.write_eof()
                    return streaming

                cap = self._tarball_max_bytes
                chunks: list[bytes] = []
                size = 0
                async for chunk in upstream.content.iter_chunked(64 * 1024):
                    size += len(chunk)
                    if size > cap:
                        if project and version:
                            await self._audit.log(
                                ecosystem=ECOSYSTEM,
                                name=project,
                                version=version,
                                decision=Decision.deny(
                                    "file_too_large",
                                    f"file exceeds {cap} byte verification cap",
                                ),
                                request_kind="file",
                                client_ip=client_ip,
                            )
                        return web.json_response(
                            {"error": "blocked_by_pkggate", "reason": "file_too_large"},
                            status=502,
                        )
                    chunks.append(chunk)
                body = b"".join(chunks)
        except ResponseTooLargeError:
            return _error_response("upstream_response_too_large", status=413)
        except (TimeoutError, aiohttp.ClientError, OSError) as exc:
            log.warning("pypi file upstream failed for %s: %s", path, exc)
            if streaming is not None and streaming.prepared:
                # Headers are already sent: abort instead of framing a truncated
                # payload as a successful response.
                streaming.force_close()
                if request.transport is not None:
                    request.transport.close()
                return streaming
            return _error_response("upstream_unavailable", status=502)

        if expected_sha256 is not None:
            actual = hashlib.sha256(body).hexdigest()
            if actual.lower() != expected_sha256.lower():
                if project and version:
                    await self._audit.log(
                        ecosystem=ECOSYSTEM,
                        name=project,
                        version=version,
                        decision=Decision.deny(
                            "integrity_mismatch",
                            f"sha256 mismatch: expected {expected_sha256[:16]}…"
                            f", got {actual[:16]}…",
                            source="simple_index",
                        ),
                        request_kind="file",
                        client_ip=client_ip,
                    )
                log.warning(
                    "pypi integrity mismatch for %s: expected %s got %s",
                    path,
                    expected_sha256,
                    actual,
                )
                return web.json_response(
                    {
                        "error": "blocked_by_pkggate",
                        "rule": "integrity_mismatch",
                        "reason": "sha256 hash does not match simple-index claim",
                    },
                    status=502,
                )

        # aiohttp suppresses body bytes for HEAD; set the entity type explicitly
        # because its default Content-Type is only added when a body is allowed.
        return web.Response(status=200, body=body, content_type="application/octet-stream")


# -- helpers -----------------------------------------------------------------


def _error_response(error: str, *, status: int) -> web.Response:
    return web.json_response({"error": error}, status=status)


def _parse_simple(body: bytes) -> dict[str, Any]:
    doc = json.loads(body)
    if not isinstance(doc, dict):
        raise ValueError("PyPI Simple response must be a JSON object")
    files = doc.get("files")
    if not isinstance(files, list) or not all(isinstance(entry, dict) for entry in files):
        raise ValueError("PyPI Simple files must be an array of objects")
    if "name" in doc and not isinstance(doc["name"], str):
        raise ValueError("PyPI Simple name must be a string")
    if "meta" in doc and not isinstance(doc["meta"], dict):
        raise ValueError("PyPI Simple meta must be an object")
    return doc


def _log_block(ecosystem: str, name: str, version: str, decision: Decision) -> None:
    src = f" source={decision.source}" if decision.source else ""
    log.warning(
        "BLOCK  [%s] %s@%s rule=%s reason=%s%s",
        ecosystem,
        name,
        version,
        decision.rule,
        decision.reason,
        src,
    )


def _block_response(
    name: str, version: str, decision: Decision, *, status: int = 403
) -> web.Response:
    return web.json_response(
        {
            "error": "blocked_by_pkggate",
            "package": name,
            "version": version,
            "rule": decision.rule,
            "reason": decision.reason,
            "source": decision.source,
        },
        status=status,
    )


def _file_path(url: str) -> str | None:
    try:
        path = urlparse(url).path.lstrip("/")
    except ValueError:
        return None
    if not path.startswith("packages/") or len(path) <= len("packages/"):
        return None
    if any(part in {"", ".", ".."} for part in path.split("/")):
        return None
    return path


def _metadata_from_entry(project: str, entry: dict[str, Any]) -> _FileMetadata | None:
    filename = entry.get("filename")
    if not isinstance(filename, str):
        return None
    name, version = _parse_file_identity(filename)
    if name is None or version is None or canonicalize_name(name) != canonicalize_name(project):
        return None
    hashes = entry.get("hashes")
    sha256 = hashes.get("sha256") if isinstance(hashes, dict) else None
    if not isinstance(sha256, str):
        sha256 = None
    published_at = entry.get("upload-time")
    if not isinstance(published_at, str) or not published_at:
        published_at = None
    return _FileMetadata(
        project=canonicalize_name(name),
        version=version,
        sha256=sha256,
        published_at=published_at,
    )


def _manifest_from_metadata(metadata: _FileMetadata) -> dict[str, Any]:
    # PyPI's Simple API does not carry npm repository/lifecycle metadata.
    manifest: dict[str, Any] = {"_metadata_complete": False}
    if metadata.published_at is not None:
        manifest["_published_at"] = metadata.published_at
    return manifest


def _version_from_filename(project: str, filename: str) -> str | None:
    """Extract version from a wheel or sdist filename (PEP 427 / PEP 625)."""
    parsed = _parse_file_identity(filename)
    if parsed[0] is None:
        return None
    if canonicalize_name(parsed[0]) != canonicalize_name(project):
        # Filename doesn't match the project we're filtering — defensive.
        return None
    return parsed[1]


def _parse_file_identity(filename: str) -> tuple[str | None, str | None]:
    """Return (project, version) for a wheel or sdist, or (None, None)."""
    if filename.endswith(".whl"):
        try:
            name, version, *_ = parse_wheel_filename(filename)
            return name, str(version)
        except InvalidWheelFilename, ValueError:
            return None, None
    # parse_sdist_filename handles .tar.gz and .zip per PEP 625.
    try:
        name, version = parse_sdist_filename(filename)
        return name, str(version)
    except InvalidSdistFilename, ValueError:
        return None, None
