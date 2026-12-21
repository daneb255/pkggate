"""npm registry proxy logic.

Handles two canonical request kinds (GET/HEAD only):

1. Metadata document (``GET /<pkg>`` or ``GET /@scope/<pkg>``):
   Fetches from upstream, then for each version in ``versions``:
     - checks threat intel
     - evaluates policy
   Versions whose policy decision is 'deny' are removed from the ``versions``
   map and the matching entries in ``time`` and ``dist-tags`` are cleaned up
   so the client never tries to resolve them.

2. Tarball (``GET /<pkg>/-/<file>-<ver>.tgz``):
   Re-evaluates policy as a final gate. If denied, returns 403 without
   streaming the body. Integrity of untouched tarballs is preserved, so
   lockfile-based installs keep working.

All other paths return 404 ``route_not_supported`` unless
``pass_through_enabled=True`` is set, in which case they are transparently
proxied. Write methods (POST/PUT/DELETE/PATCH) on canonical routes return
405 with ``Allow: GET, HEAD``. Upstream redirects are never followed; they
become a controlled 502 ``upstream_redirect``. Request and response headers
are filtered through explicit allowlists — sensitive headers such as
Authorization, Cookie, X-Api-Key, Set-Cookie, and Location are never forwarded.
Client conditional headers are not forwarded, and transformed metadata does
not inherit upstream cache validators.
"""

from __future__ import annotations

import json
import logging
import math
import re
from typing import Any
from urllib.parse import quote, unquote, urlparse

import aiohttp
from aiohttp import web
from cachetools import TTLCache

from .._http import ResponseTooLargeError, read_bounded_body
from ..audit import AuditLogger
from ..intel import IntelSource
from ..intel._semver import SemVer
from ..intel._semver import parse as parse_semver
from ..policy import PolicyEngine
from ..policy.rules import Decision, EvalContext
from ..utils import parse_metadata_path, parse_tarball_path
from .integrity import Integrity, IntegrityMismatchError, parse_dist

log = logging.getLogger(__name__)

ECOSYSTEM = "npm"

# Explicit allowlists for headers forwarded to/from upstream.
# Anything not listed here is dropped — denylisting is not sufficient because
# new sensitive headers (Authorization, Cookie, X-Api-Key, Set-Cookie, Location,
# content-length, content-encoding, ...) must never leak in either direction.
_REQUEST_HEADER_ALLOWLIST = frozenset(
    {
        "accept",
        "content-type",
        "user-agent",
    }
)

_RESPONSE_HEADER_ALLOWLIST = frozenset(
    {
        "content-type",
        "etag",
        "last-modified",
        "cache-control",
        "expires",
        "vary",
        "date",
        "retry-after",
    }
)

_ALLOWED_METHODS = frozenset({"GET", "HEAD"})
_REDIRECT_STATUSES = frozenset({300, 301, 302, 303, 305, 307, 308})
_TRANSFORMED_METADATA_CACHE_HEADERS = frozenset(
    {"etag", "last-modified", "cache-control", "expires"}
)


class _UpstreamRedirectError(Exception):
    """Signal that version-metadata prefetch received an upstream redirect."""


class NpmProxy:
    def __init__(
        self,
        *,
        upstream: str,
        intel: IntelSource,
        policy: PolicyEngine,
        audit: AuditLogger,
        public_base_url: str = "http://127.0.0.1:8080",
        upstream_timeout: float = 30.0,
        verify_integrity: bool = True,
        tarball_max_buffer_bytes: int = 200 * 1024 * 1024,
        metadata_max_bytes: int = 16 * 1024 * 1024,
        pass_through_request_max_bytes: int = 1024 * 1024,
        pass_through_response_max_bytes: int = 16 * 1024 * 1024,
        pass_through_enabled: bool = False,
    ) -> None:
        for cap_name, cap in (
            ("tarball_max_buffer_bytes", tarball_max_buffer_bytes),
            ("metadata_max_bytes", metadata_max_bytes),
            ("pass_through_request_max_bytes", pass_through_request_max_bytes),
            ("pass_through_response_max_bytes", pass_through_response_max_bytes),
            ("upstream_timeout", upstream_timeout),
        ):
            if cap <= 0 or (isinstance(cap, float) and not math.isfinite(cap)):
                raise ValueError(f"{cap_name} must be finite and positive")
        self._upstream = upstream.rstrip("/")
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
            or "?" in public_base_url
            or "#" in public_base_url
        ):
            raise ValueError(
                "public_base_url must be an absolute HTTP(S) URL without "
                "credentials, params, query, or fragment"
            )
        self._public_base = public_base_url.rstrip("/")
        self._intel = intel
        self._policy = policy
        self._audit = audit
        self._timeout = aiohttp.ClientTimeout(total=upstream_timeout)
        self._verify_integrity = verify_integrity
        self._tarball_max_bytes = tarball_max_buffer_bytes
        self._metadata_max_bytes = metadata_max_bytes
        self._pass_through_request_max_bytes = pass_through_request_max_bytes
        self._pass_through_response_max_bytes = pass_through_response_max_bytes
        self._pass_through_enabled = pass_through_enabled
        self._metadata_cache: TTLCache[tuple[str, str], dict[str, Any]] = TTLCache(
            maxsize=50_000, ttl=3600
        )
        self._session: aiohttp.ClientSession | None = None

    async def startup(self) -> None:
        self._session = aiohttp.ClientSession(
            timeout=self._timeout, cookie_jar=aiohttp.DummyCookieJar()
        )

    async def shutdown(self) -> None:
        if self._session is not None:
            await self._session.close()

    # -- aiohttp entry point -------------------------------------------------

    async def handle(self, request: web.Request) -> web.StreamResponse:
        path = request.match_info.get("path", "")
        client_ip = request.remote

        tarball = parse_tarball_path("/" + path)
        if tarball is not None:
            canonical_path = _canonical_tarball_path(tarball.name, tarball.version)
            if not _raw_route_is_canonical(request, path, canonical_path=canonical_path):
                return _error_response("route_not_supported", status=404)
            if request.method not in _ALLOWED_METHODS:
                return _method_not_allowed_response()
            return await self._handle_tarball(request, tarball.name, tarball.version, client_ip)

        meta = parse_metadata_path("/" + path)
        if meta is not None:
            canonical_path = _canonical_metadata_path(meta)
            if not _raw_route_is_canonical(request, path, canonical_path=canonical_path):
                return _error_response("route_not_supported", status=404)
            if request.method not in _ALLOWED_METHODS:
                return _method_not_allowed_response()
            return await self._handle_metadata(request, meta, client_ip)

        if self._pass_through_enabled:
            return await self._pass_through(request, path)

        return _error_response("route_not_supported", status=404)

    # -- handlers ------------------------------------------------------------

    async def _handle_tarball(
        self,
        request: web.Request,
        name: str,
        version: str,
        client_ip: str | None,
    ) -> web.StreamResponse:
        metadata_required = self._verify_integrity or self._policy.manifest_required(ECOSYSTEM)
        metadata = self._metadata_cache.get((name, version))
        if metadata_required and metadata is None:
            try:
                metadata = await self._version_metadata(name, version)
            except _UpstreamRedirectError:
                return _error_response("upstream_redirect", status=502)
        verdict = await self._intel.check(ECOSYSTEM, name, version)
        decision = self._policy.evaluate(
            EvalContext(
                name=name,
                version=version,
                ecosystem=ECOSYSTEM,
                version_manifest=metadata,
                intel=verdict,
            )
        )
        await self._audit.log(
            ecosystem=ECOSYSTEM,
            name=name,
            version=version,
            decision=decision,
            request_kind="tarball",
            client_ip=client_ip,
        )
        if not decision.allow:
            _log_block("npm", name, version, decision)
            return _block_response(name, version, decision)

        # Denylist/allowlist and intel decisions take precedence over a
        # policy-only metadata failure. Integrity itself always needs metadata.
        if (
            metadata_required
            and metadata is None
            and (self._verify_integrity or decision.rule != "allowlist")
        ):
            decision = Decision.deny(
                "metadata_unavailable", "version metadata could not be fetched from npm"
            )
            await self._audit.log(
                ecosystem=ECOSYSTEM,
                name=name,
                version=version,
                decision=decision,
                request_kind="tarball",
                client_ip=client_ip,
            )
            return _block_response(name, version, decision, status=502)

        integrity = parse_dist(metadata.get("dist")) if metadata is not None else None
        if self._verify_integrity and integrity is None:
            decision = Decision.deny(
                "integrity_unavailable", "npm manifest provides no supported dist integrity hash"
            )
            await self._audit.log(
                ecosystem=ECOSYSTEM,
                name=name,
                version=version,
                decision=decision,
                request_kind="tarball",
                client_ip=client_ip,
            )
            return _block_response(name, version, decision, status=502)

        log.info("ALLOW  [npm] tarball %s@%s", name, version)
        url = f"{self._upstream}/{_canonical_tarball_path(name, version)}"
        return await self._stream_tarball(
            request,
            url,
            name=name,
            version=version,
            client_ip=client_ip,
            integrity=integrity if self._verify_integrity else None,
        )

    def _rewrite_tarball_url(self, url: object, *, name: str, version: str) -> str | None:
        """Map an upstream tarball URL onto this proxy without changing identity."""
        if not isinstance(url, str):
            return None
        try:
            parsed = urlparse(url)
            upstream = urlparse(self._upstream)
        except ValueError:
            return None
        if (
            parsed.scheme not in {"http", "https"}
            or parsed.netloc != upstream.netloc
            or parsed.params
            or parsed.query
            or parsed.fragment
        ):
            return None
        upstream_path = upstream.path.rstrip("/")
        path = parsed.path
        if upstream_path:
            if path != upstream_path and not path.startswith(upstream_path + "/"):
                return None
            path = path[len(upstream_path) :]
        try:
            path = unquote(path.lstrip("/"), errors="strict")
        except ValueError:
            return None
        ref = parse_tarball_path(path)
        if ref is None or ref.name != name or ref.version != version:
            return None
        return f"{self._public_base}/{_canonical_tarball_path(name, version)}"

    async def _version_metadata(self, name: str, version: str) -> dict[str, Any] | None:
        """Return a complete version manifest, fetching it on a cache miss."""
        key = (name, version)
        cached = self._metadata_cache.get(key)
        if cached is not None:
            return cached

        url = f"{self._upstream}/{_canonical_metadata_path(name)}"
        assert self._session is not None
        try:
            async with self._session.get(url, allow_redirects=False) as upstream:
                if upstream.status in _REDIRECT_STATUSES:
                    log.warning(
                        "npm metadata redirect for %s@%s (status=%d)",
                        name,
                        version,
                        upstream.status,
                    )
                    raise _UpstreamRedirectError
                if upstream.status != 200:
                    return None
                body = await read_bounded_body(upstream, self._metadata_max_bytes)
                doc = _parse_metadata(body, expected_name=name)
        except ResponseTooLargeError as exc:
            log.warning("npm metadata too large for %s@%s: %s", name, version, exc)
            return None
        except (TimeoutError, aiohttp.ClientError, ValueError, RecursionError) as exc:
            log.warning("npm metadata fetch failed for %s@%s: %s", name, version, exc)
            return None

        versions = doc["versions"]
        manifest = versions.get(version)
        if not isinstance(manifest, dict):
            return None
        metadata = dict(manifest)
        times = doc.get("time")
        published = times.get(version) if isinstance(times, dict) else None
        if isinstance(published, str):
            metadata["_published_at"] = published
        metadata["_metadata_complete"] = True
        self._metadata_cache[key] = metadata
        return metadata

    async def _stream_tarball(
        self,
        request: web.Request,
        url: str,
        *,
        name: str,
        version: str,
        client_ip: str | None,
        integrity: Integrity | None,
    ) -> web.StreamResponse:
        assert self._session is not None
        streaming: web.StreamResponse | None = None
        try:
            async with self._session.get(
                url,
                headers=_clean_request_headers(request.headers),
                allow_redirects=False,
            ) as upstream:
                if upstream.status in _REDIRECT_STATUSES:
                    log.warning(
                        "npm tarball redirect for %s@%s (status=%d)",
                        name,
                        version,
                        upstream.status,
                    )
                    return _error_response("upstream_redirect", status=502)
                headers = _clean_response_headers(upstream.headers)
                if integrity is None:
                    if request.method == "HEAD":
                        # StreamResponse.write() is unsafe for HEAD; return headers only.
                        return web.Response(status=upstream.status, headers=headers)
                    streaming = web.StreamResponse(status=upstream.status, headers=headers)
                    await streaming.prepare(request)
                    async for chunk in upstream.content.iter_chunked(64 * 1024):
                        await streaming.write(chunk)
                    await streaming.write_eof()
                    return streaming

                if upstream.status != 200:
                    body = await read_bounded_body(upstream, self._tarball_max_bytes)
                    return web.Response(status=upstream.status, headers=headers, body=body)

                chunks: list[bytes] = []
                size = 0
                async for chunk in upstream.content.iter_chunked(64 * 1024):
                    size += len(chunk)
                    if size > self._tarball_max_bytes:
                        decision = Decision.deny(
                            "file_too_large",
                            f"file exceeds {self._tarball_max_bytes} byte verification cap",
                        )
                        await self._audit.log(
                            ecosystem=ECOSYSTEM,
                            name=name,
                            version=version,
                            decision=decision,
                            request_kind="tarball",
                            client_ip=client_ip,
                        )
                        return _block_response(name, version, decision, status=502)
                    chunks.append(chunk)
                body = b"".join(chunks)
        except ResponseTooLargeError:
            return _error_response("upstream_response_too_large", status=413)
        except (TimeoutError, aiohttp.ClientError, OSError) as exc:
            log.warning("npm tarball upstream failed for %s@%s: %s", name, version, exc)
            if streaming is not None and streaming.prepared:
                streaming.force_close()
                if request.transport is not None:
                    request.transport.close()
                return streaming
            return _error_response("upstream_unavailable", status=502)

        try:
            integrity.verify(body)
        except IntegrityMismatchError as exc:
            decision = Decision.deny("integrity_mismatch", str(exc), source="npm_manifest")
            await self._audit.log(
                ecosystem=ECOSYSTEM,
                name=name,
                version=version,
                decision=decision,
                request_kind="tarball",
                client_ip=client_ip,
            )
            return _block_response(name, version, decision, status=502)

        return web.Response(status=upstream.status, headers=headers, body=body)

    async def _handle_metadata(
        self,
        request: web.Request,
        name: str,
        client_ip: str | None,
    ) -> web.Response:
        url = f"{self._upstream}/{_canonical_metadata_path(name)}"
        assert self._session is not None
        try:
            async with self._session.get(
                url,
                headers=_clean_request_headers(request.headers),
                allow_redirects=False,
            ) as upstream:
                if upstream.status in _REDIRECT_STATUSES:
                    log.warning("npm metadata redirect for %s (status=%d)", name, upstream.status)
                    return _error_response("upstream_redirect", status=502)
                headers = _clean_response_headers(upstream.headers)
                body = await read_bounded_body(upstream, self._metadata_max_bytes)
                if upstream.status != 200:
                    return web.Response(
                        status=upstream.status,
                        headers=headers,
                        body=body,
                    )
                doc = _parse_metadata(body, expected_name=name)
        except ResponseTooLargeError as exc:
            log.warning("npm metadata response too large for %s: %s", name, exc)
            return _error_response("upstream_response_too_large", status=413)
        except (TimeoutError, aiohttp.ClientError) as exc:
            log.warning("npm metadata fetch failed for %s: %s", name, exc)
            return _error_response("upstream_unavailable", status=502)
        except (ValueError, RecursionError) as exc:
            log.warning("npm returned invalid metadata for %s: %s", name, exc)
            return _error_response("invalid_upstream_response", status=502)

        filtered, blocked = await self._filter_metadata(doc, name, client_ip)
        body = json.dumps(filtered).encode("utf-8")

        headers = {
            key: value
            for key, value in headers.items()
            if key.lower() not in _TRANSFORMED_METADATA_CACHE_HEADERS
        }
        headers["content-type"] = "application/json"
        headers["x-pkggate-blocked-versions"] = str(blocked)

        return web.Response(status=200, headers=headers, body=body)

    async def _pass_through(self, request: web.Request, path: str) -> web.StreamResponse:
        url = f"{self._upstream}/{path}"
        assert self._session is not None
        try:
            body = (
                await read_bounded_body(request, self._pass_through_request_max_bytes)
                if request.can_read_body
                else None
            )
        except ResponseTooLargeError:
            return _error_response("request_too_large", status=413)

        try:
            async with self._session.request(
                request.method,
                url,
                headers=_clean_request_headers(request.headers),
                data=body,
                params=request.rel_url.query,
                allow_redirects=False,
            ) as upstream:
                if upstream.status in _REDIRECT_STATUSES:
                    log.warning(
                        "npm pass-through redirect for %s (status=%d)", path, upstream.status
                    )
                    return _error_response("upstream_redirect", status=502)
                content = await read_bounded_body(upstream, self._pass_through_response_max_bytes)
                return web.Response(
                    status=upstream.status,
                    headers=_clean_response_headers(upstream.headers),
                    body=content,
                )
        except ResponseTooLargeError:
            return _error_response("upstream_response_too_large", status=413)
        except (TimeoutError, aiohttp.ClientError) as exc:
            log.warning("npm pass-through fetch failed for %s: %s", path, exc)
            return _error_response("upstream_unavailable", status=502)

    # -- metadata filtering --------------------------------------------------

    async def _filter_metadata(
        self,
        doc: dict[str, Any],
        name: str,
        client_ip: str | None,
    ) -> tuple[dict[str, Any], int]:
        versions: dict[str, Any] = doc.get("versions") or {}
        times: dict[str, Any] = doc.get("time") or {}

        blocked_versions: list[str] = []

        for version, manifest in list(versions.items()):
            verdict = await self._intel.check(ECOSYSTEM, name, version)

            # Cache a complete manifest for direct tarball requests and stitch
            # the top-level publication timestamp into the version context.
            if isinstance(manifest, dict):
                manifest = dict(manifest)
                if isinstance(manifest.get("dist"), dict):
                    # Share only the sanitized dist block with the served document;
                    # internal context fields must never leak into registry metadata.
                    manifest["dist"] = dict(manifest["dist"])
                    versions[version]["dist"] = manifest["dist"]
                published = times.get(version)
                if isinstance(published, str):
                    manifest["_published_at"] = published
                manifest["_metadata_complete"] = True
                self._metadata_cache[(name, version)] = manifest

            ctx = EvalContext(
                name=name,
                version=version,
                ecosystem=ECOSYSTEM,
                version_manifest=manifest if isinstance(manifest, dict) else None,
                intel=verdict,
            )
            decision = self._policy.evaluate(ctx)

            if decision.allow and isinstance(manifest, dict):
                dist = manifest.get("dist")
                if isinstance(dist, dict) and "tarball" in dist:
                    rewritten = self._rewrite_tarball_url(
                        dist.get("tarball"), name=name, version=version
                    )
                    if rewritten is None:
                        decision = Decision.deny(
                            "invalid_tarball_url",
                            "tarball URL cannot be proxied for this package version",
                            source="npm_manifest",
                        )
                    else:
                        dist["tarball"] = rewritten

            await self._audit.log(
                ecosystem=ECOSYSTEM,
                name=name,
                version=version,
                decision=decision,
                request_kind="metadata",
                client_ip=client_ip,
            )

            if not decision.allow:
                _log_block("npm", name, version, decision)
                blocked_versions.append(version)

        if not blocked_versions:
            return doc, 0

        # Remove blocked versions from versions map and time map.
        for v in blocked_versions:
            versions.pop(v, None)
            times.pop(v, None)

        # Clean dist-tags pointing at removed versions. If 'latest' gets
        # removed, fall back to the highest remaining version by semver precedence.
        dist_tags: dict[str, Any] = doc.get("dist-tags") or {}
        for tag, v in list(dist_tags.items()):
            if v in blocked_versions:
                dist_tags.pop(tag, None)
        if "latest" not in dist_tags and versions:
            latest = _highest_semver(versions)
            if latest is not None:
                dist_tags["latest"] = latest

        doc["versions"] = versions
        doc["time"] = times
        doc["dist-tags"] = dist_tags
        log.info(
            "BLOCK  [npm] metadata %s: %d of %d version(s) removed — %s",
            name,
            len(blocked_versions),
            len(blocked_versions) + len(versions),
            blocked_versions,
        )
        return doc, len(blocked_versions)


# -- helpers ------------------------------------------------------------------


def _canonical_metadata_path(name: str) -> str:
    """Encode a validated name using npm's canonical scoped-metadata form."""
    return quote(name, safe="@")


def _canonical_tarball_path(name: str, version: str) -> str:
    """Build a tarball path only from validated identity components."""
    basename = name.rsplit("/", 1)[-1]
    filename = quote(f"{basename}-{version}.tgz", safe="")
    return f"{quote(name, safe='@/')}/-/{filename}"


def _raw_route_is_canonical(
    request: web.Request,
    path: str,
    *,
    canonical_path: str,
) -> bool:
    """Accept only the literal route or the exact encoding emitted by pkggate."""
    raw_path = request.rel_url.raw_path
    if raw_path.endswith(f"/{path}"):
        return True
    route = path.removesuffix("/")
    trailing_slash = path[len(route) :]
    encoded_suffix = f"/{canonical_path}{trailing_slash}"

    def normalize(value: str) -> str:
        return re.sub(r"%[0-9A-Fa-f]{2}", lambda match: match.group(0).upper(), value)

    return normalize(raw_path).endswith(normalize(encoded_suffix))


def _error_response(error: str, *, status: int) -> web.Response:
    return web.json_response({"error": error}, status=status)


def _parse_metadata(body: bytes, *, expected_name: str) -> dict[str, Any]:
    doc = json.loads(body)
    if not isinstance(doc, dict):
        raise ValueError("npm metadata must be a JSON object")
    if doc.get("name") != expected_name:
        raise ValueError("npm metadata name does not match the request")
    versions = doc.get("versions")
    if not isinstance(versions, dict) or not all(
        isinstance(manifest, dict) for manifest in versions.values()
    ):
        raise ValueError("npm metadata versions must be an object of manifests")
    for version, manifest in versions.items():
        if manifest.get("name") != expected_name or manifest.get("version") != version:
            raise ValueError("npm version manifest identity does not match the request")
    for field in ("time", "dist-tags"):
        if field in doc:
            value = doc[field]
            if not isinstance(value, dict) or not all(
                isinstance(item, str) for item in value.values()
            ):
                raise ValueError(f"npm metadata {field} must be an object of strings")
    return doc


def _block_response(
    name: str, version: str, decision: Decision, *, status: int = 403
) -> web.Response:
    body = {
        "error": "blocked_by_pkggate",
        "package": name,
        "version": version,
        "rule": decision.rule,
        "reason": decision.reason,
        "source": decision.source,
    }
    return web.json_response(body, status=status)


def _highest_semver(versions: dict[str, Any]) -> str | None:
    best: tuple[SemVer, str] | None = None
    for version in versions:
        if not isinstance(version, str):
            continue
        parsed = parse_semver(version)
        if parsed is not None and (best is None or parsed > best[0]):
            best = (parsed, version)
    return best[1] if best is not None else None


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


def _clean_request_headers(headers: Any) -> dict[str, str]:
    cleaned = {k: v for k, v in headers.items() if k.lower() in _REQUEST_HEADER_ALLOWLIST}
    # Do not relay client compression negotiation. The response allowlist drops
    # Content-Encoding, so unsupported encodings could otherwise deliver raw
    # compressed bytes as if they were identity-encoded.
    cleaned["accept-encoding"] = "identity"
    return cleaned


def _clean_response_headers(headers: Any) -> dict[str, str]:
    return {k: v for k, v in headers.items() if k.lower() in _RESPONSE_HEADER_ALLOWLIST}


def _method_not_allowed_response() -> web.Response:
    return web.json_response(
        {"error": "method_not_allowed"},
        status=405,
        headers={"Allow": "GET, HEAD"},
    )
