"""aiohttp application wiring.

Default intel source is the local OSV mirror. When the mirror cannot be
initialised (network blocked, disk full, etc.) the app falls back to the
live OSV API, honouring the fail-closed policy setting.
"""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path

from aiohttp import web

from . import __version__
from .audit import AuditLogger
from .config import Settings
from .intel import IntelSource, describe_intel
from .intel.composite import CompositeIntel
from .intel.mirror import OsvMirror
from .intel.osv import OsvIntel
from .policy import Policy, PolicyEngine, load_policy, policy_fingerprint
from .proxy import NpmProxy
from .proxy.pypi import PyPiProxy
from .ui.server import register_ui

log = logging.getLogger(__name__)

SETTINGS_KEY: web.AppKey[Settings] = web.AppKey("settings", Settings)
POLICY_KEY: web.AppKey[PolicyEngine] = web.AppKey("policy", PolicyEngine)
AUDIT_KEY: web.AppKey[AuditLogger] = web.AppKey("audit", AuditLogger)
INTEL_KEY: web.AppKey[IntelSource] = web.AppKey("intel", IntelSource)
PYPI_KEY: web.AppKey[PyPiProxy] = web.AppKey("pypi", PyPiProxy)
NPM_KEY: web.AppKey[NpmProxy] = web.AppKey("npm", NpmProxy)
POLICY_HOT_RELOAD_KEY: web.AppKey[asyncio.Task[None]] = web.AppKey(
    "policy_hot_reload_task", asyncio.Task
)


def _policy_file_signature(path: Path) -> tuple[int, int] | None:
    try:
        st = path.stat()
    except FileNotFoundError:
        return None
    return (st.st_mtime_ns, st.st_size)


def _load_policy_snapshot(path: Path) -> tuple[Policy, tuple[int, int] | None]:
    """Load policy and signature from the same stable file version."""
    for _ in range(3):
        before = _policy_file_signature(path)
        policy = load_policy(path)
        after = _policy_file_signature(path)
        if before == after:
            return policy, after
    raise RuntimeError(f"policy file changed repeatedly while loading: {path}")


async def _policy_hot_reload_loop(app: web.Application, last_sig: tuple[int, int] | None) -> None:
    settings: Settings = app[SETTINGS_KEY]
    engine: PolicyEngine = app[POLICY_KEY]
    path = settings.policy_file
    interval = settings.policy_hot_reload_interval_seconds

    while True:
        try:
            current_sig = _policy_file_signature(path)
            if current_sig != last_sig:
                if current_sig is None:
                    if last_sig is not None:
                        log.warning(
                            "policy file %s disappeared; keeping last known-good policy", path
                        )
                    last_sig = None
                else:
                    policy = load_policy(path)
                    intel: IntelSource = app[INTEL_KEY]
                    intel.set_fail_closed(policy.fail_closed)
                    intel.set_cache_ttl(policy.intel_cache_ttl)
                    engine.replace_policy(policy)
                    last_sig = current_sig
                    log.info("policy hot reload applied from %s", path)
        except Exception as exc:
            # Stat and parse failures are retryable; never terminate the watcher
            # or replace the last known-good policy with defaults.
            log.warning("policy hot reload check failed from %s: %s", path, exc)
        await asyncio.sleep(interval)


async def _health(request: web.Request) -> web.Response:
    """Health endpoint reporting true readiness.

    Returns HTTP 200 with status "ok" only when the intel source is not
    degraded. Otherwise returns HTTP 503 with status "degraded". Missing
    or unknown intel is always degraded.
    """
    app = request.app
    engine: PolicyEngine = app[POLICY_KEY]
    intel: IntelSource | None = app.get(INTEL_KEY)
    description = describe_intel(intel)
    degraded = description["degraded"]
    body = {
        "status": "degraded" if degraded else "ok",
        "version": __version__,
        "policy_sha256": policy_fingerprint(engine.policy),
        "intel": description,
    }
    return web.json_response(body, status=503 if degraded else 200)


async def _build_intel(
    settings: Settings, fail_closed: bool, *, cache_ttl: int = 3600
) -> IntelSource:
    """Build the intel source according to settings."""
    live: OsvIntel | None = None
    if settings.live_fallback_enabled or not settings.mirror_enabled:
        live = OsvIntel(
            api_url=settings.osv_api,
            timeout=settings.intel_timeout_seconds,
            fail_closed=fail_closed,
            cache_ttl=cache_ttl,
            response_max_bytes=settings.osv_response_max_bytes,
        )

    if not settings.mirror_enabled:
        assert live is not None  # enforced by the branch above
        return live

    mirror: OsvMirror | None = None
    try:
        mirror = OsvMirror(
            db_path=settings.mirror_db,
            bundles={"npm": settings.osv_bundle_npm, "PyPI": settings.osv_bundle_pypi},
            refresh_interval_seconds=settings.mirror_refresh_seconds,
            fail_closed=fail_closed,
            download_max_bytes=settings.osv_download_max_bytes,
            member_max_bytes=settings.osv_member_max_bytes,
            max_members=settings.osv_max_members,
            max_compression_ratio=settings.osv_max_compression_ratio,
            total_record_max_bytes=settings.osv_total_record_max_bytes,
        )
        await mirror.start()
    except Exception as exc:
        log.warning("mirror initialization failed (%s) - continuing with live API only", exc)
        if mirror is not None:
            await mirror.stop()
        if live is None:
            # Mirror was preferred but failed to start. Even when
            # live_fallback_enabled=false we must serve via live OSV, but we
            # mark it degraded so health checks and the UI tell the truth.
            live = OsvIntel(
                api_url=settings.osv_api,
                timeout=settings.intel_timeout_seconds,
                fail_closed=fail_closed,
                cache_ttl=cache_ttl,
                response_max_bytes=settings.osv_response_max_bytes,
                status_reason="mirror_startup_failed",
            )
        else:
            # Live was already built for fallback; mark it degraded too since
            # the preferred mirror is unavailable.
            live._status_reason = "mirror_startup_failed"
        return live

    return CompositeIntel(
        mirror=mirror,
        live=live,
        live_fallback_for_clean=settings.live_fallback_enabled,
    )


def build_app(settings: Settings) -> web.Application:
    policy, policy_sig = _load_policy_snapshot(settings.policy_file)
    engine = PolicyEngine(policy)
    audit = AuditLogger(settings.audit_log)

    app = web.Application()
    app[SETTINGS_KEY] = settings
    app[POLICY_KEY] = engine
    app[AUDIT_KEY] = audit
    app.router.add_get("/-/pkggate/health", _health)
    register_ui(app, settings=settings, policy=engine, audit=audit)

    async def _on_startup(app: web.Application) -> None:
        s: Settings = app[SETTINGS_KEY]
        intel = await _build_intel(
            s,
            fail_closed=engine.policy.fail_closed,
            cache_ttl=engine.policy.intel_cache_ttl,
        )
        app[INTEL_KEY] = intel

        if s.pypi_enabled:
            pypi = PyPiProxy(
                upstream_simple=s.pypi_upstream_simple,
                upstream_files=s.pypi_upstream_files,
                intel=intel,
                policy=app[POLICY_KEY],
                audit=app[AUDIT_KEY],
                public_base_url=s.pypi_public_base_url,
                upstream_timeout=s.upstream_timeout_seconds,
                verify_integrity=s.pypi_verify_integrity,
                tarball_max_buffer_bytes=s.pypi_max_buffer_bytes,
                simple_max_bytes=s.pypi_simple_max_bytes,
            )
            await pypi.startup()
            app[PYPI_KEY] = pypi
            pypi.register(app)

        npm = NpmProxy(
            upstream=s.upstream_npm,
            intel=intel,
            policy=app[POLICY_KEY],
            audit=app[AUDIT_KEY],
            public_base_url=s.npm_public_base_url,
            pass_through_enabled=s.npm_pass_through_enabled,
            upstream_timeout=s.upstream_timeout_seconds,
            verify_integrity=s.npm_verify_integrity,
            tarball_max_buffer_bytes=s.npm_max_buffer_bytes,
            metadata_max_bytes=s.npm_metadata_max_bytes,
            pass_through_request_max_bytes=s.npm_pass_through_request_max_bytes,
            pass_through_response_max_bytes=s.npm_pass_through_response_max_bytes,
        )
        await npm.startup()
        app[NPM_KEY] = npm
        # Register catch-all after PyPI routes so npm doesn't shadow /simple/.
        app.router.add_route("*", "/{path:.*}", npm.handle)
        log.info(
            "pkggate listening on %s:%d upstream_npm=%s pypi=%s mirror=%s live_fallback=%s",
            s.host,
            s.port,
            s.upstream_npm,
            s.pypi_enabled,
            s.mirror_enabled,
            s.live_fallback_enabled,
        )
        if s.policy_hot_reload_enabled:
            app[POLICY_HOT_RELOAD_KEY] = asyncio.create_task(
                _policy_hot_reload_loop(app, policy_sig), name="policy-hot-reload"
            )
            # Let the watcher reconcile edits made during potentially slow
            # intel startup before the application starts serving requests.
            await asyncio.sleep(0)

    async def _on_cleanup(app: web.Application) -> None:
        try:
            task: asyncio.Task[None] | None = app.get(POLICY_HOT_RELOAD_KEY)
            if task is not None:
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass
        finally:
            try:
                pypi = app.get(PYPI_KEY)
                if pypi is not None:
                    await pypi.shutdown()
            finally:
                try:
                    npm = app.get(NPM_KEY)
                    if npm is not None:
                        await npm.shutdown()
                finally:
                    intel = app.get(INTEL_KEY)
                    if intel is not None:
                        await intel.close()

    app.on_startup.append(_on_startup)
    app.on_cleanup.append(_on_cleanup)
    return app


async def run(settings: Settings) -> None:
    app = build_app(settings)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, host=settings.host, port=settings.port)
    await site.start()
    await asyncio.Event().wait()
