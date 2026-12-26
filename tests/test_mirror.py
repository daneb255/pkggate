import asyncio
import contextlib
import io
import json
import sqlite3
import threading
import zipfile
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import aiohttp
import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer

from pkggate.intel.mirror import OsvMirror, _iter_mal_records, _version_in_range


def _make_bundle(records: list[dict]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for r in records:
            zf.writestr(f"{r['id']}.json", json.dumps(r))
        # include a non-MAL record to prove filtering
        zf.writestr(
            "GHSA-aaaa-bbbb-cccc.json",
            json.dumps({"id": "GHSA-aaaa-bbbb-cccc", "affected": []}),
        )
    return buf.getvalue()


@pytest.fixture
def mirror_factory(tmp_path: Path) -> Iterator[Callable[[], OsvMirror]]:
    instances: list[OsvMirror] = []

    def factory() -> OsvMirror:
        mirror = OsvMirror(db_path=tmp_path / "mirror.db")
        instances.append(mirror)
        return mirror

    yield factory
    for mirror in instances:
        asyncio.run(mirror.stop())


@pytest.fixture
def mirror(mirror_factory: Callable[[], OsvMirror]) -> OsvMirror:
    bundle = _make_bundle(
        [
            {
                "id": "MAL-2024-88",
                "affected": [
                    {
                        "package": {"name": "passports-js", "ecosystem": "npm"},
                        "versions": ["0.0.1-security"],
                    }
                ],
            },
            {
                "id": "MAL-2025-47199",
                "affected": [
                    {
                        "package": {"name": "ngx-toastr", "ecosystem": "npm"},
                        "ranges": [
                            {
                                "type": "SEMVER",
                                "events": [
                                    {"introduced": "19.0.1"},
                                    {"last_affected": "19.0.2"},
                                ],
                            }
                        ],
                    }
                ],
            },
        ]
    )

    m = mirror_factory()
    from pkggate.intel.mirror import _iter_mal_records

    advisories = list(_iter_mal_records(bundle))
    m._replace("npm", advisories)
    return m


class TestExactMatch:
    def test_known_malicious(self, mirror: OsvMirror) -> None:
        v = mirror._check_sync("npm", "passports-js", "0.0.1-security")
        assert v.malicious is True
        assert v.advisory_id == "MAL-2024-88"

    def test_different_version_clean(self, mirror: OsvMirror) -> None:
        v = mirror._check_sync("npm", "passports-js", "1.0.0")
        assert v.malicious is False

    def test_unknown_package_clean(self, mirror: OsvMirror) -> None:
        v = mirror._check_sync("npm", "lodash", "4.17.21")
        assert v.malicious is False


class TestRangeMatch:
    def test_within_range_blocks(self, mirror: OsvMirror) -> None:
        v = mirror._check_sync("npm", "ngx-toastr", "19.0.2")
        assert v.malicious is True
        assert v.advisory_id == "MAL-2025-47199"

    def test_below_range_clean(self, mirror: OsvMirror) -> None:
        v = mirror._check_sync("npm", "ngx-toastr", "19.0.0")
        assert v.malicious is False

    def test_above_range_clean(self, mirror: OsvMirror) -> None:
        v = mirror._check_sync("npm", "ngx-toastr", "19.0.3")
        assert v.malicious is False


class TestRangeLogic:
    def test_open_introduced(self) -> None:
        assert _version_in_range("1.2.3", "0", None, None) is True

    def test_before_introduced(self) -> None:
        assert _version_in_range("1.0.0", "2.0.0", None, None) is False

    def test_after_fixed(self) -> None:
        assert _version_in_range("2.0.0", "1.0.0", "2.0.0", None) is False

    def test_at_last_affected(self) -> None:
        assert _version_in_range("1.5.0", "1.0.0", None, "1.5.0") is True

    def test_beyond_last_affected(self) -> None:
        assert _version_in_range("1.6.0", "1.0.0", None, "1.5.0") is False

    def test_invalid_version(self) -> None:
        with pytest.raises(ValueError, match="invalid semver"):
            _version_in_range("not-a-version", "0", None, None)


class TestRefreshMetadata:
    """Tests for mirror refresh metadata tracking."""

    def test_refresh_count_tracking(self, mirror_factory: Callable[[], OsvMirror]) -> None:
        """Test that refresh count is tracked in metadata."""
        bundle = _make_bundle(
            [
                {
                    "id": "MAL-2024-88",
                    "affected": [
                        {
                            "package": {"name": "test-pkg", "ecosystem": "npm"},
                            "versions": ["1.0.0"],
                        }
                    ],
                }
            ]
        )

        m = mirror_factory()
        from pkggate.intel.mirror import _iter_mal_records

        advisories = list(_iter_mal_records(bundle))
        m._update_ecosystem("npm", advisories)

        # Check that refresh count was incremented
        with m._borrow() as conn:
            row = conn.execute(
                "SELECT refresh_count FROM ecosystem_refresh WHERE ecosystem = ?",
                ("npm",),
            ).fetchone()
            assert row is not None
            assert row[0] == 1

    def test_last_refresh_time_tracking(self, mirror_factory: Callable[[], OsvMirror]) -> None:
        """Test that last refresh time is stored."""
        bundle = _make_bundle(
            [
                {
                    "id": "MAL-2024-88",
                    "affected": [
                        {
                            "package": {"name": "test-pkg", "ecosystem": "npm"},
                            "versions": ["1.0.0"],
                        }
                    ],
                }
            ]
        )

        m = mirror_factory()
        from pkggate.intel.mirror import _iter_mal_records

        advisories = list(_iter_mal_records(bundle))
        m._update_ecosystem("npm", advisories)

        # Check that last_refresh_time was set
        last_time = m._get_last_refresh_time("npm")
        assert last_time is not None
        # Verify it's a valid ISO format datetime
        datetime.fromisoformat(last_time)

    def test_full_refresh_replaces_withdrawn_advisories(
        self, mirror_factory: Callable[[], OsvMirror]
    ) -> None:
        initial = {
            "id": "MAL-2024-88",
            "affected": [
                {
                    "package": {"name": "pkg-a", "ecosystem": "npm"},
                    "versions": ["1.0.0"],
                }
            ],
        }
        replacement = {
            "id": "MAL-2025-100",
            "affected": [
                {
                    "package": {"name": "pkg-b", "ecosystem": "npm"},
                    "versions": ["2.0.0"],
                }
            ],
        }
        m = mirror_factory()

        m._update_ecosystem("npm", [initial])
        assert m._check_sync("npm", "pkg-a", "1.0.0").malicious is True

        m._update_ecosystem("npm", [replacement])

        assert m._check_sync("npm", "pkg-a", "1.0.0").malicious is False
        assert m._check_sync("npm", "pkg-b", "2.0.0").malicious is True

    def test_identical_full_refreshes_do_not_duplicate_ranges(
        self, mirror_factory: Callable[[], OsvMirror]
    ) -> None:
        advisory = {
            "id": "MAL-2025-101",
            "affected": [
                {
                    "package": {"name": "pkg-a", "ecosystem": "npm"},
                    "versions": ["1.5.0"],
                    "ranges": [
                        {
                            "type": "SEMVER",
                            "events": [{"introduced": "1.0.0"}, {"fixed": "2.0.0"}],
                        }
                    ],
                }
            ],
        }
        m = mirror_factory()

        m._update_ecosystem("npm", [advisory])
        m._update_ecosystem("npm", [advisory])

        with m._borrow() as conn:
            count = conn.execute("SELECT COUNT(*) FROM mal_range").fetchone()[0]
        assert count == 1


class TestEcosystemRanges:
    @pytest.mark.parametrize("version", ["1.5rc1", "1.5.post1"])
    def test_pypi_ecosystem_ranges_use_pep440(
        self, mirror_factory: Callable[[], OsvMirror], version: str
    ) -> None:
        advisory = {
            "id": "MAL-2025-PYPI-RANGE",
            "affected": [
                {
                    "package": {"name": "demo", "ecosystem": "PyPI"},
                    "ranges": [
                        {
                            "type": "ECOSYSTEM",
                            "events": [{"introduced": "1.0"}, {"fixed": "2.0"}],
                        }
                    ],
                }
            ],
        }
        m = mirror_factory()
        m._update_ecosystem("PyPI", [advisory])

        verdict = m._check_sync("PyPI", "demo", version)

        assert verdict.malicious is True
        assert verdict.advisory_id == "MAL-2025-PYPI-RANGE"

    @pytest.mark.parametrize(
        "version,expected",
        [("1.5.0", True), ("2.5.0", False), ("3.5.0", True), ("4.5.0", False)],
    )
    def test_disjoint_semver_intervals_remain_separate(
        self, mirror_factory: Callable[[], OsvMirror], version: str, expected: bool
    ) -> None:
        advisory = {
            "id": "MAL-2025-DISJOINT",
            "affected": [
                {
                    "package": {"name": "demo", "ecosystem": "npm"},
                    "ranges": [
                        {
                            "type": "SEMVER",
                            "events": [
                                {"introduced": "1.0.0"},
                                {"fixed": "2.0.0"},
                                {"introduced": "3.0.0"},
                                {"fixed": "4.0.0"},
                            ],
                        }
                    ],
                }
            ],
        }
        m = mirror_factory()
        m._update_ecosystem("npm", [advisory])

        assert m._check_sync("npm", "demo", version).malicious is expected


class TestRefreshReadiness:
    async def test_partial_failure_marks_only_failed_ecosystem_unready(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        m = OsvMirror(
            db_path=tmp_path / "mirror.db",
            bundles={
                "npm": "https://example.invalid/npm.zip",
                "PyPI": "https://example.invalid/pypi.zip",
            },
        )

        async def fake_refresh(session: object, url: str, ecosystem: str) -> list[dict]:
            if ecosystem == "PyPI":
                raise OSError("bundle unavailable")
            return [
                {
                    "id": "MAL-2025-NPM",
                    "affected": [
                        {
                            "package": {"name": "demo", "ecosystem": "npm"},
                            "versions": ["1.0.0"],
                        }
                    ],
                }
            ]

        monkeypatch.setattr(m, "_refresh_full", fake_refresh)
        try:
            await m.refresh()

            assert m.is_ready("npm") is True
            assert m.is_ready("PyPI") is False
            verdict = await m.check("PyPI", "demo", "1.0.0")
            assert verdict.malicious is True
            assert verdict.reason == "intel_unavailable"
        finally:
            await m.stop()

    async def test_total_failure_raises_for_live_fallback(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        m = OsvMirror(
            db_path=tmp_path / "mirror.db",
            bundles={"npm": "https://example.invalid/npm.zip"},
        )

        async def fail_refresh(session: object, url: str, ecosystem: str) -> list[dict]:
            raise OSError("bundle unavailable")

        monkeypatch.setattr(m, "_refresh_full", fail_refresh)
        try:
            with pytest.raises(RuntimeError, match="npm"):
                await m.refresh()
            assert m.is_ready("npm") is False
        finally:
            await m.stop()


class TestBundleLimits:
    @pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf")])
    def test_constructor_rejects_non_finite_compression_ratio(
        self, tmp_path: Path, value: float
    ) -> None:
        with pytest.raises(ValueError, match="max_compression_ratio"):
            OsvMirror(db_path=tmp_path / "nan.db", max_compression_ratio=value)

    def test_rejects_too_many_members(self) -> None:
        bundle = _make_bundle([{"id": "MAL-1"}, {"id": "MAL-2"}])
        with pytest.raises(ValueError, match="member count"):
            list(_iter_mal_records(bundle, max_members=2))

    def test_rejects_oversized_member(self) -> None:
        bundle = _make_bundle([{"id": "MAL-1", "padding": "too large"}])
        with pytest.raises(ValueError, match="member size"):
            list(_iter_mal_records(bundle, member_max_bytes=8))

    def test_rejects_aggregate_record_budget(self) -> None:
        bundle = _make_bundle(
            [{"id": "MAL-1", "pad": "x" * 100}, {"id": "MAL-2", "pad": "y" * 100}]
        )
        # Each member fits the budget on its own; only the sum exceeds it.
        with pytest.raises(ValueError, match="aggregate"):
            list(_iter_mal_records(bundle, total_record_max_bytes=200))

    def test_rejects_excessive_compression_ratio(self) -> None:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("MAL-BOMB.json", json.dumps({"id": "MAL-BOMB", "pad": "a" * 10000}))
        with pytest.raises(ValueError, match="compression ratio"):
            list(_iter_mal_records(buf.getvalue(), max_compression_ratio=2.0))

    def test_malformed_mal_json_is_not_silently_skipped(self) -> None:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("MAL-BAD.json", b"{not-json")
        with pytest.raises(ValueError, match="invalid JSON"):
            list(_iter_mal_records(buf.getvalue()))

    async def test_download_cap(self, tmp_path: Path) -> None:
        bundle = _make_bundle([{"id": "MAL-1"}])

        async def handler(request: web.Request) -> web.Response:
            return web.Response(body=bundle)

        app = web.Application()
        app.router.add_get("/bundle", handler)
        server = TestServer(app)
        await server.start_server()
        mirror = OsvMirror(db_path=tmp_path / "limited.db", download_max_bytes=8)
        try:
            async with aiohttp.ClientSession() as session:
                with pytest.raises(ValueError, match="download"):
                    await mirror._refresh_full(session, str(server.make_url("/bundle")), "npm")
        finally:
            await mirror.stop()
            await server.close()


class TestMirrorLifecycle:
    def test_valid_malicious_range_wins_over_invalid_range_even_fail_open(
        self, tmp_path: Path
    ) -> None:
        invalid = {
            "id": "MAL-INVALID",
            "affected": [
                {
                    "package": {"name": "demo", "ecosystem": "npm"},
                    "ranges": [
                        {
                            "type": "SEMVER",
                            "events": [{"introduced": "not-a-version"}],
                        }
                    ],
                }
            ],
        }
        valid = {
            "id": "MAL-VALID",
            "affected": [
                {
                    "package": {"name": "demo", "ecosystem": "npm"},
                    "ranges": [
                        {
                            "type": "SEMVER",
                            "events": [{"introduced": "1.0.0"}, {"fixed": "2.0.0"}],
                        }
                    ],
                }
            ],
        }
        mirror = OsvMirror(db_path=tmp_path / "mirror.db", fail_closed=False)
        try:
            mirror._update_ecosystem("npm", [invalid, valid])

            match = mirror._check_sync("npm", "demo", "1.5.0")
            degraded = mirror._check_sync("npm", "demo", "3.0.0")

            assert match.malicious is True
            assert match.advisory_id == "MAL-VALID"
            assert degraded.malicious is False
            assert degraded.reason == "unknown"
        finally:
            asyncio.run(mirror.stop())

    async def test_check_after_stop_fails_promptly(self, tmp_path: Path) -> None:
        mirror = OsvMirror(db_path=tmp_path / "mirror.db")
        mirror._replace("npm", [])
        await mirror.stop()

        with pytest.raises(RuntimeError, match="closed"):
            await asyncio.wait_for(mirror.check("npm", "demo", "1.0.0"), timeout=0.2)

    def test_ready_cannot_be_set_after_close(self, tmp_path: Path) -> None:
        mirror = OsvMirror(db_path=tmp_path / "mirror.db")
        mirror._replace("npm", [])
        asyncio.run(mirror.stop())

        mirror._set_ready("npm", True)

        assert mirror.is_ready("npm") is False

    async def test_inflight_update_cannot_restore_ready_after_stop(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        mirror = OsvMirror(db_path=tmp_path / "mirror.db")
        original_set_ready = mirror._set_ready
        entered = threading.Event()
        release = threading.Event()

        def blocking_set_ready(ecosystem: str, ready: bool) -> None:
            entered.set()
            if not release.wait(timeout=2):
                raise RuntimeError("timed out waiting to finish update")
            original_set_ready(ecosystem, ready)

        monkeypatch.setattr(mirror, "_set_ready", blocking_set_ready)
        update = asyncio.create_task(asyncio.to_thread(mirror._update_ecosystem, "npm", []))
        stop: asyncio.Task[None] | None = None
        try:
            assert await asyncio.to_thread(entered.wait, 1)
            stop = asyncio.create_task(mirror.stop())
            await asyncio.sleep(0.05)
            release.set()
            await asyncio.wait_for(asyncio.gather(update, stop), timeout=2)

            assert mirror.is_ready("npm") is False
        finally:
            release.set()
            tasks = [update] + ([stop] if stop is not None else [])
            await asyncio.gather(*tasks, return_exceptions=True)


class TestSnapshotRace:
    def test_concurrent_commit_never_yields_clean(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A read overtaken by a commit must degrade, never answer CLEAN."""
        mirror = OsvMirror(db_path=tmp_path / "race.db")  # fail_closed=True
        paused = threading.Event()
        release = threading.Event()
        try:
            mirror._update_ecosystem("npm", [])
            real_borrow = mirror._borrow

            class _PausingConn:
                """Pause the reader right after its exact-advisory SELECT."""

                def __init__(self, conn: sqlite3.Connection) -> None:
                    self._conn = conn

                def execute(self, sql: str, params: tuple = ()) -> sqlite3.Cursor:
                    cursor = self._conn.execute(sql, params)
                    if "FROM mal_exact" in sql:
                        paused.set()
                        if not release.wait(timeout=5):
                            raise RuntimeError("timed out waiting to resume read")
                    return cursor

                def rollback(self) -> None:
                    self._conn.rollback()

            @contextlib.contextmanager
            def pausing_borrow() -> Iterator[_PausingConn]:
                with real_borrow() as conn:
                    yield _PausingConn(conn)

            monkeypatch.setattr(mirror, "_borrow", pausing_borrow)

            results: list[object] = []
            errors: list[BaseException] = []

            def read() -> None:
                try:
                    results.append(mirror._check_sync("npm", "demo", "1.0.0"))
                except BaseException as exc:  # pragma: no cover - failure path
                    errors.append(exc)

            reader = threading.Thread(target=read)
            reader.start()
            assert paused.wait(timeout=5)

            # Commit an exact-only advisory while the reader is paused between
            # its exact and range lookups on the older snapshot.
            mirror._update_ecosystem(
                "npm",
                [
                    {
                        "id": "MAL-RACE",
                        "affected": [
                            {
                                "package": {"name": "demo", "ecosystem": "npm"},
                                "versions": ["1.0.0"],
                            }
                        ],
                    }
                ],
            )
            release.set()
            reader.join(timeout=5)

            assert not errors
            assert len(results) == 1
            verdict = results[0]
            assert verdict.malicious is True  # type: ignore[attr-defined]
            assert verdict.reason in {"osv_malicious_advisory", "intel_unavailable"}  # type: ignore[attr-defined]

            # Once the race is over, the new snapshot is fully visible.
            followup = mirror._check_sync("npm", "demo", "1.0.0")
            assert followup.malicious is True
            assert followup.advisory_id == "MAL-RACE"
        finally:
            release.set()
            asyncio.run(mirror.stop())


class TestStructuralValidation:
    """Regression tests for review finding 1.

    A syntactically valid MAL record with wrong container/scalar types (e.g.
    ``"versions": "1.2.3"`` as a plain string) must be rejected before any
    snapshot commit: previously the string was iterated character by character,
    committed, and the ecosystem stayed ready, producing a false CLEAN.
    """

    def test_versions_string_is_rejected_and_degrades(self, tmp_path: Path) -> None:
        """The original false-CLEAN case from the review finding."""
        m = OsvMirror(db_path=tmp_path / "mirror.db")  # fail_closed=True
        try:
            record = {
                "id": "MAL-X",
                "affected": [
                    {
                        "package": {"name": "pkg", "ecosystem": "npm"},
                        "versions": "1.2.3",
                    }
                ],
            }
            with pytest.raises(ValueError, match="versions"):
                m._update_ecosystem("npm", [record])

            assert m.is_ready("npm") is False
            verdict = m._check_sync("npm", "pkg", "1.2.3")
            assert verdict.malicious is True
            assert verdict.reason == "intel_unavailable"
            # Nothing from the malformed record may be committed.
            with m._borrow() as conn:
                count = conn.execute(
                    "SELECT COUNT(*) FROM mal_exact WHERE ecosystem = 'npm'"
                ).fetchone()[0]
            assert count == 0
        finally:
            asyncio.run(m.stop())

    @pytest.mark.parametrize(
        "record",
        [
            pytest.param(["not-an-object"], id="record-not-a-dict"),
            pytest.param({"id": 123, "affected": []}, id="id-not-a-string"),
            pytest.param(
                {"id": "MAL-X", "affected": {"package": {"name": "pkg"}}},
                id="affected-not-a-list",
            ),
            pytest.param(
                {"id": "MAL-X", "affected": ["not-an-object"]},
                id="affected-entry-not-a-dict",
            ),
            pytest.param(
                {
                    "id": "MAL-X",
                    "affected": [{"package": ["pkg", "npm"], "versions": ["1.0.0"]}],
                },
                id="package-not-a-dict",
            ),
            pytest.param(
                {
                    "id": "MAL-X",
                    "affected": [
                        {"package": {"name": 123, "ecosystem": "npm"}, "versions": ["1.0.0"]}
                    ],
                },
                id="package-name-not-a-string",
            ),
            pytest.param(
                {
                    "id": "MAL-X",
                    "affected": [
                        {
                            "package": {"name": "pkg", "ecosystem": "npm"},
                            "versions": [1, 2, 3],
                        }
                    ],
                },
                id="versions-not-strings",
            ),
            pytest.param(
                {
                    "id": "MAL-X",
                    "affected": [
                        {
                            "package": {"name": "pkg", "ecosystem": "npm"},
                            "ranges": "SEMVER",
                        }
                    ],
                },
                id="ranges-not-a-list",
            ),
            pytest.param(
                {
                    "id": "MAL-X",
                    "affected": [
                        {
                            "package": {"name": "pkg", "ecosystem": "npm"},
                            "ranges": ["not-an-object"],
                        }
                    ],
                },
                id="range-not-a-dict",
            ),
            pytest.param(
                {
                    "id": "MAL-X",
                    "affected": [
                        {
                            "package": {"name": "pkg", "ecosystem": "npm"},
                            "ranges": [{"type": ["SEMVER"], "events": []}],
                        }
                    ],
                },
                id="range-type-not-a-string",
            ),
            pytest.param(
                {
                    "id": "MAL-X",
                    "affected": [
                        {
                            "package": {"name": "pkg", "ecosystem": "npm"},
                            "ranges": [{"type": "SEMVER", "events": {"introduced": "1.0.0"}}],
                        }
                    ],
                },
                id="events-not-a-list",
            ),
            pytest.param(
                {
                    "id": "MAL-X",
                    "affected": [
                        {
                            "package": {"name": "pkg", "ecosystem": "npm"},
                            "ranges": [{"type": "SEMVER", "events": ["not-an-object"]}],
                        }
                    ],
                },
                id="event-not-a-dict",
            ),
            pytest.param(
                {
                    "id": "MAL-X",
                    "affected": [
                        {
                            "package": {"name": "pkg", "ecosystem": "npm"},
                            "ranges": [{"type": "SEMVER", "events": [{"introduced": 1}]}],
                        }
                    ],
                },
                id="event-value-not-a-string",
            ),
        ],
    )
    def test_wrong_container_or_scalar_types_are_rejected(
        self, tmp_path: Path, record: object
    ) -> None:
        m = OsvMirror(db_path=tmp_path / "mirror.db")
        try:
            with pytest.raises(ValueError):
                m._update_ecosystem("npm", [record])  # type: ignore[list-item]
            assert m.is_ready("npm") is False
        finally:
            asyncio.run(m.stop())

    def test_failed_direct_update_leaves_no_previous_snapshot_ready(self, tmp_path: Path) -> None:
        """A failed update must roll back AND mark the ecosystem unready."""
        m = OsvMirror(db_path=tmp_path / "mirror.db")  # fail_closed=True
        try:
            valid = {
                "id": "MAL-OK",
                "affected": [
                    {
                        "package": {"name": "pkg", "ecosystem": "npm"},
                        "versions": ["1.0.0"],
                    }
                ],
            }
            m._update_ecosystem("npm", [valid])
            assert m.is_ready("npm") is True
            assert m._check_sync("npm", "pkg", "1.0.0").malicious is True

            bad = {
                "id": "MAL-X",
                "affected": [
                    {
                        "package": {"name": "pkg", "ecosystem": "npm"},
                        "versions": "1.2.3",
                    }
                ],
            }
            with pytest.raises(ValueError, match="versions"):
                m._update_ecosystem("npm", [bad])

            # The previous snapshot must not stay ready after the failed update.
            assert m.is_ready("npm") is False
            verdict = m._check_sync("npm", "pkg", "1.0.0")
            assert verdict.malicious is True
            assert verdict.reason == "intel_unavailable"
            # ...but the rollback preserved the previously committed rows.
            with m._borrow() as conn:
                row = conn.execute(
                    "SELECT advisory FROM mal_exact"
                    " WHERE ecosystem = 'npm' AND package = 'pkg' AND version = '1.0.0'"
                ).fetchone()
            assert row is not None
            assert row[0] == "MAL-OK"
        finally:
            asyncio.run(m.stop())

    async def test_refresh_with_malformed_record_degrades_instead_of_false_clean(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """End-to-end: a malformed record coming through refresh() must fail
        the ecosystem, not commit a snapshot that answers CLEAN."""
        m = OsvMirror(
            db_path=tmp_path / "mirror.db",
            bundles={"npm": "https://example.invalid/npm.zip"},
        )

        async def fake_refresh(session: object, url: str, ecosystem: str) -> list[dict]:
            return [
                {
                    "id": "MAL-X",
                    "affected": [
                        {
                            "package": {"name": "pkg", "ecosystem": "npm"},
                            "versions": "1.2.3",
                        }
                    ],
                }
            ]

        monkeypatch.setattr(m, "_refresh_full", fake_refresh)
        try:
            with pytest.raises(RuntimeError, match="npm"):
                await m.refresh()
            assert m.is_ready("npm") is False
            verdict = await m.check("npm", "pkg", "1.2.3")
            assert verdict.malicious is True
            assert verdict.reason == "intel_unavailable"
        finally:
            await m.stop()

    def test_valid_records_are_still_accepted(self, tmp_path: Path) -> None:
        """Guard against over-strict validation: well-formed OSV records,
        including other-ecosystem entries and untouched extra fields, must
        keep working with existing SEMVER/ECOSYSTEM behavior."""
        m = OsvMirror(db_path=tmp_path / "mirror.db")
        try:
            record = {
                "id": "MAL-VALID",
                "severity": [{"type": "CVSS_V3", "score": "9.8"}],
                "affected": [
                    {
                        "package": {"name": "pkg", "ecosystem": "npm"},
                        "versions": ["1.0.0"],
                        "ranges": [
                            {
                                "type": "SEMVER",
                                "events": [{"introduced": "1.0.0"}, {"fixed": "2.0.0"}],
                            }
                        ],
                    },
                    {
                        # Other-ecosystem entries are still skipped, not fatal.
                        "package": {"name": "other", "ecosystem": "PyPI"},
                        "versions": ["3.0"],
                    },
                ],
            }
            m._update_ecosystem("npm", [record])

            assert m.is_ready("npm") is True
            exact = m._check_sync("npm", "pkg", "1.0.0")
            assert exact.malicious is True
            assert exact.advisory_id == "MAL-VALID"
            assert m._check_sync("npm", "pkg", "1.5.0").malicious is True
            assert m._check_sync("npm", "pkg", "2.0.0").malicious is False
            assert m._check_sync("npm", "other", "3.0").malicious is False
        finally:
            asyncio.run(m.stop())

    def test_replace_also_rejects_malformed_records(self, tmp_path: Path) -> None:
        """The legacy _replace path must validate and degrade identically."""
        m = OsvMirror(db_path=tmp_path / "mirror.db")
        try:
            m._replace(
                "npm",
                [
                    {
                        "id": "MAL-OK",
                        "affected": [
                            {
                                "package": {"name": "pkg", "ecosystem": "npm"},
                                "versions": ["1.0.0"],
                            }
                        ],
                    }
                ],
            )
            assert m.is_ready("npm") is True

            with pytest.raises(ValueError, match="versions"):
                m._replace(
                    "npm",
                    [
                        {
                            "id": "MAL-X",
                            "affected": [
                                {
                                    "package": {"name": "pkg", "ecosystem": "npm"},
                                    "versions": "1.2.3",
                                }
                            ],
                        }
                    ],
                )
            assert m.is_ready("npm") is False
            verdict = m._check_sync("npm", "pkg", "1.0.0")
            assert verdict.reason == "intel_unavailable"
        finally:
            asyncio.run(m.stop())


class TestParsingOffload:
    async def test_bundle_parsing_runs_in_worker_thread_and_spools(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import pkggate.intel.mirror as mirror_module

        records = [
            {
                "id": f"MAL-2024-{i:04d}",
                "affected": [
                    {
                        "package": {"name": f"pkg-{i}", "ecosystem": "npm"},
                        "versions": ["1.0.0"],
                    }
                ],
            }
            for i in range(50)
        ]
        bundle = _make_bundle(records)

        async def handler(request: web.Request) -> web.Response:
            return web.Response(body=bundle)

        app = web.Application()
        app.router.add_get("/bundle", handler)
        server = TestServer(app)
        await server.start_server()

        loop_thread = threading.get_ident()
        parse_threads: list[int] = []
        original_iter = mirror_module._iter_mal_records

        def tracking_iter(source: object, **kwargs: object) -> object:
            parse_threads.append(threading.get_ident())
            return original_iter(source, **kwargs)  # type: ignore[arg-type]

        monkeypatch.setattr(mirror_module, "_iter_mal_records", tracking_iter)

        mirror = OsvMirror(db_path=tmp_path / "spool.db")
        try:
            async with aiohttp.ClientSession() as session:
                advisories = await mirror._refresh_full(
                    session, str(server.make_url("/bundle")), "npm"
                )
            try:
                assert len(advisories) == len(records)
                assert [r["id"] for r in advisories] == [r["id"] for r in records]
                assert parse_threads, "parser was never invoked"
                assert all(t != loop_thread for t in parse_threads)
            finally:
                advisories.close()
        finally:
            await mirror.stop()
            await server.close()


def _npm_advisory(pkg: str, version: str, adv_id: str = "MAL-2025-1") -> dict:
    return {
        "id": adv_id,
        "affected": [{"package": {"name": pkg, "ecosystem": "npm"}, "versions": [version]}],
    }


def _set_refresh_timestamp(mirror: OsvMirror, ecosystem: str, value: str) -> None:
    with mirror._writer_lock:
        assert mirror._writer is not None
        mirror._writer.execute(
            "UPDATE ecosystem_refresh SET last_refresh_time = ? WHERE ecosystem = ?",
            (value, ecosystem),
        )
        mirror._writer.commit()


class TestStartupSnapshotReuse:
    """start() serves fresh persisted snapshots instead of re-downloading."""

    async def test_fresh_persisted_snapshot_is_served_without_download(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        m = OsvMirror(
            db_path=tmp_path / "mirror.db",
            bundles={"npm": "https://example.invalid/npm.zip"},
        )
        m._update_ecosystem("npm", [_npm_advisory("demo", "1.0.0")])
        calls: list[str] = []

        async def fake_refresh(session: object, url: str, ecosystem: str) -> list[dict]:
            calls.append(ecosystem)
            return [_npm_advisory("other", "2.0.0", "MAL-2025-2")]

        monkeypatch.setattr(m, "_refresh_full", fake_refresh)
        try:
            await m.start()
            assert calls == []
            assert m.is_ready("npm") is True
            verdict = await m.check("npm", "demo", "1.0.0")
            assert verdict.malicious is True
            assert verdict.reason == "osv_malicious_advisory"
            # The persisted snapshot is served, not a downloaded replacement.
            assert (await m.check("npm", "other", "2.0.0")).malicious is False
        finally:
            await m.stop()

    async def test_stale_persisted_snapshot_is_refreshed_at_startup(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        m = OsvMirror(
            db_path=tmp_path / "mirror.db",
            bundles={"npm": "https://example.invalid/npm.zip"},
            refresh_interval_seconds=3600,
        )
        m._update_ecosystem("npm", [_npm_advisory("old-pkg", "1.0.0")])
        stale = (datetime.now(UTC) - timedelta(seconds=2 * 3600)).isoformat()
        _set_refresh_timestamp(m, "npm", stale)
        calls: list[str] = []

        async def fake_refresh(session: object, url: str, ecosystem: str) -> list[dict]:
            calls.append(ecosystem)
            return [_npm_advisory("new-pkg", "2.0.0", "MAL-2025-2")]

        monkeypatch.setattr(m, "_refresh_full", fake_refresh)
        try:
            await m.start()
            assert calls == ["npm"]
            assert (await m.check("npm", "new-pkg", "2.0.0")).malicious is True
            assert (await m.check("npm", "old-pkg", "1.0.0")).malicious is False
        finally:
            await m.stop()

    async def test_unparseable_refresh_timestamp_is_treated_as_stale(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        m = OsvMirror(
            db_path=tmp_path / "mirror.db",
            bundles={"npm": "https://example.invalid/npm.zip"},
        )
        m._update_ecosystem("npm", [_npm_advisory("demo", "1.0.0")])
        _set_refresh_timestamp(m, "npm", "not-a-timestamp")
        calls: list[str] = []

        async def fake_refresh(session: object, url: str, ecosystem: str) -> list[dict]:
            calls.append(ecosystem)
            return [_npm_advisory("demo", "1.0.0")]

        monkeypatch.setattr(m, "_refresh_full", fake_refresh)
        try:
            await m.start()
            assert calls == ["npm"]
        finally:
            await m.stop()

    async def test_startup_total_failure_without_snapshot_raises(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        m = OsvMirror(
            db_path=tmp_path / "mirror.db",
            bundles={"npm": "https://example.invalid/npm.zip"},
        )

        async def fail_refresh(session: object, url: str, ecosystem: str) -> list[dict]:
            raise OSError("bundle unavailable")

        monkeypatch.setattr(m, "_refresh_full", fail_refresh)
        try:
            with pytest.raises(RuntimeError, match="npm"):
                await m.start()
            assert m.is_ready("npm") is False
        finally:
            await m.stop()

    async def test_startup_refresh_failure_keeps_fresh_snapshot_servable(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        m = OsvMirror(
            db_path=tmp_path / "mirror.db",
            bundles={
                "npm": "https://example.invalid/npm.zip",
                "PyPI": "https://example.invalid/pypi.zip",
            },
        )
        m._update_ecosystem("npm", [_npm_advisory("demo", "1.0.0")])
        calls: list[str] = []

        async def fail_refresh(session: object, url: str, ecosystem: str) -> list[dict]:
            calls.append(ecosystem)
            raise OSError("bundle unavailable")

        monkeypatch.setattr(m, "_refresh_full", fail_refresh)
        try:
            # PyPI has no persisted snapshot and fails to refresh; the fresh
            # npm snapshot must keep the mirror up instead of raising.
            await m.start()
            assert calls == ["PyPI"]
            assert m.is_ready("npm") is True
            assert m.is_ready("PyPI") is False
            assert (await m.check("npm", "demo", "1.0.0")).malicious is True
        finally:
            await m.stop()

    async def test_background_loop_refreshes_when_snapshot_becomes_stale(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        m = OsvMirror(
            db_path=tmp_path / "mirror.db",
            bundles={"npm": "https://example.invalid/npm.zip"},
            refresh_interval_seconds=1,
        )
        m._update_ecosystem("npm", [_npm_advisory("demo", "1.0.0")])
        calls: list[str] = []

        async def fake_refresh(session: object, url: str, ecosystem: str) -> list[dict]:
            calls.append(ecosystem)
            return [_npm_advisory("demo", "1.0.0")]

        monkeypatch.setattr(m, "_refresh_full", fake_refresh)
        try:
            await m.start()
            assert calls == []
            for _ in range(100):
                if calls:
                    break
                await asyncio.sleep(0.05)
            assert calls == ["npm"]
            assert m.is_ready("npm") is True
        finally:
            await m.stop()

    async def test_refresh_subset_leaves_other_ecosystems_untouched(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        m = OsvMirror(
            db_path=tmp_path / "mirror.db",
            bundles={
                "npm": "https://example.invalid/npm.zip",
                "PyPI": "https://example.invalid/pypi.zip",
            },
        )
        calls: list[str] = []

        async def fake_refresh(session: object, url: str, ecosystem: str) -> list[dict]:
            calls.append(ecosystem)
            return [_npm_advisory("demo", "1.0.0")]

        monkeypatch.setattr(m, "_refresh_full", fake_refresh)
        try:
            await m.refresh(["npm"])
            assert calls == ["npm"]
            assert m.is_ready("npm") is True
            assert m.is_ready("PyPI") is False
            assert m._get_last_refresh_time("PyPI") is None
        finally:
            await m.stop()

    async def test_refresh_rejects_unknown_ecosystem(self, tmp_path: Path) -> None:
        m = OsvMirror(
            db_path=tmp_path / "mirror.db",
            bundles={"npm": "https://example.invalid/npm.zip"},
        )
        try:
            with pytest.raises(ValueError, match="unknown mirror ecosystems"):
                await m.refresh(["nope"])
        finally:
            await m.stop()

    async def test_restart_serves_persisted_snapshot_without_network(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        db = tmp_path / "mirror.db"
        bundles = {"npm": "https://example.invalid/npm.zip"}
        first = OsvMirror(db_path=db, bundles=bundles)

        async def fake_refresh(session: object, url: str, ecosystem: str) -> list[dict]:
            return [_npm_advisory("demo", "1.0.0")]

        monkeypatch.setattr(first, "_refresh_full", fake_refresh)
        await first.start()
        assert first.is_ready("npm") is True
        await first.stop()

        # Simulate a restart: a new instance on the same database file must
        # serve the persisted snapshot without downloading again.
        second = OsvMirror(db_path=db, bundles=bundles)
        calls: list[str] = []

        async def fail_refresh(session: object, url: str, ecosystem: str) -> list[dict]:
            calls.append(ecosystem)
            raise OSError("network must not be used for a fresh snapshot")

        monkeypatch.setattr(second, "_refresh_full", fail_refresh)
        try:
            await second.start()
            assert calls == []
            assert second.is_ready("npm") is True
            assert (await second.check("npm", "demo", "1.0.0")).malicious is True
        finally:
            await second.stop()

    def test_schema_wipe_clears_refresh_metadata(self, tmp_path: Path) -> None:
        db = tmp_path / "mirror.db"
        m = OsvMirror(db_path=db, bundles={"npm": "https://example.invalid/npm.zip"})
        m._update_ecosystem("npm", [_npm_advisory("demo", "1.0.0")])
        asyncio.run(m.stop())

        conn = sqlite3.connect(db)
        try:
            conn.execute("UPDATE meta SET value = '0' WHERE key = 'schema_version'")
            conn.commit()
        finally:
            conn.close()

        wiped = OsvMirror(db_path=db, bundles={"npm": "https://example.invalid/npm.zip"})
        try:
            # A wiped snapshot must never look fresh: no timestamp, no rows.
            assert wiped._get_last_refresh_time("npm") is None
            with wiped._borrow() as read:
                count = read.execute("SELECT COUNT(*) FROM mal_exact").fetchone()[0]
            assert count == 0
        finally:
            asyncio.run(wiped.stop())
