from __future__ import annotations

import asyncio
import contextlib
import io
import json
import logging
import math
import queue
import sqlite3
import tempfile
import threading
import zipfile
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, BinaryIO, TextIO, cast

import aiohttp
from packaging.version import InvalidVersion, Version

from . import CLEAN, UNKNOWN, Verdict
from ._semver import SemVer
from ._semver import parse as parse_semver

log = logging.getLogger(__name__)
DEFAULT_NPM_BUNDLE = "https://storage.googleapis.com/osv-vulnerabilities/npm/all.zip"
DEFAULT_PYPI_BUNDLE = "https://storage.googleapis.com/osv-vulnerabilities/PyPI/all.zip"
DEFAULT_DOWNLOAD_MAX_BYTES = 2 * 1024**3
DEFAULT_MEMBER_MAX_BYTES = 64 * 1024**2
DEFAULT_MAX_MEMBERS = 1_000_000
DEFAULT_MAX_COMPRESSION_RATIO = 1000.0
DEFAULT_TOTAL_RECORD_MAX_BYTES = 2 * 1024**3
_SCHEMA_VERSION = "4"
_SCHEMA = """
CREATE TABLE IF NOT EXISTS mal_exact (
    ecosystem TEXT NOT NULL,
    package   TEXT NOT NULL,
    version   TEXT NOT NULL,
    advisory  TEXT NOT NULL,
    PRIMARY KEY (ecosystem, package, version, advisory)
);
CREATE INDEX IF NOT EXISTS idx_mal_exact_pkg ON mal_exact(ecosystem, package);

CREATE TABLE IF NOT EXISTS mal_range (
    ecosystem     TEXT NOT NULL,
    package       TEXT NOT NULL,
    range_type    TEXT NOT NULL,
    introduced    TEXT,
    fixed         TEXT,
    last_affected TEXT,
    advisory      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mal_range_pkg ON mal_range(ecosystem, package);

CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT
);

CREATE TABLE IF NOT EXISTS ecosystem_refresh (
    ecosystem          TEXT PRIMARY KEY,
    last_refresh_time  TEXT,
    last_advisory_id   TEXT,
    refresh_count      INTEGER DEFAULT 0
);
"""


class _SpooledAdvisories:
    """Owning iterable over a temporary JSONL spool of parsed OSV records.

    Bundle parsing happens in a worker thread and streams records into an
    unnamed temporary file, so a large bundle never materializes as a list in
    the event loop or in memory. The writer transaction consumes the spool
    incrementally; ``close()`` releases the underlying file.
    """

    def __init__(self, spool: TextIO, count: int) -> None:
        self._spool = spool
        self._count = count

    def __len__(self) -> int:
        return self._count

    def __iter__(self) -> Iterator[dict[str, Any]]:
        self._spool.seek(0)
        for line in self._spool:
            line = line.strip()
            if line:
                yield cast(dict[str, Any], json.loads(line))

    def close(self) -> None:
        self._spool.close()


class OsvMirror:
    """Local SQLite-backed OSV mirror for MAL advisories (npm, PyPI, and extensible)."""

    def __init__(
        self,
        db_path: Path,
        bundles: dict[str, str] | None = None,
        refresh_interval_seconds: int = 3600,
        pool_size: int = 4,
        fail_closed: bool = True,
        download_max_bytes: int = DEFAULT_DOWNLOAD_MAX_BYTES,
        member_max_bytes: int = DEFAULT_MEMBER_MAX_BYTES,
        max_members: int = DEFAULT_MAX_MEMBERS,
        max_compression_ratio: float = DEFAULT_MAX_COMPRESSION_RATIO,
        total_record_max_bytes: int = DEFAULT_TOTAL_RECORD_MAX_BYTES,
    ) -> None:
        if min(download_max_bytes, member_max_bytes, max_members, total_record_max_bytes) <= 0:
            raise ValueError("OSV bundle limits must be positive")
        if not math.isfinite(max_compression_ratio) or max_compression_ratio <= 0:
            raise ValueError("max_compression_ratio must be finite and positive")
        if refresh_interval_seconds <= 0:
            raise ValueError("refresh_interval_seconds must be positive")
        self._download_max_bytes = download_max_bytes
        self._member_max_bytes = member_max_bytes
        self._max_members = max_members
        self._max_compression_ratio = max_compression_ratio
        self._total_record_max_bytes = total_record_max_bytes
        self._bundles = dict(
            bundles
            if bundles is not None
            else {"npm": DEFAULT_NPM_BUNDLE, "PyPI": DEFAULT_PYPI_BUNDLE}
        )
        self._db_path = db_path
        self._refresh = refresh_interval_seconds
        self._refresh_delta = timedelta(seconds=refresh_interval_seconds)
        # Next due refresh per ecosystem (UTC). An ecosystem absent from this
        # map is due immediately. start() seeds it from the persisted snapshot
        # timestamps and refresh() moves it one interval forward per attempt,
        # so a fresh persisted snapshot is never re-downloaded on restart and
        # a persistent failure cannot busy-loop the bundle download.
        self._due: dict[str, datetime] = {}
        self._task: asyncio.Task[None] | None = None
        self._stop = asyncio.Event()
        self._pool: queue.Queue[sqlite3.Connection] = queue.Queue(maxsize=pool_size)
        self._writer_lock = threading.Lock()
        self._writer: sqlite3.Connection | None = None
        self._closed = False
        self._fail_closed = fail_closed
        self._ready: set[str] = set()
        self._ready_lock = threading.Lock()
        # Per-ecosystem snapshot generation. Every refresh (start, commit,
        # failure) bumps it so readers can detect that their SQL snapshot was
        # overtaken by a newer commit and refuse to answer from stale data.
        self._generation: dict[str, int] = {}
        try:
            self._init_schema(pool_size)
        except Exception:
            self._close_pool()
            raise

    @property
    def ecosystems(self) -> set[str]:
        return set(self._bundles.keys())

    @property
    def fail_closed(self) -> bool:
        return self._fail_closed

    def is_ready(self, ecosystem: str) -> bool:
        """Return whether the latest refresh succeeded for this ecosystem."""
        with self._ready_lock:
            return ecosystem in self._ready

    def _set_ready(self, ecosystem: str, ready: bool) -> None:
        with self._ready_lock:
            if self._closed:
                return
            self._generation[ecosystem] = self._generation.get(ecosystem, 0) + 1
            if ready:
                self._ready.add(ecosystem)
            else:
                self._ready.discard(ecosystem)

    def _begin_update(self, ecosystem: str) -> None:
        """Bump the generation when a refresh starts writing a new snapshot.

        The ecosystem stays ready: readers that begin after this point still
        see the last committed snapshot, which remains the best available
        data. Only readers whose snapshot overlaps the update detect the
        generation change and degrade instead of answering from stale rows.
        """
        with self._ready_lock:
            if self._closed:
                return
            self._generation[ecosystem] = self._generation.get(ecosystem, 0) + 1

    def _degraded(self) -> Verdict:
        if self._fail_closed:
            return Verdict(malicious=True, reason="intel_unavailable")
        return UNKNOWN

    def set_fail_closed(self, enabled: bool) -> None:
        self._fail_closed = enabled

    def _init_schema(self, pool_size: int) -> None:
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        boot = sqlite3.connect(self._db_path)
        try:
            boot.execute("PRAGMA journal_mode=WAL")
            boot.execute("PRAGMA synchronous=NORMAL")
            self._maybe_wipe_for_schema_change(boot)
            boot.executescript(_SCHEMA)
            boot.execute(
                "INSERT OR REPLACE INTO meta(key, value) VALUES ('schema_version', ?)",
                (_SCHEMA_VERSION,),
            )
            boot.commit()
        finally:
            boot.close()
        for _ in range(pool_size):
            self._pool.put(self._open_reader())
        self._writer = self._open_writer()

    def _maybe_wipe_for_schema_change(self, conn: sqlite3.Connection) -> None:
        """Drop tables when the on-disk schema predates this version.

        The mirror is fully regenerable from the OSV bundle, so a wipe is
        cheap and avoids serving from a stale layout (e.g. the v1 schema
        had no ecosystem column). Refresh metadata is dropped together with
        the snapshots: a leftover ``last_refresh_time`` must never make a
        wiped (empty) snapshot look fresh at startup.
        """
        try:
            row = conn.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()
        except sqlite3.OperationalError:
            row = None
        current = row[0] if row else None
        if current == _SCHEMA_VERSION:
            return None
        else:
            if current is not None:
                log.info(
                    "mirror schema %s != expected %s — wiping for rebuild", current, _SCHEMA_VERSION
                )
            for table in ["mal_exact", "mal_range", "ecosystem_refresh"]:
                conn.execute(f"DROP TABLE IF EXISTS {table}")

    def _open_reader(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path, check_same_thread=False, timeout=5.0)
        try:
            conn.execute("PRAGMA query_only=ON")
        except Exception:
            conn.close()
            raise
        return conn

    def _open_writer(self) -> sqlite3.Connection:
        return sqlite3.connect(self._db_path, check_same_thread=False, timeout=30.0)

    @contextlib.contextmanager
    def _borrow(self) -> Iterator[sqlite3.Connection]:
        while True:
            if self._closed:
                raise RuntimeError("mirror is closed")
            try:
                conn = self._pool.get(timeout=0.1)
                break
            except queue.Empty:
                continue
        try:
            yield conn
        finally:
            # Serialize the return with _close_pool so a connection can never
            # be requeued after the pool has been drained.
            with self._ready_lock:
                if self._closed:
                    with contextlib.suppress(sqlite3.Error):
                        conn.close()
                else:
                    self._pool.put(conn)

    async def start(self) -> None:
        """Start serving and schedule background refreshes.

        An ecosystem whose persisted snapshot is younger than the refresh
        interval is served from disk immediately instead of re-downloading
        the full bundle; its background refresh happens once the snapshot
        becomes stale. Ecosystems without a fresh snapshot are refreshed
        before serving, as before. Raises only when no ecosystem ends up
        ready, so the caller can fall back to live intel; a failed refresh
        of stale ecosystems does not discard servable persisted snapshots.
        """
        now = datetime.now(UTC)
        stale: list[str] = []
        for ecosystem in self._bundles:
            last = self._last_refresh_dt(ecosystem)
            if last is not None and now - last < self._refresh_delta:
                self._due[ecosystem] = last + self._refresh_delta
                self._set_ready(ecosystem, True)
                log.info(
                    "serving persisted OSV mirror snapshot for %s (refreshed %s)",
                    ecosystem,
                    last.isoformat(),
                )
            else:
                stale.append(ecosystem)
        if stale:
            try:
                await self.refresh(stale)
            except RuntimeError:
                if not any(self.is_ready(eco) for eco in self._bundles):
                    raise
                log.warning(
                    "initial mirror refresh failed for %s; continuing with persisted snapshots",
                    ", ".join(stale),
                )
        self._task = asyncio.create_task(self._loop(), name="osv-mirror-refresh")

    async def stop(self) -> None:
        self._stop.set()
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None
        await asyncio.to_thread(self._close_pool)

    def _close_pool(self) -> None:
        with self._ready_lock:
            if self._closed:
                return
            self._closed = True
            self._ready.clear()

        while True:
            try:
                conn = self._pool.get_nowait()
            except queue.Empty:
                break
            with contextlib.suppress(sqlite3.Error):
                conn.close()

        # A refresh thread may be committing. Wait for it before closing the
        # writer; subsequent updates see None and fail instead of using a
        # closed connection.
        with self._writer_lock:
            if self._writer is not None:
                with contextlib.suppress(sqlite3.Error):
                    self._writer.close()
                self._writer = None

        with self._ready_lock:
            self._ready.clear()

    async def _loop(self) -> None:
        while True:
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=self._seconds_until_due())
            except TimeoutError:
                pass
            if self._stop.is_set():
                return
            due = self._due_ecosystems()
            if not due:
                continue
            try:
                await self.refresh(due)
            except Exception as exc:
                # Back off a full interval so a persistent failure cannot
                # busy-loop the bundle download.
                now = datetime.now(UTC)
                for ecosystem in due:
                    self._due[ecosystem] = now + self._refresh_delta
                log.error("mirror refresh failed: %s", exc)

    async def refresh(self, ecosystems: Iterable[str] | None = None) -> int:
        """Replace the given ecosystems (default: all) from their full OSV bundles.

        Successful ecosystems remain usable after a partial failure, but failed
        ecosystems are marked unready so callers can use live intel or fail
        closed instead of trusting an empty or stale snapshot. Only a total
        failure of the requested ecosystems is raised to trigger the
        application's live-only fallback. Every requested ecosystem is
        scheduled one interval later whether it succeeded or failed.
        """
        targets = list(self._bundles if ecosystems is None else ecosystems)
        unknown = [eco for eco in targets if eco not in self._bundles]
        if unknown:
            raise ValueError(f"unknown mirror ecosystems: {', '.join(unknown)}")
        total = 0
        failures: list[str] = []
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=120)) as s:
            for ecosystem in targets:
                url = self._bundles[ecosystem]
                try:
                    log.info("refreshing OSV mirror %s (full bundle)", ecosystem)
                    advisories = await self._refresh_full(s, url, ecosystem)
                    try:
                        await asyncio.to_thread(self._update_ecosystem, ecosystem, advisories)
                        log.info(
                            "OSV mirror refreshed %s: %d MAL advisories",
                            ecosystem,
                            len(advisories),
                        )
                        total += len(advisories)
                    finally:
                        # _refresh_full returns an owning spool; test doubles
                        # may return a plain list, hence the defensive close.
                        close = getattr(advisories, "close", None)
                        if callable(close):
                            close()
                except Exception as exc:
                    self._set_ready(ecosystem, False)
                    failures.append(ecosystem)
                    log.error("mirror refresh failed for %s: %s", ecosystem, exc)
                finally:
                    self._due[ecosystem] = datetime.now(UTC) + self._refresh_delta

        if failures and len(failures) == len(targets):
            raise RuntimeError(f"mirror refresh failed for: {', '.join(failures)}")
        if failures:
            log.warning(
                "partial mirror refresh failed for: %s; successful ecosystems remain ready",
                ", ".join(failures),
            )
        return total

    async def _refresh_full(
        self, session: aiohttp.ClientSession, url: str, ecosystem: str
    ) -> _SpooledAdvisories:
        """Download to a bounded temporary file, then parse off the event loop.

        Zip parsing and JSON decoding run in a worker thread and stream into a
        temporary JSONL spool, so a large bundle neither blocks the event loop
        nor materializes as an in-memory list.
        """
        async with session.get(url) as resp:
            resp.raise_for_status()
            content_length = resp.headers.get("Content-Length")
            if content_length is not None and int(content_length) > self._download_max_bytes:
                raise ValueError(f"OSV download exceeds {self._download_max_bytes} bytes")
            with tempfile.TemporaryFile() as download:
                size = 0
                async for chunk in resp.content.iter_chunked(64 * 1024):
                    size += len(chunk)
                    if size > self._download_max_bytes:
                        raise ValueError(f"OSV download exceeds {self._download_max_bytes} bytes")
                    download.write(chunk)
                download.seek(0)
                return await asyncio.to_thread(self._spool_mal_records, download)

    def _spool_mal_records(self, source: BinaryIO) -> _SpooledAdvisories:
        """Parse the bundle in the calling (worker) thread into a JSONL spool."""
        spool = tempfile.TemporaryFile(mode="w+t", encoding="utf-8")
        count = 0
        try:
            for record in _iter_mal_records(
                source,
                member_max_bytes=self._member_max_bytes,
                max_members=self._max_members,
                max_compression_ratio=self._max_compression_ratio,
                total_record_max_bytes=self._total_record_max_bytes,
            ):
                spool.write(json.dumps(record))
                spool.write("\n")
                count += 1
        except Exception:
            spool.close()
            raise
        return _SpooledAdvisories(spool, count)

    def _get_last_refresh_time(self, ecosystem: str) -> str | None:
        """Get the timestamp of the last refresh for an ecosystem."""
        with self._borrow() as conn:
            row = conn.execute(
                "SELECT last_refresh_time FROM ecosystem_refresh WHERE ecosystem = ?",
                (ecosystem,),
            ).fetchone()
        return row[0] if row else None

    def _last_refresh_dt(self, ecosystem: str) -> datetime | None:
        """Persisted refresh timestamp as datetime; unparseable means stale.

        Fail-closed direction: a missing or unreadable timestamp never marks
        a snapshot fresh, so the ecosystem is refreshed before serving.
        """
        raw = self._get_last_refresh_time(ecosystem)
        if not raw:
            return None
        try:
            parsed = datetime.fromisoformat(raw)
        except TypeError, ValueError:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return parsed

    def _seconds_until_due(self) -> float:
        """Seconds until the earliest ecosystem snapshot becomes stale."""
        now = datetime.now(UTC)
        delays = [
            max(0.0, (self._due.get(eco, now) - now).total_seconds()) for eco in self._bundles
        ]
        if not delays:
            return float(self._refresh)
        return min(delays)

    def _due_ecosystems(self) -> list[str]:
        """Ecosystems whose snapshot is stale or was never refreshed."""
        now = datetime.now(UTC)
        return [eco for eco in self._bundles if eco not in self._due or self._due[eco] <= now]

    def _update_ecosystem(self, ecosystem: str, advisories: Iterable[dict[str, Any]]) -> None:
        """Update or replace advisories for an ecosystem."""
        with self._writer_lock:
            conn = self._writer
            if conn is None:
                raise RuntimeError("mirror is closed")
            self._begin_update(ecosystem)
            conn.execute("BEGIN IMMEDIATE")
            try:
                # A full bundle is a snapshot: withdrawn advisories must disappear
                # and repeated refreshes must not duplicate range rows.
                conn.execute("DELETE FROM mal_exact WHERE ecosystem = ?", (ecosystem,))
                conn.execute("DELETE FROM mal_range WHERE ecosystem = ?", (ecosystem,))
                self._insert_advisories(conn, ecosystem, advisories)

                # Update refresh metadata
                now = datetime.now(UTC).isoformat()
                sql = (
                    "INSERT OR REPLACE INTO ecosystem_refresh"
                    "(ecosystem, last_refresh_time, refresh_count) "
                    "SELECT ?, ?, COALESCE("
                    "(SELECT refresh_count FROM ecosystem_refresh "
                    "WHERE ecosystem = ?), 0) + 1"
                )
                conn.execute(sql, (ecosystem, now, ecosystem))
                conn.commit()
                self._set_ready(ecosystem, True)
            except Exception:
                conn.rollback()
                # A failed update must not leave a previous snapshot ready:
                # fail_closed has to degrade instead of trusting stale rows.
                self._set_ready(ecosystem, False)
                raise

    def _replace(self, ecosystem: str, advisories: Iterable[dict[str, Any]]) -> None:
        """Legacy method: replace all advisories for an ecosystem (full refresh)."""
        with self._writer_lock:
            conn = self._writer
            if conn is None:
                raise RuntimeError("mirror is closed")
            else:
                self._begin_update(ecosystem)
                conn.execute("BEGIN IMMEDIATE")
                try:
                    conn.execute("DELETE FROM mal_exact WHERE ecosystem = ?", (ecosystem,))
                    conn.execute("DELETE FROM mal_range WHERE ecosystem = ?", (ecosystem,))
                    self._insert_advisories(conn, ecosystem, advisories)
                    conn.commit()
                    self._set_ready(ecosystem, True)
                except Exception:
                    conn.rollback()
                    self._set_ready(ecosystem, False)
                    raise

    def _insert_advisories(
        self, conn: sqlite3.Connection, ecosystem: str, advisories: Iterable[dict[str, Any]]
    ) -> None:
        for adv in advisories:
            _validate_advisory_structure(adv)
            adv_id = adv["id"]
            for affected in adv.get("affected") or []:
                pkg_info = affected.get("package") or {}
                pkg = pkg_info.get("name")
                if not pkg or pkg_info.get("ecosystem") != ecosystem:
                    continue
                for v in affected.get("versions") or []:
                    conn.execute(
                        "INSERT OR IGNORE INTO mal_exact"
                        "(ecosystem, package, version, advisory) VALUES (?, ?, ?, ?)",
                        (ecosystem, pkg, v, adv_id),
                    )
                for rng in affected.get("ranges") or []:
                    range_type = rng.get("type")
                    if range_type not in {"SEMVER", "ECOSYSTEM"}:
                        continue
                    for introduced, fixed, last_affected in _range_intervals(
                        rng.get("events") or []
                    ):
                        conn.execute(
                            "INSERT INTO mal_range"
                            "(ecosystem, package, range_type, introduced, fixed,"
                            " last_affected, advisory) VALUES (?, ?, ?, ?, ?, ?, ?)",
                            (
                                ecosystem,
                                pkg,
                                range_type,
                                introduced,
                                fixed,
                                last_affected,
                                adv_id,
                            ),
                        )

    async def check(self, ecosystem: str, name: str, version: str) -> Verdict:
        return await asyncio.to_thread(self._check_sync, ecosystem, name, version)

    def _check_sync(self, ecosystem: str, name: str, version: str) -> Verdict:
        # Snapshot readiness and generation before reading. A refresh that
        # commits while this read is in flight bumps the generation; the
        # re-check below then refuses to answer from the stale snapshot.
        with self._ready_lock:
            if self._closed:
                raise RuntimeError("mirror is closed")
            if ecosystem not in self._ready:
                return self._degraded()
            generation = self._generation.get(ecosystem, 0)

        with self._borrow() as conn:
            # One explicit read transaction keeps the exact and range lookups
            # on a single SQLite snapshot (WAL readers never block the writer).
            conn.execute("BEGIN")
            try:
                row = conn.execute(
                    "SELECT advisory FROM mal_exact"
                    " WHERE ecosystem = ? AND package = ? AND version = ? LIMIT 1",
                    (ecosystem, name, version),
                ).fetchone()
                ranges = conn.execute(
                    "SELECT range_type, introduced, fixed, last_affected, advisory"
                    " FROM mal_range WHERE ecosystem = ? AND package = ? ORDER BY rowid",
                    (ecosystem, name),
                ).fetchall()
                with self._ready_lock:
                    stable = (
                        not self._closed
                        and ecosystem in self._ready
                        and self._generation.get(ecosystem, 0) == generation
                    )
            finally:
                conn.rollback()

        if row:
            # Positive evidence from a real snapshot wins even when a refresh
            # raced this read; a stale "malicious" is the safe direction.
            return Verdict(malicious=True, reason="osv_malicious_advisory", advisory_id=row[0])

        degraded = False
        for range_type, introduced, fixed, last_affected, advisory in ranges:
            try:
                matched = _version_in_range(
                    version,
                    introduced,
                    fixed,
                    last_affected,
                    ecosystem=ecosystem,
                    range_type=range_type,
                )
            except ValueError:
                degraded = True
                continue
            if matched:
                return Verdict(
                    malicious=True, reason="osv_malicious_advisory", advisory_id=advisory
                )
        if not stable or degraded:
            # Only a stable snapshot may produce CLEAN; otherwise the read may
            # have been overtaken by a commit we cannot see.
            return self._degraded()
        return CLEAN


def _iter_mal_records(
    source: bytes | BinaryIO,
    *,
    member_max_bytes: int = DEFAULT_MEMBER_MAX_BYTES,
    max_members: int = DEFAULT_MAX_MEMBERS,
    max_compression_ratio: float = DEFAULT_MAX_COMPRESSION_RATIO,
    total_record_max_bytes: int | None = None,
) -> Iterable[dict[str, Any]]:
    """Yield MAL advisories while enforcing zip member and compression limits."""
    stream = io.BytesIO(source) if isinstance(source, bytes) else source
    total_bytes = 0
    with zipfile.ZipFile(stream) as zf:
        infos = zf.infolist()
        if len(infos) > max_members:
            raise ValueError(f"OSV zip member count exceeds {max_members}")
        for info in infos:
            if info.file_size > member_max_bytes:
                raise ValueError(f"OSV zip member size exceeds {member_max_bytes}: {info.filename}")
            ratio = info.file_size / max(1, info.compress_size)
            if ratio > max_compression_ratio:
                raise ValueError(
                    f"OSV zip compression ratio exceeds {max_compression_ratio}: {info.filename}"
                )
            if not info.filename.endswith(".json"):
                continue
            if "/MAL-" not in info.filename and not info.filename.startswith("MAL-"):
                continue
            with zf.open(info) as fh:
                payload = fh.read(member_max_bytes + 1)
            if len(payload) > member_max_bytes:
                raise ValueError(f"OSV zip member size exceeds {member_max_bytes}: {info.filename}")
            total_bytes += len(payload)
            if total_record_max_bytes is not None and total_bytes > total_record_max_bytes:
                raise ValueError(
                    f"OSV aggregate record size exceeds {total_record_max_bytes} bytes"
                )
            try:
                record = json.loads(payload)
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                raise ValueError(f"invalid JSON in OSV member: {info.filename}") from exc
            if not isinstance(record, dict) or not isinstance(record.get("id"), str):
                raise ValueError(f"invalid OSV record in member: {info.filename}")
            if not record["id"].startswith("MAL-"):
                continue
            yield record


def _validate_advisory_structure(record: Any) -> None:
    """Reject MAL records whose field types would be mis-iterated or skipped.

    Runs inside the writer transaction before any row is inserted, so a
    malformed record (e.g. ``"versions": "1.2.3"`` as a plain string, which
    would otherwise be iterated character by character and committed into a
    false CLEAN) aborts the whole snapshot update. Absent optional fields keep
    their existing skip semantics; only present fields with wrong
    container/scalar types raise.
    """
    if not isinstance(record, dict):
        raise ValueError(f"OSV record must be an object, got {type(record).__name__}")
    if not isinstance(record.get("id"), str):
        raise ValueError("OSV record 'id' must be a string")
    affected = record.get("affected")
    if affected is None:
        return
    if not isinstance(affected, list):
        raise ValueError("OSV record 'affected' must be a list")
    for entry in affected:
        if not isinstance(entry, dict):
            raise ValueError("OSV affected entry must be an object")
        package = entry.get("package")
        if package is not None:
            if not isinstance(package, dict):
                raise ValueError("OSV affected 'package' must be an object")
            for key in ("name", "ecosystem"):
                value = package.get(key)
                if value is not None and not isinstance(value, str):
                    raise ValueError(f"OSV package {key!r} must be a string")
        versions = entry.get("versions")
        if versions is not None and (
            not isinstance(versions, list) or not all(isinstance(v, str) for v in versions)
        ):
            raise ValueError("OSV affected 'versions' must be a list of strings")
        ranges = entry.get("ranges")
        if ranges is None:
            continue
        if not isinstance(ranges, list):
            raise ValueError("OSV affected 'ranges' must be a list")
        for rng in ranges:
            if not isinstance(rng, dict):
                raise ValueError("OSV range must be an object")
            range_type = rng.get("type")
            if range_type is not None and not isinstance(range_type, str):
                raise ValueError("OSV range 'type' must be a string")
            events = rng.get("events")
            if events is None:
                continue
            if not isinstance(events, list):
                raise ValueError("OSV range 'events' must be a list")
            for event in events:
                if not isinstance(event, dict):
                    raise ValueError("OSV range event must be an object")
                for key in ("introduced", "fixed", "last_affected"):
                    value = event.get(key)
                    if value is not None and not isinstance(value, str):
                        raise ValueError(f"OSV range event {key!r} must be a string")


def _range_intervals(
    events: Iterable[dict[str, Any]],
) -> Iterator[tuple[str | None, str | None, str | None]]:
    """Convert ordered OSV events into independent vulnerable intervals."""
    introduced: str | None = None
    for event in events:
        if "introduced" in event:
            next_introduced = event["introduced"]
            if introduced is not None:
                yield introduced, next_introduced, None
            introduced = next_introduced
        elif "fixed" in event:
            yield introduced, event["fixed"], None
            introduced = None
        elif "last_affected" in event:
            yield introduced, None, event["last_affected"]
            introduced = None
    if introduced is not None:
        yield introduced, None, None


def _version_in_range(
    version: str,
    introduced: str | None,
    fixed: str | None,
    last_affected: str | None,
    *,
    ecosystem: str | None = None,
    range_type: str | None = None,
) -> bool:
    """Evaluate a range with the version scheme declared by OSV."""
    if range_type == "ECOSYSTEM":
        if ecosystem != "PyPI":
            raise ValueError(f"unsupported ECOSYSTEM range for {ecosystem or 'unknown'}")
        return _pep440_version_in_range(version, introduced, fixed, last_affected)
    return _semver_version_in_range(version, introduced, fixed, last_affected)


def _semver_version_in_range(
    version: str, introduced: str | None, fixed: str | None, last_affected: str | None
) -> bool:
    v = _require_semver(version)
    if introduced and introduced != "0" and v < _require_semver(introduced):
        return False
    if fixed and v >= _require_semver(fixed):
        return False
    if last_affected and v > _require_semver(last_affected):
        return False
    return True


def _pep440_version_in_range(
    version: str, introduced: str | None, fixed: str | None, last_affected: str | None
) -> bool:
    v = _require_pep440(version)
    if introduced and introduced != "0" and v < _require_pep440(introduced):
        return False
    if fixed and v >= _require_pep440(fixed):
        return False
    if last_affected and v > _require_pep440(last_affected):
        return False
    return True


def _require_semver(value: str) -> SemVer:
    parsed = parse_semver(value)
    if parsed is None:
        raise ValueError(f"invalid semver: {value!r}")
    return parsed


def _require_pep440(value: str) -> Version:
    try:
        return Version(value)
    except InvalidVersion as exc:
        raise ValueError(f"invalid PEP 440 version: {value!r}") from exc
