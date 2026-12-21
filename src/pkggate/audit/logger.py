"""JSON-Lines audit logger with bounded in-memory dashboard metrics.

One record per request that touched the policy engine is appended as JSON.
The write is protected by a lock so concurrent request handlers don't
interleave lines. Dashboard metrics cover successful writes since process start.
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections import deque
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ..policy.rules import Decision

log = logging.getLogger(__name__)

_SNAPSHOT_FIELDS = (
    "ts",
    "action",
    "ecosystem",
    "package",
    "version",
    "rule",
    "reason",
    "request_kind",
)


class AuditLogger:
    def __init__(self, path: Path) -> None:
        self._path = path
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = asyncio.Lock()
        self._allow = 0
        self._block = 0
        self._recent: deque[dict[str, Any]] = deque(maxlen=50)

    async def log(
        self,
        *,
        ecosystem: str,
        name: str,
        version: str,
        decision: Decision,
        request_kind: str,
        client_ip: str | None = None,
        extra: dict[str, Any] | None = None,
    ) -> None:
        record: dict[str, Any] = {
            "ts": datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "action": "allow" if decision.allow else "block",
            "ecosystem": ecosystem,
            "package": name,
            "version": version,
            "rule": decision.rule,
            "reason": decision.reason,
            "source": decision.source,
            "request_kind": request_kind,
            "client_ip": client_ip,
        }
        if extra:
            record.update(extra)

        line = json.dumps(record, ensure_ascii=False) + "\n"
        async with self._lock:
            try:
                with self._path.open("a", encoding="utf-8") as fh:
                    fh.write(line)
            except OSError as exc:
                log.error("audit write failed: %s", exc)
            else:
                if decision.allow:
                    self._allow += 1
                else:
                    self._block += 1
                self._recent.append({key: record[key] for key in _SNAPSHOT_FIELDS})

    async def snapshot(self) -> dict[str, Any]:
        """Return bounded metrics without reading the potentially large audit file."""
        async with self._lock:
            return {
                "total": self._allow + self._block,
                "allow": self._allow,
                "block": self._block,
                "recent": [dict(event) for event in reversed(self._recent)],
            }
