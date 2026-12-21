"""Tests for JSON Lines audit logging."""

import json
from pathlib import Path

from pkggate.audit import AuditLogger
from pkggate.policy.rules import Decision


async def test_audit_log_creates_parent_directories(tmp_path: Path) -> None:
    path = tmp_path / "nested" / "logs" / "audit.log"
    logger = AuditLogger(path)

    await logger.log(
        ecosystem="npm",
        name="lodash",
        version="4.17.21",
        decision=Decision.pass_(),
        request_kind="metadata",
        client_ip="127.0.0.1",
    )

    record = json.loads(path.read_text(encoding="utf-8"))
    assert record["action"] == "allow"
    assert record["rule"] == "default"
    assert record["request_kind"] == "metadata"


async def test_audit_snapshot_counts_and_limits_recent_events(tmp_path: Path) -> None:
    logger = AuditLogger(tmp_path / "audit.log")

    for index in range(55):
        decision = Decision.pass_() if index % 2 == 0 else Decision.deny("test", "blocked")
        await logger.log(
            ecosystem="npm",
            name=f"package-{index}",
            version="1.0.0",
            decision=decision,
            request_kind="metadata",
            client_ip="127.0.0.1",
        )

    snapshot = await logger.snapshot()

    assert snapshot["total"] == 55
    assert snapshot["allow"] == 28
    assert snapshot["block"] == 27
    assert len(snapshot["recent"]) == 50
    assert snapshot["recent"][0]["package"] == "package-54"
    assert snapshot["recent"][-1]["package"] == "package-5"
    assert all("client_ip" not in event for event in snapshot["recent"])


async def test_failed_audit_write_does_not_change_snapshot(tmp_path: Path) -> None:
    logger = AuditLogger(tmp_path)

    await logger.log(
        ecosystem="npm",
        name="lodash",
        version="4.17.21",
        decision=Decision.pass_(),
        request_kind="metadata",
    )

    assert await logger.snapshot() == {"total": 0, "allow": 0, "block": 0, "recent": []}
