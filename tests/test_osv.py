from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer

from pkggate.intel import Verdict
from pkggate.intel.osv import OsvIntel

HIGH_CVSS_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


@asynccontextmanager
async def _osv_api(
    payload: Any = None, *, status: int = 200, raw_body: bytes | None = None
) -> AsyncIterator[tuple[str, list[dict[str, Any]]]]:
    requests: list[dict[str, Any]] = []

    async def handler(request: web.Request) -> web.Response:
        requests.append(await request.json())
        if raw_body is not None:
            return web.Response(body=raw_body, status=status, content_type="application/json")
        return web.json_response({} if payload is None else payload, status=status)

    app = web.Application()
    app.router.add_post("/v1/query", handler)
    server = TestServer(app)
    await server.start_server()
    try:
        yield str(server.make_url("/v1/query")), requests
    finally:
        await server.close()


async def _check(
    payload: Any,
    *,
    status: int = 200,
    raw_body: bytes | None = None,
    fail_closed: bool = True,
    name: str = "lodash",
    version: str = "4.17.21",
    **kwargs: Any,
) -> Verdict:
    async with _osv_api(payload, status=status, raw_body=raw_body) as (url, _):
        intel = OsvIntel(api_url=url, fail_closed=fail_closed, **kwargs)
        try:
            return await intel.check("npm", name, version)
        finally:
            await intel.close()


async def test_detects_mal_advisory() -> None:
    verdict = await _check(
        {"vulns": [{"id": "MAL-2024-88", "summary": "malicious"}]},
        name="passports-js",
        version="0.0.1-security",
    )

    assert verdict.malicious is True
    assert verdict.advisory_id == "MAL-2024-88"
    assert verdict.reason == "osv_malicious_advisory"


async def test_ignores_non_mal_vulnerabilities() -> None:
    verdict = await _check({"vulns": [{"id": "GHSA-xxxx-yyyy-zzzz"}]})

    assert verdict.malicious is False


async def test_extracts_cvss_v3_score() -> None:
    verdict = await _check(
        {
            "vulns": [
                {
                    "id": "GHSA-xxxx-yyyy-zzzz",
                    "severity": [{"type": "CVSS_V3", "score": HIGH_CVSS_VECTOR}],
                }
            ]
        },
        fail_closed=False,
    )

    assert verdict.malicious is False
    assert verdict.max_cvss is not None
    assert abs(verdict.max_cvss - 9.8) < 0.1


async def test_extracts_cvss_v2_score() -> None:
    verdict = await _check(
        {
            "vulns": [
                {
                    "id": "GHSA-xxxx-yyyy-zzzz",
                    "severity": [{"type": "CVSS_V2", "score": "AV:N/AC:L/Au:N/C:P/I:P/A:P"}],
                }
            ]
        },
        fail_closed=False,
    )

    assert verdict.malicious is False
    assert verdict.max_cvss is not None
    assert abs(verdict.max_cvss - 7.5) < 0.1


async def test_extracts_max_cvss_across_multiple_vulns() -> None:
    low_vector = "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"
    verdict = await _check(
        {
            "vulns": [
                {"id": "CVE-A", "severity": [{"type": "CVSS_V3", "score": low_vector}]},
                {
                    "id": "CVE-B",
                    "severity": [{"type": "CVSS_V3", "score": HIGH_CVSS_VECTOR}],
                },
            ]
        },
        fail_closed=False,
    )

    assert verdict.max_cvss is not None
    assert abs(verdict.max_cvss - 9.8) < 0.1


async def test_no_cvss_when_severity_absent() -> None:
    verdict = await _check({"vulns": [{"id": "GHSA-no-severity"}]}, fail_closed=False)

    assert verdict.max_cvss is None


async def test_mal_advisory_carries_cvss_score() -> None:
    verdict = await _check(
        {
            "vulns": [
                {
                    "id": "MAL-2024-88",
                    "severity": [{"type": "CVSS_V3", "score": HIGH_CVSS_VECTOR}],
                }
            ]
        },
        name="evil-pkg",
        version="1.0.0",
    )

    assert verdict.malicious is True
    assert verdict.advisory_id == "MAL-2024-88"
    assert verdict.max_cvss is not None
    assert abs(verdict.max_cvss - 9.8) < 0.1


async def test_clean_response() -> None:
    verdict = await _check({})

    assert verdict.malicious is False
    assert verdict.reason == "clean"


async def test_fail_closed_on_error() -> None:
    verdict = await _check({}, status=500, fail_closed=True)

    assert verdict.malicious is True
    assert verdict.reason == "intel_unavailable"


async def test_fail_open_on_error() -> None:
    verdict = await _check({}, status=500, fail_closed=False)

    assert verdict.malicious is False
    assert verdict.reason == "unknown"


async def test_cache_hit_avoids_second_request() -> None:
    async with _osv_api({"vulns": []}) as (url, requests):
        intel = OsvIntel(api_url=url, fail_closed=True, cache_ttl=60)
        try:
            first = await intel.check("npm", "lodash", "4.17.21")
            second = await intel.check("npm", "lodash", "4.17.21")
        finally:
            await intel.close()

    assert first.malicious is False
    assert second.malicious is False
    assert len(requests) == 1
    assert requests[0]["package"] == {"name": "lodash", "ecosystem": "npm"}
    assert requests[0]["version"] == "4.17.21"


@pytest.mark.parametrize("raw_body", [b"{not-json", b"null", b"[]", b'"osv"'])
async def test_malformed_json_and_non_object_responses_degrade(raw_body: bytes) -> None:
    verdict = await _check(None, raw_body=raw_body, fail_closed=True)

    assert verdict.malicious is True
    assert verdict.reason == "intel_unavailable"


@pytest.mark.parametrize(
    "payload",
    [
        {"vulns": None},
        {"vulns": {}},
        {"vulns": [None]},
        {"vulns": [{}]},
        {"vulns": [{"id": 7}]},
        {"vulns": [{"id": "CVE-1", "severity": {}}]},
        {"vulns": [{"id": "CVE-1", "severity": [None]}]},
        {"vulns": [{"id": "CVE-1", "severity": [{"type": "CVSS_V3"}]}]},
        {"vulns": [{"id": "CVE-1", "severity": [{"type": "BOGUS", "score": "x"}]}]},
        {"vulns": [{"id": "CVE-1", "severity": [{"type": "CVSS_V3", "score": "invalid"}]}]},
    ],
)
async def test_malformed_vulnerability_schema_degrades(payload: Any) -> None:
    verdict = await _check(payload, fail_closed=True)

    assert verdict.malicious is True
    assert verdict.reason == "intel_unavailable"


async def test_malformed_response_uses_fail_open_verdict() -> None:
    verdict = await _check(None, raw_body=b"[]", fail_closed=False)

    assert verdict.malicious is False
    assert verdict.reason == "unknown"


async def test_response_cap_degrades_instead_of_reading_unbounded() -> None:
    verdict = await _check(None, raw_body=b'{"vulns": []}', response_max_bytes=4)

    assert verdict.reason == "intel_unavailable"


async def test_degraded_result_is_not_cached() -> None:
    requests = 0

    async def handler(request: web.Request) -> web.Response:
        nonlocal requests
        requests += 1
        await request.json()
        if requests == 1:
            return web.Response(body=b"[]", content_type="application/json")
        return web.json_response({"vulns": []})

    app = web.Application()
    app.router.add_post("/v1/query", handler)
    server = TestServer(app)
    await server.start_server()
    intel = OsvIntel(api_url=str(server.make_url("/v1/query")), fail_closed=True)
    try:
        first = await intel.check("npm", "lodash", "4.17.21")
        second = await intel.check("npm", "lodash", "4.17.21")
        third = await intel.check("npm", "lodash", "4.17.21")
    finally:
        await intel.close()
        await server.close()

    assert first.reason == "intel_unavailable"
    assert second.reason == "clean"
    assert third.reason == "clean"
    assert requests == 2


async def test_cache_ttl_update_clears_previous_policy_entries() -> None:
    async with _osv_api({"vulns": []}) as (url, requests):
        intel = OsvIntel(api_url=url, fail_closed=True, cache_ttl=60)
        try:
            await intel.check("npm", "lodash", "4.17.21")
            intel.set_cache_ttl(30)
            assert intel.cache_ttl == 30
            await intel.check("npm", "lodash", "4.17.21")
        finally:
            await intel.close()

    assert len(requests) == 2


async def test_cache_ttl_rejects_non_positive_values() -> None:
    intel = OsvIntel()
    try:
        with pytest.raises(ValueError, match="positive"):
            intel.set_cache_ttl(0)
    finally:
        await intel.close()


@pytest.mark.parametrize("malformed_first", [False, True])
async def test_valid_malicious_evidence_wins_over_malformed_entries(
    malformed_first: bool,
) -> None:
    valid = {"id": "MAL-GOOD", "summary": "known malicious"}
    malformed = {"id": 7}
    vulns = [malformed, valid] if malformed_first else [valid, malformed]

    verdict = await _check({"vulns": vulns}, fail_closed=False)

    assert verdict.malicious is True
    assert verdict.reason == "osv_malicious_advisory"
    assert verdict.advisory_id == "MAL-GOOD"


async def test_valid_cvss_evidence_survives_malformed_entries() -> None:
    verdict = await _check(
        {
            "vulns": [
                {"id": 7},
                {
                    "id": "CVE-GOOD",
                    "severity": [{"type": "CVSS_V3", "score": HIGH_CVSS_VECTOR}],
                },
            ]
        },
        fail_closed=False,
    )

    assert verdict.reason == "unknown"
    assert verdict.max_cvss is not None
    assert abs(verdict.max_cvss - 9.8) < 0.1


async def test_extracts_cvss_v4_score() -> None:
    vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    verdict = await _check(
        {"vulns": [{"id": "CVE-V4", "severity": [{"type": "CVSS_V4", "score": vector}]}]},
        fail_closed=False,
    )

    assert verdict.max_cvss is not None
    assert abs(verdict.max_cvss - 9.3) < 0.1


# ── describe() / status_reason ────────────────────────────────────────────────


async def test_describe_intentional_live_is_ready() -> None:
    intel = OsvIntel()
    try:
        d = intel.describe()
    finally:
        await intel.close()

    assert d == {
        "mode": "live",
        "mirror": False,
        "live": True,
        "ready": True,
        "degraded": False,
        "reason": None,
        "ecosystems": {},
    }


async def test_describe_with_status_reason_is_degraded() -> None:
    intel = OsvIntel(status_reason="mirror_startup_failed")
    try:
        d = intel.describe()
    finally:
        await intel.close()

    assert d["mode"] == "live"
    assert d["mirror"] is False
    assert d["live"] is True
    assert d["ready"] is False
    assert d["degraded"] is True
    assert d["reason"] == "mirror_startup_failed"
    assert d["ecosystems"] == {}


async def test_describe_result_is_json_serializable() -> None:
    import json

    intel = OsvIntel(status_reason="mirror_startup_failed")
    try:
        d = intel.describe()
    finally:
        await intel.close()

    # Must round-trip through JSON without error
    assert json.loads(json.dumps(d)) == d


async def test_status_reason_defaults_to_none() -> None:
    intel = OsvIntel()
    try:
        assert intel._status_reason is None
    finally:
        await intel.close()
