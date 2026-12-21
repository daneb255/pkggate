"""Focused tests for bounded aiohttp body reads."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import aiohttp
import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer

from pkggate._http import ResponseTooLargeError, read_bounded_body


@asynccontextmanager
async def _response(body: bytes, *, chunked: bool) -> AsyncIterator[aiohttp.ClientResponse]:
    async def handler(request: web.Request) -> web.StreamResponse:
        if not chunked:
            return web.Response(body=body)
        response = web.StreamResponse()
        await response.prepare(request)
        for offset in range(0, len(body), 2):
            await response.write(body[offset : offset + 2])
        await response.write_eof()
        return response

    app = web.Application()
    app.router.add_get("/body", handler)
    server = TestServer(app)
    await server.start_server()
    session = aiohttp.ClientSession()
    try:
        response = await session.get(str(server.make_url("/body")))
        try:
            yield response
        finally:
            response.close()
    finally:
        await session.close()
        await server.close()


@pytest.mark.parametrize("chunked", [False, True])
async def test_reads_body_at_exact_cap(chunked: bool) -> None:
    async with _response(b"12345", chunked=chunked) as response:
        assert await read_bounded_body(response, 5) == b"12345"


@pytest.mark.parametrize("chunked", [False, True])
async def test_rejects_body_over_cap(chunked: bool) -> None:
    async with _response(b"123456", chunked=chunked) as response:
        with pytest.raises(ResponseTooLargeError, match="5 byte"):
            await read_bounded_body(response, 5)


async def test_zero_cap_only_allows_an_empty_body() -> None:
    async with _response(b"", chunked=False) as response:
        assert await read_bounded_body(response, 0) == b""
    async with _response(b"x", chunked=True) as response:
        with pytest.raises(ResponseTooLargeError):
            await read_bounded_body(response, 0)
