"""Small bounded-body helpers for aiohttp clients and servers."""

from __future__ import annotations

import aiohttp
from aiohttp import web

_READ_CHUNK_BYTES = 64 * 1024


class ResponseTooLargeError(ValueError):
    """Raised when a body exceeds its configured buffering cap."""

    def __init__(self, max_bytes: int) -> None:
        self.max_bytes = max_bytes
        super().__init__(f"body exceeds the {max_bytes} byte limit")


async def read_bounded_body(message: aiohttp.ClientResponse | web.Request, max_bytes: int) -> bytes:
    """Buffer at most ``max_bytes`` from an aiohttp request or response."""
    if max_bytes < 0:
        raise ValueError("max_bytes must be non-negative")
    if message.content_length is not None and message.content_length > max_bytes:
        raise ResponseTooLargeError(max_bytes)

    chunks: list[bytes] = []
    size = 0
    while True:
        # Read one byte beyond the remaining allowance so chunked bodies are
        # rejected without ever buffering more than the cap plus one byte.
        chunk = await message.content.read(min(_READ_CHUNK_BYTES, max_bytes - size + 1))
        if not chunk:
            return b"".join(chunks)
        size += len(chunk)
        if size > max_bytes:
            raise ResponseTooLargeError(max_bytes)
        chunks.append(chunk)
