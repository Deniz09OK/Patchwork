"""Body of an HTTP response, decompressed within a limit. Shared by ``safety/`` and ``cve/``.

The size is checked while the body is decompressed, never after: the memory that is used depends on
the limit, not on what the server sends.
"""

import zlib
from collections.abc import AsyncIterable, Iterable

_WINDOW_BITS = {"gzip": zlib.MAX_WBITS | 16, "deflate": zlib.MAX_WBITS}
#: The compressions that Patchwork reads. The requests accept nothing else.
READ_COMPRESSIONS = frozenset(_WINDOW_BITS)
ACCEPTED_ENCODINGS = ", ".join(_WINDOW_BITS)
#: Those that a server can send without being asked, and that Patchwork does not read.
_NOT_READ = frozenset({"br", "compress", "zstd"})
#: The old names of two of them, with the same meaning (RFC 9110, section 8.4.1).
_OLD_NAMES = {"x-compress": "compress", "x-gzip": "gzip"}


class UnfinishedBodyError(Exception):
    """The compressed data stops before its end. ``content`` is what could be decompressed."""

    def __init__(self, content: bytes) -> None:
        super().__init__("The compressed data stops before its end.")
        self.content = content


def compression_layers(encodings: Iterable[str]) -> tuple[str, ...]:
    """The compressions named by the values of the ``Content-Encoding`` headers.

    Another word, such as ``utf-8``, is left out: servers that are badly set send it with a body
    that is not compressed.
    """
    words = (word.strip().lower() for value in encodings for word in value.split(","))
    names = (_OLD_NAMES.get(word, word) for word in words)
    return tuple(name for name in names if name in READ_COMPRESSIONS | _NOT_READ)


async def read_body(
    stream: AsyncIterable[bytes], compression: str | None, limit: int
) -> tuple[bytes, bool]:
    """The body, and whether it was cut at ``limit`` bytes.

    The limit applies to the bytes received and to the decompressed ones. The reading stops as soon
    as one of them exceeds it. ``zlib.error`` is raised for a body that cannot be decompressed, and
    ``UnfinishedBodyError`` for one that stops too early. An empty body is a whole one.
    """
    decompressor = None if compression is None else _Decompressor(compression)
    body = bytearray()
    received = 0
    async for data in stream:
        received += len(data)
        room = limit + 1 - len(body)  # one byte more than the limit shows that it is exceeded
        body += data[:room] if decompressor is None else decompressor.decompress(data, room)
        if len(body) > limit or received > limit:
            return bytes(body[:limit]), True
    if decompressor is not None and received and not decompressor.finished:
        raise UnfinishedBodyError(bytes(body))
    return bytes(body), False


class _Decompressor:
    def __init__(self, compression: str) -> None:
        self._stream = zlib.decompressobj(_WINDOW_BITS[compression])
        self._may_be_raw = compression == "deflate"

    @property
    def finished(self) -> bool:
        return self._stream.eof

    def decompress(self, data: bytes, size: int) -> bytes:
        """At most ``size`` bytes. What follows the end of the compressed data is ignored."""
        if self._stream.eof:
            return b""
        try:
            return self._stream.decompress(data, size)
        except zlib.error:
            if not self._may_be_raw:
                raise
            # Some servers send "deflate" without the header of zlib: the first bytes show it.
            self._stream = zlib.decompressobj(-zlib.MAX_WBITS)
            return self._stream.decompress(data, size)
        finally:
            self._may_be_raw = False
