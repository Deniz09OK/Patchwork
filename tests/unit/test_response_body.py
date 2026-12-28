"""The body of a response is decompressed within the limit, by pieces."""

import gzip
import random
import tracemalloc
import zlib
from collections.abc import AsyncIterator, Callable

import pytest

from patchwork.response_body import (
    ACCEPTED_ENCODINGS,
    UnfinishedBodyError,
    compression_layers,
    read_body,
)

TEXT = bytes(random.Random(1).choices(b"abcdef ", k=20_000))


def raw_deflate(data: bytes) -> bytes:
    compressor = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    return compressor.compress(data) + compressor.flush()


class Pieces:
    """A body that arrives by pieces. Counts those that were read."""

    def __init__(self, data: bytes, size: int = 1000) -> None:
        self.pieces = [data[start : start + size] for start in range(0, len(data), size)]
        self.read = 0

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for piece in self.pieces:
            self.read += 1
            yield piece


BODIES: dict[str, tuple[str | None, Callable[[bytes], bytes]]] = {
    "not compressed": (None, bytes),
    "gzip": ("gzip", gzip.compress),
    "deflate": ("deflate", zlib.compress),
    "deflate without its header": ("deflate", raw_deflate),
}
each_body = pytest.mark.parametrize(("compression", "encode"), BODIES.values(), ids=BODIES)
COMPRESSED = {name: body for name, body in BODIES.items() if body[0]}
each_compression = pytest.mark.parametrize(
    ("compression", "encode"), COMPRESSED.values(), ids=COMPRESSED
)


@pytest.mark.asyncio
@each_body
@pytest.mark.parametrize("size", [7, 1000, 65_536])
async def test_a_body_within_the_limit_is_whole(compression, encode, size: int) -> None:
    stream = Pieces(encode(TEXT), size)

    assert await read_body(stream, compression, len(TEXT)) == (TEXT, False)
    assert stream.read == len(stream.pieces)  # read to the end: the connection can be used again


@pytest.mark.asyncio
@each_body
@pytest.mark.parametrize("limit", [4096, len(TEXT) - 1])
async def test_a_body_over_the_limit_is_cut_at_the_limit(compression, encode, limit: int) -> None:
    assert await read_body(Pieces(encode(TEXT)), compression, limit) == (TEXT[:limit], True)


@pytest.mark.asyncio
@pytest.mark.parametrize("encode", [gzip.compress, zlib.compress], ids=["gzip", "deflate"])
async def test_the_memory_follows_the_limit_and_not_the_decompressed_size(encode) -> None:
    compression = "gzip" if encode is gzip.compress else "deflate"
    body = encode(b" " * 64 * 1024 * 1024)  # 64 MiB, in about 65 KB
    stream = Pieces(body)

    tracemalloc.start()
    try:
        content, cut = await read_body(stream, compression, 1024 * 1024)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert (len(content), cut) == (1024 * 1024, True)
    assert stream.read < len(stream.pieces) / 10
    assert peak < 8 * 1024 * 1024


@pytest.mark.asyncio
async def test_the_bytes_received_are_limited_even_if_they_give_nothing() -> None:
    after_the_end = Pieces(gzip.compress(b"page") + b"x" * 100_000)

    assert await read_body(after_the_end, "gzip", 5000) == (b"page", True)
    assert after_the_end.read == 6


@pytest.mark.asyncio
async def test_what_follows_the_end_of_the_compressed_data_is_ignored() -> None:
    assert await read_body(Pieces(gzip.compress(b"page") + b"tail", 1), "gzip", 5000) == (
        b"page",
        False,
    )


@pytest.mark.asyncio
@each_compression
@pytest.mark.parametrize("size", [7, 65_536])
async def test_compressed_data_that_stops_too_early_keeps_what_was_read(
    compression, encode, size: int
) -> None:
    half = encode(TEXT)[: len(encode(TEXT)) // 2]

    with pytest.raises(UnfinishedBodyError) as raised:
        await read_body(Pieces(half, size), compression, len(TEXT))

    assert len(raised.value.content) > 5000 and TEXT.startswith(raised.value.content)


@pytest.mark.asyncio
@each_compression
async def test_the_first_and_the_last_byte_count(compression, encode) -> None:
    for part, content in ((encode(TEXT)[:1], b""), (encode(TEXT)[:-1], TEXT)):
        with pytest.raises(UnfinishedBodyError) as raised:
            await read_body(Pieces(part), compression, len(TEXT))
        assert raised.value.content == content


@pytest.mark.asyncio
async def test_the_limit_is_reached_before_the_missing_end() -> None:
    half = gzip.compress(TEXT)[:-1000]

    assert await read_body(Pieces(half), "gzip", 4096) == (TEXT[:4096], True)


@pytest.mark.asyncio
@pytest.mark.parametrize("compression", ["gzip", "deflate"])
async def test_a_body_that_cannot_be_decompressed_is_an_error(compression: str) -> None:
    with pytest.raises(zlib.error):
        await read_body(Pieces(b"\xff\xffnot compressed"), compression, 5000)


@pytest.mark.asyncio
async def test_only_the_start_of_a_body_shows_that_it_has_no_header() -> None:
    stream = Pieces(b"")
    # A wrong checksum, which would be a valid empty body if it came first.
    stream.pieces = [zlib.compress(TEXT)[:-4], b"\x03\x00\x00\x00"]

    with pytest.raises(zlib.error):
        await read_body(stream, "deflate", 100_000)


@pytest.mark.asyncio
@pytest.mark.parametrize("compression", ["gzip", "deflate", None])
async def test_an_empty_body_is_empty(compression: str | None) -> None:
    assert await read_body(Pieces(b""), compression, 10) == (b"", False)


@pytest.mark.parametrize(
    ("values", "layers"),
    [
        ([], ()),
        (["gzip"], ("gzip",)),
        ([" GZIP "], ("gzip",)),
        (["identity"], ()),
        (["X-GZIP"], ("gzip",)),
        (["br"], ("br",)),
        (["zstd"], ("zstd",)),
        (["compress"], ("compress",)),
        (["x-compress"], ("compress",)),
        (["br, gzip"], ("br", "gzip")),
        (["gzip, gzip"], ("gzip", "gzip")),
        (["gzip", "deflate"], ("gzip", "deflate")),
        (["gzip, br, deflate"], ("gzip", "br", "deflate")),
        # The words of servers that are badly set: the body is not compressed with them.
        (["utf-8"], ()),
        (["none, , aes128gcm"], ()),
        (["utf-8, gzip"], ("gzip",)),
    ],
)
def test_the_known_compressions_are_found_in_every_header(values, layers) -> None:
    assert compression_layers(values) == layers


def test_only_the_known_compressions_are_requested() -> None:
    assert ACCEPTED_ENCODINGS == "gzip, deflate"
