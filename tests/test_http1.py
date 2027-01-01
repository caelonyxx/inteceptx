import asyncio

import pytest

from interceptx.core.http1 import FramingError, framing, read_chunked, read_response


def _reader(data: bytes) -> asyncio.StreamReader:
    reader = asyncio.StreamReader()
    reader.feed_data(data)
    reader.feed_eof()
    return reader


def test_framing_rejects_transfer_encoding_with_content_length():
    with pytest.raises(FramingError) as error:
        framing([
            (b"Transfer-Encoding", b"chunked"),
            (b"Content-Length", b"0"),
        ])
    assert error.value.status == 400


def test_framing_rejects_duplicate_and_non_decimal_content_lengths():
    for headers in (
        [(b"Content-Length", b"5"), (b"Content-Length", b"5")],
        [(b"Content-Length", b"+5")],
        [(b"Content-Length", b"5, 5")],
        [(b"Content-Length", b" 5")],
    ):
        with pytest.raises(FramingError):
            framing(headers)


def test_chunked_decoder_accepts_extensions_and_safe_trailers():
    data = (
        b'4;name=token;quoted="two words"\r\n'
        b"test\r\n"
        b"0\r\n"
        b"X-Checksum: abc\r\n"
        b"\r\n"
    )
    assert asyncio.run(read_chunked(_reader(data), 16, 1.0)) == b"test"


@pytest.mark.parametrize(
    "data",
    [
        b"0\r\nContent-Length: 4\r\n\r\n",
        b"0\r\nTransfer-Encoding: chunked\r\n\r\n",
        b'1;invalid="unterminated\r\na\r\n0\r\n\r\n',
    ],
)
def test_chunked_decoder_rejects_forbidden_trailers_and_bad_extensions(data):
    with pytest.raises(FramingError):
        asyncio.run(read_chunked(_reader(data), 16, 1.0))


def test_chunked_decoder_caps_chunk_count():
    data = b"1\r\na\r\n1\r\nb\r\n0\r\n\r\n"
    with pytest.raises(FramingError) as error:
        asyncio.run(read_chunked(_reader(data), 16, 1.0, max_chunks=1))
    assert error.value.status == 413


def test_chunked_decoder_rejects_truncated_payload():
    with pytest.raises(FramingError) as error:
        asyncio.run(read_chunked(_reader(b"4\r\nab"), 16, 1.0))
    assert error.value.status == 400


def test_upstream_response_maps_invalid_framing_to_bad_gateway():
    data = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Length: 2\r\n"
        b"Content-Length: 2\r\n\r\n"
        b"ok"
    )
    with pytest.raises(FramingError) as error:
        asyncio.run(read_response(
            _reader(data), b"GET", max_header=4096, max_body=4096, timeout=1.0
        ))
    assert error.value.status == 502


def test_upstream_response_maps_truncated_content_length_to_bad_gateway():
    data = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nok"
    with pytest.raises(FramingError) as error:
        asyncio.run(read_response(
            _reader(data), b"GET", max_header=4096, max_body=4096, timeout=1.0
        ))
    assert error.value.status == 502



@pytest.mark.parametrize(
    "status_headers",
    [
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n"
        ),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
            b"Content-Length: 1\r\n\r\n"
        ),
    ],
)
def test_head_response_rejects_ambiguous_framing(status_headers):
    with pytest.raises(FramingError) as error:
        asyncio.run(read_response(
            _reader(status_headers),
            b"HEAD",
            max_header=4096,
            max_body=4096,
            timeout=1.0,
        ))
    assert error.value.status == 502


def test_304_response_preserves_valid_content_length_without_reading_body():
    data = b"HTTP/1.1 304 Not Modified\r\nContent-Length: 12\r\n\r\n"
    status, line, headers, body = asyncio.run(read_response(
        _reader(data),
        b"GET",
        max_header=4096,
        max_body=4096,
        timeout=1.0,
    ))
    assert status == 304
    assert (b"Content-Length", b"12") in headers
    assert body == b""



def test_informational_response_with_body_framing_is_rejected():
    data = (
        b"HTTP/1.1 103 Early Hints\r\n"
        b"Content-Length: 4\r\n\r\n"
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
    )
    with pytest.raises(FramingError) as error:
        asyncio.run(read_response(
            _reader(data), b"GET", max_header=4096, max_body=4096, timeout=1.0
        ))
    assert error.value.status == 502
