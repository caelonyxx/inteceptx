import base64

import pytest

from interceptx.core.workbench import (
    HttpRequest,
    compare_text,
    decode_value,
    decode_websocket_frame,
    encode_value,
    encode_websocket_frame,
)


def test_repeater_serializes_request_and_preserves_body():
    request = HttpRequest(
        "post", "/submit", (("Host", "example.test"), ("Content-Type", "text/plain")), b"hello"
    )
    wire = request.to_bytes()
    assert wire.startswith(b"POST /submit HTTP/1.1\r\n")
    assert b"Content-Length: 5\r\n" in wire
    assert wire.endswith(b"\r\n\r\nhello")


def test_repeater_rejects_header_injection():
    request = HttpRequest("GET", "/", (("X-Test", "ok\r\nInjected: yes"),))
    with pytest.raises(ValueError, match="invalid HTTP header"):
        request.to_bytes()


@pytest.mark.parametrize(
    ("encoding", "value", "expected"),
    [
        ("base64", "hello", "aGVsbG8="),
        ("base64url", "hello?", "aGVsbG8_"),
        ("hex", "hello", "68656c6c6f"),
        ("url", "hello world", "hello%20world"),
        ("html", "<tag>", "&lt;tag&gt;"),
    ],
)
def test_decoder_round_trip(encoding, value, expected):
    encoded = encode_value(value, encoding)
    assert encoded == expected
    assert decode_value(encoded, encoding) == value


def test_decoder_reads_jwt_payload_without_claiming_verification():
    payload = base64.urlsafe_b64encode(b'{"sub":"alice"}').decode().rstrip("=")
    token = "eyJhbGciOiJub25lIn0." + payload + ".signature"
    assert '"sub": "alice"' in decode_value(token, "jwt")


def test_comparer_returns_unified_diff():
    result = compare_text("GET / HTTP/1.1\nHost: a\n", "GET / HTTP/1.1\nHost: b\n")
    assert "--- Original" in result
    assert "-Host: a" in result
    assert "+Host: b" in result


def test_websocket_masked_client_frame_round_trip():
    wire = encode_websocket_frame(b"hello", mask=b"abcd")
    frame = decode_websocket_frame(wire, expect_masked=True)
    assert frame.payload == b"hello"
    assert frame.opcode == 1
    assert frame.masked


def test_websocket_extended_length_round_trip():
    payload = b"x" * 300
    frame = decode_websocket_frame(encode_websocket_frame(payload, opcode=2))
    assert frame.payload == payload
    assert frame.opcode == 2


def test_websocket_rejects_bad_mask_and_truncated_frames():
    with pytest.raises(ValueError, match="four bytes"):
        encode_websocket_frame(b"x", mask=b"bad")
    with pytest.raises(ValueError, match="incomplete"):
        decode_websocket_frame(b"\x81")
