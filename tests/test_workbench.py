import base64

import pytest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

from interceptx.core.scope import ScopeManager, ScopeRule

from interceptx.core.workbench import (
    HttpRequest,
    send_repeater_request,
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



def test_repeater_sends_editable_request_only_to_explicitly_scoped_target():
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            payload = self.rfile.read(length)
            self.send_response(201)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(self.path.encode() + b":" + payload)

        def log_message(self, format, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        scope = ScopeManager()
        scope.add_rule(ScopeRule("127.0.0.1", frozenset({port}), allow_private=True))
        request = HttpRequest(
            "POST", f"http://127.0.0.1:{port}/echo?q=1",
            (("Content-Type", "text/plain"),), b"edited",
        )
        response = send_repeater_request(request, scope)
        assert response.status == 201
        assert response.body == b"/echo?q=1:edited"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_repeater_denies_out_of_scope_destination_before_network_access():
    scope = ScopeManager()
    request = HttpRequest("GET", "http://127.0.0.1:9/private")
    with pytest.raises(PermissionError, match="not explicitly authorized"):
        send_repeater_request(request, scope)


def test_repeater_response_size_limit_is_enforced():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "20")
            self.end_headers()
            self.wfile.write(b"x" * 20)

        def log_message(self, format, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        scope = ScopeManager()
        scope.add_rule(ScopeRule("127.0.0.1", frozenset({port}), allow_private=True))
        with pytest.raises(ValueError, match="response exceeds"):
            send_repeater_request(
                HttpRequest("GET", f"http://127.0.0.1:{port}/"), scope,
                max_response_bytes=10,
            )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)



def test_repeater_response_renders_http_status_headers_and_body():
    from interceptx.core.workbench import HttpResponse

    response = HttpResponse(200, "OK", (("Content-Type", "text/plain"),), b"hello")
    assert response.to_text() == (
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhello"
    )



@pytest.mark.parametrize("value", ["a", "abcd==", "abc===", "ab+c", "ab/c", "ab$-"])
def test_decoder_rejects_malformed_base64url(value):
    with pytest.raises(ValueError):
        decode_value(value, "base64url")


def test_comparer_identical_messages_have_empty_diff():
    assert compare_text("same\nmessage\n", "same\nmessage\n") == ""



def test_repeater_rejects_host_header_that_changes_authorized_route():
    scope = ScopeManager()
    scope.add_rule(ScopeRule("example.test", frozenset({80})))
    request = HttpRequest(
        "GET",
        "http://example.test/",
        (("Host", "other.example"),),
    )
    with pytest.raises(ValueError, match="Host header"):
        send_repeater_request(request, scope)
