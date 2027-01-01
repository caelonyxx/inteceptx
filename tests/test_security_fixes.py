import pytest

from interceptx.core.certificates import CertificateAuthority
from interceptx.core.scope import ScopeManager, ScopeRule
from interceptx.core.traffic import TrafficRecord, TrafficStore
from interceptx.core.workbench import HttpRequest


@pytest.mark.parametrize("path", [
    "/api/%2e%2e/admin", "/api/../admin", "/api/%252e%252e/admin",
    "/api/..%2fadmin", "/api/..;/admin", "//api",
])
def test_ambiguous_paths_are_denied(path):
    scope = ScopeManager()
    scope.add_rule(ScopeRule("example.test", path_prefixes=("/api",)))
    assert not scope.evaluate("https://example.test" + path).allowed


def test_encoded_path_cannot_evade_exclusion():
    scope = ScopeManager()
    scope.add_rule(ScopeRule("example.test"))
    scope.exclude(ScopeRule("example.test", path_prefixes=("/admin",)))
    assert not scope.evaluate("https://example.test/%61dmin").allowed


def test_leaf_certificate_is_reused_after_restart(tmp_path):
    password = "local-test-password-2027"
    CertificateAuthority(tmp_path).create(password)
    first = CertificateAuthority(tmp_path).issue_host_certificate("example.test", password)
    data = first.certificate_path.read_bytes()
    second = CertificateAuthority(tmp_path).issue_host_certificate("example.test", password)
    assert second.certificate_path.read_bytes() == data


def test_secrets_are_not_persisted(tmp_path):
    store = TrafficStore(tmp_path / "t.sqlite3")
    record = store.get(store.add(TrafficRecord(
        "POST", "https://example.test/cb?access_token=s3cret", 200,
        request_headers=(("Content-Type", "application/json"),),
        request_body=b'{"password": "s3cret"}',
        response_body=b"token=s3cret",
    )))
    assert "s3cret" not in record.url
    assert b"s3cret" not in record.request_body + record.response_body


def test_mismatched_content_length_is_rejected():
    request = HttpRequest("POST", "http://example.test/", (("Content-Length", "100"),), b"x")
    with pytest.raises(ValueError, match="Content-Length"):
        request.to_bytes()
