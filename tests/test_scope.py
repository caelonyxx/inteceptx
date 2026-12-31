import pytest

from interceptx.core.scope import ScopeManager, ScopeRule, normalize_host


def test_scope_defaults_to_deny():
    decision = ScopeManager().evaluate("https://example.com/")
    assert not decision.allowed
    assert "not explicitly authorized" in decision.reason


def test_exact_host_port_and_path_are_allowed():
    scope = ScopeManager()
    scope.add_rule(
        ScopeRule("Example.COM", ports=frozenset({8443}), path_prefixes=("/api",))
    )

    assert scope.evaluate("https://example.com:8443/api/users").allowed
    assert scope.evaluate("https://example.com:8443/api").allowed
    assert not scope.evaluate("https://example.com:8443/apix").allowed
    assert not scope.evaluate("https://example.com/").allowed
    assert not scope.evaluate("https://example.com:9443/api").allowed


def test_subdomains_are_not_implicitly_allowed():
    scope = ScopeManager()
    scope.add_rule(ScopeRule("example.com"))
    assert scope.evaluate("https://example.com/").allowed
    assert not scope.evaluate("https://api.example.com/").allowed


def test_explicit_subdomain_rule_matches_subdomains_only():
    scope = ScopeManager()
    scope.add_rule(ScopeRule("example.com", include_subdomains=True))
    assert scope.evaluate("https://api.example.com/").allowed
    assert scope.evaluate("https://example.com/").allowed
    assert not scope.evaluate("https://notexample.com/").allowed


def test_exclusions_override_allow_rules():
    scope = ScopeManager()
    scope.add_rule(ScopeRule("example.com", include_subdomains=True))
    scope.exclude(ScopeRule("admin.example.com"))
    assert scope.evaluate("https://www.example.com/").allowed
    decision = scope.evaluate("https://admin.example.com/")
    assert not decision.allowed
    assert "exclusion" in decision.reason


@pytest.mark.parametrize(
    "url",
    [
        "ftp://example.com/",
        "https:///missing-host",
        "https://user:secret@example.com/",
        "https://example.com:99999/",
        "not a url",
    ],
)
def test_malformed_or_unsupported_urls_are_denied(url):
    assert not ScopeManager().evaluate(url).allowed


@pytest.mark.parametrize("host", ["", " *.example.com", "../etc", "bad..example"])
def test_invalid_scope_hosts_are_rejected(host):
    with pytest.raises(ValueError):
        ScopeRule(host)


def test_host_normalization_handles_idna_and_ip_literals():
    assert normalize_host("BÜCHER.example") == "xn--bcher-kva.example"
    assert normalize_host("127.0.0.1") == "127.0.0.1"
    assert normalize_host("::1") == "::1"
