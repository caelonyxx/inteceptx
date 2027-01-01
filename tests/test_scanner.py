from interceptx.core.scanner import FindingsStore, analyze_response


def test_passive_scanner_reports_missing_headers_and_cookie_flags():
    findings = analyze_response(
        "https://example.test/account", 200,
        (("Set-Cookie", "session=abc; Path=/"),
         ("Server", "nginx/1.24.0")),
        b"ok",
    )
    rules = {finding.rule_id for finding in findings}
    assert {"HDR-HSTS", "HDR-CSP", "HDR-NOSNIFF", "HDR-REFERRER",
            "COOKIE-SECURE", "COOKIE-HTTPONLY", "COOKIE-SAMESITE",
            "INFO-SERVER-VERSION"} <= rules
    assert all(finding.severity in {"critical", "high", "medium", "low", "info"}
               for finding in findings)


def test_passive_scanner_detects_unsafe_cors_combination():
    findings = analyze_response(
        "https://example.test/api", 200,
        (("Access-Control-Allow-Origin", "*"),
         ("Access-Control-Allow-Credentials", "true")),
    )
    assert any(item.rule_id == "CORS-WILDCARD-CREDENTIALS" and item.severity == "high"
               for item in findings)


def test_scanner_does_not_report_https_only_hsts_for_http():
    findings = analyze_response("http://example.test/", 200, ())
    assert "HDR-HSTS" not in {item.rule_id for item in findings}


def test_findings_store_deduplicates_and_preserves_triage_status(tmp_path):
    store = FindingsStore(tmp_path / "findings.sqlite3")
    finding = analyze_response("https://example.test/", 200, ())[0]
    assert store.upsert_many([finding]) == 1
    first = store.list()[0]
    assert first.status == "open"
    store.set_status(first.finding_id, "accepted")
    store.upsert_many([finding])
    rows = store.list()
    assert len(rows) == 1
    assert rows[0].status == "accepted"
    store.set_status(first.finding_id, "fixed")
    assert store.list("fixed")[0].finding_id == first.finding_id



def test_csp_frame_ancestors_suppresses_clickjacking_finding():
    findings = analyze_response(
        "https://example.test/", 200,
        (("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),),
    )
    assert "HDR-FRAME" not in {item.rule_id for item in findings}



def test_scanner_skips_exchange_without_response_status():
    assert analyze_response("https://example.test/", None, ()) == []
