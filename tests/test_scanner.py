from interceptx.core.scanner import FindingsStore, analyze_response


HTML = (("Content-Type", "text/html; charset=utf-8"),)


def test_passive_scanner_reports_missing_headers_and_cookie_flags():
    findings = analyze_response(
        "https://example.test/account", 200,
        HTML + (("Set-Cookie", "session=abc; Path=/"),
                ("Server", "nginx/1.24.0")),
        b"ok",
    )
    rules = {finding.rule_id for finding in findings}
    assert {
        "HDR-HSTS", "HDR-CSP", "HDR-FRAME", "HDR-NOSNIFF", "HDR-REFERRER",
        "COOKIE-SECURE", "COOKIE-HTTPONLY", "COOKIE-SAMESITE",
        "INFO-SERVER-VERSION",
    } <= rules
    severities = {finding.rule_id: finding.severity for finding in findings}
    assert severities["HDR-HSTS"] == "medium"
    assert severities["HDR-CSP"] == "medium"
    assert severities["HDR-FRAME"] == "medium"
    assert severities["HDR-NOSNIFF"] == "low"
    assert severities["HDR-REFERRER"] == "low"
    assert severities["COOKIE-SECURE"] == "medium"
    assert severities["COOKIE-HTTPONLY"] == "low"
    assert severities["COOKIE-SAMESITE"] == "low"
    assert severities["INFO-SERVER-VERSION"] == "info"


def test_passive_scanner_detects_invalid_wildcard_cors_combination_as_low():
    findings = analyze_response(
        "https://example.test/api", 200,
        (("Access-Control-Allow-Origin", "*"),
         ("Access-Control-Allow-Credentials", "true")),
    )
    cors = [item for item in findings if item.rule_id == "CORS-WILDCARD-CREDENTIALS"]
    assert len(cors) == 1
    assert cors[0].severity == "low"


def test_scanner_does_not_report_https_only_hsts_for_http():
    findings = analyze_response("http://example.test/", 200, HTML)
    assert "HDR-HSTS" not in {item.rule_id for item in findings}


def test_non_html_responses_do_not_get_document_header_findings():
    findings = analyze_response(
        "https://example.test/api", 200,
        (("Content-Type", "application/json"),),
    )
    rules = {item.rule_id for item in findings}
    assert not {"HDR-CSP", "HDR-FRAME", "HDR-NOSNIFF", "HDR-REFERRER"} & rules
    assert "HDR-HSTS" in rules


def test_document_header_findings_are_suppressed_when_protections_exist():
    findings = analyze_response(
        "https://example.test/", 200,
        HTML + (
            ("Strict-Transport-Security", "max-age=31536000"),
            ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "strict-origin-when-cross-origin"),
        ),
    )
    assert not {
        "HDR-HSTS", "HDR-CSP", "HDR-FRAME", "HDR-NOSNIFF", "HDR-REFERRER"
    } & {item.rule_id for item in findings}


def test_x_frame_options_also_suppresses_clickjacking_finding():
    findings = analyze_response(
        "https://example.test/", 200, HTML + (("X-Frame-Options", "DENY"),)
    )
    assert "HDR-FRAME" not in {item.rule_id for item in findings}


def test_cookie_attributes_are_case_insensitive_and_multiple_cookies_are_checked():
    findings = analyze_response(
        "https://example.test/", 200,
        (("Set-Cookie", "session=abc; sEcUrE; HttpOnly; SameSite=Lax"),
         ("Set-Cookie", "prefs=xyz; Path=/")),
    )
    cookie_findings = [item for item in findings if item.rule_id.startswith("COOKIE-")]
    assert len(cookie_findings) == 3
    assert {item.rule_id for item in cookie_findings} == {
        "COOKIE-SECURE", "COOKIE-HTTPONLY", "COOKIE-SAMESITE"
    }
    assert all("prefs" in item.evidence for item in cookie_findings)


def test_cookie_secure_is_reported_even_when_set_over_http():
    findings = analyze_response(
        "http://example.test/", 200, (("Set-Cookie", "session=abc"),)
    )
    assert {"COOKIE-SECURE", "COOKIE-HTTPONLY", "COOKIE-SAMESITE"} <= {
        item.rule_id for item in findings
    }


def test_server_version_disclosure_detection():
    findings = analyze_response(
        "https://example.test/", 200, (("Server", "Apache/2.4.58"),)
    )
    assert "INFO-SERVER-VERSION" in {item.rule_id for item in findings}


def test_findings_store_deduplicates_and_preserves_triage_status(tmp_path):
    store = FindingsStore(tmp_path / "findings.sqlite3")
    finding = analyze_response("https://example.test/", 200, HTML)[0]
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


def test_scanner_skips_exchange_without_response_status():
    assert analyze_response("https://example.test/", None, HTML) == []


def test_scanner_rejects_malformed_url():
    assert analyze_response("https://[invalid/", 200, HTML) == []


def test_findings_store_restricts_database_and_parent_permissions(tmp_path):
    import os
    import stat
    import pytest

    if os.name == "nt":
        pytest.skip("POSIX permission bits are not available on Windows")
    path = tmp_path / "private" / "findings.sqlite3"
    FindingsStore(path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700



def test_scanner_reconciles_latest_response_and_reopens_findings(tmp_path):
    from interceptx.core.scanner import run_scan
    from interceptx.core.traffic import TrafficRecord, TrafficStore

    traffic = TrafficStore(tmp_path / "traffic.sqlite3")
    store = FindingsStore(tmp_path / "findings.sqlite3")
    url = "https://example.test/"

    traffic.add(TrafficRecord("GET", url, 200))
    first = run_scan(traffic, store)
    assert first.completed
    assert any(item.rule_id == "HDR-HSTS" for item in store.list("open"))

    traffic.add(TrafficRecord(
        "GET", url, 200,
        response_headers=(("Strict-Transport-Security", "max-age=31536000"),),
    ))
    second = run_scan(traffic, store)
    assert second.completed
    assert any(item.rule_id == "HDR-HSTS" for item in store.list("not_observed"))

    traffic.add(TrafficRecord("GET", url, 200))
    third = run_scan(traffic, store)
    assert third.completed
    assert any(item.rule_id == "HDR-HSTS" for item in store.list("open"))


def test_scanner_reads_all_retained_responses_without_loading_bodies(tmp_path):
    from interceptx.core.scanner import run_scan
    from interceptx.core.traffic import TrafficRecord, TrafficStore

    traffic = TrafficStore(tmp_path / "traffic.sqlite3", max_records=1200)
    store = FindingsStore(tmp_path / "findings.sqlite3")
    for index in range(1005):
        traffic.add(TrafficRecord(
            "GET",
            f"https://host-{index}.example/",
            200,
            response_headers=(("Content-Type", "application/json"),),
            response_body=b"x" * 1024,
        ))

    snapshot_records = list(traffic.iter_scan_records(page_size=128))
    assert len(snapshot_records) == 1005
    assert all(record.response_body == b"" for record in snapshot_records)

    result = run_scan(traffic, store, page_size=128)
    assert result.completed
    assert result.records_scanned == 1005
    assert result.findings_observed == 1005


def test_scanner_cancellation_leaves_findings_unchanged(tmp_path):
    from interceptx.core.scanner import run_scan
    from interceptx.core.traffic import TrafficRecord, TrafficStore

    traffic = TrafficStore(tmp_path / "traffic.sqlite3")
    store = FindingsStore(tmp_path / "findings.sqlite3")
    traffic.add(TrafficRecord("GET", "https://example.test/", 200))
    run_scan(traffic, store)
    before = store.list()
    result = run_scan(traffic, store, lambda: True)
    assert not result.completed
    assert store.list() == before



def test_finding_fingerprint_is_stable_when_evidence_changes():
    first = analyze_response(
        "https://example.test/",
        200,
        (("Server", "nginx/1.24.0"),),
    )
    second = analyze_response(
        "https://example.test/",
        200,
        (("Server", "nginx/1.26.0"),),
    )
    first_finding = next(item for item in first if item.rule_id == "INFO-SERVER-VERSION")
    second_finding = next(item for item in second if item.rule_id == "INFO-SERVER-VERSION")
    assert first_finding.evidence != second_finding.evidence
    assert first_finding.fingerprint == second_finding.fingerprint



def test_empty_or_expired_capture_history_does_not_mark_unscanned_findings_stale(tmp_path):
    from interceptx.core.scanner import run_scan
    from interceptx.core.traffic import TrafficRecord, TrafficStore

    traffic = TrafficStore(tmp_path / "traffic.sqlite3")
    store = FindingsStore(tmp_path / "findings.sqlite3")
    traffic.add(TrafficRecord("GET", "https://kept.example/", 200))
    run_scan(traffic, store)
    hsts = next(
        item for item in store.list("open") if item.rule_id == "HDR-HSTS"
    )
    before = store.list("open")

    empty_traffic = TrafficStore(tmp_path / "empty.sqlite3")
    result = run_scan(empty_traffic, store)
    assert result.completed
    assert result.records_scanned == 0
    assert store.list("open") == before
    assert any(item.fingerprint == hsts.fingerprint for item in store.list("open"))
