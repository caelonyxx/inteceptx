# InterceptX

A Python desktop workbench for HTTP/S interception and authorized web application security testing.

> **Development status:** Stage 2 is in progress. Implemented foundations include the desktop shell, validated configuration, rotating logging, encrypted local testing CA manager, scope-checked HTTP forwarding, loopback-only CONNECT tunnelling, and a bounded SQLite traffic store with sensitive-header redaction. Opt-in TLS interception is implemented in the proxy core and is undergoing end-to-end CI qualification. The desktop now includes loopback proxy start/stop controls and a configurable default-deny allowlist (host, ports, path prefixes, and optional subdomains). The CA-password workflow for enabling HTTPS MITM remains to be wired into the UI. Repeater now has editable HTTP method, URL, headers, and body; asynchronous HTTP/HTTPS replay; explicit per-host/port authorization before dispatch; bounded response reads; and previous-versus-current response diffs. Repeater dispatch uses a direct validated HTTP(S) client rather than routing through the intercepting proxy. Decoder provides Base64/Base64URL, hex, URL, HTML, and unverified JWT-payload decoding with strict Base64URL validation; Comparer provides unified diffs, identical-input feedback, line counts, and swap/clear controls. Both have desktop workbench pages and regression tests. WebSocket frame encode/decode primitives are also implemented. The Scanner now passively analyzes captured responses for missing security headers, cookie attributes, server-version disclosure, and a risky wildcard-CORS/credentials combination. Findings are stored in a separate SQLite ledger with severity, evidence, remediation guidance, stable deduplication, and open/accepted/fixed triage states. This initial scanner sends no active probes.

## Safety model

- The initial proxy bind address is `127.0.0.1`.
- Interception is disabled by default.
- Active testing will require explicit target scope, bounded request rates, cancellation, and operator confirmation.
- HTTPS interception requires an explicitly created local CA and its password; the CA is never installed into system trust stores automatically.
- Only systems owned by the operator or covered by explicit authorization may be assessed.

## Requirements

- Python 3.10 or newer
- Windows, macOS, or Linux

## Development setup

```bash
python -m venv .venv
# Windows: .venv\\Scripts\\activate
# macOS/Linux: source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

## Run

```bash
interceptx
```

Or:

```bash
python -m interceptx.main
```

## Test

```bash
pytest
```

The Qt shell test uses the offscreen platform plugin in headless environments. CI runs the test and lint suite on Python 3.10–3.13.

## Security checks and release builds

Dependency vulnerabilities are checked by the `Dependency security` workflow on pushes, pull requests, and a weekly schedule. Run the same audit locally with:

```bash
python -m pip install pip-audit
pip-audit
```

Cross-platform desktop bundles are built by the `Release builds` workflow for Windows, macOS, and Linux. Run it manually from the Actions tab, or push a version tag such as `v0.1.0`. Each platform bundle is uploaded as a workflow artifact for 30 days with a `SHA256SUMS` manifest. Verify an extracted bundle from its `dist` directory with `sha256sum -c SHA256SUMS` on Linux/macOS, or compare the listed hashes with `Get-FileHash -Algorithm SHA256` in PowerShell on Windows.

On POSIX systems, the application now restricts the configuration, traffic-history, findings, and log directories/files to user-only permissions where supported. Traffic and findings databases remain local; captured request/response bodies are still stored when the capture layer supplies them, so protect the user account and device accordingly.\n\nThe current automated bundles are **unsigned**. They are engineering/test builds, not notarized or code-signed installers. Before public distribution, configure platform signing identities, macOS notarization, and a verified release checksum/signature process. Users should verify downloads and obtain builds only from the project's official release workflow.

## Project layout

```text
src/interceptx/
  core/          Configuration and logging services
  ui/            PySide6 desktop shell
  main.py        Application entry point
tests/           Automated tests
```

## Roadmap

1. Project foundation (implemented; CI qualification in progress)
2. Proxy and TLS foundation (HTTP forwarding, scoped CONNECT, opt-in TLS termination, verified upstream TLS path, desktop proxy lifecycle controls, and editable target allowlist implemented; CI qualification in progress)
3. Request/response interception and persistent traffic history (SQLite storage, proxy event capture, redaction, and desktop history viewer implemented)
4. Repeater editable request editor, scope-gated replay, and response comparison (implemented; further protocol and UI qualification pending)
5. Decoder/encoder transforms and Comparer unified diff (implemented)
6. WebSocket frame encode/decode primitives and desktop utility page (implemented; live WebSocket proxy inspection pending)
7. Bounded Intruder-style testing
8. Passive response analysis and findings triage (implemented; rule coverage and false-positive qualification ongoing)
9. Opt-in controlled active checks
10. Plugin API
11. Security and regression qualification
12. Windows packaging and release

The detailed engineering directive supplied for this project is the acceptance specification.

## License

MIT. See [LICENSE](LICENSE).
