# InterceptX

A Python desktop workbench for HTTP/S interception and authorized web application security testing.

> **Development status:** Stage 1 foundation is implemented; Stage 2 is in progress. The desktop shell, validated configuration, rotating logging, and encrypted local testing CA manager are implemented. The HTTP proxy, CONNECT tunneling, TLS interception, traffic database, and security tools are not implemented yet. Navigation entries are intentionally marked as planned rather than represented as working features.

## Safety model

- The initial proxy bind address is `127.0.0.1`.
- Interception is disabled by default.
- Active testing will require explicit target scope, bounded request rates, cancellation, and operator confirmation.
- A local testing CA will require explicit user consent before installation or trust.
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
2. Proxy and TLS foundation (local CA generation implemented; proxy engine pending)
3. Request/response interception
4. Persistent traffic history
5. Repeater
6. Bounded Intruder-style testing
7. Decoder, encoder, comparer, WebSocket inspection
8. Passive analysis and opt-in active checks
9. Plugin API
10. Security and regression qualification
11. Windows packaging and release

The detailed engineering directive supplied for this project is the acceptance specification.

## License

MIT. See [LICENSE](LICENSE).
