# InterceptX

Desktop HTTP/S interception and authorized web security testing platform built with Python and PySide6.

## Status

Stage 1 foundation is under development. See the project roadmap below.

## Development

```bash
python -m venv .venv
# Windows: .venv\\Scripts\\activate
# macOS/Linux: source .venv/bin/activate
python -m pip install -e .[dev]
pytest
interceptx
```

## Security

Use only against systems you own or are explicitly authorized to assess. InterceptX is designed to default to loopback and explicit scope configuration. Never install or trust its testing CA on a device unless you understand the TLS interception implications.

## Roadmap

- [x] Stage 1: project foundation and desktop shell
- [ ] Stage 2: proxy foundation and TLS test CA
- [ ] Stage 3: request/response interception
- [ ] Stage 4: traffic persistence and search
- [ ] Stages 5–11: repeater, intruder, utilities, analysis, plugins, QA, release

## License

MIT. See [LICENSE](LICENSE).
