# Contributing

Bug reports, issuer quirks and documentation fixes are welcome.
한국어로 이슈·PR을 작성하셔도 됩니다.

## Development

```bash
python -m venv .venv
.venv/bin/pip install -e ".[test]" ruff mypy
.venv/bin/pytest
.venv/bin/ruff check src tests
.venv/bin/mypy
```

CI runs the tests on Python 3.9–3.13 and the lint checks for every pull request.

## Never post real data

Do not put real credentials, tokens, card numbers, resident numbers, phone
numbers or raw issuer responses in issues, pull requests or tests. Tests must
keep using generated RSA keys, fake tokens and mocked responses, and must not
make network calls. When reporting a provider error, the CODEF code
(`CF-xxxxx`) and `error.code` are enough.

## Design rules to keep

- Issuer message text is classified and discarded, never surfaced or logged.
- No automatic retry after a login failure.
- User-facing text lives in `codef_client.messages`, not in request handling.

## Releasing (maintainer)

1. Bump the version in `pyproject.toml` and `src/codef_client/__init__.py`, and
   update `CHANGELOG.md`.
2. Publish a GitHub release tagged `vX.Y.Z`; `publish.yml` uploads to PyPI.
3. One-time setup: on PyPI → Publishing → *Add a pending publisher*, register
   owner `dongheun89`, repository `codef-client`, workflow `publish.yml`,
   environment `pypi`.
