# centarisone-core (Python)

Shared plumbing for `centarisone-verify` and `centarisone-pkce`: OIDC discovery document
parsing, a JWKS cache with a bounded TTL and refresh-on-unknown-`kid`, and a pure, network-free
RS256 JWT signature check. Not meant to be used directly by products.

Contract: `spec/core/{discovery,jwks-cache,jwt-verify}.md`. Mirrors the public surface of
`rust/crates/core`.

An HTTP fetch is injected as a plain callable (`Callable[[str], tuple[int, str]]` returning
`(status, body)`) rather than hardcoded, so the parsing/crypto here stays testable offline — see
`rust/crates/core`'s `HttpFetch` trait for the same idea in Rust.

## Consuming

Not published to PyPI. Pin the release tag directly:

```bash
uv add "centarisone-core @ git+https://github.com/vocteams/centarisone-auth@python/core/v0.1.0#subdirectory=python/packages/core"
```

## Install / test

From `python/`: `uv sync`, then `uv run --package centarisone-core pytest` (or `cd
packages/core && uv run pytest`).
