# centarisone-pkce (Python)

OIDC Authorization Code + PKCE (S256) client for public/native clients that cannot hold a
secret.

Contract: `spec/pkce/{pkce-challenge,redirect-uri,pkce-flow}.md`. Mirrors the public surface of
`rust/crates/pkce` (minus the loopback HTTP listener and token store, which this port's brief
scoped out).

No client secret anywhere. No token, authorization code, `state`, `code_verifier` or `nonce` is
ever logged, including in exception messages or `repr()` — `LoginAttempt` and `TokenSet`
override `__repr__` to redact.

## Install / test

From `python/`: `uv sync`, then `uv run --package centarisone-pkce pytest` (or `cd
packages/pkce && uv run pytest`).
