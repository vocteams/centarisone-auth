# centarisone-verify (Python)

Checks a centarisone-issued access token (JWKS via `centarisone-core`, `iss`, `typ`, `aud`,
`exp`) and calls `POST /api/v1/authz/check` for conditional/policy decisions. For backend APIs.

Contract: `spec/verify/{access-token,authz-check}.md`. Mirrors the public surface of
`rust/crates/verify`.

## Install / test

From `python/`: `uv sync`, then `uv run --package centarisone-verify pytest` (or `cd
packages/verify && uv run pytest`).
