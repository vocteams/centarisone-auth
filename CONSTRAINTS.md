# Constraints

The quality bar of `centarisone-auth`. No module has landed yet, so no row is enforced by CI
today — this is the bar the first PR for each module must already meet. Modeled on
`vocteams/voc-libs`'s `CONSTRAINTS.md`. Rules: [voc-wiki constraints](https://github.com/vocteams/voc-wiki/blob/main/knowledge/repo/constraints.md).

## Floor (always enforced, once a language lands)

Every language:

- The shared spec in `spec/<lib>/` is the contract: a library in each language gives the same
  result for the same spec case (signature/claim checks, PKCE challenge derivation).
- No test removed, skipped or made easier without the owner. No new lint suppression without a
  reason comment.
- `pkce`: `state` and PKCE `code_verifier` are generated with a CSPRNG, never reused across an
  authorization attempt, and a mismatched `state` or `nonce` on callback is a hard failure, not a
  warning.
- `verify`: a token with an unknown `kid`, an expired `exp`, a wrong `iss`, or a signature that
  fails to verify is rejected; JWKS is re-fetched on an unknown `kid`, not trusted blindly.
- This file is not weakened to make a change pass.

Rust (`rust/`): `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --all-features
-- -D warnings`, `cargo test --workspace --all-features`, `cargo audit` clean.

Python (`python/`): `uv run ruff format --check .`, `uv run ruff check .`, `uv run pytest`.

TypeScript (`ts/`): `pnpm install --frozen-lockfile`, `pnpm -r run build`, `pnpm -r run test`.

## Per library

`pkce`:
- No client secret in the public-client path. No PKCE verifier, authorization code, or token is
  ever logged or written to a non-redacted error message.
- Token storage is the OS keychain/credential store where the platform has one; a plaintext file
  fallback is opt-in and documented as weaker, never the silent default.

`verify`:
- No network call inside a hot verification path beyond JWKS refresh-on-miss; JWKS is cached with
  a bounded TTL.

## Enforced with numbers

None yet.

## Measured, not yet enforced

| Dimension | Today | Measured by |
| --- | --- | --- |
| Spec cases covered per language | not counted yet | a script over `spec/` and each test suite |

## Release bar

- Every Floor row green on `develop` before the `develop` → `main` PR.

## Exceptions

None.
