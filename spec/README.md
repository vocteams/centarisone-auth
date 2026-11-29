# spec

The cross-language contract, same convention as `vocteams/voc-libs`'s `spec/`. Each `<lib>/`
holds the behavior as Markdown and the shared test vectors every language implementation must
pass, in `<lib>/testcases/*.json`. Change the spec first; change vectors only with a spec
version bump.

- `core/`: OIDC discovery document parsing (`discovery.md`), JWKS cache/refresh-on-unknown-`kid`
  (`jwks-cache.md`), and JWT signature verification (`jwt-verify.md`), shared by `verify` and
  `pkce`. Implemented by `rust/crates/core`.
- `verify/`: access token verification rules — signature, `iss`, `exp`, `typ`
  (`access-token.md`) — and the `authz/check` request/response shape (`authz-check.md`).
  Implemented by `rust/crates/verify`.
- `pkce/`: PKCE S256 challenge derivation (`pkce-challenge.md`), loopback redirect URI matching
  (`redirect-uri.md`), and the Authorization Code + PKCE state machine (`pkce-flow.md`).
  Implemented by `rust/crates/pkce`.

Python and TS are not implemented yet; when they land, they must pass the same
`testcases/*.json` files.
