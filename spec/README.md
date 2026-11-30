# spec

The cross-language contract. Each `<lib>/` holds the behavior as Markdown and the shared test
vectors every language implementation must pass, in `<lib>/testcases/*.json`. Change the spec
first; change vectors only with a spec version bump.

- `core/`: OIDC discovery document parsing (`discovery.md`), JWKS cache/refresh-on-unknown-`kid`
  (`jwks-cache.md`), and JWT signature verification (`jwt-verify.md`), shared by `verify` and
  `pkce`.
- `verify/`: access token verification rules (signature, `iss`, `exp`, `typ`, in
  `access-token.md`) and the `authz/check` request/response shape (`authz-check.md`).
- `pkce/`: PKCE S256 challenge derivation (`pkce-challenge.md`), loopback redirect URI matching
  (`redirect-uri.md`), and the Authorization Code + PKCE state machine (`pkce-flow.md`).

Each `<lib>/` is implemented in all three languages: `rust/crates/<lib>`,
`python/packages/<lib>`, and `ts/packages/<lib>`, all passing the same `testcases/*.json` files.
