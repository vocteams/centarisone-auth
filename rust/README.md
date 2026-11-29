# rust

Planned crates (`cargo new --lib` under `crates/`, as a workspace, once the first lands):

- `crates/core` → `centarisone-core` (OIDC discovery, JWKS, JWT — not published standalone to
  products, `verify` and `pkce` depend on it)
- `crates/verify` → `centarisone-verify`
- `crates/pkce` → `centarisone-pkce`

No `Cargo.toml` yet — this is scaffolding, not an implementation. Follow `vocteams/voc-libs`'s
`rust/Cargo.toml` (workspace, per-crate `version`, framework glue behind a feature) for the
workspace shape once a crate is added.
