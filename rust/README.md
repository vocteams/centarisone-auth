# rust

A Cargo workspace (`Cargo.toml`, `members = ["crates/*"]`), modeled on `vocteams/voc-libs`'s
`rust/` (per-crate `version`, framework glue behind a feature).

- `crates/core` → `centarisone-core` (OIDC discovery, JWKS, JWT — not published standalone to
  products, `verify` and `pkce` depend on it)
- `crates/verify` → `centarisone-verify`
- `crates/pkce` → `centarisone-pkce`

Each crate has its own README (intro, status, usage, development).

## Commands

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo clippy -p centarisone-core --no-default-features -- -D warnings
cargo test --workspace --all-features
cargo audit
```
