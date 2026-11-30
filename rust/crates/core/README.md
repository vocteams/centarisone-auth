# centarisone-core

Shared plumbing for `centarisone-verify` and `centarisone-pkce`: OIDC discovery document
parsing, a JWKS cache that refreshes once on an unknown `kid`, and RS256 JWT signature
verification. Not meant to be used directly by products — depend on `verify` or `pkce` instead.

## Status

First implementation. Covers `spec/core/discovery.md`, `spec/core/jwks-cache.md` and
`spec/core/jwt-verify.md`; every rule there has a matching test loading the JSON fixtures in
`spec/core/testcases/`.

Kept free of any HTTP client by default: parsing and the RS256 signature check are pure and
testable without a network call. The `ureq-fetch` feature adds a blocking (no `tokio`) default
[`HttpFetch`] implementation; a caller can instead supply its own.

## Usage

```rust
use centarisone_core::{parse_discovery, CachedJwks, JwkSet, verify_signature};

let discovery = parse_discovery(discovery_json)?;
let cache = CachedJwks::new(300, || {
    // fetch discovery.jwks_uri and JwkSet::from_json(&body)
    # unimplemented!()
});
let jwk = cache.find("some-kid")?;
let outcome = verify_signature(token, &JwkSet { keys: vec![jwk] });
```

`verify_signature` only checks the signature and algorithm — `exp`, `iss`, `typ` and friends are
a caller's business rule (see `centarisone-verify`).

## Consuming

Not published to crates.io. Pin the release tag directly:

```toml
centarisone-core = { git = "https://github.com/vocteams/centarisone-auth", tag = "rust/core/v0.1.0" }
```

## Development

From `rust/`:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo clippy -p centarisone-core --no-default-features -- -D warnings
cargo test --workspace --all-features
cargo audit
```

Regenerate the RS256 fixture tokens in `spec/core/testcases/jwt-verify.json` (only needed after
a spec change) with:

```bash
cargo run -p centarisone-core --example gen_core_fixtures
```
