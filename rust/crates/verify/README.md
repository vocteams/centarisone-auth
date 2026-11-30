# centarisone-verify

Checks a centarisone-issued access token (JWKS, `iss`, `exp`, `typ`) and calls
`POST /api/v1/authz/check` for conditional/policy decisions. For backend APIs that accept a
centarisone access token as a Bearer credential.

## Status

First implementation. Covers `spec/verify/access-token.md` and `spec/verify/authz-check.md`,
each with a matching test against the JSON fixtures in `spec/verify/testcases/`.

## Usage

```rust
use centarisone_core::UreqFetch; // behind centarisone-core's `ureq-fetch` feature
use centarisone_verify::{Verifier, check_permission, Resource};

let verifier = Verifier::new("https://auth.example.com", "proj_01", UreqFetch)?;
let claims = verifier.verify_access_token(bearer_token)?;

let decision = check_permission(
    &UreqFetch,
    "https://auth.example.com",
    bearer_token,
    "stock.update",
    Resource { kind: "outlet", id: "o1", attributes: serde_json::json!({"outlet_id": "o1"}) },
    serde_json::json!({}),
)?;
if decision.allowed {
    // proceed
}
```

`Verifier::new` takes the issuer base URL and the expected audience (this product's centarisone
project id) — the JWKS endpoint is read from `<issuer>/.well-known/openid-configuration`, never
hardcoded, and the JWKS is cached with a bounded TTL (5 minutes) and refreshed once on an
unknown `kid`. Construction also fails if the discovery document's own `issuer` doesn't match
`issuer_url` (OIDC Discovery 1.0 §4.3), and every verified token's `aud` must equal the
configured audience exactly — a correctly-signed token issued for a different project is
rejected.

## Consuming

Not published to crates.io. Pin the release tag directly:

```toml
centarisone-verify = { git = "https://github.com/vocteams/centarisone-auth", tag = "rust/verify/v0.1.0" }
```

## Development

From `rust/`:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo audit
```

Regenerate the RS256 fixture tokens in `spec/verify/testcases/access-token.json` (only needed
after a spec change) with:

```bash
cargo run -p centarisone-verify --example gen_verify_fixtures
```
