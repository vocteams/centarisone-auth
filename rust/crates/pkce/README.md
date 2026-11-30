# centarisone-pkce

OIDC Authorization Code + PKCE (S256) client for public/native clients that cannot hold a
secret. First consumer: `vocteams/sce-launcher` (Rust/egui desktop app).

## Status

First implementation. Covers `spec/pkce/pkce-challenge.md`, `spec/pkce/redirect-uri.md` and
`spec/pkce/pkce-flow.md`, each with a matching test against the JSON fixtures in
`spec/pkce/testcases/` plus integration tests for the parts a static fixture can't cover (the
full `exchange_code` round trip with a signed ID token).

No `tokio` dependency anywhere in this crate — `sce-launcher`'s workspace has no async runtime.
An HTTP call (discovery, JWKS, token exchange) goes through [`centarisone_core::HttpFetch`],
which is synchronous.

## Usage

```rust
use centarisone_core::UreqFetch; // behind centarisone-core's `ureq-fetch` feature
use centarisone_pkce::{PkceClient, bind_loopback, wait_for_redirect, InMemoryTokenStore, TokenStore};
use std::time::Duration;

let client = PkceClient::new("https://auth.example.com", "app_01", UreqFetch)?;
let (listener, redirect_uri) = bind_loopback("/callback")?; // always 127.0.0.1, never localhost
let attempt = client.begin_login(&redirect_uri, &["openid", "email"])?;

// Open attempt.authorize_url in the user's browser, then:
let redirected = wait_for_redirect(&listener, Duration::from_secs(120))?;
let tokens = client.exchange_code(&attempt, &redirected.code, &redirected.state)?;

let store = InMemoryTokenStore::default();
store.set(tokens);
```

A caller that already runs its own loopback listener (or gets the redirect result some other
way, e.g. a custom URL scheme) should call [`PkceClient::begin_login`] /
[`PkceClient::exchange_code`] directly instead of [`bind_loopback`] / [`wait_for_redirect`].

`state` is checked, and rejected, before any network call — a mismatched or forged callback
never spends the authorization code. The redirect URI this crate builds always uses the literal
loopback IP (`127.0.0.1`/`::1`), never the hostname `localhost` (RFC 8252 §8.3).

### Token storage

Only an in-memory [`InMemoryTokenStore`] ships in this increment — safe, but gone on restart. A
real desktop app should back [`TokenStore`] with the OS keychain/credential store (Keychain
Services on macOS, Credential Manager/DPAPI on Windows, e.g. via the `keyring` crate) instead;
see the trait's doc comment. No plaintext-file implementation ships here, and one added later
must be named and opted into explicitly as insecure/for-tests-only.

## Consuming

Not published to crates.io. Pin the release tag directly:

```toml
centarisone-pkce = { git = "https://github.com/vocteams/centarisone-auth", tag = "rust/pkce/v0.1.0" }
```

## Development

From `rust/`:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo audit
```
