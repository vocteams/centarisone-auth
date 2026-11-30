//! Shared plumbing for `centarisone-verify` and `centarisone-pkce`: OIDC discovery, JWKS
//! fetch/cache with refresh-on-unknown-`kid`, and JWT signature verification. Not meant to be
//! used directly by products — see `rust/crates/core/README.md`.
//!
//! Kept free of any HTTP client in its default build: the pure parsing/crypto here is testable
//! with fixture JSON and no network. An actual fetch is behind the `ureq-fetch` feature, or a
//! caller supplies its own [`HttpFetch`] implementation.

mod discovery;
mod fetch;
mod jwks;
mod jwt;

pub use discovery::{Discovery, parse_discovery};
#[cfg(feature = "ureq-fetch")]
pub use fetch::UreqFetch;
pub use fetch::{HttpFetch, HttpResponse};
pub use jwks::{CachedJwks, Jwk, JwkSet};
pub use jwt::{JwtOutcome, header_kid, verify_signature};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("failed to parse discovery document: {0}")]
    Discovery(String),
    #[error("failed to parse JWKS: {0}")]
    Jwks(String),
    #[error("http fetch of {url} failed: {reason}")]
    Fetch { url: String, reason: String },
    #[error("http fetch of {url} returned status {status}")]
    HttpStatus { url: String, status: u16 },
    #[error("no key found for kid {0:?} after refresh")]
    UnknownKid(Option<String>),
    /// OIDC Discovery 1.0 §4.3: a discovery document's `issuer` must equal the URL it was
    /// fetched from.
    #[error("discovery issuer {discovered:?} does not match the configured issuer {configured:?}")]
    IssuerMismatch {
        configured: String,
        discovered: String,
    },
}
