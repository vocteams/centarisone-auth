//! OIDC Authorization Code + PKCE (S256) client for public/native clients that cannot hold a
//! secret. First consumer: `vocteams/sce-launcher` (Rust/egui desktop app) — see
//! `rust/crates/pkce/README.md`.
//!
//! No `tokio` dependency anywhere in this crate: `sce-launcher`'s workspace has no async
//! runtime, and this crate must not force one on it.

mod challenge;
mod flow;
mod loopback;
mod redirect;
mod store;

pub use challenge::{code_challenge_s256, generate_code_verifier, generate_opaque_token};
pub use flow::{LoginAttempt, PkceClient, PkceError, TokenSet};
pub use loopback::{LoopbackError, Redirected, bind_loopback, wait_for_redirect};
pub use redirect::{allows_redirect, is_literal_localhost, is_loopback_http_uri};
pub use store::{InMemoryTokenStore, TokenStore};
