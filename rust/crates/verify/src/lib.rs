//! Checks a centarisone-issued access token (JWKS, `iss`, `exp`, `typ`) and calls
//! `/api/v1/authz/check` for conditional/policy decisions. For backend APIs. See
//! `rust/crates/verify/README.md`.

mod authz;
mod claims;
mod token;

pub use authz::{CheckError, Decision, Reason, Resource, check_permission};
pub use claims::AccessClaims;
pub use token::{RejectReason, Verifier, VerifyError};
