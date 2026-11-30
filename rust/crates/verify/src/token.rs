//! Verifying a centarisone access token. Contract: `spec/verify/access-token.md`.

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use centarisone_core::{CachedJwks, HttpFetch, JwkSet, JwtOutcome, parse_discovery};
use thiserror::Error;

use crate::claims::AccessClaims;

/// RFC 9068: a centarisone access token's JWT header `typ`.
const ACCESS_TOKEN_TYP: &str = "at+jwt";

/// A JWKS cache's bounded TTL (`CONSTRAINTS.md`: "JWKS is cached with a bounded TTL"). 5 minutes
/// matches centarisone's own documented client-side cache (`docs/system-design.md`).
const JWKS_CACHE_TTL_SECS: u64 = 300;

#[derive(Debug, Error, PartialEq, Eq, Clone, Copy)]
pub enum RejectReason {
    #[error("signature did not verify (unknown kid, unsupported alg, or bad signature)")]
    Signature,
    #[error("typ is not at+jwt")]
    WrongTyp,
    #[error("iss does not match the configured issuer")]
    WrongIssuer,
    #[error("exp is in the past")]
    Expired,
    /// `aud` is the token's project id (`docs/integration.md`). A correctly-signed token issued
    /// for a different project must not verify here — cross-project audience confusion.
    #[error("aud does not match the configured audience (project id)")]
    WrongAudience,
    /// The signature verified and `typ` was right, but the claims don't deserialize as
    /// `AccessClaims` at all (missing a required field, wrong type, ...).
    #[error("claims did not deserialize as AccessClaims")]
    MalformedClaims,
}

#[derive(Debug, Error)]
pub enum VerifyError {
    #[error("token rejected: {0}")]
    Rejected(#[from] RejectReason),
    #[error(transparent)]
    Core(#[from] centarisone_core::CoreError),
}

/// The pure rule, independent of fetching: given a JWK Set that already contains the right key
/// (or doesn't), does this token verify as a centarisone access token right now, for
/// `expected_audience` (the consuming product's project id)?
pub(crate) fn verify_with_jwks(
    token: &str,
    jwks: &JwkSet,
    configured_issuer: &str,
    expected_audience: &str,
    now: i64,
) -> Result<AccessClaims, VerifyError> {
    let outcome = centarisone_core::verify_signature(token, jwks);
    let (typ, claims) = match outcome {
        JwtOutcome::Ok { typ, claims, .. } => (typ, claims),
        JwtOutcome::UnknownKid
        | JwtOutcome::UnsupportedAlg
        | JwtOutcome::BadSignature
        | JwtOutcome::Malformed => {
            return Err(RejectReason::Signature.into());
        }
    };

    if typ.as_deref() != Some(ACCESS_TOKEN_TYP) {
        return Err(RejectReason::WrongTyp.into());
    }

    let access_claims: AccessClaims = serde_json::from_value(claims)
        .map_err(|_| VerifyError::from(RejectReason::MalformedClaims))?;

    if access_claims.iss != configured_issuer {
        return Err(RejectReason::WrongIssuer.into());
    }
    if access_claims.aud != expected_audience {
        return Err(RejectReason::WrongAudience.into());
    }
    if access_claims.exp <= now {
        return Err(RejectReason::Expired.into());
    }

    Ok(access_claims)
}

type JwksFetchFn = Box<dyn Fn() -> Result<JwkSet, centarisone_core::CoreError> + Send + Sync>;

/// Verifies centarisone access tokens against a live issuer: discovery runs once at
/// construction, and the JWKS is cached (bounded TTL, refreshed once on an unknown `kid`).
pub struct Verifier {
    issuer: String,
    /// The consuming product's project id — every token's `aud` must equal this exactly
    /// (`docs/integration.md`: "Access token pengguna ... Audience yang diharapkan: ID
    /// project").
    audience: String,
    cache: Mutex<CachedJwks<JwksFetchFn>>,
}

impl Verifier {
    /// `issuer_url` and `audience` (this product's centarisone project id) are the only
    /// configuration needed — the authorize/token/JWKS endpoints all come from
    /// `<issuer_url>/.well-known/openid-configuration`, never hardcoded here.
    pub fn new(
        issuer_url: &str,
        audience: impl Into<String>,
        http: impl HttpFetch + Send + Sync + 'static,
    ) -> Result<Self, VerifyError> {
        let http = Arc::new(http);
        let issuer_url = issuer_url.trim_end_matches('/');
        let discovery_url = format!("{issuer_url}/.well-known/openid-configuration");
        let resp = http.get(&discovery_url)?;
        check_status(&discovery_url, resp.status)?;
        let discovery = parse_discovery(&resp.body)?;

        // OIDC Discovery 1.0 §4.3: the document's `issuer` must equal the URL it was fetched
        // from, or a response from the wrong (or a compromised) server could redirect trust
        // elsewhere.
        if discovery.issuer.trim_end_matches('/') != issuer_url {
            return Err(VerifyError::Core(
                centarisone_core::CoreError::IssuerMismatch {
                    configured: issuer_url.to_string(),
                    discovered: discovery.issuer,
                },
            ));
        }

        let jwks_uri = discovery.jwks_uri;
        let http_for_cache = http.clone();
        let fetch: JwksFetchFn = Box::new(move || {
            let resp = http_for_cache.get(&jwks_uri)?;
            check_status(&jwks_uri, resp.status)?;
            JwkSet::from_json(&resp.body)
        });

        Ok(Self {
            issuer: discovery.issuer,
            audience: audience.into(),
            cache: Mutex::new(CachedJwks::new(JWKS_CACHE_TTL_SECS, fetch)),
        })
    }

    pub fn verify_access_token(&self, token: &str) -> Result<AccessClaims, VerifyError> {
        let kid = centarisone_core::header_kid(token)
            .ok_or(VerifyError::from(RejectReason::Signature))?;
        let jwk = {
            let cache = self.cache.lock().expect("jwks cache lock");
            cache
                .find(&kid)
                .map_err(|_| VerifyError::from(RejectReason::Signature))?
        };
        let one = JwkSet { keys: vec![jwk] };
        let now = now_secs();
        verify_with_jwks(token, &one, &self.issuer, &self.audience, now)
    }
}

fn check_status(url: &str, status: u16) -> Result<(), centarisone_core::CoreError> {
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(centarisone_core::CoreError::HttpStatus {
            url: url.to_string(),
            status,
        })
    }
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before unix epoch")
        .as_secs() as i64
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::Path;

    #[derive(serde::Deserialize)]
    struct Case {
        name: String,
        token: String,
        outcome: String,
        #[serde(default)]
        reason: Option<String>,
        #[serde(default)]
        claims: Option<AccessClaims>,
    }

    #[derive(serde::Deserialize)]
    struct Fixture {
        configured_issuer: String,
        configured_audience: String,
        now: i64,
        jwks: JwkSet,
        cases: Vec<Case>,
    }

    fn fixture() -> Fixture {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../spec/verify/testcases/access-token.json");
        let raw = fs::read_to_string(&path).unwrap_or_else(|e| {
            panic!(
                "read {}: {e} (run `cargo run -p centarisone-verify --example gen_verify_fixtures` from rust/)",
                path.display()
            )
        });
        serde_json::from_str(&raw).expect("parse access-token.json fixture")
    }

    fn reason_of(name: &str) -> RejectReason {
        match name {
            "signature" => RejectReason::Signature,
            "wrong_typ" => RejectReason::WrongTyp,
            "wrong_issuer" => RejectReason::WrongIssuer,
            "expired" => RejectReason::Expired,
            "wrong_audience" => RejectReason::WrongAudience,
            other => panic!("unknown reason {other:?} in fixture"),
        }
    }

    #[test]
    fn matches_spec_fixture() {
        let fx = fixture();
        assert!(!fx.cases.is_empty());

        for case in &fx.cases {
            let result = verify_with_jwks(
                &case.token,
                &fx.jwks,
                &fx.configured_issuer,
                &fx.configured_audience,
                fx.now,
            );
            match case.outcome.as_str() {
                "ok" => {
                    let claims = result
                        .unwrap_or_else(|e| panic!("case {:?} should verify: {e}", case.name));
                    assert_eq!(Some(claims), case.claims.clone(), "case {:?}", case.name);
                }
                "rejected" => {
                    let err = result
                        .err()
                        .unwrap_or_else(|| panic!("case {:?} should be rejected", case.name));
                    let VerifyError::Rejected(got) = err else {
                        panic!("case {:?}: expected a Rejected error, got {err}", case.name)
                    };
                    let want =
                        reason_of(case.reason.as_deref().expect("reason on a rejected case"));
                    assert_eq!(got, want, "case {:?}", case.name);
                }
                other => panic!("unknown expected outcome {other:?} in case {:?}", case.name),
            }
        }
    }
}
