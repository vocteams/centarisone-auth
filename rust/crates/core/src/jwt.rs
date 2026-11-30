//! The pure, network-free half of token checking: does a compact JWT's signature verify under
//! RS256 against a JWK Set? Contract: `spec/core/jwt-verify.md`. No claim (`exp`, `iss`, `typ`,
//! ...) is checked here — that's a caller's business rule (see `centarisone-verify`).

use std::collections::HashSet;

use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};

use crate::jwks::JwkSet;

/// The result of checking one token's signature. Deliberately not a `Result<_, CoreError>`:
/// every outcome here is an ordinary verification result a caller must branch on, not an
/// exceptional failure (I/O, parse-of-a-document-we-trust) like [`crate::CoreError`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JwtOutcome {
    /// Signature verified. Carries the decoded claims, unexamined.
    Ok {
        kid: String,
        /// The header's `typ`, if present (e.g. `"at+jwt"` for a centarisone access token,
        /// `"JWT"` for an ID token) — a caller distinguishing token types needs this, and it
        /// lives in the header, not the claims.
        typ: Option<String>,
        claims: serde_json::Value,
    },
    /// No key in the set has the `kid` the token's header names (or the header has no `kid`
    /// at all).
    UnknownKid,
    /// The header's `alg` is not `RS256` — centarisone only ever signs `RS256`, and accepting
    /// another algorithm here (including `none`) would open an algorithm-confusion hole.
    UnsupportedAlg,
    /// The `kid` and `alg` matched a key, but the signature did not verify against it.
    BadSignature,
    /// Not a well-formed compact JWT (not three segments, or a segment is not valid
    /// base64url/JSON).
    Malformed,
}

/// Reads the `kid` out of a token's header without checking anything else. A caller uses this
/// to decide which key to fetch (e.g. through [`crate::CachedJwks::find`]) before calling
/// [`verify_signature`] with a set containing just that key.
pub fn header_kid(token: &str) -> Option<String> {
    decode_header(token).ok()?.kid
}

pub fn verify_signature(token: &str, jwks: &JwkSet) -> JwtOutcome {
    let Ok(header) = decode_header(token) else {
        return JwtOutcome::Malformed;
    };
    if header.alg != Algorithm::RS256 {
        return JwtOutcome::UnsupportedAlg;
    }
    let typ = header.typ.clone();
    let Some(kid) = header.kid else {
        return JwtOutcome::UnknownKid;
    };
    let Some(jwk) = jwks.find(&kid) else {
        return JwtOutcome::UnknownKid;
    };
    let Ok(decoding_key) = DecodingKey::from_rsa_components(&jwk.n, &jwk.e) else {
        return JwtOutcome::Malformed;
    };

    let mut validation = Validation::new(Algorithm::RS256);
    validation.validate_exp = false;
    validation.validate_aud = false;
    validation.required_spec_claims = HashSet::new();

    match decode::<serde_json::Value>(token, &decoding_key, &validation) {
        Ok(data) => JwtOutcome::Ok {
            kid,
            typ,
            claims: data.claims,
        },
        Err(e) => match e.kind() {
            jsonwebtoken::errors::ErrorKind::InvalidSignature => JwtOutcome::BadSignature,
            _ => JwtOutcome::Malformed,
        },
    }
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
        claims: Option<serde_json::Value>,
    }

    #[derive(serde::Deserialize)]
    struct Fixture {
        jwks: JwkSet,
        cases: Vec<Case>,
    }

    fn fixture() -> Fixture {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../spec/core/testcases/jwt-verify.json");
        let raw = fs::read_to_string(&path).unwrap_or_else(|e| {
            panic!(
                "read {}: {e} (run `cargo run -p centarisone-core --example gen_core_fixtures` from rust/)",
                path.display()
            )
        });
        serde_json::from_str(&raw).expect("parse jwt-verify.json fixture")
    }

    #[test]
    fn matches_spec_fixture() {
        let fx = fixture();
        assert!(!fx.cases.is_empty());

        for case in &fx.cases {
            let outcome = verify_signature(&case.token, &fx.jwks);
            match case.outcome.as_str() {
                "ok" => match outcome {
                    JwtOutcome::Ok { claims, .. } => {
                        assert_eq!(
                            Some(claims),
                            case.claims.clone(),
                            "case {:?} claims mismatch",
                            case.name
                        );
                    }
                    other => panic!("case {:?} expected Ok, got {other:?}", case.name),
                },
                "unknown_kid" => {
                    assert_eq!(outcome, JwtOutcome::UnknownKid, "case {:?}", case.name)
                }
                "unsupported_alg" => {
                    assert_eq!(outcome, JwtOutcome::UnsupportedAlg, "case {:?}", case.name)
                }
                "bad_signature" => {
                    assert_eq!(outcome, JwtOutcome::BadSignature, "case {:?}", case.name)
                }
                "malformed" => assert_eq!(outcome, JwtOutcome::Malformed, "case {:?}", case.name),
                other => panic!("unknown expected outcome {other:?} in case {:?}", case.name),
            }
        }
    }
}
