//! Regenerate `spec/verify/testcases/access-token.json`. Same minting approach as
//! `centarisone-core`'s `gen_fixtures` (a fixed TEST RSA key, never production). Run from
//! `rust/`:
//!
//!   cargo run -p centarisone-verify --example gen_verify_fixtures

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use rand_chacha::ChaCha8Rng;
use rand_chacha::rand_core::SeedableRng;
use rsa::PrivateKey as RsaPrivateKey;
use rsa::pkcs1v15::SigningKey;
use rsa::sha2::Sha256;
use rsa::signature::SignatureEncoding as _;
use rsa::signature::Signer as _;
use rsa::traits::PublicKeyParts as _;
use serde_json::{Value, json};
use std::error::Error;
use std::path::Path;

type Res<T> = Result<T, Box<dyn Error>>;

fn b64_bytes(bytes: &[u8]) -> String {
    B64.encode(bytes)
}

const ISSUER: &str = "https://auth.example.com";
const AUDIENCE: &str = "proj_01";
const NOW: i64 = 1_800_000_000;

fn main() -> Res<()> {
    let mut rng = ChaCha8Rng::seed_from_u64(99);
    let priv_key = RsaPrivateKey::new(&mut rng, 2048)?;
    let sk = SigningKey::<Sha256>::new(priv_key);
    let pk = sk.as_ref();
    let jwks = json!({ "keys": [{
        "kid": "verify-test-1",
        "kty": "RSA",
        "alg": "RS256",
        "n": b64_bytes(&pk.n_bytes()),
        "e": b64_bytes(&pk.e_bytes()),
    }] });

    let base_claims = json!({
        "iss": ISSUER,
        "sub": "usr_01",
        "aud": AUDIENCE,
        "exp": NOW + 900,
        "iat": NOW,
        "jti": "jti_01",
        "client_id": "app_01",
        "scope": "openid email profile",
        "sid": "sid_01",
        "email": "person@example.com",
        "name": "Person",
        "org_id": "org_01",
        "roles": ["member"],
        "permissions": ["stock.read"]
    });

    let sign = |header: &Value, claims: &Value| -> Res<String> {
        let h = B64.encode(serde_json::to_vec(header)?);
        let p = B64.encode(serde_json::to_vec(claims)?);
        let signing_input = format!("{h}.{p}");
        let sig = sk.sign(signing_input.as_bytes());
        Ok(format!("{signing_input}.{}", B64.encode(sig.to_bytes())))
    };

    let at_header = json!({"alg": "RS256", "kid": "verify-test-1", "typ": "at+jwt"});
    let id_header = json!({"alg": "RS256", "kid": "verify-test-1", "typ": "JWT"});

    let valid_token = sign(&at_header, &base_claims)?;

    let mut wrong_iss_claims = base_claims.clone();
    wrong_iss_claims["iss"] = json!("https://not-auth.example.com");
    let wrong_iss_token = sign(&at_header, &wrong_iss_claims)?;

    let mut expired_claims = base_claims.clone();
    expired_claims["exp"] = json!(NOW - 1);
    let expired_token = sign(&at_header, &expired_claims)?;

    // Well-formed, validly signed, but it's an ID token (typ "JWT"), not an access token.
    let id_token_token = sign(&id_header, &base_claims)?;

    let unknown_kid_header = json!({"alg": "RS256", "kid": "not-in-set", "typ": "at+jwt"});
    let unknown_kid_token = sign(&unknown_kid_header, &base_claims)?;

    // Correctly signed, right issuer, not expired — but issued for a different project. Must
    // still be rejected: this is exactly the cross-project audience-confusion case.
    let mut wrong_aud_claims = base_claims.clone();
    wrong_aud_claims["aud"] = json!("proj_99_a_different_project");
    let wrong_aud_token = sign(&at_header, &wrong_aud_claims)?;

    let fixture = json!({
        "configured_issuer": ISSUER,
        "configured_audience": AUDIENCE,
        "now": NOW,
        "jwks": jwks,
        "cases": [
            { "name": "valid_access_token", "token": valid_token, "outcome": "ok", "claims": base_claims },
            { "name": "wrong_issuer", "token": wrong_iss_token, "outcome": "rejected", "reason": "wrong_issuer" },
            { "name": "expired", "token": expired_token, "outcome": "rejected", "reason": "expired" },
            { "name": "id_token_rejected_as_access_token", "token": id_token_token, "outcome": "rejected", "reason": "wrong_typ" },
            { "name": "unknown_kid", "token": unknown_kid_token, "outcome": "rejected", "reason": "signature" },
            { "name": "wrong_audience_different_project", "token": wrong_aud_token, "outcome": "rejected", "reason": "wrong_audience" }
        ]
    });

    let out = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../spec/verify/testcases/access-token.json");
    std::fs::write(
        &out,
        format!("{}\n", serde_json::to_string_pretty(&fixture)?),
    )?;
    eprintln!("wrote {}", out.display());
    Ok(())
}
