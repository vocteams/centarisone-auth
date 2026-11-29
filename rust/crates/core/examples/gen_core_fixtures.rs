//! Regenerate `spec/core/testcases/jwt-verify.json`: real RS256 tokens signed with two fixed
//! TEST keys (never a production key). Run from `rust/`:
//!
//!   cargo run -p centarisone-core --example gen_core_fixtures
//!
//! A fixed RNG seed makes key generation reproducible, so the file only changes with a spec
//! change. The private keys exist only to mint fixtures and are never written out — only the
//! public JWK Set and the resulting tokens are.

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

struct Key {
    kid: &'static str,
    sk: SigningKey<Sha256>,
}

impl Key {
    fn new(seed: u64, kid: &'static str) -> Res<Self> {
        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        let priv_key = RsaPrivateKey::new(&mut rng, 2048)?;
        Ok(Self {
            kid,
            sk: SigningKey::<Sha256>::new(priv_key),
        })
    }

    fn jwk(&self) -> Value {
        let pk = self.sk.as_ref();
        json!({
            "kid": self.kid,
            "kty": "RSA",
            "alg": "RS256",
            "n": b64_bytes(&pk.n_bytes()),
            "e": b64_bytes(&pk.e_bytes()),
        })
    }

    /// Signs `header` (overriding nothing but adding `kid`/`alg`) over `claims`.
    fn token(&self, header_extra: &Value, claims: &Value) -> Res<String> {
        let mut header = header_extra.clone();
        header["alg"] = json!("RS256");
        header["kid"] = json!(self.kid);
        let h = B64.encode(serde_json::to_vec(&header)?);
        let p = B64.encode(serde_json::to_vec(claims)?);
        let signing_input = format!("{h}.{p}");
        let sig = self.sk.sign(signing_input.as_bytes());
        Ok(format!("{signing_input}.{}", B64.encode(sig.to_bytes())))
    }
}

/// Builds a syntactically well-formed but unverifiable token: real base64url/JSON header and
/// payload, signature replaced with garbage bytes of plausible length.
fn bad_signature_token(header: &Value, claims: &Value) -> Res<String> {
    let h = B64.encode(serde_json::to_vec(header)?);
    let p = B64.encode(serde_json::to_vec(claims)?);
    let garbage = B64.encode(vec![0u8; 256]);
    Ok(format!("{h}.{p}.{garbage}"))
}

fn main() -> Res<()> {
    let key1 = Key::new(1, "test-1")?;
    let key2 = Key::new(2, "test-2")?;

    let claims = json!({
        "iss": "https://auth.example.com",
        "sub": "usr_01HXYZ",
        "aud": "proj_01HXYZ",
        "exp": 1_999_999_999,
        "iat": 1_900_000_000,
        "jti": "jti_01",
        "client_id": "app_01",
        "scope": "openid email",
        "sid": "sid_01",
        "roles": ["member"],
        "permissions": ["stock.read"]
    });

    let ok_token = key1.token(&json!({"typ": "at+jwt"}), &claims)?;

    let unknown_kid_token = {
        // Same shape, but `kid` names a key not in the fixture's JWK Set.
        let h = B64.encode(serde_json::to_vec(
            &json!({"alg":"RS256","kid":"not-in-set","typ":"at+jwt"}),
        )?);
        let p = B64.encode(serde_json::to_vec(&claims)?);
        let signing_input = format!("{h}.{p}");
        let sig = key1.sk.sign(signing_input.as_bytes());
        format!("{signing_input}.{}", B64.encode(sig.to_bytes()))
    };

    let unsupported_alg_token = {
        // HS256 is an algorithm jsonwebtoken recognizes (unlike "none"), so this exercises our
        // own alg check rather than jsonwebtoken's header parsing.
        let h = B64.encode(serde_json::to_vec(
            &json!({"alg":"HS256","kid":"test-1","typ":"at+jwt"}),
        )?);
        let p = B64.encode(serde_json::to_vec(&claims)?);
        let garbage_sig = B64.encode(vec![0u8; 32]);
        format!("{h}.{p}.{garbage_sig}")
    };

    let bad_signature_token = bad_signature_token(
        &json!({"alg":"RS256","kid":"test-1","typ":"at+jwt"}),
        &claims,
    )?;

    // Same payload signed by key2, but the header claims key1 (`kid` confusion): must still
    // fail, proving the cache doesn't let a correct-looking kid skip the actual check.
    let wrong_key_token = {
        let h = B64.encode(serde_json::to_vec(
            &json!({"alg":"RS256","kid":"test-1","typ":"at+jwt"}),
        )?);
        let p = B64.encode(serde_json::to_vec(&claims)?);
        let signing_input = format!("{h}.{p}");
        let sig = key2.sk.sign(signing_input.as_bytes());
        format!("{signing_input}.{}", B64.encode(sig.to_bytes()))
    };

    let malformed_token = "not.a.valid.jwt.at.all".to_string();
    let malformed_two_segments = "onlyone.segment".to_string();

    let fixture = json!({
        "jwks": { "keys": [key1.jwk(), key2.jwk()] },
        "cases": [
            { "name": "valid_rs256_signature", "token": ok_token, "outcome": "ok", "claims": claims },
            { "name": "unknown_kid", "token": unknown_kid_token, "outcome": "unknown_kid" },
            { "name": "unsupported_alg_none", "token": unsupported_alg_token, "outcome": "unsupported_alg" },
            { "name": "tampered_signature", "token": bad_signature_token, "outcome": "bad_signature" },
            { "name": "signed_by_a_different_key_than_kid_claims", "token": wrong_key_token, "outcome": "bad_signature" },
            { "name": "not_three_segments", "token": malformed_two_segments, "outcome": "malformed" },
            { "name": "segments_not_base64_json", "token": malformed_token, "outcome": "malformed" }
        ]
    });

    let out_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../spec/core/testcases/jwt-verify.json");
    std::fs::write(
        &out_path,
        format!("{}\n", serde_json::to_string_pretty(&fixture)?),
    )?;
    eprintln!("wrote {}", out_path.display());
    Ok(())
}
