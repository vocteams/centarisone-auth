//! PKCE S256 challenge derivation, RFC 7636 §4.1–4.2. Contract: `spec/pkce/pkce-challenge.md`.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use rand::Rng as _;
use sha2::{Digest, Sha256};

const VERIFIER_CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";

/// A fresh, CSPRNG-generated `code_verifier` of `len` characters (RFC 7636 §4.1: 43–128).
/// Panics if `len` is outside that range — a caller asking for an out-of-spec length is a bug,
/// not a runtime condition to recover from.
pub fn generate_code_verifier(len: usize) -> String {
    assert!(
        (43..=128).contains(&len),
        "code_verifier length must be 43-128, got {len}"
    );
    let mut rng = rand::thread_rng();
    (0..len)
        .map(|_| VERIFIER_CHARS[rng.gen_range(0..VERIFIER_CHARS.len())] as char)
        .collect()
}

/// `BASE64URL-ENCODE(SHA256(ASCII(code_verifier)))`, no padding.
pub fn code_challenge_s256(code_verifier: &str) -> String {
    let digest = Sha256::digest(code_verifier.as_bytes());
    B64.encode(digest)
}

/// A CSPRNG-generated opaque string for `state`/`nonce`: URL-safe, no padding, 32 random bytes
/// (256 bits) — far more entropy than needed, but cheap and simple to get right once.
pub fn generate_opaque_token() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill(&mut bytes);
    B64.encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::Path;

    #[derive(serde::Deserialize)]
    struct Case {
        name: String,
        code_verifier: String,
        code_challenge: String,
    }

    #[test]
    fn matches_spec_fixture() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../spec/pkce/testcases/pkce-challenge.json");
        let raw = fs::read_to_string(&path).expect("read spec/pkce/testcases/pkce-challenge.json");
        let cases: Vec<Case> = serde_json::from_str(&raw).expect("parse fixture");
        assert!(!cases.is_empty());

        for case in &cases {
            assert_eq!(
                code_challenge_s256(&case.code_verifier),
                case.code_challenge,
                "case {:?}",
                case.name
            );
        }
    }

    #[test]
    fn generated_verifier_is_in_range_and_alphabet() {
        for len in [43, 60, 128] {
            let v = generate_code_verifier(len);
            assert_eq!(v.len(), len);
            assert!(v.bytes().all(|b| VERIFIER_CHARS.contains(&b)));
        }
    }

    #[test]
    fn generated_verifiers_are_not_reused() {
        let a = generate_code_verifier(43);
        let b = generate_code_verifier(43);
        assert_ne!(
            a, b,
            "two generated verifiers collided, CSPRNG looks broken"
        );
    }

    #[test]
    #[should_panic(expected = "43-128")]
    fn rejects_out_of_range_length() {
        generate_code_verifier(10);
    }
}
