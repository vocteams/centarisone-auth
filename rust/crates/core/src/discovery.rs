//! Parsing a centarisone OIDC discovery document. Contract: `spec/core/discovery.md`.

use serde::Deserialize;

use crate::CoreError;

/// The fields a client needs out of `/.well-known/openid-configuration`. Unknown fields in the
/// source document are ignored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Discovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    /// Never hardcoded by a caller (e.g. as `/oauth/v2/keys`) — always read from here, since
    /// centarisone may move it.
    pub jwks_uri: String,
}

/// Mirrors the wire shape; every field required here is required in [`Discovery`]. `#[serde(deny_unknown_fields)]`
/// is deliberately NOT set — a future discovery field must not break an older client.
#[derive(Deserialize)]
struct Raw {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
}

/// Parses a discovery document. Fails if the JSON is not an object, or any of the four required
/// fields is missing or not a string.
pub fn parse_discovery(json: &str) -> Result<Discovery, CoreError> {
    let raw: Raw = serde_json::from_str(json).map_err(|e| CoreError::Discovery(e.to_string()))?;
    Ok(Discovery {
        issuer: raw.issuer,
        authorization_endpoint: raw.authorization_endpoint,
        token_endpoint: raw.token_endpoint,
        jwks_uri: raw.jwks_uri,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use std::fs;
    use std::path::Path;

    #[derive(serde::Deserialize)]
    struct Case {
        name: String,
        document: Value,
        #[serde(default)]
        error: bool,
        issuer: Option<String>,
        authorization_endpoint: Option<String>,
        token_endpoint: Option<String>,
        jwks_uri: Option<String>,
    }

    fn fixture_path() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../spec/core/testcases/discovery.json")
    }

    #[test]
    fn matches_spec_fixture() {
        let raw =
            fs::read_to_string(fixture_path()).expect("read spec/core/testcases/discovery.json");
        let cases: Vec<Case> = serde_json::from_str(&raw).expect("parse fixture");
        assert!(!cases.is_empty(), "fixture must not be empty");

        for case in cases {
            let doc = case.document.to_string();
            let result = parse_discovery(&doc);
            if case.error {
                assert!(
                    result.is_err(),
                    "case {:?} should have failed to parse",
                    case.name
                );
                continue;
            }
            let d = result.unwrap_or_else(|e| panic!("case {:?} should parse: {e}", case.name));
            assert_eq!(d.issuer, case.issuer.unwrap(), "case {:?}", case.name);
            assert_eq!(
                d.authorization_endpoint,
                case.authorization_endpoint.unwrap(),
                "case {:?}",
                case.name
            );
            assert_eq!(
                d.token_endpoint,
                case.token_endpoint.unwrap(),
                "case {:?}",
                case.name
            );
            assert_eq!(d.jwks_uri, case.jwks_uri.unwrap(), "case {:?}", case.name);
        }
    }
}
