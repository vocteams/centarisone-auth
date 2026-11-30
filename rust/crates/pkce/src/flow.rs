//! The Authorization Code + PKCE state machine: `begin_login` mints an attempt,
//! `exchange_code` redeems it. Contract: `spec/pkce/pkce-flow.md`. Never logs a token, code,
//! `state`, or `code_verifier` — not even in a `Debug` impl, which is why `LoginAttempt` and
//! `TokenSet` don't derive one.

use std::sync::{Arc, Mutex};

use centarisone_core::{
    CachedJwks, CoreError, HttpFetch, JwkSet, JwtOutcome, header_kid, parse_discovery,
    verify_signature,
};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use thiserror::Error;
use url::Url;

use crate::challenge::{code_challenge_s256, generate_code_verifier, generate_opaque_token};
use crate::redirect::{is_literal_localhost, is_loopback_http_uri};

/// A JWKS cache's bounded TTL — see `centarisone-verify`'s `token.rs` for the same constant and
/// rationale (matches centarisone's own documented client-side cache).
const JWKS_CACHE_TTL_SECS: u64 = 300;

#[derive(Debug, Error)]
pub enum PkceError {
    #[error(
        "redirect_uri uses the literal hostname localhost; use 127.0.0.1 or ::1 instead (RFC 8252 8.3)"
    )]
    LocalhostRedirect,
    /// `redirect_uri` is neither `http://127.0.0.1` nor `http://[::1]` (any port) — includes a
    /// fully remote host, `https`, or anything else outside the loopback allowlist
    /// (`spec/pkce/redirect-uri.md`).
    #[error("redirect_uri is not a loopback (127.0.0.1 or ::1) http URI")]
    NonLoopbackRedirect,
    /// Checked before any network call — a forged or crossed-attempt callback must not spend
    /// the authorization code.
    #[error("state does not match the one begin_login generated")]
    StateMismatch,
    #[error("id token's nonce does not match the one begin_login generated")]
    NonceMismatch,
    #[error("token endpoint response had no id_token")]
    MissingIdToken,
    #[error("id token did not verify")]
    IdTokenInvalid,
    #[error("token endpoint response was not valid JSON")]
    MalformedTokenResponse,
    #[error(transparent)]
    Core(#[from] CoreError),
}

/// One in-flight login. Hold this (and only this) between `begin_login` and the matching
/// `exchange_code` — it carries the `code_verifier` and `nonce` the exchange needs, and the
/// `state`/`redirect_uri` the caller must round-trip through the browser redirect unchanged.
pub struct LoginAttempt {
    pub(crate) state: String,
    pub(crate) nonce: String,
    pub(crate) code_verifier: String,
    pub(crate) redirect_uri: String,
    /// Open this in a browser to start the login.
    pub authorize_url: String,
}

impl LoginAttempt {
    pub fn state(&self) -> &str {
        &self.state
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenSet {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub id_token: String,
    pub expires_in: i64,
}

impl std::fmt::Debug for TokenSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenSet")
            .field("access_token", &"<redacted>")
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "<redacted>"),
            )
            .field("id_token", &"<redacted>")
            .field("expires_in", &self.expires_in)
            .finish()
    }
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    id_token: Option<String>,
    expires_in: i64,
}

type JwksFetchFn = Box<dyn Fn() -> Result<JwkSet, CoreError> + Send + Sync>;

/// Authorization Code + PKCE S256 client for one centarisone issuer/client_id pair. Holds no
/// token itself — pair it with a [`crate::TokenStore`] for that.
pub struct PkceClient<Http> {
    client_id: String,
    authorization_endpoint: String,
    token_endpoint: String,
    http: Arc<Http>,
    jwks_cache: Mutex<CachedJwks<JwksFetchFn>>,
}

impl<Http: HttpFetch + Send + Sync + 'static> PkceClient<Http> {
    /// Discovery-driven: `issuer_url` is the only endpoint configuration. Never hardcode
    /// `/oauth/v2/keys` or similar — always read from `<issuer_url>/.well-known/openid-configuration`.
    pub fn new(issuer_url: &str, client_id: &str, http: Http) -> Result<Self, PkceError> {
        let http = Arc::new(http);
        let issuer_url = issuer_url.trim_end_matches('/');
        let discovery_url = format!("{issuer_url}/.well-known/openid-configuration");
        let resp = http.get(&discovery_url)?;
        check_status(&discovery_url, resp.status)?;
        let discovery = parse_discovery(&resp.body)?;

        // OIDC Discovery 1.0 §4.3: the document's `issuer` must equal the URL it was fetched
        // from.
        if discovery.issuer.trim_end_matches('/') != issuer_url {
            return Err(CoreError::IssuerMismatch {
                configured: issuer_url.to_string(),
                discovered: discovery.issuer,
            }
            .into());
        }

        let jwks_uri = discovery.jwks_uri;
        let http_for_cache = http.clone();
        let fetch: JwksFetchFn = Box::new(move || {
            let resp = http_for_cache.get(&jwks_uri)?;
            check_status(&jwks_uri, resp.status)?;
            JwkSet::from_json(&resp.body)
        });

        Ok(Self {
            client_id: client_id.to_string(),
            authorization_endpoint: discovery.authorization_endpoint,
            token_endpoint: discovery.token_endpoint,
            http,
            jwks_cache: Mutex::new(CachedJwks::new(JWKS_CACHE_TTL_SECS, fetch)),
        })
    }

    /// `redirect_uri` must be a loopback URI using the literal IP (`127.0.0.1`/`::1`), never
    /// `localhost` (`spec/pkce/redirect-uri.md`).
    pub fn begin_login(
        &self,
        redirect_uri: &str,
        scopes: &[&str],
    ) -> Result<LoginAttempt, PkceError> {
        if is_literal_localhost(redirect_uri) {
            return Err(PkceError::LocalhostRedirect);
        }
        if !is_loopback_http_uri(redirect_uri) {
            return Err(PkceError::NonLoopbackRedirect);
        }

        let state = generate_opaque_token();
        let nonce = generate_opaque_token();
        let code_verifier = generate_code_verifier(64);
        let code_challenge = code_challenge_s256(&code_verifier);

        let mut url =
            Url::parse(&self.authorization_endpoint).map_err(|_| PkceError::IdTokenInvalid)?;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.client_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("scope", &scopes.join(" "))
            .append_pair("state", &state)
            .append_pair("nonce", &nonce)
            .append_pair("code_challenge", &code_challenge)
            .append_pair("code_challenge_method", "S256");

        Ok(LoginAttempt {
            state,
            nonce,
            code_verifier,
            redirect_uri: redirect_uri.to_string(),
            authorize_url: url.to_string(),
        })
    }

    /// Rejects a `state` mismatch *before* any network call (`spec/pkce/pkce-flow.md`).
    pub fn exchange_code(
        &self,
        attempt: &LoginAttempt,
        code: &str,
        returned_state: &str,
    ) -> Result<TokenSet, PkceError> {
        if returned_state.is_empty() || !ct_str_eq(returned_state, &attempt.state) {
            return Err(PkceError::StateMismatch);
        }

        let form = [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", attempt.redirect_uri.as_str()),
            ("code_verifier", attempt.code_verifier.as_str()),
            ("client_id", self.client_id.as_str()),
        ];
        let resp = self.http.post_form(&self.token_endpoint, &form)?;
        check_status(&self.token_endpoint, resp.status)?;
        let token_resp: TokenResponse =
            serde_json::from_str(&resp.body).map_err(|_| PkceError::MalformedTokenResponse)?;

        let id_token = token_resp.id_token.ok_or(PkceError::MissingIdToken)?;
        let nonce_ok = self.verify_id_token_nonce(&id_token, &attempt.nonce)?;
        if !nonce_ok {
            return Err(PkceError::NonceMismatch);
        }

        Ok(TokenSet {
            access_token: token_resp.access_token,
            refresh_token: token_resp.refresh_token,
            id_token,
            expires_in: token_resp.expires_in,
        })
    }

    fn verify_id_token_nonce(
        &self,
        id_token: &str,
        expected_nonce: &str,
    ) -> Result<bool, PkceError> {
        let kid = header_kid(id_token).ok_or(PkceError::IdTokenInvalid)?;
        let jwk = {
            let cache = self.jwks_cache.lock().expect("jwks cache lock");
            cache.find(&kid).map_err(|_| PkceError::IdTokenInvalid)?
        };
        let one = JwkSet { keys: vec![jwk] };
        let claims = match verify_signature(id_token, &one) {
            JwtOutcome::Ok { claims, .. } => claims,
            _ => return Err(PkceError::IdTokenInvalid),
        };
        let nonce_claim = claims.get("nonce").and_then(|v| v.as_str());
        Ok(nonce_claim.is_some_and(|n| ct_str_eq(n, expected_nonce)))
    }
}

/// Constant-time equality for `state`/`nonce` comparisons — these are security-sensitive
/// secrets this crate itself generated, so a timing side-channel on the comparison is worth
/// closing even though neither is logged or otherwise exposed.
fn ct_str_eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

fn check_status(url: &str, status: u16) -> Result<(), CoreError> {
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(CoreError::HttpStatus {
            url: url.to_string(),
            status,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use centarisone_core::HttpResponse;
    use rand_chacha::ChaCha8Rng;
    use rand_chacha::rand_core::SeedableRng;
    use rsa::PrivateKey as RsaPrivateKey;
    use rsa::pkcs1v15::SigningKey;
    use rsa::sha2::Sha256 as RsaSha256;
    use rsa::signature::SignatureEncoding as _;
    use rsa::signature::Signer as _;
    use rsa::traits::PublicKeyParts as _;
    use serde_json::json;
    use std::fs;
    use std::path::Path;

    const ISSUER: &str = "https://auth.example.com";

    fn b64_bytes(bytes: &[u8]) -> String {
        B64.encode(bytes)
    }

    /// A fake [`HttpFetch`] serving a fixed discovery doc + JWKS + token response from an
    /// in-process RSA key — never a network call. Records every URL it was asked to fetch, so a
    /// test can assert the token endpoint was *not* called on a state mismatch.
    struct FakeHttp {
        jwks_json: String,
        token_response_body: Mutex<String>,
        calls: Mutex<Vec<String>>,
    }

    impl HttpFetch for FakeHttp {
        fn get(&self, url: &str) -> Result<HttpResponse, CoreError> {
            self.calls.lock().unwrap().push(url.to_string());
            let body = if url.ends_with("/.well-known/openid-configuration") {
                json!({
                    "issuer": ISSUER,
                    "authorization_endpoint": format!("{ISSUER}/oauth/v2/authorize"),
                    "token_endpoint": format!("{ISSUER}/oauth/v2/token"),
                    "jwks_uri": format!("{ISSUER}/oauth/v2/keys"),
                })
                .to_string()
            } else {
                self.jwks_json.clone()
            };
            Ok(HttpResponse { status: 200, body })
        }

        fn post_form(&self, url: &str, _form: &[(&str, &str)]) -> Result<HttpResponse, CoreError> {
            self.calls.lock().unwrap().push(url.to_string());
            Ok(HttpResponse {
                status: 200,
                body: self.token_response_body.lock().unwrap().clone(),
            })
        }

        fn post_json_bearer(
            &self,
            url: &str,
            _bearer_token: &str,
            _body: &str,
        ) -> Result<HttpResponse, CoreError> {
            self.calls.lock().unwrap().push(url.to_string());
            unimplemented!("not used by the pkce flow")
        }
    }

    fn client(http: FakeHttp) -> PkceClient<FakeHttp> {
        PkceClient::new(ISSUER, "app_01", http)
            .expect("client construction (discovery) should succeed")
    }

    fn fake_http_with_id_token(nonce: &str) -> (FakeHttp, String) {
        let mut rng = ChaCha8Rng::seed_from_u64(7);
        let priv_key = RsaPrivateKey::new(&mut rng, 2048).expect("keygen");
        let sk = SigningKey::<RsaSha256>::new(priv_key);
        let pk = sk.as_ref();
        let jwks = json!({ "keys": [{
            "kid": "pkce-test-1",
            "kty": "RSA",
            "alg": "RS256",
            "n": b64_bytes(&pk.n_bytes()),
            "e": b64_bytes(&pk.e_bytes()),
        }] });

        let header = json!({"alg": "RS256", "kid": "pkce-test-1", "typ": "JWT"});
        let claims = json!({
            "iss": ISSUER, "sub": "usr_01", "aud": "app_01", "exp": 9_999_999_999i64,
            "iat": 1_000_000_000, "nonce": nonce,
        });
        let h = B64.encode(serde_json::to_vec(&header).unwrap());
        let p = B64.encode(serde_json::to_vec(&claims).unwrap());
        let signing_input = format!("{h}.{p}");
        let sig = sk.sign(signing_input.as_bytes());
        let id_token = format!("{signing_input}.{}", B64.encode(sig.to_bytes()));

        let token_resp = json!({
            "access_token": "at_abc",
            "refresh_token": "rt_abc",
            "id_token": id_token,
            "expires_in": 900,
        });

        (
            FakeHttp {
                jwks_json: jwks.to_string(),
                token_response_body: Mutex::new(token_resp.to_string()),
                calls: Mutex::new(vec![]),
            },
            id_token,
        )
    }

    #[test]
    fn begin_login_rejects_literal_localhost() {
        let (http, _) = fake_http_with_id_token("whatever");
        let c = client(http);
        let result = c.begin_login("http://localhost:0/callback", &["openid"]);
        assert!(matches!(result, Err(PkceError::LocalhostRedirect)));
    }

    #[test]
    fn begin_login_rejects_a_fully_remote_redirect_uri() {
        let (http, _) = fake_http_with_id_token("whatever");
        let c = client(http);
        let result = c.begin_login("https://attacker.example.com/callback", &["openid"]);
        assert!(matches!(result, Err(PkceError::NonLoopbackRedirect)));
    }

    #[test]
    fn begin_login_rejects_https_on_loopback() {
        let (http, _) = fake_http_with_id_token("whatever");
        let c = client(http);
        let result = c.begin_login("https://127.0.0.1:0/callback", &["openid"]);
        assert!(matches!(result, Err(PkceError::NonLoopbackRedirect)));
    }

    #[derive(serde::Deserialize)]
    struct RedirectUriCase {
        name: String,
        redirect_uri: String,
        allowed: bool,
    }

    #[test]
    fn begin_login_redirect_uri_matches_spec_fixture() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../spec/pkce/testcases/begin-login-redirect-uri.json");
        let raw = fs::read_to_string(&path)
            .expect("read spec/pkce/testcases/begin-login-redirect-uri.json");
        let cases: Vec<RedirectUriCase> = serde_json::from_str(&raw).expect("parse fixture");
        assert!(!cases.is_empty());

        let (http, _) = fake_http_with_id_token("whatever");
        let c = client(http);
        for case in &cases {
            let result = c.begin_login(&case.redirect_uri, &["openid"]);
            assert_eq!(result.is_ok(), case.allowed, "case {:?}", case.name);
        }
    }

    #[test]
    fn begin_login_builds_a_loopback_ip_authorize_url_with_s256() {
        let (http, _) = fake_http_with_id_token("whatever");
        let c = client(http);
        let attempt = c
            .begin_login("http://127.0.0.1:54321/callback", &["openid", "email"])
            .unwrap();
        assert!(attempt.authorize_url.contains("code_challenge_method=S256"));
        assert!(attempt.authorize_url.contains("response_type=code"));
        assert_eq!(attempt.code_verifier.len(), 64);
    }

    #[test]
    fn state_mismatch_is_rejected_before_any_token_endpoint_call() {
        let (http, _) = fake_http_with_id_token("whatever");
        let c = client(http);
        let attempt = c
            .begin_login("http://127.0.0.1:0/callback", &["openid"])
            .unwrap();

        let err = c
            .exchange_code(&attempt, "some-code", "not-the-right-state")
            .unwrap_err();
        assert!(matches!(err, PkceError::StateMismatch));
        // The only call so far is the discovery fetch at construction time, from
        // `PkceClient::new` (the JWKS itself is fetched lazily, on the first `find`) —
        // never a POST to the token endpoint.
        assert!(
            !c.http
                .calls
                .lock()
                .unwrap()
                .iter()
                .any(|u| u.ends_with("/oauth/v2/token")),
            "token endpoint must not be called on a state mismatch"
        );
    }

    #[test]
    fn matching_state_and_nonce_succeeds() {
        let attempt_nonce_placeholder = "placeholder";
        let (http, _id_token) = fake_http_with_id_token(attempt_nonce_placeholder);
        let c = client(http);
        let mut attempt = c
            .begin_login("http://127.0.0.1:0/callback", &["openid"])
            .unwrap();
        // The fixture's id_token was minted with a fixed nonce; force the attempt to match it
        // so this test exercises the real verification path end to end.
        attempt.nonce = attempt_nonce_placeholder.to_string();

        let tokens = c
            .exchange_code(&attempt, "some-code", &attempt.state)
            .expect("should exchange");
        assert_eq!(tokens.access_token, "at_abc");
    }

    #[test]
    fn nonce_mismatch_is_rejected() {
        let (http, _id_token) = fake_http_with_id_token("a-different-nonce-than-the-attempt-has");
        let c = client(http);
        let attempt = c
            .begin_login("http://127.0.0.1:0/callback", &["openid"])
            .unwrap();

        let err = c
            .exchange_code(&attempt, "some-code", &attempt.state)
            .unwrap_err();
        assert!(matches!(err, PkceError::NonceMismatch));
    }

    #[derive(serde::Deserialize)]
    struct SpecCase {
        name: String,
        attempt_state: String,
        returned_state: String,
        expect_outcome: String,
    }

    #[test]
    fn state_check_matches_spec_fixture() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../spec/pkce/testcases/pkce-flow.json");
        let raw = fs::read_to_string(&path).expect("read spec/pkce/testcases/pkce-flow.json");
        let cases: Vec<SpecCase> = serde_json::from_str(&raw).expect("parse fixture");
        assert!(!cases.is_empty());

        for case in &cases {
            // Each case gets its own fresh client/attempt so one case's state can't leak into
            // another's.
            let attempt_nonce_placeholder = "placeholder-nonce";
            let (http, _id_token) = fake_http_with_id_token(attempt_nonce_placeholder);
            let c = client(http);
            let mut attempt = c
                .begin_login("http://127.0.0.1:0/callback", &["openid"])
                .expect("begin_login should succeed");
            attempt.state = case.attempt_state.clone();

            match case.expect_outcome.as_str() {
                "proceeds" => {
                    // Only a real `Ok` proves the state check actually ran and passed; also
                    // align the nonce so the rest of `exchange_code` can succeed too.
                    attempt.nonce = attempt_nonce_placeholder.to_string();
                    let result = c.exchange_code(&attempt, "some-code", &case.returned_state);
                    assert!(result.is_ok(), "case {:?}: {:?}", case.name, result.err());
                }
                "state_mismatch" => {
                    let result = c.exchange_code(&attempt, "some-code", &case.returned_state);
                    assert!(
                        matches!(result, Err(PkceError::StateMismatch)),
                        "case {:?}: got {:?}",
                        case.name,
                        result
                    );
                }
                other => panic!("case {:?}: unknown expect_outcome {other:?}", case.name),
            }
        }
    }
}
