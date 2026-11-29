//! The one seam between this crate's pure parsing/crypto and the network. `centarisone-verify`
//! and `centarisone-pkce` depend on [`HttpFetch`] rather than on a specific HTTP client, so a
//! caller (or a unit test) can supply fixture responses instead of a live server.
//!
//! `pkce`'s first consumer (`vocteams/sce-launcher`) has no async runtime, so this trait is
//! deliberately synchronous — never `async fn`, so no caller is forced to bring `tokio`.

use crate::CoreError;

/// A response that reached the server — status and body are the caller's to interpret (e.g.
/// `verify`'s authz check treats 401/403 as meaningful, not as transport failures). Only a
/// request that never got a response (DNS, connection, timeout, TLS) is a [`CoreError::Fetch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub body: String,
}

/// A minimal synchronous HTTP client: GET (discovery, JWKS), form-encoded POST (the token
/// endpoint) and bearer-authenticated JSON POST (the authz check endpoint). No cookies, no
/// redirects beyond what the implementation does by default.
pub trait HttpFetch {
    fn get(&self, url: &str) -> Result<HttpResponse, CoreError>;

    /// `form` is sent as `application/x-www-form-urlencoded`.
    fn post_form(&self, url: &str, form: &[(&str, &str)]) -> Result<HttpResponse, CoreError>;

    /// `body` is sent as `application/json` with `Authorization: Bearer <bearer_token>`.
    fn post_json_bearer(
        &self,
        url: &str,
        bearer_token: &str,
        body: &str,
    ) -> Result<HttpResponse, CoreError>;
}

/// A default [`HttpFetch`] built on `ureq` (blocking, no async runtime). Behind the
/// `ureq-fetch` feature so the crate's default build pulls in no HTTP client at all, per this
/// repo's `CLAUDE.md` rule that framework glue stays behind a feature.
#[cfg(feature = "ureq-fetch")]
pub struct UreqFetch;

#[cfg(feature = "ureq-fetch")]
impl HttpFetch for UreqFetch {
    fn get(&self, url: &str) -> Result<HttpResponse, CoreError> {
        match ureq::get(url).call() {
            Ok(resp) => to_response(resp),
            Err(ureq::Error::Status(status, resp)) => to_response_with_status(status, resp),
            Err(e) => Err(transport_error(url, e)),
        }
    }

    fn post_form(&self, url: &str, form: &[(&str, &str)]) -> Result<HttpResponse, CoreError> {
        let body = form
            .iter()
            .map(|(k, v)| format!("{}={}", urlencode(k), urlencode(v)))
            .collect::<Vec<_>>()
            .join("&");
        match ureq::post(url)
            .set("Content-Type", "application/x-www-form-urlencoded")
            .send_string(&body)
        {
            Ok(resp) => to_response(resp),
            Err(ureq::Error::Status(status, resp)) => to_response_with_status(status, resp),
            Err(e) => Err(transport_error(url, e)),
        }
    }

    fn post_json_bearer(
        &self,
        url: &str,
        bearer_token: &str,
        body: &str,
    ) -> Result<HttpResponse, CoreError> {
        match ureq::post(url)
            .set("Content-Type", "application/json")
            .set("Authorization", &format!("Bearer {bearer_token}"))
            .send_string(body)
        {
            Ok(resp) => to_response(resp),
            Err(ureq::Error::Status(status, resp)) => to_response_with_status(status, resp),
            Err(e) => Err(transport_error(url, e)),
        }
    }
}

#[cfg(feature = "ureq-fetch")]
fn to_response(resp: ureq::Response) -> Result<HttpResponse, CoreError> {
    let status = resp.status();
    let body = resp.into_string().map_err(|e| CoreError::Fetch {
        url: String::new(),
        reason: e.to_string(),
    })?;
    Ok(HttpResponse { status, body })
}

#[cfg(feature = "ureq-fetch")]
fn to_response_with_status(status: u16, resp: ureq::Response) -> Result<HttpResponse, CoreError> {
    let body = resp.into_string().unwrap_or_default();
    Ok(HttpResponse { status, body })
}

#[cfg(feature = "ureq-fetch")]
fn transport_error(url: &str, e: ureq::Error) -> CoreError {
    CoreError::Fetch {
        url: url.to_string(),
        reason: e.to_string(),
    }
}

#[cfg(feature = "ureq-fetch")]
fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}
