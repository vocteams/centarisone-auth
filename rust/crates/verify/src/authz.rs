//! A thin client for `POST /api/v1/authz/check`. Contract: `spec/verify/authz-check.md`.

use centarisone_core::HttpFetch;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// `reason` the response gives for an allow/deny decision (`spec/verify/authz-check.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    Role,
    Policy,
    DeniedByPolicy,
    NoGrant,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub allowed: bool,
    pub reason: Reason,
    /// The role key or policy name, when `reason` is `role` or `policy`.
    pub by: Option<String>,
}

#[derive(Debug, Error)]
pub enum CheckError {
    /// HTTP 401: the bearer token is invalid or expired.
    #[error("the access token is invalid or expired")]
    Unauthorized,
    /// HTTP 403: no organization selected, or access to it has ended.
    #[error("no organization selected, or access to it has ended")]
    Forbidden,
    /// Anything else: a status this client doesn't know how to read as a decision, or a 200
    /// whose body isn't the envelope this client expects.
    #[error("unexpected response (status {status}): {detail}")]
    Unexpected { status: u16, detail: String },
    #[error(transparent)]
    Core(#[from] centarisone_core::CoreError),
}

/// Resource attributes a product passes through untouched; `authz/check` interprets them.
pub struct Resource<'a> {
    pub kind: &'a str,
    pub id: &'a str,
    pub attributes: serde_json::Value,
}

#[derive(Deserialize)]
struct DataEnvelope {
    allowed: bool,
    reason: Reason,
    #[serde(default)]
    by: Option<String>,
}

#[derive(Deserialize)]
struct ResponseEnvelope {
    data: Option<DataEnvelope>,
}

/// POSTs to `<issuer_url>/api/v1/authz/check`. `issuer_url` has no trailing slash requirement.
pub fn check_permission(
    http: &impl HttpFetch,
    issuer_url: &str,
    access_token: &str,
    permission: &str,
    resource: Resource<'_>,
    context: serde_json::Value,
) -> Result<Decision, CheckError> {
    let body = serde_json::json!({
        "permission": permission,
        "resource": {
            "type": resource.kind,
            "id": resource.id,
            "attributes": resource.attributes,
        },
        "context": context,
    })
    .to_string();

    let url = format!("{}/api/v1/authz/check", issuer_url.trim_end_matches('/'));
    let resp = http.post_json_bearer(&url, access_token, &body)?;
    decode_response(resp.status, &resp.body)
}

fn decode_response(status: u16, body: &str) -> Result<Decision, CheckError> {
    match status {
        401 => Err(CheckError::Unauthorized),
        403 => Err(CheckError::Forbidden),
        200 => {
            let envelope: ResponseEnvelope =
                serde_json::from_str(body).map_err(|e| CheckError::Unexpected {
                    status,
                    detail: e.to_string(),
                })?;
            let data = envelope.data.ok_or_else(|| CheckError::Unexpected {
                status,
                detail: "envelope data was null".into(),
            })?;
            Ok(Decision {
                allowed: data.allowed,
                reason: data.reason,
                by: data.by,
            })
        }
        other => Err(CheckError::Unexpected {
            status: other,
            detail: "non-decision status".into(),
        }),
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
        status: u16,
        body: String,
        outcome: String,
        #[serde(default)]
        allowed: Option<bool>,
        #[serde(default)]
        reason: Option<String>,
        #[serde(default)]
        by: Option<String>,
    }

    fn fixture() -> Vec<Case> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../spec/verify/testcases/authz-check.json");
        let raw = fs::read_to_string(&path).expect("read spec/verify/testcases/authz-check.json");
        serde_json::from_str(&raw).expect("parse authz-check.json fixture")
    }

    fn decision_reason(s: &str) -> Reason {
        match s {
            "role" => Reason::Role,
            "policy" => Reason::Policy,
            "denied_by_policy" => Reason::DeniedByPolicy,
            "no_grant" => Reason::NoGrant,
            other => panic!("unknown reason {other:?}"),
        }
    }

    #[test]
    fn matches_spec_fixture() {
        let cases = fixture();
        assert!(!cases.is_empty());

        for case in &cases {
            let result = decode_response(case.status, &case.body);
            match case.outcome.as_str() {
                "decision" => {
                    let d = result
                        .unwrap_or_else(|e| panic!("case {:?} should decide: {e}", case.name));
                    assert_eq!(d.allowed, case.allowed.unwrap(), "case {:?}", case.name);
                    assert_eq!(
                        d.reason,
                        decision_reason(case.reason.as_deref().unwrap()),
                        "case {:?}",
                        case.name
                    );
                    assert_eq!(d.by, case.by, "case {:?}", case.name);
                }
                "rejected" => {
                    let err = result
                        .err()
                        .unwrap_or_else(|| panic!("case {:?} should be rejected", case.name));
                    match (case.reason.as_deref().unwrap(), &err) {
                        ("unauthorized", CheckError::Unauthorized) => {}
                        ("forbidden", CheckError::Forbidden) => {}
                        ("unexpected", CheckError::Unexpected { .. }) => {}
                        (reason, err) => {
                            panic!("case {:?}: reason {reason:?} got {err}", case.name)
                        }
                    }
                }
                other => panic!("unknown expected outcome {other:?} in case {:?}", case.name),
            }
        }
    }
}
