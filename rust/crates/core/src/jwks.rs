//! JWKS parsing and a bounded-TTL cache that refreshes once on an unknown `kid`. Contract:
//! `spec/core/jwks-cache.md`.

use std::sync::Mutex;

use serde::Deserialize;

use crate::CoreError;

/// One RSA signing key as published in a JWK Set. Only the fields `centarisone` publishes for
/// an RS256 key are kept; others are ignored.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct Jwk {
    pub kid: String,
    pub kty: String,
    #[serde(default)]
    pub alg: Option<String>,
    /// Base64url (no padding) modulus.
    pub n: String,
    /// Base64url (no padding) public exponent.
    pub e: String,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, Default)]
pub struct JwkSet {
    #[serde(default)]
    pub keys: Vec<Jwk>,
}

impl JwkSet {
    pub fn from_json(json: &str) -> Result<Self, CoreError> {
        serde_json::from_str(json).map_err(|e| CoreError::Jwks(e.to_string()))
    }

    pub fn find(&self, kid: &str) -> Option<&Jwk> {
        self.keys.iter().find(|k| k.kid == kid)
    }
}

struct Cached {
    fetched_at_secs: u64,
    set: JwkSet,
}

/// A JWKS cache in front of a fetcher. `F` returns the current set from `jwks_uri` (typically an
/// [`HttpFetch::get`](crate::HttpFetch::get) + [`JwkSet::from_json`]); the cache decides *when*
/// to call it.
pub struct CachedJwks<F> {
    fetch: F,
    ttl_secs: u64,
    clock: Box<dyn Fn() -> u64 + Send + Sync>,
    cached: Mutex<Option<Cached>>,
    fetch_count: Mutex<usize>,
}

impl<F: Fn() -> Result<JwkSet, CoreError>> CachedJwks<F> {
    pub fn new(ttl_secs: u64, fetch: F) -> Self {
        Self::with_clock(ttl_secs, fetch, real_clock)
    }

    /// Same as [`new`](Self::new) but with an injectable clock, so a test can move time forward
    /// without sleeping. Not meant for product code — production callers always want the real
    /// clock.
    pub fn with_clock(
        ttl_secs: u64,
        fetch: F,
        clock: impl Fn() -> u64 + Send + Sync + 'static,
    ) -> Self {
        Self {
            fetch,
            ttl_secs,
            clock: Box::new(clock),
            cached: Mutex::new(None),
            fetch_count: Mutex::new(0),
        }
    }

    pub fn fetch_count(&self) -> usize {
        *self.fetch_count.lock().expect("fetch_count lock")
    }

    /// Looks up `kid`, refreshing from `fetch` once if the cache is stale or does not have it.
    pub fn find(&self, kid: &str) -> Result<Jwk, CoreError> {
        let now = (self.clock)();

        if let Some(hit) = self.fresh_hit(now, kid) {
            return Ok(hit);
        }

        let set = (self.fetch)()?;
        *self.fetch_count.lock().expect("fetch_count lock") += 1;
        let found = set.find(kid).cloned();
        *self.cached.lock().expect("cached lock") = Some(Cached {
            fetched_at_secs: now,
            set,
        });
        found.ok_or_else(|| CoreError::UnknownKid(Some(kid.to_string())))
    }

    fn fresh_hit(&self, now: u64, kid: &str) -> Option<Jwk> {
        let guard = self.cached.lock().expect("cached lock");
        let cached = guard.as_ref()?;
        if now >= cached.fetched_at_secs + self.ttl_secs {
            return None;
        }
        cached.set.find(kid).cloned()
    }
}

fn real_clock() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock before unix epoch")
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[derive(serde::Deserialize)]
    struct Step {
        at_secs: u64,
        lookup_kid: String,
        expect_fetch_count: usize,
        expect_found: bool,
    }

    #[derive(serde::Deserialize)]
    struct Case {
        name: String,
        ttl_secs: u64,
        fetches: Vec<Vec<String>>,
        steps: Vec<Step>,
    }

    fn fixture_path() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../spec/core/testcases/jwks-cache.json")
    }

    fn set_of(kids: &[String]) -> JwkSet {
        JwkSet {
            keys: kids
                .iter()
                .map(|kid| Jwk {
                    kid: kid.clone(),
                    kty: "RSA".into(),
                    alg: Some("RS256".into()),
                    n: "n".into(),
                    e: "AQAB".into(),
                })
                .collect(),
        }
    }

    #[test]
    fn matches_spec_fixture() {
        let raw =
            fs::read_to_string(fixture_path()).expect("read spec/core/testcases/jwks-cache.json");
        let cases: Vec<Case> = serde_json::from_str(&raw).expect("parse fixture");
        assert!(!cases.is_empty());

        for case in cases {
            let call_idx = AtomicU64::new(0);
            let fetches = case.fetches.clone();
            let fetch = move || -> Result<JwkSet, CoreError> {
                let i = call_idx.fetch_add(1, Ordering::SeqCst) as usize;
                Ok(set_of(&fetches[i]))
            };
            let now = std::sync::Arc::new(AtomicU64::new(0));
            let now_for_clock = now.clone();
            let cache = CachedJwks::with_clock(case.ttl_secs, fetch, move || {
                now_for_clock.load(Ordering::SeqCst)
            });

            for step in &case.steps {
                now.store(step.at_secs, Ordering::SeqCst);
                let found = cache.find(&step.lookup_kid).is_ok();
                assert_eq!(
                    found, step.expect_found,
                    "case {:?} step at {}",
                    case.name, step.at_secs
                );
                assert_eq!(
                    cache.fetch_count(),
                    step.expect_fetch_count,
                    "case {:?} step at {}",
                    case.name,
                    step.at_secs
                );
            }
        }
    }
}
