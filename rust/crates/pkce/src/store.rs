//! Where a `TokenSet` lives between runs. `CLAUDE.md`/`CONSTRAINTS.md`: never log a token, and
//! token storage guidance is a repo boundary — ask before changing it.

use crate::flow::TokenSet;

/// Get/set/clear a single cached `TokenSet`.
///
/// **A production implementation should use the OS keychain or credential store** —
/// Keychain Services on macOS, Credential Manager/DPAPI on Windows, the Secret Service/libsecret
/// on Linux — for example via the `keyring` crate, kept behind its own feature so this crate's
/// default build doesn't force that dependency on a caller that wants to bring its own. Only an
/// in-memory implementation ships in this increment: it is safe (nothing hits disk) but doesn't
/// survive a restart, so a real desktop app still needs a persistent `TokenStore` of its own
/// until a keychain-backed one lands here.
///
/// Never write a plaintext-file implementation as a default. If one is ever added, it must be
/// named and documented clearly as insecure/for-tests-only, and a caller must opt into it by
/// name — it must never be what `TokenStore::default()` or similar gives you.
pub trait TokenStore {
    fn get(&self) -> Option<TokenSet>;
    fn set(&self, tokens: TokenSet);
    fn clear(&self);
}

/// Safe (nothing touches disk), but gone on restart. Fine for tests and short-lived processes;
/// a real desktop app wants a keychain-backed `TokenStore` for anything that should survive a
/// restart.
#[derive(Default)]
pub struct InMemoryTokenStore {
    tokens: std::sync::Mutex<Option<TokenSet>>,
}

impl TokenStore for InMemoryTokenStore {
    fn get(&self) -> Option<TokenSet> {
        self.tokens.lock().expect("token store lock").clone()
    }

    fn set(&self, tokens: TokenSet) {
        *self.tokens.lock().expect("token store lock") = Some(tokens);
    }

    fn clear(&self) {
        *self.tokens.lock().expect("token store lock") = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> TokenSet {
        TokenSet {
            access_token: "at".into(),
            refresh_token: None,
            id_token: "idt".into(),
            expires_in: 900,
        }
    }

    #[test]
    fn round_trips_through_get_set_clear() {
        let store = InMemoryTokenStore::default();
        assert!(store.get().is_none());

        store.set(sample());
        assert_eq!(store.get(), Some(sample()));

        store.clear();
        assert!(store.get().is_none());
    }
}
