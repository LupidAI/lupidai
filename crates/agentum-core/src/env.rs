//! Small env-var helpers shared across binaries.
//!
//! `std::env::var(...).ok()` returns `Some("")` when an env var is *set but
//! empty* — a shape every Agentum binary then chains `.or_else(...)`
//! fallbacks onto, expecting the fallback to fire. It doesn't, because
//! `Some("")` is `Some`. A real-world failure: `intercept.sh`
//! shell-expands `AGENTUM__DEVICE_ID="${AGENTUM__DEVICE_ID:-}"` to the
//! empty string, the `/etc/machine-id` fallback never fires, and central
//! quarantines every shipped segment.
//!
//! Use [`env_non_empty`] everywhere we want "set and non-empty" semantics.

/// Read an env var, treating both `unset` and `set-to-empty` as `None`.
///
/// ```ignore
/// // SAFETY: example only — set_var is not thread-safe in tests.
/// std::env::set_var("X", "");
/// assert_eq!(agentum_core::env::env_non_empty("X"), None);
/// std::env::set_var("X", "v");
/// assert_eq!(agentum_core::env::env_non_empty("X"), Some("v".into()));
/// std::env::remove_var("X");
/// assert_eq!(agentum_core::env::env_non_empty("X"), None);
/// ```
pub fn env_non_empty(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Each test uses a distinct key to avoid cross-test races on the
    // process-global env; `cargo test` runs tests in parallel by default.

    #[test]
    fn unset_is_none() {
        let key = "AGENTUM_CORE_ENV_TEST_UNSET";
        // SAFETY: we own this key for the lifetime of the test.
        std::env::remove_var(key);
        assert_eq!(env_non_empty(key), None);
    }

    #[test]
    fn empty_is_none() {
        let key = "AGENTUM_CORE_ENV_TEST_EMPTY";
        // SAFETY: process-global env; key is unique to this test.
        std::env::set_var(key, "");
        assert_eq!(env_non_empty(key), None);
        std::env::remove_var(key);
    }

    #[test]
    fn whitespace_is_returned_verbatim() {
        // We do *not* trim — that's the caller's job. Whitespace-only
        // is a meaningful (and probably wrong) operator input that
        // should surface upstream, not silently get rewritten.
        let key = "AGENTUM_CORE_ENV_TEST_WS";
        // SAFETY: process-global env; key is unique to this test.
        std::env::set_var(key, "  ");
        assert_eq!(env_non_empty(key), Some("  ".to_string()));
        std::env::remove_var(key);
    }

    #[test]
    fn value_is_returned() {
        let key = "AGENTUM_CORE_ENV_TEST_VAL";
        // SAFETY: process-global env; key is unique to this test.
        std::env::set_var(key, "hello");
        assert_eq!(env_non_empty(key), Some("hello".to_string()));
        std::env::remove_var(key);
    }
}
