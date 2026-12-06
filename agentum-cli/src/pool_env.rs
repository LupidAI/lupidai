//! Operator-tunable DB pool sizing via env vars.
//!
//! Three knobs map 1:1 to `sqlx::any::AnyPoolOptions` fields used at the two
//! production CLI pool-construction sites (`serve`, `start_all`). The same
//! env-var contract is mirrored inline in `crates/agentum-gateway/src/main.rs`
//! (separate process; a duplicated 6-line parser is preferred over introducing
//! a new shared workspace member).
//!
//! Defaults preserve historical hardcoded values (20 / 2 / 3s); no behavior
//! change for operators who set nothing. Parse failures `tracing::warn!` and
//! fall back to the default — a typo in `AGENTUM_DB_MAX_CONNECTIONS=twenty`
//! must not crash startup.

use std::str::FromStr;
use std::time::Duration;

const ENV_MAX_CONNECTIONS: &str = "AGENTUM_DB_MAX_CONNECTIONS";
const ENV_MIN_CONNECTIONS: &str = "AGENTUM_DB_MIN_CONNECTIONS";
const ENV_ACQUIRE_TIMEOUT_SECS: &str = "AGENTUM_DB_ACQUIRE_TIMEOUT_SECS";

const DEFAULT_MAX_CONNECTIONS: u32 = 20;
const DEFAULT_MIN_CONNECTIONS: u32 = 2;
const DEFAULT_ACQUIRE_TIMEOUT_SECS: u64 = 3;

/// Read a `u32`/`u64` env var, warning + falling back on missing or malformed.
fn parse_env<T>(key: &'static str, default: T) -> T
where
    T: FromStr + std::fmt::Display + Copy,
{
    match std::env::var(key) {
        Ok(raw) => match raw.parse::<T>() {
            Ok(v) => v,
            Err(_) => {
                tracing::warn!(
                    env = key,
                    value = %raw,
                    default = %default,
                    "ignoring malformed env var; using default"
                );
                default
            }
        },
        Err(_) => default,
    }
}

pub fn max_connections() -> u32 {
    parse_env(ENV_MAX_CONNECTIONS, DEFAULT_MAX_CONNECTIONS)
}

pub fn min_connections() -> u32 {
    parse_env(ENV_MIN_CONNECTIONS, DEFAULT_MIN_CONNECTIONS)
}

pub fn acquire_timeout() -> Duration {
    Duration::from_secs(parse_env(
        ENV_ACQUIRE_TIMEOUT_SECS,
        DEFAULT_ACQUIRE_TIMEOUT_SECS,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Helper: scope env mutation by saving/restoring the previous value.
    /// Tests that touch the same env var must be serialized via a shared
    /// mutex; otherwise parallel tests in this module would race.
    struct EnvGuard {
        key: &'static str,
        prev: Option<String>,
    }

    impl EnvGuard {
        fn set(key: &'static str, value: &str) -> Self {
            let prev = std::env::var(key).ok();
            std::env::set_var(key, value);
            Self { key, prev }
        }

        fn unset(key: &'static str) -> Self {
            let prev = std::env::var(key).ok();
            std::env::remove_var(key);
            Self { key, prev }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            match &self.prev {
                Some(v) => std::env::set_var(self.key, v),
                None => std::env::remove_var(self.key),
            }
        }
    }

    // Each env var is touched by at most one test below; the env_lock keeps
    // them serial so a concurrent reader on the same key sees a stable value.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn max_connections_defaults_to_20_when_unset() {
        let _g = ENV_LOCK.lock().unwrap();
        let _e = EnvGuard::unset(ENV_MAX_CONNECTIONS);
        assert_eq!(max_connections(), 20);
    }

    #[test]
    fn max_connections_honors_env_override() {
        let _g = ENV_LOCK.lock().unwrap();
        let _e = EnvGuard::set(ENV_MAX_CONNECTIONS, "7");
        assert_eq!(max_connections(), 7);
    }

    #[test]
    fn max_connections_falls_back_on_malformed() {
        let _g = ENV_LOCK.lock().unwrap();
        let _e = EnvGuard::set(ENV_MAX_CONNECTIONS, "twenty");
        assert_eq!(max_connections(), 20);
    }

    #[test]
    fn min_connections_defaults_and_overrides() {
        let _g = ENV_LOCK.lock().unwrap();
        {
            let _e = EnvGuard::unset(ENV_MIN_CONNECTIONS);
            assert_eq!(min_connections(), 2);
        }
        let _e = EnvGuard::set(ENV_MIN_CONNECTIONS, "5");
        assert_eq!(min_connections(), 5);
    }

    #[test]
    fn acquire_timeout_defaults_and_overrides() {
        let _g = ENV_LOCK.lock().unwrap();
        {
            let _e = EnvGuard::unset(ENV_ACQUIRE_TIMEOUT_SECS);
            assert_eq!(acquire_timeout(), Duration::from_secs(3));
        }
        let _e = EnvGuard::set(ENV_ACQUIRE_TIMEOUT_SECS, "11");
        assert_eq!(acquire_timeout(), Duration::from_secs(11));
    }

    #[test]
    fn acquire_timeout_falls_back_on_malformed() {
        let _g = ENV_LOCK.lock().unwrap();
        let _e = EnvGuard::set(ENV_ACQUIRE_TIMEOUT_SECS, "soon");
        assert_eq!(acquire_timeout(), Duration::from_secs(3));
    }
}
