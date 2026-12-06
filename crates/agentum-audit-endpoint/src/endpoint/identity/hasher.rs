//! R42 — blake3 hasher with a `(dev, inode, mtime)`-keyed cache.
//!
//! The cache is process-global so every emit site sees the same hex
//! string for the same binary without re-hashing on every event. Cache
//! key is the file-identity tuple from `stat(2)` — when an operator
//! upgrades the binary in place the mtime changes and the cache
//! invalidates on next read, which gives R42's "version bumps create
//! a new agent on first sight" property for free.
//!
//! See `docs/superpowers/specs/2026-06-04-r42-endpoint-identity-design.md`
//! §2.1. All errors degrade to `None` — callers MUST treat absence as
//! "shield couldn't determine the hash", not as "no such binary".

use std::os::unix::fs::MetadataExt;
use std::sync::OnceLock;

use dashmap::DashMap;

/// `(dev, inode, mtime_nanos)` — uniquely identifies a binary on a
/// single host. `mtime_nanos` is signed because `MetadataExt::mtime`
/// returns `i64`.
type CacheKey = (u64, u64, i64);

/// Process-global cache. Initialized lazily on first `hash_binary`
/// call.
fn cache() -> &'static DashMap<CacheKey, String> {
    static CACHE: OnceLock<DashMap<CacheKey, String>> = OnceLock::new();
    CACHE.get_or_init(DashMap::new)
}

/// Streaming blake3 hash of the binary at `exec_path`. Cached by
/// `(dev, inode, mtime_nanos)` so repeated calls for the same file
/// are a single `DashMap` lookup. Returns `None` on any I/O error
/// (file gone, EACCES, partial read).
pub fn hash_binary(exec_path: &str) -> Option<String> {
    let meta = std::fs::metadata(exec_path).ok()?;
    let key = (meta.dev(), meta.ino(), meta.mtime());

    if let Some(hit) = cache().get(&key) {
        return Some(hit.value().clone());
    }

    let mut file = std::fs::File::open(exec_path).ok()?;
    let mut hasher = blake3::Hasher::new();
    // `update_reader` streams the file through blake3 in 64 KiB
    // chunks and is the canonical way to hash a file with the
    // `blake3` crate without holding the whole binary in memory.
    hasher.update_reader(&mut file).ok()?;
    let hex = hasher.finalize().to_hex().to_string();
    cache().insert(key, hex.clone());
    Some(hex)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    /// Same file hashed twice yields identical hex strings. The
    /// second call is served from the cache, which we verify by
    /// snapshotting the cache size before/after the second call.
    #[test]
    fn stable_for_same_file() {
        let tmp = tempfile::NamedTempFile::new().expect("tempfile");
        tmp.as_file()
            .write_all(b"hello world")
            .expect("write payload");
        let path = tmp.path().to_str().expect("utf8 path").to_string();

        let first = hash_binary(&path).expect("first hash");
        let cache_before = cache().len();
        let second = hash_binary(&path).expect("second hash");

        assert_eq!(first, second, "blake3 hash must be deterministic");
        // blake3 of "hello world" is well-known; pin one nibble to
        // catch a wholesale algorithm swap without coupling the test
        // to the full digest.
        assert!(
            first.starts_with("d74981ef"),
            "unexpected blake3 prefix {first:?}"
        );
        // Second call hit the cache — total entry count did not
        // grow.
        assert_eq!(
            cache().len(),
            cache_before,
            "second hash must be a cache hit"
        );
    }

    /// Missing file produces `None` rather than panicking.
    #[test]
    fn missing_file_returns_none() {
        let missing = "/tmp/agentum-r42-this-file-does-not-exist-xyz123";
        assert!(hash_binary(missing).is_none());
    }

    /// Empty file is hashable (blake3 of zero bytes is well-defined)
    /// — we just need to make sure the streaming reader path doesn't
    /// short-circuit on length 0.
    #[test]
    fn empty_file_hashes() {
        let tmp = tempfile::NamedTempFile::new().expect("tempfile");
        let path = tmp.path().to_str().expect("utf8 path").to_string();
        let hex = hash_binary(&path).expect("empty file hash");
        // blake3 of empty input has a known constant prefix.
        assert!(
            hex.starts_with("af1349b9"),
            "unexpected empty-input prefix {hex:?}"
        );
    }
}
