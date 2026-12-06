//! P.2b.4 — live-binary resolver validation.
//!
//! Unlike the byte-level unit tests in `src/rustls/{mod,pattern}.rs`,
//! these tests prove the resolver finds `CommonState::buffer_plaintext`
//! in a real Rust binary. The test binary itself pulls `rustls` +
//! `tokio-rustls` into its link graph via dev-deps (see Cargo.toml),
//! so `/proc/self/exe` contains the rustls symbols we hunt for.
//!
//! These tests run under regular `cargo test` — no sudo, no CAP_BPF,
//! no pre-built fixtures. If they pass, the symtab resolver works
//! against a genuine Rust binary with rustls 0.23.
//!
//! For the stripped-binary case (what P.2b.2 was built for) we hand-
//! invoke the pattern resolver on the same test binary — it still
//! matches even though the symtab path would have already succeeded.
//! Bona fide stripped binaries (Codex) need a separate fixture
//! pipeline deferred to the operator docs.

use std::path::PathBuf;

use agentum_tls_probe_resolver::rustls::{self, pattern, RustlsResolveError, RustlsVersion};

// Force rustls + tokio-rustls to appear in the final binary's symbol
// table. Without a real `use` their monomorphizations get dead-code-
// stripped even in debug builds. Instantiating a `ClientConfig` pulls
// in the full `rustls::client::ClientConnection` → `CommonState`
// dependency chain which is what carries `buffer_plaintext`.
// Prefixing with `::rustls` disambiguates the external rustls crate
// from `agentum_tls_probe_resolver::rustls` (our resolver module).
// `install_default` is idempotent (second install returns Err which we
// discard), so calling it from each test is safe.
//
// We instantiate a `ClientConnection` + call `writer().write_all(...)` to
// force the ENTIRE `CommonState::buffer_plaintext` monomorphization
// path into the test binary. Just constructing a `ClientConfig`
// doesn't do it — LLVM happily dead-code-strips unused impl methods.
#[allow(dead_code)]
fn keep_rustls_linked() -> bool {
    use std::io::Write;
    use std::sync::Arc;

    let _ = ::rustls::crypto::ring::default_provider().install_default();
    let roots = ::rustls::RootCertStore::empty();
    let cfg = ::rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server_name: ::rustls::pki_types::ServerName =
        "localhost".try_into().expect("valid dns name");
    if let Ok(mut conn) = ::rustls::ClientConnection::new(Arc::new(cfg), server_name) {
        // Touch the write path — CommonState::buffer_plaintext is
        // behind `Writer::write` → `ConnectionCommon::write` → `buffer_plaintext`.
        let _ = conn.writer().write_all(b"keep-rustls-linked");
    }
    let _: Option<tokio_rustls::TlsConnector> = None;
    true
}

fn self_exe() -> PathBuf {
    std::fs::canonicalize("/proc/self/exe").expect("/proc/self/exe readable")
}

#[test]
fn symtab_resolver_finds_rustls_in_self_exe() {
    // The `keep_rustls_linked` reference is what keeps rustls from
    // being optimized away. Touch it here so the linker sees a real
    // call path.
    assert!(keep_rustls_linked());

    let resolved = rustls::resolve_rustls_at_path(&self_exe())
        .expect("resolver should find CommonState::buffer_plaintext in the test binary");

    assert_eq!(resolved.version, RustlsVersion::V0_23);
    assert!(
        resolved
            .demangled_symbol
            .contains("CommonState::buffer_plaintext"),
        "expected demangled symbol to mention buffer_plaintext; got `{}`",
        resolved.demangled_symbol
    );
    assert!(resolved.file_offset > 0, "file_offset should be non-zero");
    assert!(resolved.symbol_size > 0, "symbol_size should be non-zero");
}

#[test]
fn resolve_with_fallback_prefers_symtab_when_available() {
    assert!(keep_rustls_linked());
    let resolved = rustls::resolve_with_fallback(&self_exe())
        .expect("fallback resolver should hit the symtab path");

    // The symtab path returns a concrete demangled name; the pattern
    // path returns a sentinel `[pattern-fingerprint ...]` string.
    // Presence of the concrete name proves symtab won.
    assert!(
        resolved
            .demangled_symbol
            .contains("CommonState::buffer_plaintext"),
        "symtab path should win when symtab is present; got `{}`",
        resolved.demangled_symbol
    );
}

#[test]
fn pattern_resolver_also_finds_the_function_in_self_exe() {
    // Pattern resolver runs against the SAME binary. Because rustls
    // 0.23's CommonState::buffer_plaintext contains the distinctive
    // `movabs $0x8000000000000000, %rax` + field-0x308 poison-write,
    // the pattern path should also succeed — but ONLY on release
    // profiles. Debug builds use a different prologue shape
    // (eager `perhaps_write_key_update` dispatch via call-out instead
    // of inlined niche poison-write) so `PatternNotFound` is an
    // acceptable outcome when `cfg!(debug_assertions)` is on.
    //
    // For the real stripped-binary case this test is designed to
    // cover, run it under `cargo test --release`.
    assert!(keep_rustls_linked());
    let debug = cfg!(debug_assertions);
    match pattern::resolve_by_pattern_at_path(&self_exe()) {
        Ok(r) => {
            assert_eq!(r.version, RustlsVersion::V0_23);
            assert!(r.file_offset > 0);
            assert!(
                r.demangled_symbol.starts_with("[pattern-fingerprint"),
                "pattern path should return the sentinel label; got `{}`",
                r.demangled_symbol
            );
        }
        Err(RustlsResolveError::MultipleMatches { candidates, .. }) => {
            assert!(
                !candidates.is_empty(),
                "MultipleMatches should carry at least one candidate"
            );
        }
        Err(RustlsResolveError::PatternNotFound { .. }) if debug => {
            // Expected on debug builds — the inlined prologue
            // fingerprint isn't emitted. Run `cargo test --release`
            // to exercise the real pattern-resolver path.
            eprintln!("note: pattern resolver returned PatternNotFound on a debug build (expected; use --release to validate the release path)");
        }
        Err(e) => panic!("pattern resolver unexpectedly failed: {e:?}"),
    }
}

#[test]
fn resolver_for_pid_works_on_self() {
    assert!(keep_rustls_linked());
    let pid = std::process::id();
    let resolved =
        rustls::resolve_rustls_for_pid(pid).expect("resolver should succeed against own pid");
    assert!(resolved
        .demangled_symbol
        .contains("CommonState::buffer_plaintext"));
}
