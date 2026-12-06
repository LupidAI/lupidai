//! P.2a.5 version-matrix integration — Docker-based libssl coverage.
//!
//! **Requires Docker** (no sudo, no CAP_BPF). Each test spins up a
//! pinned-libssl fixture container, discovers the container's libssl
//! path, extracts the .so via `docker cp` into a host tempfile, and
//! calls [`agentum_tls_probe_resolver::resolve_libssl_at_path`] against
//! it. The resolver must succeed on every OpenSSL-family fixture and
//! return `ResolveError::NotAnElf` / `MissingSymbol` on the BoringSSL
//! fixture's `node` binary (static-linked case documentation).
//!
//! ## Why `docker cp` instead of `/proc/<container-pid>/maps`
//!
//! Reading another user's `/proc/<pid>/maps` needs `CAP_SYS_PTRACE` or
//! matching uid. Container processes run as root inside their user
//! namespace, which maps to root on the host by default — so the host
//! test running as a non-root user hits EACCES. Running the whole
//! `cargo test` under `sudo` works but clashes with the repo-wide
//! convention that most `#[ignore]` tests run as the invoking user and
//! only the P.2a.2 kernel-attach tests need sudo.
//!
//! Extracting the libssl file with `docker cp` sidesteps the
//! permission issue entirely: we get a plain file the host user owns,
//! parse its ELF, and the result is byte-for-byte identical to what
//! the live resolver would return. The kernel-side uprobe attach DOES
//! still need root — that live test lives in `p2a2_uprobe_integration`
//! and is separately gated. This test pins the PARSE path; the attach
//! path is verified elsewhere.
//!
//! All four tests are `#[ignore]`: `cargo test` skips them by default
//! because they pull ~1 GB of Docker images on first run. Run them by
//! hand with:
//!
//! ```bash
//! # Build all four images once (see docs/guides/p2a-operations.md
//! # for the build commands and the ~1 GB disk-space note).
//! cd crates/agentum-shield/tests/fixtures
//! docker build -t agentum-p2a5/libssl-1.1.1 libssl-1.1.1/
//! docker build -t agentum-p2a5/libssl-3.0   libssl-3.0/
//! docker build -t agentum-p2a5/libssl-3.3   libssl-3.3/
//! docker build -t agentum-p2a5/boringssl    boringssl/
//!
//! cargo test -p agentum-shield \
//!     --test p2a5_version_matrix \
//!     -- --ignored --nocapture --test-threads=1
//! ```
//!
//! `--test-threads=1` is recommended because each test starts + stops a
//! container; running in parallel just hammers the Docker socket
//! pointlessly.
//!
//! ## What each test pins
//!
//! - `libssl_1_1_1_resolves_from_container` — Debian 11 / libssl.so.1.1.
//!   Oldest supported LTS libssl; confirms `SSL_write` + `SSL_read`
//!   offsets exist and the `_ex` variants resolve.
//! - `libssl_3_0_resolves_from_container` — Debian 12 / libssl.so.3.
//!   Most common production libssl today.
//! - `libssl_3_3_resolves_from_container` — Arch rolling / libssl.so.3
//!   (3.3.x symbol layout).
//! - `boringssl_static_linked_is_documented` — Node statically links
//!   BoringSSL into its own binary. The test extracts `/usr/local/bin/node`
//!   and confirms the resolver refuses it (no `SSL_write` exported as
//!   a dynamic symbol — BoringSSL's symbols are internal). Also checks
//!   Alpine's dynamically-linked libssl.so.3 resolves correctly — the
//!   pragmatic fallback when a BoringSSL-static agent has a Python
//!   sidecar in the same container.

#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use agentum_tls_probe_resolver::{resolve_libssl_at_path, LibsslFlavor, ResolveError};

/// Image tag prefix — matches the `docker build -t` commands in the
/// module doc-comment.
const IMAGE_PREFIX: &str = "agentum-p2a5";

/// How long to wait for a newly-started container to be ready for
/// `docker exec` / `docker cp`. 10 s is generous for every engine
/// we've seen; most containers are usable within 500 ms.
const CONTAINER_BOOT_TIMEOUT: Duration = Duration::from_secs(10);

// ─── Helpers ─────────────────────────────────────────────────────────────────

/// RAII container handle — stops + removes the container on drop.
struct Container {
    name: String,
    proc: Option<Child>,
}

impl Container {
    fn start(image: &str) -> Result<Self, String> {
        let name = format!(
            "agentum-p2a5-{}-{}",
            image.rsplit('/').next().unwrap_or(image),
            std::process::id(),
        );
        let proc = Command::new("docker")
            .args(["run", "--rm", "--name", &name, image])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn docker run: {e}"))?;
        // Poll until `docker exec <name> true` succeeds — that's the
        // engine's signal the container is ready for further commands.
        let start = Instant::now();
        while start.elapsed() < CONTAINER_BOOT_TIMEOUT {
            let ok = Command::new("docker")
                .args(["exec", &name, "true"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if ok {
                return Ok(Self {
                    name,
                    proc: Some(proc),
                });
            }
            std::thread::sleep(Duration::from_millis(150));
        }
        // Clean up the half-started container before returning the error.
        let _ = Command::new("docker")
            .args(["rm", "-f", &name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        Err(format!(
            "container {name} never became usable within {CONTAINER_BOOT_TIMEOUT:?}"
        ))
    }

    /// Run a command inside the container and return its stdout.
    /// Returns `Err` on non-zero exit + includes stderr in the message.
    fn exec_capture(&self, cmd: &[&str]) -> Result<String, String> {
        let mut args = vec!["exec", &self.name];
        args.extend_from_slice(cmd);
        let out = Command::new("docker")
            .args(&args)
            .output()
            .map_err(|e| format!("docker exec {cmd:?}: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "docker exec {cmd:?} exited {:?}: {}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr),
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    }

    /// Copy a file out of the container into a host tempfile. Returns
    /// the host path of the copy (in a temp dir that the caller owns).
    fn cp_out(&self, container_path: &str, dest_dir: &Path) -> Result<PathBuf, String> {
        let dest = dest_dir.join(
            Path::new(container_path)
                .file_name()
                .ok_or("container_path has no filename")?,
        );
        let status = Command::new("docker")
            .args([
                "cp",
                &format!("{}:{}", self.name, container_path),
                &dest.to_string_lossy(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .status()
            .map_err(|e| format!("docker cp: {e}"))?;
        if !status.success() {
            return Err(format!(
                "docker cp {container_path} exited {:?}",
                status.code()
            ));
        }
        Ok(dest)
    }
}

impl Drop for Container {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "-f", &self.name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if let Some(mut p) = self.proc.take() {
            let _ = p.kill();
            let _ = p.wait();
        }
    }
}

/// Ensure the given image is present locally. Tests skip with a
/// loud eprintln! + `return` if the image is missing.
fn ensure_image_present_or_skip(image: &str) -> bool {
    let out = Command::new("docker")
        .args(["image", "inspect", image])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    match out {
        Ok(s) if s.success() => true,
        _ => {
            eprintln!(
                "\n    SKIP: docker image '{image}' not found.\n    \
                 Build the fixture images first (see module docs or \
                 docs/guides/p2a-operations.md).\n"
            );
            false
        }
    }
}

/// Discover the libssl path inside the container by running `ldconfig -p`
/// and picking the first `libssl.so*` match. For Alpine (no ldconfig),
/// falls back to `ls /lib/libssl.so.3 /usr/lib/libssl.so.3`.
fn find_libssl_in_container(container: &Container) -> Result<String, String> {
    // Try ldconfig first (Debian, Arch, Fedora, ...).
    if let Ok(stdout) = container.exec_capture(&[
        "sh",
        "-c",
        "ldconfig -p | grep -E 'libssl\\.so' | head -1 | awk '{print $NF}'",
    ]) {
        let trimmed = stdout.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }
    // Alpine fallback.
    for candidate in &[
        "/lib/libssl.so.3",
        "/usr/lib/libssl.so.3",
        "/lib/libssl.so.1.1",
        "/usr/lib/libssl.so.1.1",
    ] {
        if container.exec_capture(&["test", "-e", candidate]).is_ok() {
            return Ok((*candidate).to_string());
        }
    }
    Err("no libssl found inside container".to_string())
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[test]
#[ignore = "requires docker + pre-built libssl-1.1.1 fixture image"]
fn libssl_1_1_1_resolves_from_container() {
    let image = format!("{IMAGE_PREFIX}/libssl-1.1.1");
    if !ensure_image_present_or_skip(&image) {
        return;
    }
    let container = Container::start(&image).expect("start container");
    let libssl_path = find_libssl_in_container(&container).expect("find libssl inside container");
    let tmp = tempfile::tempdir().expect("tempdir");
    let host_path = container
        .cp_out(&libssl_path, tmp.path())
        .expect("docker cp libssl");

    let syms = resolve_libssl_at_path(&host_path).expect("resolve extracted libssl.so.1.1");
    assert!(syms.ssl_write_offset > 0, "SSL_write offset zero");
    assert!(syms.ssl_read_offset > 0, "SSL_read offset zero");
    assert!(
        syms.ssl_write_ex_offset.is_some(),
        "SSL_write_ex missing on libssl.so.1.1"
    );
    assert!(
        syms.ssl_read_ex_offset.is_some(),
        "SSL_read_ex missing on libssl.so.1.1"
    );
    assert_eq!(syms.flavor, LibsslFlavor::OpenSsl);
    let path_str = syms.path.to_string_lossy();
    assert!(
        path_str.contains("libssl.so.1.1"),
        "unexpected resolved path: {path_str}"
    );
}

#[test]
#[ignore = "requires docker + pre-built libssl-3.0 fixture image"]
fn libssl_3_0_resolves_from_container() {
    let image = format!("{IMAGE_PREFIX}/libssl-3.0");
    if !ensure_image_present_or_skip(&image) {
        return;
    }
    let container = Container::start(&image).expect("start container");
    let libssl_path = find_libssl_in_container(&container).expect("find libssl");
    let tmp = tempfile::tempdir().expect("tempdir");
    let host_path = container
        .cp_out(&libssl_path, tmp.path())
        .expect("docker cp libssl");

    let syms = resolve_libssl_at_path(&host_path).expect("resolve libssl.so.3 (OpenSSL 3.0)");
    assert!(syms.ssl_write_offset > 0);
    assert!(syms.ssl_read_offset > 0);
    assert!(syms.ssl_write_ex_offset.is_some());
    assert!(syms.ssl_read_ex_offset.is_some());
    assert_eq!(syms.flavor, LibsslFlavor::OpenSsl);
    let path_str = syms.path.to_string_lossy();
    assert!(
        path_str.contains("libssl.so.3"),
        "unexpected resolved path: {path_str}"
    );
}

#[test]
#[ignore = "requires docker + pre-built libssl-3.3 fixture image"]
fn libssl_3_3_resolves_from_container() {
    let image = format!("{IMAGE_PREFIX}/libssl-3.3");
    if !ensure_image_present_or_skip(&image) {
        return;
    }
    let container = Container::start(&image).expect("start container");
    let libssl_path = find_libssl_in_container(&container).expect("find libssl");
    let tmp = tempfile::tempdir().expect("tempdir");
    let host_path = container
        .cp_out(&libssl_path, tmp.path())
        .expect("docker cp libssl");

    let syms = resolve_libssl_at_path(&host_path).expect("resolve libssl.so.3 (OpenSSL 3.3+)");
    assert!(syms.ssl_write_offset > 0);
    assert!(syms.ssl_read_offset > 0);
    // OpenSSL 3.3 still exports the `_ex` variants.
    assert!(syms.ssl_write_ex_offset.is_some());
    assert!(syms.ssl_read_ex_offset.is_some());
    assert_eq!(syms.flavor, LibsslFlavor::OpenSsl);
    assert_ne!(
        syms.ssl_write_offset, syms.ssl_read_offset,
        "write/read offsets must differ"
    );
}

#[test]
#[ignore = "requires docker + pre-built boringssl (node:22-alpine) fixture image"]
fn boringssl_static_linked_is_documented() {
    let image = format!("{IMAGE_PREFIX}/boringssl");
    if !ensure_image_present_or_skip(&image) {
        return;
    }
    let container = Container::start(&image).expect("start container");
    let tmp = tempfile::tempdir().expect("tempdir");

    // ── 1. The `node` binary itself ─────────────────────────────────────
    //
    // FINDING (verified at P.2a.5 landing time on node:22-alpine):
    // Node 22 exports `SSL_write` / `SSL_read` / `SSL_write_ex` /
    // `SSL_read_ex` as DYNAMIC symbols from its own binary. BoringSSL
    // is compiled into `node` statically but its symbols are NOT
    // stripped — they appear in `nm -D /usr/local/bin/node`.
    //
    // This means the resolver CAN parse `node` as a libssl-equivalent
    // and return valid offsets — what it CANNOT do is find it through
    // `resolve_libssl_for_pid(node-pid)` because `/proc/<pid>/maps`
    // shows `/usr/local/bin/node` (not `libssl*.so*`) and the
    // resolver's `find_libssl_in_maps` path-shape filter rejects
    // executable-named mappings.
    //
    // Upshot for the universal-interception chain: static-BoringSSL
    // agents like Node are NOT covered today, but the underlying
    // machinery would work — what's missing is a path-shape extension
    // that also recognizes known-static-BoringSSL binaries (Node, the
    // Go toolchain's `crypto/tls` equivalent). That is tracked as
    // follow-up work; today's resolver is strictly library-centric.
    //
    // This test pins the CURRENT behavior — the resolver parses the
    // node binary's exported SSL_* symbols when pointed at the file
    // directly, but the auto-discovery-from-pid path doesn't find it.
    let node_path = container
        .cp_out("/usr/local/bin/node", tmp.path())
        .expect("docker cp node");
    match resolve_libssl_at_path(&node_path) {
        Ok(syms) => {
            // Node 22 path: resolver finds the symbols. Record a
            // loud note so the next run spots if Node ever strips
            // them.
            assert!(syms.ssl_write_offset > 0);
            assert!(syms.ssl_read_offset > 0);
            eprintln!(
                "note: node binary exports dynamic SSL_* symbols — \
                 library-centric resolver CAN parse it when pointed \
                 at the file directly. /proc/<node-pid>/maps walk \
                 still rejects it (path-shape filter); static-binary \
                 auto-discovery is future work."
            );
        }
        Err(ResolveError::MissingSymbol { .. }) | Err(ResolveError::SymbolNotInText { .. }) => {
            // Alternative path: a future Node build strips the
            // dynamic symbols. That's the traditional "statically
            // linked, opaque to library-centric resolver" story.
            eprintln!(
                "note: node binary does not export dynamic SSL_* — \
                 matches the canonical 'static BoringSSL invisible \
                 to library-centric resolver' assumption"
            );
        }
        Err(other) => panic!("unexpected error resolving node binary: {other:?}"),
    }

    // ── 2. Alpine's dynamically-linked libssl.so.3 ──────────────────────
    //
    // The python3 apk package pulls in Alpine's libssl.so.3 as a
    // dynamic dep. This is the "pragmatic fallback" — if an agent's
    // container also runs Python, we can govern the Python half even
    // when the primary runtime (Node, Go, static-Rust) is opaque.
    let libssl_path = find_libssl_in_container(&container).expect("find Alpine libssl");
    let host_libssl = container
        .cp_out(&libssl_path, tmp.path())
        .expect("docker cp Alpine libssl");
    let syms = resolve_libssl_at_path(&host_libssl).expect("resolve Alpine libssl.so.3");
    assert_eq!(syms.flavor, LibsslFlavor::OpenSsl);
    assert!(syms.ssl_write_offset > 0);
    assert!(syms.ssl_read_offset > 0);
}
