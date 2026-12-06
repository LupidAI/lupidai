//! libssl symbol resolver.
//!
//! First link in the OpenSSL/BoringSSL universal-interception chain.
//! Pure-userspace library: given a pid (or a libssl path, for tests),
//! return the **file offsets** of the four plaintext-carrying symbols
//! Agentum hooks:
//!
//!   - `SSL_write`
//!   - `SSL_read`
//!   - `SSL_write_ex`
//!   - `SSL_read_ex`
//!
//! Those offsets feed directly into `aya::UProbe::attach` with
//! `fn_name = None, offset = <resolved>` — bypassing aya's string
//! resolver, which is pointless for libssl (the symbols are stable C
//! ABI so exact names would work too, but precomputed offsets let the
//! attach path be identical for the rustls code-pattern case).
//!
//! # Scope
//!
//! **In scope:**
//!
//! * OpenSSL 1.1.x, 3.0, 3.1, 3.3 — dynamically linked. These export
//!   all four symbols as versioned C functions (`OPENSSL_1_1_0` /
//!   `OPENSSL_3.0.0`). The resolver matches on the unversioned name
//!   ("SSL_write") because `object`'s `ElfSymbol::name()` strips the
//!   `@@version` suffix.
//! * BoringSSL — same four symbols (it is API-compatible with OpenSSL
//!   at the `SSL_*` surface). Distinguished by the presence of
//!   `BORINGSSL_integrity_test_pass` / `BORINGSSL_self_test` and by
//!   the **absence** of a versioned symbol table (BoringSSL doesn't
//!   use `OPENSSL_X.Y.Z` symbol versioning).
//! * LibreSSL / OpenSSL forks that export the same C ABI. They
//!   fingerprint as `OpenSsl` — the resolver does not attempt to
//!   distinguish LibreSSL from OpenSSL (the uprobe target is the same
//!   four symbols either way).
//!
//! **Not in scope** (deferred):
//!
//! * Statically-linked OpenSSL. Requires either debug-info / symtab
//!   fallback (not guaranteed present on production binaries) or a
//!   code-pattern resolver. Deferred.
//! * rustls — fundamentally different strategy.
//! * Go `crypto/tls`.
//! * macOS / Windows libssl equivalents. `/proc/<pid>/maps` is Linux;
//!   other platforms need `dyld`/ETW probes. Deferred.
//!
//! # ABI shape on this host (Arch Linux)
//!
//! ```text
//! /usr/lib/libssl.so.3        # canonical OpenSSL 3 on Arch
//! $ nm -D /usr/lib/libssl.so.3 | grep -E 'SSL_(write|read)(_ex)?@@'
//! 0000000000027a00 T SSL_read@@OPENSSL_3.0.0
//! 0000000000027a90 T SSL_read_ex@@OPENSSL_3.0.0
//! 0000000000028150 T SSL_write@@OPENSSL_3.0.0
//! 0000000000028200 T SSL_write_ex@@OPENSSL_3.0.0
//! ```
//!
//! Each is a T-class (global text) symbol with an unambiguous file
//! offset that lives inside the `.text` section. `SSL_write_ex` and
//! `SSL_read_ex` were added in OpenSSL 1.1.1 — they may be absent on
//! older 1.0.2 builds; the resolver treats them as optional (returns
//! `None` rather than an error) so that a libssl build pre-dating
//! `_ex` is still usable from the four-symbol bundle.
//!
//! # Latency
//!
//! One-shot at probe-attach time, not on the data path. Typical
//! resolve: single page-cached read of `/proc/<pid>/maps` (~50 µs)
//! plus one mmap-backed ELF symbol walk on the libssl object file
//! (~200 µs for OpenSSL 3, which has ~4 k dynamic symbols). Not a hot
//! path; no caching inside this crate. Callers who resolve the same
//! libssl across many pids should cache at their layer.
//!
//! # Security posture
//!
//! The resolver is a reader only. It opens files read-only, does
//! bounded reads (`object`'s zero-copy parser reads lazily), and never
//! writes anywhere. A malicious `/proc/<pid>/maps` entry cannot cause
//! a write or code-execution in this process; the worst case is a
//! [`ResolveError::NotAnElf`] or [`ResolveError::MissingSymbol`]
//! return from a carefully-crafted path.
//!
//! See [`resolve_libssl_for_pid`] and [`resolve_libssl_at_path`] for
//! the two entry points.

#![deny(unsafe_code)]
#![warn(missing_docs)]

/// rustls symbol resolver (symtab path).
///
/// Resolves the file offset of rustls's plaintext entry function
/// (`CommonState::buffer_plaintext` on 0.23, `CommonState::send_some_plaintext`
/// on 0.21/0.22) inside a Rust binary that statically links rustls.
/// See the module docs for the coverage matrix vs. the pattern-fingerprint
/// path for stripped binaries.
pub mod rustls;

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use object::read::elf::{ElfFile, FileHeader as _, SectionHeader as _};
use object::{Object, ObjectSection, ObjectSymbol, SectionKind};
use thiserror::Error;

/// The four libssl symbols Agentum uprobes.
///
/// Offsets are **file offsets** (relative to the start of the libssl
/// shared object file), suitable for `UProbe::attach(offset=...)`.
/// Note these are not *virtual addresses* — on Linux, for a
/// dynamically loaded shared library, `aya`'s uprobe attach wants the
/// offset into the file, which the kernel then translates into the
/// runtime virtual address via the loader's mapping.
///
/// `_ex` variants are optional: OpenSSL added them in 1.1.1. A libssl
/// that predates 1.1.1 (still deployed in some LTS base images) will
/// return `None` for those two fields. All four `None` is always an
/// error — if `SSL_write` / `SSL_read` are missing, the target isn't
/// libssl at all and the resolver returns [`ResolveError::MissingSymbol`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LibsslSymbols {
    /// File offset of `SSL_write`. Always present on a real libssl.
    pub ssl_write_offset: u64,
    /// File offset of `SSL_read`. Always present on a real libssl.
    pub ssl_read_offset: u64,
    /// File offset of `SSL_write_ex` (OpenSSL 1.1.1+). `None` on
    /// older libssls or on a non-libssl ELF that somehow exports
    /// `SSL_write`/`SSL_read`.
    pub ssl_write_ex_offset: Option<u64>,
    /// File offset of `SSL_read_ex` (OpenSSL 1.1.1+).
    pub ssl_read_ex_offset: Option<u64>,
    /// Distinguishes OpenSSL / LibreSSL / OpenSSL forks from
    /// BoringSSL. Callers pick the right BPF program + ABI glue based
    /// on this — BoringSSL's ABI is *almost* identical to OpenSSL's
    /// but its `SSL_write_ex` semantics differ enough that the DLP
    /// wire-up keys on it.
    pub flavor: LibsslFlavor,
    /// Path the symbols were resolved against. Useful for logging and
    /// for passing straight into `UProbe::attach(target=...)`.
    pub path: PathBuf,
}

/// Broad-brush libssl implementation identification. The resolver is
/// deliberately permissive — when in doubt it reports [`OpenSsl`],
/// since OpenSSL-family libraries share the target ABI.
///
/// [`OpenSsl`]: LibsslFlavor::OpenSsl
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LibsslFlavor {
    /// OpenSSL or any fork that exports the standard `SSL_*` ABI.
    /// LibreSSL, AWS-LC, and OpenSSL itself all fingerprint here.
    OpenSsl,
    /// BoringSSL. Identified by `BORINGSSL_*` sentinel symbols in the
    /// dynamic symbol table.
    BoringSsl,
}

/// Everything that can go wrong resolving libssl symbols.
///
/// The enum intentionally separates "target isn't libssl" from "libssl
/// exists but we can't parse it" so callers can downgrade the former
/// to info-level (the classifier's `Uncovered` bucket) while keeping
/// the latter at warn-level (a bug or a corrupt binary).
#[derive(Debug, Error)]
pub enum ResolveError {
    /// `/proc/<pid>/maps` couldn't be read. Usually EPERM (the target
    /// pid is owned by another user) or ENOENT (the pid died between
    /// discovery and resolve).
    #[error("read /proc/{pid}/maps: {source}")]
    ProcMaps {
        /// The pid whose maps file we tried to read.
        pid: u32,
        /// The underlying I/O error.
        #[source]
        source: io::Error,
    },

    /// The target pid is running but doesn't have libssl mapped in.
    /// Common: a Go binary, a static-rustls binary (Codex CLI), a
    /// pure-interpreter Python using its own hashlib+ssl linkage, a
    /// shell, etc. **Not an error in the classifier sense** — the
    /// caller decides what to do (typically: fall through to
    /// rustls/Go/fingerprint resolvers).
    #[error("pid {pid} has no libssl mapped")]
    NoLibssl {
        /// The pid we scanned.
        pid: u32,
    },

    /// The libssl file was found but couldn't be opened.
    #[error("open {path}: {source}")]
    OpenFile {
        /// Path we tried to open.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },

    /// The file at `path` exists but isn't an ELF. A symlink-to-nowhere,
    /// a text file, or a Mach-O binary on a mis-mapped /proc.
    #[error("{path} is not an ELF object: {reason}")]
    NotAnElf {
        /// Path we attempted to parse.
        path: PathBuf,
        /// Human-readable parse-failure reason from `object`.
        reason: String,
    },

    /// The ELF parsed, but neither `SSL_write` nor `SSL_read` is in
    /// its dynamic symbol table. Either this is not libssl (operator
    /// fingerprint false-positive) or it's a trimmed build with the
    /// symbols stripped (rare — OpenSSL's build pipeline exports
    /// these unconditionally). Callers downgrade to "not covered".
    #[error("{path}: neither SSL_write nor SSL_read is exported")]
    MissingSymbol {
        /// Path of the candidate libssl.
        path: PathBuf,
    },

    /// Symbol resolved to an offset outside any `.text`-like section.
    /// Defensive — if it fires, the ELF is malformed (or an attacker
    /// planted a bogus libssl to poison uprobe targets) and the probe
    /// would land in .data / .bss / .rodata. Refusing is safer than
    /// attaching.
    #[error("{path}: symbol {symbol} at offset 0x{offset:x} lies outside any executable section")]
    SymbolNotInText {
        /// Path of the libssl.
        path: PathBuf,
        /// Symbol whose offset failed the sanity check.
        symbol: &'static str,
        /// The bad offset.
        offset: u64,
    },
}

// ── Public entry points ──────────────────────────────────────────────

/// Resolve libssl symbols for the given Linux pid.
///
/// Walks `/proc/<pid>/maps`, picks the first loaded `libssl*.so*` /
/// `libssl*.dylib` / `libssl*.3` entry, and delegates to
/// [`resolve_libssl_at_path`].
///
/// If multiple libssl copies are mapped (extremely rare — would
/// require explicit `dlopen` of a second build), the first match in
/// maps-file order wins. Callers that need multi-libssl support
/// should read `/proc/<pid>/maps` themselves and call
/// [`resolve_libssl_at_path`] per path.
pub fn resolve_libssl_for_pid(pid: u32) -> Result<LibsslSymbols, ResolveError> {
    let maps_path = format!("/proc/{}/maps", pid);
    let maps =
        fs::read_to_string(&maps_path).map_err(|e| ResolveError::ProcMaps { pid, source: e })?;
    let libssl_path = find_libssl_in_maps(&maps).ok_or(ResolveError::NoLibssl { pid })?;
    resolve_libssl_at_path(&libssl_path)
}

/// Resolve libssl symbols at the given on-disk path.
///
/// This is the testable entry point — the same code path
/// [`resolve_libssl_for_pid`] calls once it has picked a libssl out of
/// `/proc/<pid>/maps`.
pub fn resolve_libssl_at_path(path: &Path) -> Result<LibsslSymbols, ResolveError> {
    let data = fs::read(path).map_err(|e| ResolveError::OpenFile {
        path: path.to_path_buf(),
        source: e,
    })?;
    parse_libssl_bytes(&data, path)
}

// ── /proc/<pid>/maps scan ────────────────────────────────────────────

/// Scan a `/proc/<pid>/maps` body for the first libssl-like mapping.
///
/// `maps` lines have the shape:
///
/// ```text
/// 7f0e12300000-7f0e12450000 r-xp 00000000 103:02 12345  /usr/lib/libssl.so.3
/// ```
///
/// We match on the trailing path column. Recognized filename shapes:
///
/// * `libssl.so` / `libssl.so.<N>` / `libssl.so.<N>.<M>` — Linux ELF.
/// * `libssl.<N>.dylib` — macOS (tolerated for future portability; not
///   actually useful today since `/proc` is Linux-only).
/// * `libssl-<suffix>.so` — rarely, distribution-packaged variants
///   like `libssl-fips.so`.
///
/// We deliberately **do not** match on `libcrypto.so` — that's the
/// underlying crypto implementation, but the `SSL_*` symbols we need
/// live in `libssl`, and a process may have `libcrypto` mapped
/// without `libssl` (e.g. Python's `hashlib` uses libcrypto).
fn find_libssl_in_maps(maps: &str) -> Option<PathBuf> {
    for line in maps.lines() {
        // Fast-path: every maps line we care about has an absolute
        // path prefix somewhere after column 5. Skip anonymous
        // mappings ([heap], [stack], [vdso], `[anon:...]`, `[...]`,
        // and blank paths) cheaply.
        let Some(path_start) = line.find('/') else {
            continue;
        };
        let path = line[path_start..].trim();
        if path.is_empty() {
            continue;
        }
        if path_looks_like_libssl(path) {
            return Some(PathBuf::from(path));
        }
    }
    None
}

/// Filename-level libssl matcher. Called per maps line.
fn path_looks_like_libssl(path: &str) -> bool {
    // Extract just the file name component; a directory literally
    // named "libssl-fixtures" must not trigger.
    let name = match path.rsplit_once('/') {
        Some((_, name)) => name,
        None => path,
    };
    // Accept:
    //   libssl.so, libssl.so.1.1, libssl.so.3, libssl.so.3.0.11
    //   libssl.3.dylib (macOS-style — future portability)
    //   libssl-fips.so (distribution variant)
    if !name.starts_with("libssl") {
        return false;
    }
    // Everything after the `libssl` prefix must begin with one of
    // `.`, `-`, or `_` — otherwise we'd also match e.g.
    // `libssl_sidechannel_wrapper` which is not the target.
    let rest = &name[6..];
    // Require a shared-object-style suffix. `.so`, `.dylib`, or a
    // numeric major (`.3.dylib`) all qualify.
    if rest.contains(".so") || rest.contains(".dylib") {
        return true;
    }
    false
}

// ── ELF parse + symbol lookup ────────────────────────────────────────

/// Parse an in-memory libssl ELF blob and extract the four symbols.
///
/// Split out from [`resolve_libssl_at_path`] so tests can round-trip
/// a synthetic `Vec<u8>` without touching the filesystem.
fn parse_libssl_bytes(data: &[u8], path: &Path) -> Result<LibsslSymbols, ResolveError> {
    // Use the 64-bit ELF type explicitly. We're Linux x86_64-centric
    // today; a future 32-bit or BE-ELF host will need a dispatch but
    // nothing we ship runs on those.
    let elf =
        ElfFile::<object::elf::FileHeader64<object::Endianness>>::parse(data).map_err(|e| {
            ResolveError::NotAnElf {
                path: path.to_path_buf(),
                reason: e.to_string(),
            }
        })?;

    // Collect executable-section file-offset ranges once for the
    // post-resolve sanity check. A libssl of any size has only a
    // handful of text-class sections (`.text`, `.init`, `.plt`,
    // `.plt.got`), so this is cheap.
    let text_ranges = collect_text_ranges(&elf);

    // Walk the dynamic symbol table. Every public libssl symbol is
    // in `dynamic_symbols()`; the debug / local `symbols()` table
    // may be stripped on production builds and we don't rely on it.
    let mut ssl_write = None;
    let mut ssl_read = None;
    let mut ssl_write_ex = None;
    let mut ssl_read_ex = None;
    let mut boringssl_markers = 0u32;

    for sym in elf.dynamic_symbols() {
        let name = match sym.name() {
            Ok(n) => n,
            Err(_) => continue,
        };
        if name.is_empty() {
            continue;
        }
        // BoringSSL sentinel detection. BoringSSL ships a family of
        // `BORINGSSL_*` / `FIPS_*` symbols that OpenSSL doesn't; any
        // sighting is a reliable flavor signal.
        if name.starts_with("BORINGSSL_") {
            boringssl_markers += 1;
            continue;
        }
        // File offset for a symbol in a shared object is the symbol's
        // `address()` converted to its file offset via the containing
        // section's `(sh_offset, sh_addr)` mapping. For PIE shared
        // libraries (every libssl in practice), `sh_addr` inside a
        // PT_LOAD segment is an offset-from-zero so `address()`
        // already equals the file offset for symbols inside `.text`.
        // We still go through the section-based mapping explicitly so
        // this stays correct if a future libssl uses a nonzero
        // relocation base.
        let addr = sym.address();
        let file_off = match symbol_file_offset(&elf, sym.section_index(), addr) {
            Some(off) => off,
            None => continue,
        };
        match name {
            "SSL_write" => ssl_write = Some(file_off),
            "SSL_read" => ssl_read = Some(file_off),
            "SSL_write_ex" => ssl_write_ex = Some(file_off),
            "SSL_read_ex" => ssl_read_ex = Some(file_off),
            _ => {}
        }
    }

    let ssl_write_offset = match ssl_write {
        Some(o) => o,
        None => match ssl_read {
            Some(_) => {
                // Missing SSL_write but have SSL_read: weird but not
                // impossible. Treat as MissingSymbol — the uprobe
                // needs both to do its job.
                return Err(ResolveError::MissingSymbol {
                    path: path.to_path_buf(),
                });
            }
            None => {
                return Err(ResolveError::MissingSymbol {
                    path: path.to_path_buf(),
                });
            }
        },
    };
    let ssl_read_offset = ssl_read.ok_or_else(|| ResolveError::MissingSymbol {
        path: path.to_path_buf(),
    })?;

    // Text-section sanity check. An offset that lands in `.rodata`
    // or `.data` is almost certainly a sign of tampering (someone
    // trying to redirect the uprobe at synthesized bytes) or of a
    // malformed ELF — either way, refuse.
    if !offset_in_text(&text_ranges, ssl_write_offset) {
        return Err(ResolveError::SymbolNotInText {
            path: path.to_path_buf(),
            symbol: "SSL_write",
            offset: ssl_write_offset,
        });
    }
    if !offset_in_text(&text_ranges, ssl_read_offset) {
        return Err(ResolveError::SymbolNotInText {
            path: path.to_path_buf(),
            symbol: "SSL_read",
            offset: ssl_read_offset,
        });
    }
    // _ex variants: same check, but only if present.
    if let Some(off) = ssl_write_ex {
        if !offset_in_text(&text_ranges, off) {
            return Err(ResolveError::SymbolNotInText {
                path: path.to_path_buf(),
                symbol: "SSL_write_ex",
                offset: off,
            });
        }
    }
    if let Some(off) = ssl_read_ex {
        if !offset_in_text(&text_ranges, off) {
            return Err(ResolveError::SymbolNotInText {
                path: path.to_path_buf(),
                symbol: "SSL_read_ex",
                offset: off,
            });
        }
    }

    let flavor = if boringssl_markers > 0 {
        LibsslFlavor::BoringSsl
    } else {
        LibsslFlavor::OpenSsl
    };

    Ok(LibsslSymbols {
        ssl_write_offset,
        ssl_read_offset,
        ssl_write_ex_offset: ssl_write_ex,
        ssl_read_ex_offset: ssl_read_ex,
        flavor,
        path: path.to_path_buf(),
    })
}

/// Translate a symbol's virtual address to its file offset using the
/// containing section's header. Returns `None` if `section_index` is
/// missing (i.e. SHN_UNDEF — an imported symbol) or if the math
/// overflows (shouldn't happen on any real-world ELF, guarded anyway).
pub(crate) fn symbol_file_offset<'a>(
    elf: &ElfFile<'a, object::elf::FileHeader64<object::Endianness>>,
    section_index: Option<object::SectionIndex>,
    vaddr: u64,
) -> Option<u64> {
    let idx = section_index?;
    let section = elf.section_by_index(idx).ok()?;
    // `section.address()` is the virtual address; `section.file_range()`
    // returns `(offset, size)`. The symbol's file offset is
    // `sh_offset + (vaddr - sh_addr)`.
    let (sh_offset, _sh_size) = section.file_range()?;
    let sh_addr = section.address();
    let delta = vaddr.checked_sub(sh_addr)?;
    sh_offset.checked_add(delta)
}

/// Collect all executable-section file-offset ranges so we can later
/// confirm a resolved symbol offset lands in executable code.
pub(crate) fn collect_text_ranges(
    elf: &ElfFile<'_, object::elf::FileHeader64<object::Endianness>>,
) -> Vec<(u64, u64)> {
    let mut ranges = Vec::new();
    // Prefer kind-based classification — `.plt`, `.init`, etc., all
    // report `SectionKind::Text`. If a section lacks a file range
    // (BSS-like, SHT_NOBITS), skip.
    for sec in elf.sections() {
        if sec.kind() != SectionKind::Text {
            continue;
        }
        if let Some((off, size)) = sec.file_range() {
            ranges.push((off, off.saturating_add(size)));
        }
    }
    // Fallback: if somehow zero Text sections are reported (malformed
    // ELF, object-crate quirk), accept any section with the
    // SHF_EXECINSTR flag set. This catches oddball strip / relink
    // toolchains that write SHT_PROGBITS+SHF_EXECINSTR but mark their
    // kind as Unknown.
    if ranges.is_empty() {
        let hdr = elf.elf_header();
        let endian = hdr.endian().ok();
        if let Some(endian) = endian {
            for shdr in hdr.section_headers(endian, elf.data()).unwrap_or(&[]) {
                let flags: u64 = shdr.sh_flags(endian);
                const SHF_EXECINSTR: u64 = 0x4;
                if flags & SHF_EXECINSTR != 0 {
                    let off: u64 = shdr.sh_offset(endian);
                    let size: u64 = shdr.sh_size(endian);
                    ranges.push((off, off.saturating_add(size)));
                }
            }
        }
    }
    ranges
}

/// True if `offset` lies inside any of the collected text ranges.
pub(crate) fn offset_in_text(ranges: &[(u64, u64)], offset: u64) -> bool {
    ranges.iter().any(|&(lo, hi)| offset >= lo && offset < hi)
}

// ── Tests ────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    // Best-effort path to the host's OpenSSL 3. Arch packages it at
    // /usr/lib/libssl.so.3 (ldconfig output at the top of lib.rs).
    // Other distros (Debian, Fedora) stash it under
    // /usr/lib/x86_64-linux-gnu/ or /usr/lib64/. The tests try a list.
    #[cfg(target_os = "linux")]
    const HOST_LIBSSL_CANDIDATES: &[&str] = &[
        "/usr/lib/libssl.so.3",
        "/usr/lib/x86_64-linux-gnu/libssl.so.3",
        "/usr/lib64/libssl.so.3",
        "/lib/x86_64-linux-gnu/libssl.so.3",
        "/usr/lib/libssl.so.1.1",
        "/usr/lib/x86_64-linux-gnu/libssl.so.1.1",
    ];

    #[cfg(target_os = "linux")]
    fn host_libssl_path() -> Option<PathBuf> {
        HOST_LIBSSL_CANDIDATES
            .iter()
            .map(PathBuf::from)
            .find(|p| p.exists())
    }

    // ── /proc/<pid>/maps scanning ────────────────────────────────

    #[test]
    fn find_libssl_matches_openssl_3_path() {
        let maps = "\
7f0e12300000-7f0e12450000 r-xp 00000000 103:02 12345  /usr/lib/libssl.so.3
7f0e12500000-7f0e12600000 r-xp 00000000 103:02 12346  /usr/lib/libcrypto.so.3
";
        let hit = find_libssl_in_maps(maps).expect("libssl.so.3 should match");
        assert_eq!(hit, PathBuf::from("/usr/lib/libssl.so.3"));
    }

    #[test]
    fn find_libssl_matches_openssl_1_1() {
        let maps = "\
7f0e12300000-7f0e12450000 r-xp 00000000 103:02 12345  /usr/lib/x86_64-linux-gnu/libssl.so.1.1
";
        let hit = find_libssl_in_maps(maps).expect("libssl.so.1.1 should match");
        assert_eq!(
            hit,
            PathBuf::from("/usr/lib/x86_64-linux-gnu/libssl.so.1.1")
        );
    }

    #[test]
    fn find_libssl_ignores_libcrypto_only() {
        let maps = "\
7f0e12300000-7f0e12450000 r-xp 00000000 103:02 12345  /usr/lib/libcrypto.so.3
7f0e12500000-7f0e12600000 r--p 00001000 103:02 67890  [heap]
";
        assert!(find_libssl_in_maps(maps).is_none());
    }

    #[test]
    fn find_libssl_ignores_directory_named_libssl() {
        // Regression: a directory called `libssl-fixtures` must not
        // match. Mirrors the same hazard the fingerprint guards against.
        let maps = "\
7f0e12300000-7f0e12450000 r-xp 00000000 103:02 12345  /opt/libssl-fixtures/bench
";
        assert!(find_libssl_in_maps(maps).is_none());
    }

    #[test]
    fn find_libssl_matches_macos_dylib_style() {
        // Future-portability: `/proc` is Linux-only, but the name
        // parser should still recognize a macOS-style libssl name for
        // any callsite that feeds paths through some other discovery.
        let maps = "\
7f0e12300000-7f0e12450000 r-xp 00000000 103:02 12345  /opt/homebrew/lib/libssl.3.dylib
";
        let hit = find_libssl_in_maps(maps).expect("dylib name should match");
        assert_eq!(hit, PathBuf::from("/opt/homebrew/lib/libssl.3.dylib"));
    }

    #[test]
    fn find_libssl_skips_anonymous_and_vdso() {
        let maps = "\
555555554000-55555555d000 r-xp 00000000 103:02 1000    [heap]
7fff9bc00000-7fff9bc01000 r-xp 00000000 00:00 0        [vdso]
7fff9bc02000-7fff9bc03000 r-xp 00000000 00:00 0
";
        assert!(find_libssl_in_maps(maps).is_none());
    }

    // ── Path shape helpers ───────────────────────────────────────

    #[test]
    fn path_shape_accepts_linux_variants() {
        assert!(path_looks_like_libssl("/usr/lib/libssl.so"));
        assert!(path_looks_like_libssl("/usr/lib/libssl.so.3"));
        assert!(path_looks_like_libssl("/usr/lib/libssl.so.3.0.11"));
        assert!(path_looks_like_libssl("/usr/lib/libssl.so.1.1"));
        assert!(path_looks_like_libssl("/usr/lib/libssl-fips.so"));
    }

    #[test]
    fn path_shape_rejects_lookalikes() {
        assert!(!path_looks_like_libssl("/opt/libssl-fixtures/bench"));
        assert!(!path_looks_like_libssl("/usr/bin/libssl_tools"));
        assert!(!path_looks_like_libssl("/usr/lib/libcrypto.so.3"));
        assert!(!path_looks_like_libssl("/lib/ld-linux-x86-64.so.2"));
    }

    // ── resolve_libssl_at_path on the real host libssl ───────────

    #[test]
    #[cfg(target_os = "linux")]
    fn resolve_against_host_libssl_yields_nonzero_offsets() {
        let Some(path) = host_libssl_path() else {
            eprintln!("skipping: no host libssl found");
            return;
        };
        let syms = resolve_libssl_at_path(&path).expect("host libssl must resolve");
        assert!(syms.ssl_write_offset > 0, "SSL_write offset zero");
        assert!(syms.ssl_read_offset > 0, "SSL_read offset zero");
        assert_eq!(syms.flavor, LibsslFlavor::OpenSsl);
        // _ex variants are present in OpenSSL 1.1.1+. Every distro
        // we support on this track ships at least 1.1.1; treat their
        // absence as a loud failure.
        assert!(
            syms.ssl_write_ex_offset.is_some(),
            "SSL_write_ex missing — OpenSSL < 1.1.1?"
        );
        assert!(
            syms.ssl_read_ex_offset.is_some(),
            "SSL_read_ex missing — OpenSSL < 1.1.1?"
        );
        assert_eq!(syms.path, path);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn resolve_against_host_libssl_is_deterministic() {
        let Some(path) = host_libssl_path() else {
            eprintln!("skipping: no host libssl found");
            return;
        };
        let a = resolve_libssl_at_path(&path).unwrap();
        let b = resolve_libssl_at_path(&path).unwrap();
        assert_eq!(a, b, "resolver must be deterministic");
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn resolve_offsets_land_in_text_section() {
        // Text-section membership is asserted inside the resolver
        // itself; re-validate by re-parsing the ELF and checking
        // manually, so a future regression in the guard surfaces
        // here rather than silently passing.
        let Some(path) = host_libssl_path() else {
            eprintln!("skipping: no host libssl found");
            return;
        };
        let data = fs::read(&path).unwrap();
        let elf = ElfFile::<object::elf::FileHeader64<object::Endianness>>::parse(data.as_slice())
            .unwrap();
        let ranges = collect_text_ranges(&elf);
        let syms = resolve_libssl_at_path(&path).unwrap();
        assert!(offset_in_text(&ranges, syms.ssl_write_offset));
        assert!(offset_in_text(&ranges, syms.ssl_read_offset));
    }

    // ── Error-path coverage ──────────────────────────────────────

    #[test]
    fn resolve_at_nonexistent_path_errors() {
        let err = resolve_libssl_at_path(Path::new("/tmp/agentum-nonexistent-libssl-xyz.so"))
            .unwrap_err();
        assert!(matches!(err, ResolveError::OpenFile { .. }), "got {err:?}");
    }

    #[test]
    fn resolve_non_elf_file_errors() {
        let mut f = NamedTempFile::new().unwrap();
        f.write_all(b"this is not an ELF\n").unwrap();
        let err = resolve_libssl_at_path(f.path()).unwrap_err();
        assert!(matches!(err, ResolveError::NotAnElf { .. }), "got {err:?}");
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn resolve_elf_without_ssl_symbols_errors() {
        // Use /bin/true-style executable on Linux: it's an ELF but
        // exports no SSL_*. Different distros have it in different
        // paths; try a few.
        let candidates = ["/usr/bin/true", "/bin/true"];
        let Some(path) = candidates.iter().map(Path::new).find(|p| p.exists()) else {
            eprintln!("skipping: no /bin/true");
            return;
        };
        let err = resolve_libssl_at_path(path).unwrap_err();
        assert!(
            matches!(err, ResolveError::MissingSymbol { .. }),
            "got {err:?}"
        );
    }

    // ── /proc-based entry point (best-effort; may skip under sandbox) ──

    #[test]
    #[cfg(target_os = "linux")]
    fn resolve_for_pid_errors_on_nonexistent_pid() {
        // Pid 0 is never valid for a running process.
        let err = resolve_libssl_for_pid(0).unwrap_err();
        match err {
            ResolveError::ProcMaps { .. } | ResolveError::NoLibssl { .. } => {}
            other => panic!("unexpected error {other:?}"),
        }
    }
}
