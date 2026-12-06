//! P.2b.1 — rustls symbol resolver (symtab path).
//!
//! First link of the rustls-uprobe chain. Given a Rust binary that
//! statically links rustls, return the **file offset** of the function
//! that plaintext flows through on the way from user code into the
//! encryption pipeline:
//!
//! | rustls version | target symbol |
//! |---|---|
//! | 0.21.x, 0.22.x | `rustls::common_state::CommonState::send_some_plaintext` |
//! | 0.23.x         | `rustls::common_state::CommonState::buffer_plaintext` |
//!
//! These names are stable across minor rustls releases (confirmed in
//! `docs/sprints/P.2b-research.md` §3 for 0.21.12, 0.22.4, 0.23.37) and
//! survive `cargo build --release` for every profile we tested EXCEPT
//! `strip = "symbols"`. Binaries built with `strip = "symbols"` need
//! the pattern-fingerprint resolver (P.2b.2), which fingerprints the
//! first ~16 bytes of the function body instead of relying on a symbol
//! table.
//!
//! # Scope
//!
//! **In scope (P.2b.1):**
//! - rustls 0.21, 0.22, 0.23 on x86_64 Linux ELF binaries
//! - Debug, `release`, `release+lto-thin`, `release+lto-fat` profiles
//! - Static linking (every Rust binary, in practice)
//! - The `.symtab` + `.dynsym` tables — either is sufficient
//!
//! **Out of scope (deferred):**
//! - `strip = "symbols"` — empty symbol tables; see P.2b.2
//! - ARM64 — target symbol names are identical but needs its own
//!   fixture matrix; see P.2b.4
//! - Windows / macOS — not a target
//! - rustls 0.24+ — covered under P.2b.4 whenever it lands
//!
//! # Name demangling
//!
//! Rust monomorphized symbols live in the symbol table in their
//! mangled form (`_RN...` v0-scheme on rustc ≥ 1.84, legacy `_ZN...`
//! scheme pre-1.84). `rustc-demangle` handles both schemes uniformly.
//! We match by substring on the DEMANGLED name (`CommonState::buffer_plaintext`)
//! so a future rustls that moves the function within the crate (e.g.
//! into a sub-module) would still match as long as the final
//! `::CommonState::buffer_plaintext` suffix is preserved.
//!
//! # Ambiguity
//!
//! On rustls 0.23 there is exactly one `CommonState::buffer_plaintext`
//! across all tested fixtures. On 0.21/0.22, `send_some_plaintext`
//! appears once. If multiple matches show up we return
//! [`RustlsResolveError::MultipleMatches`] with the candidate list so
//! the caller can either pick one heuristically (future resolver)
//! or bail.
//!
//! # Latency
//!
//! One-shot at attach time, like the libssl resolver. A 20 MB Rust
//! binary's symbol walk takes ~5 ms on cold cache, ~1 ms warm. We
//! parse the ELF once per `resolve_rustls_at_path` call; no caching
//! in this crate.

/// P.2b.2 — pattern-fingerprint resolver. Used when the symtab is
/// stripped (e.g. Codex's production binary). Module-scoped so the
/// symtab + pattern implementations share types (`RustlsVersion`,
/// `ResolvedRustlsSymbol`, `RustlsResolveError`) without duplicating
/// them.
pub mod pattern;

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use object::read::elf::ElfFile;
use object::{Object, ObjectSymbol};
use thiserror::Error;

use crate::{collect_text_ranges, offset_in_text, symbol_file_offset};

/// Which rustls major-line the binary links against, inferred from
/// which target symbol we matched. Drives the BPF program selection
/// in P.2b.3 since the CommonState field offsets differ per major:
/// `0x118` on 0.21, `0x308` on 0.22/0.23.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RustlsVersion {
    /// rustls 0.21 or 0.22 — target is `send_some_plaintext`.
    V0_21Or022,
    /// rustls 0.23 — target is `buffer_plaintext`.
    V0_23,
}

/// Successfully resolved rustls hook target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedRustlsSymbol {
    /// Path the symbol was resolved against.
    pub path: PathBuf,
    /// rustls major-line (0.21/0.22 vs 0.23) inferred from the match.
    pub version: RustlsVersion,
    /// Demangled symbol name that matched. Always contains the target
    /// substring; kept for telemetry + disambiguation logs.
    pub demangled_symbol: String,
    /// File offset of the function's first instruction, ready to feed
    /// into `aya::UProbe::attach(offset = file_offset, fn_name = None, ...)`.
    pub file_offset: u64,
    /// Byte size of the function body. Useful for sanity-checking
    /// against `perhaps_write_key_update`-inlining assumptions in
    /// P.2b.2, and for prologue bounds when parsing instructions.
    pub symbol_size: u64,
}

/// Failure modes of the rustls resolver.
#[derive(Debug, Error)]
pub enum RustlsResolveError {
    /// File couldn't be opened.
    #[error("open {path}: {source}")]
    OpenFile {
        /// Path we tried to open.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },

    /// File exists but isn't an ELF.
    #[error("{path} is not an ELF object: {reason}")]
    NotAnElf {
        /// Path we tried to parse.
        path: PathBuf,
        /// Human-readable parse-failure reason from `object`.
        reason: String,
    },

    /// ELF has no symbol table at all (`strip = "symbols"`). The
    /// P.2b.2 pattern-fingerprint resolver is the path for this case.
    #[error("{path}: no symbol table (strip = symbols); needs pattern-fingerprint resolver")]
    NoSymtab {
        /// Path we parsed.
        path: PathBuf,
    },

    /// ELF has a symbol table but none of the rustls target names
    /// appear in it. Either the binary doesn't link rustls, or rustls
    /// was renamed, or the binary is a different version than the
    /// resolver knows about.
    #[error("{path}: no rustls target symbol (buffer_plaintext / send_some_plaintext) in symtab")]
    NoTarget {
        /// Path we parsed.
        path: PathBuf,
    },

    /// Multiple symbols match the target substring. Shouldn't happen
    /// in practice (per the P.2b research doc) but the caller may
    /// want to branch on it rather than pick a silent winner.
    #[error("{path}: {} rustls target candidates; caller must disambiguate", .candidates.len())]
    MultipleMatches {
        /// Path we parsed.
        path: PathBuf,
        /// Demangled names of all candidates.
        candidates: Vec<String>,
    },

    /// The resolved symbol's offset doesn't land in an executable
    /// section. Same defensive check the libssl resolver uses.
    #[error("{path}: symbol {symbol} at 0x{offset:x} lies outside any executable section")]
    SymbolNotInText {
        /// Path we parsed.
        path: PathBuf,
        /// Demangled name that failed the text-bounds check.
        symbol: String,
        /// The bad offset.
        offset: u64,
    },

    /// Pattern-resolver path: no executable text section in the ELF.
    /// Defensive — an ELF without any `SectionKind::Text` can't be a
    /// Rust binary in any meaningful sense.
    #[error("{path}: no executable text section found")]
    NoTextSection {
        /// Path we parsed.
        path: PathBuf,
    },

    /// Pattern-resolver path: the rustls `buffer_plaintext` /
    /// `send_some_plaintext` fingerprint doesn't appear anywhere in
    /// `.text`. Either the binary doesn't link rustls, or a future
    /// rustls release refactored the function and lost the distinctive
    /// `queued_key_update_message` niche pattern.
    #[error("{path}: rustls fingerprint pattern not found in .text (fields tried: 0x118, 0x308)")]
    PatternNotFound {
        /// Path we parsed.
        path: PathBuf,
    },
}

/// Resolve the rustls plaintext entry function at the given on-disk path.
pub fn resolve_rustls_at_path(path: &Path) -> Result<ResolvedRustlsSymbol, RustlsResolveError> {
    let data = fs::read(path).map_err(|e| RustlsResolveError::OpenFile {
        path: path.to_path_buf(),
        source: e,
    })?;
    parse_rustls_bytes(&data, path)
}

/// Resolve the rustls plaintext entry function in the given pid's
/// main executable. Rust binaries link rustls statically, so we look
/// at `/proc/<pid>/exe` — no shared-library scan needed.
pub fn resolve_rustls_for_pid(pid: u32) -> Result<ResolvedRustlsSymbol, RustlsResolveError> {
    let exe_path = PathBuf::from(format!("/proc/{pid}/exe"));
    // `/proc/<pid>/exe` is a magic symlink; following it via `fs::read`
    // works fine and gives us the file bytes. Resolving the path
    // canonically (e.g. for logging) would follow the symlink.
    let canonical = fs::canonicalize(&exe_path).unwrap_or(exe_path);
    resolve_rustls_at_path(&canonical)
}

/// Resolve with symtab-first + pattern fallback. This is the
/// production entry point callers should prefer: it tries the
/// deterministic symtab path first (5 ms on a 20 MB binary) and only
/// falls back to the ~30 ms pattern scan when the symbol table is
/// stripped. `NoTarget` + other symtab errors do NOT trigger fallback
/// — those errors are actionable (wrong binary) and the pattern scan
/// wouldn't help anyway.
pub fn resolve_with_fallback(path: &Path) -> Result<ResolvedRustlsSymbol, RustlsResolveError> {
    match resolve_rustls_at_path(path) {
        Err(RustlsResolveError::NoSymtab { .. }) => pattern::resolve_by_pattern_at_path(path),
        other => other,
    }
}

/// Same, for a pid.
pub fn resolve_with_fallback_for_pid(pid: u32) -> Result<ResolvedRustlsSymbol, RustlsResolveError> {
    match resolve_rustls_for_pid(pid) {
        Err(RustlsResolveError::NoSymtab { .. }) => pattern::resolve_by_pattern_for_pid(pid),
        other => other,
    }
}

/// Target substrings we search for in the demangled symbol table,
/// ordered by specificity. First match wins per call. `CommonState::`
/// prefix is part of every match so a future rustls that keeps the
/// function but moves the trait impl won't silently false-match on
/// an unrelated `buffer_plaintext` somewhere else in the dependency
/// tree.
const TARGET_V0_23: &str = "CommonState::buffer_plaintext";
const TARGET_V0_21_22: &str = "CommonState::send_some_plaintext";

fn parse_rustls_bytes(
    data: &[u8],
    path: &Path,
) -> Result<ResolvedRustlsSymbol, RustlsResolveError> {
    let elf =
        ElfFile::<object::elf::FileHeader64<object::Endianness>>::parse(data).map_err(|e| {
            RustlsResolveError::NotAnElf {
                path: path.to_path_buf(),
                reason: e.to_string(),
            }
        })?;

    let text_ranges = collect_text_ranges(&elf);

    // Walk `.symtab` first, then `.dynsym`. `.symtab` is where rustls
    // internal monomorphized symbols live; `.dynsym` is normally
    // rustls-unaware (rustls is static-linked, not dyn-exported) but
    // we scan it too for oddball builds with a `#[no_mangle]` shim.
    //
    // We track `.symtab` emptiness explicitly — `strip = "symbols"`
    // removes `.symtab` entirely while keeping `.dynsym` (libc
    // imports), so a Vec of dynsym-only libc imports must NOT count
    // as "has symtab". That distinction is what lets us return
    // `NoSymtab` (caller should try P.2b.2's pattern-fingerprint
    // resolver) vs `NoTarget` (has symtab but rustls isn't in it).
    let mut v023_hits: Vec<(String, u64, u64)> = Vec::new();
    let mut v021_22_hits: Vec<(String, u64, u64)> = Vec::new();
    let symtab_count = elf.symbols().count();

    for sym in elf.symbols().chain(elf.dynamic_symbols()) {
        let raw = match sym.name() {
            Ok(n) if !n.is_empty() => n,
            _ => continue,
        };
        // `rustc-demangle` accepts mangled + non-mangled input; non-
        // mangled falls through unchanged. `{:#}` format flag drops
        // the hash suffix (`::h1a2b3c4d5e6f7890`) that would otherwise
        // break substring matches.
        let demangled = format!("{:#}", rustc_demangle::demangle(raw));
        let matched_version = if demangled.contains(TARGET_V0_23) {
            Some(RustlsVersion::V0_23)
        } else if demangled.contains(TARGET_V0_21_22) {
            Some(RustlsVersion::V0_21Or022)
        } else {
            None
        };
        let Some(version) = matched_version else {
            continue;
        };
        // Compute the file offset + symbol size. `sym.address()` is a
        // virtual address inside the section; `symbol_file_offset`
        // maps it back to the on-disk offset via the containing
        // section's (sh_offset, sh_addr). `sym.size()` is the byte
        // size recorded in the symbol table — always accurate for
        // Rust functions emitted by rustc (even after LTO), since
        // LLVM emits ST_Function entries with the final linked size.
        let Some(file_off) = symbol_file_offset(&elf, sym.section_index(), sym.address()) else {
            continue;
        };
        match version {
            RustlsVersion::V0_23 => v023_hits.push((demangled, file_off, sym.size())),
            RustlsVersion::V0_21Or022 => v021_22_hits.push((demangled, file_off, sym.size())),
        }
    }

    if symtab_count == 0 && v023_hits.is_empty() && v021_22_hits.is_empty() {
        return Err(RustlsResolveError::NoSymtab {
            path: path.to_path_buf(),
        });
    }

    // Prefer the 0.23 match if both appear — that's the shipped
    // rustls major and the 0.21/0.22 name shouldn't be present in a
    // 0.23 binary. If both truly coexist (pathological: two rustls
    // majors vendored into the same binary), 0.23 wins as the newer.
    let (version, chosen) = if !v023_hits.is_empty() {
        (RustlsVersion::V0_23, v023_hits)
    } else if !v021_22_hits.is_empty() {
        (RustlsVersion::V0_21Or022, v021_22_hits)
    } else {
        return Err(RustlsResolveError::NoTarget {
            path: path.to_path_buf(),
        });
    };

    if chosen.len() > 1 {
        return Err(RustlsResolveError::MultipleMatches {
            path: path.to_path_buf(),
            candidates: chosen.into_iter().map(|(n, _, _)| n).collect(),
        });
    }

    let (demangled_symbol, file_offset, symbol_size) = chosen.into_iter().next().unwrap();

    if !offset_in_text(&text_ranges, file_offset) {
        return Err(RustlsResolveError::SymbolNotInText {
            path: path.to_path_buf(),
            symbol: demangled_symbol,
            offset: file_offset,
        });
    }

    Ok(ResolvedRustlsSymbol {
        path: path.to_path_buf(),
        version,
        demangled_symbol,
        file_offset,
        symbol_size,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_file_returns_open_file_error() {
        match resolve_rustls_at_path(Path::new("/no/such/path/definitely.elf")).unwrap_err() {
            RustlsResolveError::OpenFile { .. } => {}
            e => panic!("expected OpenFile, got {e:?}"),
        }
    }

    #[test]
    fn non_elf_returns_not_an_elf() {
        use std::io::Write;
        use tempfile::NamedTempFile;

        let mut f = NamedTempFile::new().unwrap();
        f.write_all(b"this is not an ELF").unwrap();
        f.flush().unwrap();

        match resolve_rustls_at_path(f.path()).unwrap_err() {
            RustlsResolveError::NotAnElf { .. } => {}
            e => panic!("expected NotAnElf, got {e:?}"),
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn host_binary_with_no_rustls_returns_no_target() {
        // `/bin/ls` exists on every Linux host + has a symtab (rarely
        // stripped on dev machines), but doesn't link rustls.
        // Skip silently on hosts where /bin/ls isn't present.
        // Linux-only: macOS /bin/ls is Mach-O, not ELF, so the resolver
        // returns NotAnElf — orthogonal to what this test exercises.
        let ls = Path::new("/bin/ls");
        if !ls.exists() {
            eprintln!("skip: /bin/ls not present");
            return;
        }
        let data = std::fs::read(ls).unwrap();
        // If the distro ships stripped coreutils (some minimal
        // containers do), the resolver returns NoSymtab — both
        // outcomes are acceptable "not rustls" results.
        match parse_rustls_bytes(&data, ls) {
            Err(RustlsResolveError::NoTarget { .. }) => {}
            Err(RustlsResolveError::NoSymtab { .. }) => {}
            Ok(ok) => panic!("unexpected rustls match in /bin/ls: {ok:?}"),
            Err(e) => panic!("expected NoTarget or NoSymtab, got {e:?}"),
        }
    }

    #[test]
    fn demangled_substring_match_recognizes_v0_23_name() {
        // Legacy-scheme mangled symbol:
        //   _ZN<len>rustls<len>common_state<len>CommonState<len>buffer_plaintext<hash>E
        // {:#} format drops the trailing ::h<hash> segment so our
        // substring match fires on the clean path. A future rustc
        // that reshuffles the demangled spelling would silently break
        // resolution — this test guards that.
        let mangled = "_ZN6rustls12common_state11CommonState16buffer_plaintext17h0123456789abcdefE";
        let demangled = format!("{:#}", rustc_demangle::demangle(mangled));
        assert!(
            demangled.contains(TARGET_V0_23),
            "expected substring `{TARGET_V0_23}` in demangled `{demangled}`"
        );
    }

    #[test]
    fn demangled_substring_match_recognizes_v0_21_22_name() {
        let mangled =
            "_ZN6rustls12common_state11CommonState19send_some_plaintext17h0123456789abcdefE";
        let demangled = format!("{:#}", rustc_demangle::demangle(mangled));
        assert!(
            demangled.contains(TARGET_V0_21_22),
            "expected substring `{TARGET_V0_21_22}` in demangled `{demangled}`"
        );
    }
}
