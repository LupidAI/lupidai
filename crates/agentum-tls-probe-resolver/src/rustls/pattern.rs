//! rustls pattern-fingerprint resolver.
//!
//! Symbol-table-free sibling of the symtab resolver. Covers the
//! one case the symtab resolver can't: binaries built with `strip = "symbols"`
//! (notably Codex's production Linux tarball, 188 MB, no `.symtab`).
//!
//! # The fingerprint
//!
//! `CommonState::buffer_plaintext`
//! (rustls 0.23) and `CommonState::send_some_plaintext` (0.21/0.22) both
//! begin their body with the inlined prologue of `perhaps_write_key_update`,
//! which implements `Option::take()` on a pinned-offset field:
//!
//! ```asm
//! mov    <field_offset>(%rdi), %<reg>     ; read queued_key_update_message
//! movabs $0x8000000000000000, %rax        ; 10 bytes — UNIQUE signature
//! mov    %rax, <field_offset>(%rdi)       ; poison-write the Option's niche
//! ```
//!
//! The 10-byte `movabs $0x8000000000000000, %rax` (`48 B8 00 00 00 00
//! 00 00 00 80`) is distinctive enough on its own that a bare scan
//! across the entire `.text` of Codex yields ≤5 matches in a 124 MB
//! section. Co-occurrence with the `mov %rax, <field>(%rdi)` store
//! within 16 bytes reduces that to 2 matches in the Codex binary (one
//! is `buffer_plaintext`, the other is `queue_tls_message` —
//! disambiguated by whether `rdx` was saved to a callee-saved register
//! in the prologue; 3-arg functions save `rdx`, 2-arg don't).
//!
//! # Field offsets (empirically verified)
//!
//! | rustls | `CommonState.queued_key_update_message` offset |
//! |---|---|
//! | 0.21.x | `0x118` |
//! | 0.22.x, 0.23.x | `0x308` |
//!
//! The resolver scans for BOTH offsets and reports which one matched.
//! Hitting 0x118 → rustls 0.21 (uses `send_some_plaintext`). Hitting
//! 0x308 → rustls 0.22 or 0.23 — symtab-free, so we can't distinguish
//! further, and return `V0_23` as the best guess (dominant case; 0.22
//! is rarely seen in 2026 production).
//!
//! # Scope
//!
//! **In scope:** x86_64 Linux ELF, any build profile including
//! `strip = "symbols"`.
//!
//! **Not in scope:** ARM64 (fingerprint pattern differs — no direct
//! equivalent of `movabs` in aarch64; deferred).

use std::fs;
use std::path::{Path, PathBuf};

use object::read::elf::ElfFile;
use object::{Object, ObjectSection, SectionKind};

use super::{ResolvedRustlsSymbol, RustlsResolveError, RustlsVersion};

/// Resolve `buffer_plaintext` / `send_some_plaintext` via the pattern
/// fingerprint at the given path.
pub fn resolve_by_pattern_at_path(path: &Path) -> Result<ResolvedRustlsSymbol, RustlsResolveError> {
    let data = fs::read(path).map_err(|e| RustlsResolveError::OpenFile {
        path: path.to_path_buf(),
        source: e,
    })?;
    parse_rustls_pattern_bytes(&data, path)
}

/// Resolve via pattern fingerprint in the given pid's main executable.
pub fn resolve_by_pattern_for_pid(pid: u32) -> Result<ResolvedRustlsSymbol, RustlsResolveError> {
    let exe_path = PathBuf::from(format!("/proc/{pid}/exe"));
    let canonical = fs::canonicalize(&exe_path).unwrap_or(exe_path);
    resolve_by_pattern_at_path(&canonical)
}

// ── Constants ────────────────────────────────────────────────────────

/// The 10-byte encoding of `movabs $0x8000000000000000, %rax`.
/// REX.W=0x48, opcode 0xB8+rax, then the 8-byte immediate LE.
/// This is the most distinctive part of the `Option::take()` niche
/// poison-write pattern, and the anchor we scan for.
const MOVABS_SIGN_BIT: [u8; 10] = [0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80];

/// Field offsets for `CommonState.queued_key_update_message`, in the
/// order we try them. 0x308 first since 0.22/0.23 dominates and
/// short-circuits the scan for any 0.23 binary.
const FIELD_OFFSETS: [(u32, RustlsVersion); 2] = [
    (0x308, RustlsVersion::V0_23),
    (0x118, RustlsVersion::V0_21Or022),
];

/// Max bytes between the `movabs` and the following
/// `mov %rax, <field>(%rdi)`. The real gap is 8 bytes (1 instruction
/// between them); we allow 24 to tolerate compiler-inserted debug
/// instrumentation or alternative register allocation.
const FORWARD_WINDOW: usize = 24;

/// Max bytes between the preceding `mov <field>(%rdi), <reg>` and the
/// `movabs`. Real gap in the disassembly is 7 bytes.
const BACKWARD_WINDOW: usize = 32;

/// Max bytes to walk back looking for a function prologue signature
/// (`push %rbp` = 0x55 preceded by a boundary marker).
const PROLOGUE_LOOKBACK: usize = 256;

// ── Core logic ───────────────────────────────────────────────────────

fn parse_rustls_pattern_bytes(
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

    // Collect all executable sections. Most ELFs have exactly one
    // `.text`, but static-pie musl binaries (Codex) may have
    // additional executable sections alongside. Scan all of them.
    let text_sections: Vec<(u64, Vec<u8>)> = elf
        .sections()
        .filter(|s| s.kind() == SectionKind::Text)
        .filter_map(|s| {
            let (off, _size) = s.file_range()?;
            let bytes = s.data().ok()?.to_vec();
            Some((off, bytes))
        })
        .collect();

    if text_sections.is_empty() {
        return Err(RustlsResolveError::NoTextSection {
            path: path.to_path_buf(),
        });
    }

    // Scan each executable section for the fingerprint. Collect every
    // candidate; disambiguate at the end.
    let mut hits: Vec<PatternHit> = Vec::new();
    for (sh_offset, text) in &text_sections {
        scan_section(text, *sh_offset, &mut hits);
    }

    if hits.is_empty() {
        return Err(RustlsResolveError::PatternNotFound {
            path: path.to_path_buf(),
        });
    }

    // Prefer 3-arg hits (that's the plaintext-carrying function).
    // If multiple 3-arg hits remain after filtering, return
    // MultipleMatches so the caller can decide.
    let three_arg_hits: Vec<&PatternHit> = hits.iter().filter(|h| h.three_arg).collect();
    let chosen = if three_arg_hits.len() == 1 {
        three_arg_hits[0].clone()
    } else if !three_arg_hits.is_empty() {
        return Err(RustlsResolveError::MultipleMatches {
            path: path.to_path_buf(),
            candidates: three_arg_hits
                .iter()
                .map(|h| {
                    format!(
                        "file_offset=0x{:x} field=0x{:x}",
                        h.fn_entry, h.field_offset
                    )
                })
                .collect(),
        });
    } else {
        // No 3-arg hit → the only hits are wrappers like
        // `queue_tls_message` which we don't want to attach to.
        // Surface the best 2-arg hit as MultipleMatches so the caller
        // can see what we found rather than just PatternNotFound.
        return Err(RustlsResolveError::MultipleMatches {
            path: path.to_path_buf(),
            candidates: hits
                .iter()
                .map(|h| {
                    format!(
                        "file_offset=0x{:x} field=0x{:x} 2-arg (not buffer_plaintext)",
                        h.fn_entry, h.field_offset
                    )
                })
                .collect(),
        });
    };

    Ok(ResolvedRustlsSymbol {
        path: path.to_path_buf(),
        version: chosen.version,
        demangled_symbol: format!(
            "[pattern-fingerprint @ pattern_offset=0x{:x} field=0x{:x}]",
            chosen.pattern_offset, chosen.field_offset
        ),
        file_offset: chosen.fn_entry,
        // Unknown without .eh_frame parsing; pattern path can't
        // cheaply compute. Callers who need the size for bounds
        // checking can walk forward from `file_offset` in the raw
        // binary.
        symbol_size: 0,
    })
}

#[derive(Debug, Clone)]
struct PatternHit {
    /// Byte offset in the ENTIRE FILE where the `movabs` anchor lives.
    pattern_offset: u64,
    /// Walked-back best-guess function entry (file offset).
    fn_entry: u64,
    /// Which `CommonState` field offset matched.
    field_offset: u32,
    /// Version implied by the field offset.
    version: RustlsVersion,
    /// True = prologue saved `rdx` to a callee-saved reg (3-arg
    /// calling convention = `buffer_plaintext`/`send_some_plaintext`).
    /// False = 2-arg (`queue_tls_message` etc.) — plaintext doesn't
    /// flow through these.
    three_arg: bool,
}

/// Walk `text_bytes`, hunt for `movabs $0x8000...` anchors, and
/// confirm each candidate against the surrounding pattern shape.
/// Matches append to `hits` with file offsets (not in-section offsets).
fn scan_section(text_bytes: &[u8], sh_offset: u64, hits: &mut Vec<PatternHit>) {
    // memchr would be nice but we need 10-byte window anchoring.
    // Linear scan is fine; 124 MB at ~4 GB/s is ~30 ms — one-shot.
    let mut i = 0usize;
    while i + MOVABS_SIGN_BIT.len() <= text_bytes.len() {
        if text_bytes[i..i + MOVABS_SIGN_BIT.len()] == MOVABS_SIGN_BIT {
            for (field, version) in FIELD_OFFSETS {
                if let Some(hit) = validate_candidate(text_bytes, i, field, version) {
                    hits.push(PatternHit {
                        pattern_offset: sh_offset + hit.pattern_offset as u64,
                        fn_entry: sh_offset + hit.fn_entry as u64,
                        field_offset: field,
                        version,
                        three_arg: hit.three_arg,
                    });
                    // One field-offset match per anchor is plenty; the
                    // two encodings differ so a single anchor can't
                    // match both 0x118 + 0x308 simultaneously.
                    break;
                }
            }
            // Skip past this anchor so we don't re-hit its suffix.
            i += MOVABS_SIGN_BIT.len();
        } else {
            i += 1;
        }
    }
}

struct LocalHit {
    pattern_offset: usize,
    fn_entry: usize,
    three_arg: bool,
}

fn validate_candidate(
    text: &[u8],
    movabs_at: usize,
    field_offset: u32,
    _version: RustlsVersion,
) -> Option<LocalHit> {
    // Expected forward instruction: `mov %rax, <field_offset>(%rdi)`.
    // Encoding: `48 89 87 <disp32>` (7 bytes). mod=10 reg=000 (rax)
    // rm=111 (rdi).
    let mut store_bytes = [0u8; 7];
    store_bytes[0] = 0x48;
    store_bytes[1] = 0x89;
    store_bytes[2] = 0x87;
    store_bytes[3..7].copy_from_slice(&field_offset.to_le_bytes());

    let forward_start = movabs_at + MOVABS_SIGN_BIT.len();
    let forward_end = std::cmp::min(
        text.len(),
        forward_start + FORWARD_WINDOW + store_bytes.len(),
    );
    let mut store_at: Option<usize> = None;
    if forward_end >= forward_start + store_bytes.len() {
        for j in forward_start..=(forward_end - store_bytes.len()) {
            if text[j..j + store_bytes.len()] == store_bytes {
                store_at = Some(j);
                break;
            }
        }
    }
    store_at?;

    // Backward instruction: `mov <field_offset>(%rdi), <reg>`.
    // Encoding: `48 8B <modrm> <disp32>` where modrm has mod=10,
    // rm=111 (rdi), reg=any. modrm byte = 10_XXX_111 = 0x87/0x8F/
    // 0x97/0x9F/0xA7/0xAF/0xB7/0xBF. Alternative REX prefix 0x4C is
    // for reg codes 8-15 (r8-r15).
    let backward_end = movabs_at;
    let backward_start = backward_end.saturating_sub(BACKWARD_WINDOW);
    let mut load_found = false;
    if backward_end >= backward_start + 7 {
        for j in backward_start..=(backward_end - 7) {
            let b0 = text[j];
            let b1 = text[j + 1];
            let b2 = text[j + 2];
            let disp_ok = text[j + 3..j + 7] == field_offset.to_le_bytes();
            if !disp_ok {
                continue;
            }
            // Opcode 0x8B (mov r/m64 → r64).
            if b1 != 0x8B {
                continue;
            }
            // REX.W = 0x48 (low 3 bits of reg in modrm); 0x4C also
            // valid for r8-r15 dest regs.
            if b0 != 0x48 && b0 != 0x4C {
                continue;
            }
            // ModR/M: mod=10 (top 2 bits = 10), rm=111 (bottom 3 = 7).
            if (b2 & 0b11_000_111) != 0b10_000_111 {
                continue;
            }
            load_found = true;
            break;
        }
    }
    if !load_found {
        return None;
    }

    // Best-guess function entry: walk back from the load point (which
    // is within a few bytes of the prologue tail) for a plausible
    // `push %rbp` (0x55) preceded by a function-boundary marker.
    let fn_entry = guess_fn_entry(text, movabs_at)?;

    // 3-arg / 2-arg discriminator: inside [fn_entry, movabs_at), look
    // for `mov %rdx, <callee-saved r8..r15>` = `49 89 D<4-7>` (r12-r15)
    // or `mov %rdx, %rbx` = `48 89 DA` / `mov %rdx, %rbp` = `48 89 D5`.
    let three_arg = has_rdx_save(&text[fn_entry..movabs_at]);

    Some(LocalHit {
        pattern_offset: movabs_at,
        fn_entry,
        three_arg,
    })
}

/// Walk back from `anchor` up to `PROLOGUE_LOOKBACK` bytes looking for
/// a plausible function entry. Heuristic: first 0x55 (push %rbp) whose
/// preceding byte is a function-boundary marker (0xC3 ret, 0xCC int3
/// pad, 0x90 nop) OR which is at byte 0 of `.text`.
fn guess_fn_entry(text: &[u8], anchor: usize) -> Option<usize> {
    let lo = anchor.saturating_sub(PROLOGUE_LOOKBACK);
    for i in (lo..anchor).rev() {
        if text[i] != 0x55 {
            continue;
        }
        if i == 0 {
            return Some(i);
        }
        let prev = text[i - 1];
        if matches!(prev, 0xC3 | 0xCC | 0x90) {
            return Some(i);
        }
    }
    None
}

/// True if `prologue` contains a `mov %rdx, <callee-saved-reg>`
/// encoding — signaling the function was called with 3 args (rdx is
/// the 3rd SysV arg). Caller saves rdx to rbx/rbp/r12/r13/r14/r15.
fn has_rdx_save(prologue: &[u8]) -> bool {
    for w in prologue.windows(3) {
        // mov %rdx, %rbx / %rbp: 48 89 D3 / 48 89 D5
        // mov %rdx, %r12..%r15: 49 89 D4 / D5 / D6 / D7
        if w[1] != 0x89 {
            continue;
        }
        let is_target = matches!(
            (w[0], w[2]),
            (0x48, 0xD3) | (0x48, 0xD5) | (0x49, 0xD4) | (0x49, 0xD5) | (0x49, 0xD6) | (0x49, 0xD7)
        );
        if is_target {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_file_returns_open_file_error() {
        match resolve_by_pattern_at_path(Path::new("/no/such/path.elf")).unwrap_err() {
            RustlsResolveError::OpenFile { .. } => {}
            e => panic!("expected OpenFile, got {e:?}"),
        }
    }

    #[test]
    fn non_elf_returns_not_an_elf() {
        use std::io::Write;
        use tempfile::NamedTempFile;
        let mut f = NamedTempFile::new().unwrap();
        f.write_all(b"definitely not an ELF").unwrap();
        f.flush().unwrap();
        match resolve_by_pattern_at_path(f.path()).unwrap_err() {
            RustlsResolveError::NotAnElf { .. } => {}
            e => panic!("expected NotAnElf, got {e:?}"),
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn host_bin_without_rustls_returns_pattern_not_found() {
        // Linux-only: macOS /bin/ls is Mach-O, not ELF, so the resolver
        // returns NotAnElf — orthogonal to what this test exercises.
        // /bin/ls doesn't link rustls — the movabs+store combo
        // shouldn't occur in its .text in the required 16-byte
        // window. PatternNotFound or MultipleMatches (unlikely false
        // positives) are both acceptable "not a rustls binary"
        // outcomes; only a Successful Ok(ResolvedRustlsSymbol) would
        // be a bug.
        let ls = Path::new("/bin/ls");
        if !ls.exists() {
            eprintln!("skip: /bin/ls not present");
            return;
        }
        match resolve_by_pattern_at_path(ls) {
            Err(RustlsResolveError::PatternNotFound { .. }) => {}
            Err(RustlsResolveError::MultipleMatches { .. }) => {}
            Ok(ok) => panic!("unexpected rustls-pattern match in /bin/ls: {ok:?}"),
            Err(e) => panic!("expected PatternNotFound or MultipleMatches, got {e:?}"),
        }
    }

    // ── Byte-level unit tests: construct synthetic .text arrays and
    //    validate the scanner recognizes the canonical pattern.

    /// Build a synthetic prologue + pattern for field offset 0x308 with
    /// a 3-arg signature. Layout:
    ///   [0x00] 0xC3                     ; boundary marker (prev fn ret)
    ///   [0x01] 0x55                     ; push %rbp          <- fn entry
    ///   [0x02] 0x41 0x57                ; push %r15
    ///   [0x04] 0x49 0x89 0xD7           ; mov %rdx, %r15     <- 3-arg marker
    ///   [0x07] 0x48 0x8B 0xAF 0x08 0x03 0x00 0x00  ; mov 0x308(%rdi), %rbp
    ///   [0x0e] 0x48 0xB8 ... 0x80       ; movabs $0x8000...,%rax (10 bytes)
    ///   [0x18] 0x48 0x89 0x87 0x08 0x03 0x00 0x00  ; mov %rax, 0x308(%rdi)
    ///   [0x1f] 0xC3                     ; terminating ret
    fn synthetic_three_arg_0x308() -> Vec<u8> {
        let mut v = Vec::new();
        v.push(0xC3); // boundary
        v.push(0x55); // push rbp (fn entry at index 1)
        v.extend_from_slice(&[0x41, 0x57]); // push r15
        v.extend_from_slice(&[0x49, 0x89, 0xD7]); // mov %rdx, %r15
        v.extend_from_slice(&[0x48, 0x8B, 0xAF, 0x08, 0x03, 0x00, 0x00]); // mov 0x308(%rdi), %rbp
        v.extend_from_slice(&MOVABS_SIGN_BIT);
        v.extend_from_slice(&[0x48, 0x89, 0x87, 0x08, 0x03, 0x00, 0x00]); // mov %rax, 0x308(%rdi)
        v.push(0xC3);
        v
    }

    #[test]
    fn scan_section_matches_synthetic_three_arg_0x308() {
        let bytes = synthetic_three_arg_0x308();
        let mut hits = Vec::new();
        scan_section(&bytes, 0x1000, &mut hits);
        assert_eq!(
            hits.len(),
            1,
            "expected exactly one hit, got {}",
            hits.len()
        );
        let h = &hits[0];
        assert_eq!(h.version, RustlsVersion::V0_23);
        assert_eq!(h.field_offset, 0x308);
        assert!(
            h.three_arg,
            "3-arg discriminator should fire on this synthetic"
        );
        assert_eq!(
            h.fn_entry,
            0x1000 + 1,
            "fn_entry should point at the push rbp byte"
        );
    }

    #[test]
    fn scan_section_detects_two_arg_absence_of_rdx_save() {
        // Same prologue, minus the `mov %rdx, %r15` instruction. The
        // scanner should still find the pattern but flag it 2-arg.
        let mut v = Vec::new();
        v.push(0xC3);
        v.push(0x55);
        v.extend_from_slice(&[0x41, 0x57]);
        // <no mov %rdx, ...>
        v.extend_from_slice(&[0x48, 0x8B, 0xAF, 0x08, 0x03, 0x00, 0x00]);
        v.extend_from_slice(&MOVABS_SIGN_BIT);
        v.extend_from_slice(&[0x48, 0x89, 0x87, 0x08, 0x03, 0x00, 0x00]);
        v.push(0xC3);
        let mut hits = Vec::new();
        scan_section(&v, 0, &mut hits);
        assert_eq!(hits.len(), 1);
        assert!(!hits[0].three_arg, "2-arg function shouldn't have rdx-save");
    }

    #[test]
    fn scan_section_matches_field_offset_0x118_as_v0_21() {
        // Build a 3-arg pattern with 0x118 instead of 0x308.
        let mut v = Vec::new();
        v.push(0xC3);
        v.push(0x55);
        v.extend_from_slice(&[0x49, 0x89, 0xD7]); // mov %rdx, %r15
        v.extend_from_slice(&[0x48, 0x8B, 0xAF, 0x18, 0x01, 0x00, 0x00]); // mov 0x118(%rdi), %rbp
        v.extend_from_slice(&MOVABS_SIGN_BIT);
        v.extend_from_slice(&[0x48, 0x89, 0x87, 0x18, 0x01, 0x00, 0x00]); // mov %rax, 0x118(%rdi)
        v.push(0xC3);
        let mut hits = Vec::new();
        scan_section(&v, 0, &mut hits);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].version, RustlsVersion::V0_21Or022);
        assert_eq!(hits[0].field_offset, 0x118);
        assert!(hits[0].three_arg);
    }

    #[test]
    fn scan_section_rejects_stray_movabs_without_store() {
        // A 0x8000...ULL movabs alone, with no following store.
        // Shouldn't match — no `mov %rax, <field>(%rdi)` follows.
        let mut v = Vec::new();
        v.extend_from_slice(&[0xC3, 0x55]);
        v.extend_from_slice(&MOVABS_SIGN_BIT);
        v.extend_from_slice(&[0x90; 32]); // NOP padding, no store
        v.push(0xC3);
        let mut hits = Vec::new();
        scan_section(&v, 0, &mut hits);
        assert!(
            hits.is_empty(),
            "movabs without store shouldn't fingerprint"
        );
    }

    #[test]
    fn scan_section_rejects_store_without_prior_load() {
        // Movabs + store, but NO preceding `mov <field>(%rdi), <reg>`.
        // The full pattern requires the read-then-write niche.
        let mut v = Vec::new();
        v.extend_from_slice(&[0xC3, 0x55]);
        v.extend_from_slice(&[0x90; 32]); // no load
        v.extend_from_slice(&MOVABS_SIGN_BIT);
        v.extend_from_slice(&[0x48, 0x89, 0x87, 0x08, 0x03, 0x00, 0x00]);
        v.push(0xC3);
        let mut hits = Vec::new();
        scan_section(&v, 0, &mut hits);
        assert!(
            hits.is_empty(),
            "store without prior load shouldn't fingerprint"
        );
    }

    #[test]
    fn rdx_save_detector_recognizes_r12_through_r15() {
        for low3 in 4u8..=7 {
            let prologue = [0x49, 0x89, 0xD0 | low3];
            assert!(
                has_rdx_save(&prologue),
                "should recognize mov %rdx, %r{} (encoding 49 89 {:02X})",
                low3 + 8,
                0xD0 | low3
            );
        }
    }

    #[test]
    fn rdx_save_detector_recognizes_rbx_and_rbp() {
        assert!(has_rdx_save(&[0x48, 0x89, 0xD3]), "mov %rdx, %rbx");
        assert!(has_rdx_save(&[0x48, 0x89, 0xD5]), "mov %rdx, %rbp");
    }

    #[test]
    fn rdx_save_detector_rejects_unrelated_mov() {
        // mov %rax, %rbx = 48 89 C3 — different src register, shouldn't match.
        assert!(!has_rdx_save(&[0x48, 0x89, 0xC3]));
        // mov %rdx, %rax = 48 89 D0 — src rdx but dest rax (caller-saved),
        // not a "save to callee-saved reg".
        assert!(!has_rdx_save(&[0x48, 0x89, 0xD0]));
    }
}
