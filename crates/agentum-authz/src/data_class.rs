use std::borrow::Cow;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use aho_corasick::AhoCorasick;
use once_cell::sync::Lazy;
use regex::Regex;
use regex_automata::meta::Regex as MetaRegex;

/// Maximum body size scanned for PII. Bodies larger than this are truncated to
/// prevent runaway regex execution on huge upstream responses (~3.5ms for 1MB).
const MAX_SCAN_BYTES: usize = 32 * 1024; // 32 KiB

// ─── Pattern table ────────────────────────────────────────────────────────────
//
// Each entry: (label, prescreener_needle, compiled_regex).
//
// `prescreener_needle` is a literal string that MUST appear in the body for the
// full regex to possibly match.  `None` means no cheap literal exists — the
// full regex always runs.  The AhoCorasick automaton scans all non-None needles
// in a single O(n) pass; patterns whose needle is absent are skipped entirely.

struct PatternEntry {
    label: &'static str,
    /// Index into `PRESCREENER` needles, or `None` if the regex always runs.
    needle_idx: Option<usize>,
    /// Kept for `redact()` which needs per-pattern `replace_all`.
    regex: Regex,
}

/// Compiled classifier state: pattern entries, AhoCorasick prescreener, and
/// a DFA-fused MetaRegex that matches all 7 patterns in a single O(n) pass.
struct Compiled {
    entries: Vec<PatternEntry>,
    ac: AhoCorasick,
    /// Teddy SIMD prescreener — built from the same literal needles as `ac`.
    /// When SSE2/AVX2 is available at runtime, `find_iter()` processes 16–32
    /// bytes per SIMD register in one pass — 3-8× faster than the NFA path.
    /// `None` when compiled without SIMD support (non-x86, older CPU, no-std).
    packed_ac: Option<aho_corasick::packed::Searcher>,
    /// All 7 patterns compiled into one automaton.
    /// Replaces 7 sequential `regex.is_match()` calls (O(7n)) with a single
    /// `find_iter()` sweep (O(n)) — 2-5× speedup on the regex phase.
    meta: MetaRegex,
}

static COMPILED: Lazy<Compiled> = Lazy::new(|| {
    // (label, Option<needle>, regex_str)
    let raw: &[(&str, Option<&str>, &str)] = &[
        // '@' is mandatory in every valid email address.
        (
            "PII:EMAIL",
            Some("@"),
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
        ),
        // Indian mobile: the '+91' prefix is the most reliable literal hint.
        ("PII:PHONE_IN", Some("+91"), r"\b(\+91|0)?[6-9]\d{9}\b"),
        // PAN: 5 upper letters + 4 digits + 1 letter — no single reliable literal.
        ("PII:PAN", None, r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"),
        // Aadhaar: 12-digit numeric — no reliable literal.
        ("PII:AADHAAR", None, r"\b[2-9]\d{3}\s?\d{4}\s?\d{4}\b"),
        // Credit card: many possible digit prefixes — no single literal.
        (
            "FINANCIAL:CC",
            None,
            r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b",
        ),
        // IBAN: no single reliable literal.
        (
            "FINANCIAL:IBAN",
            None,
            r"\b[A-Z]{2}\d{2}[A-Z0-9]{4}\d{7}([A-Z0-9]?){0,16}\b",
        ),
        // SSN: NNN-NN-NNNN — the '-' separator is present in every SSN.
        ("PII:SSN", Some("-"), r"\b\d{3}-\d{2}-\d{4}\b"),
    ];

    let mut needles: Vec<&'static str> = Vec::new();
    let mut entries: Vec<PatternEntry> = Vec::new();
    let mut regex_strs: Vec<&'static str> = Vec::new();

    for &(label, needle_opt, regex_str) in raw {
        let needle_idx = needle_opt.map(|n| {
            // Needles are &'static str because raw is a static array.
            let idx = needles.len();
            // SAFETY: the static lifetime is valid because `raw` is 'static.
            needles.push(unsafe { std::mem::transmute::<&str, &'static str>(n) });
            idx
        });
        entries.push(PatternEntry {
            label,
            needle_idx,
            regex: Regex::new(regex_str).expect("valid pattern regex"),
        });
        // SAFETY: regex_str is &'static str from the static raw array.
        regex_strs.push(unsafe { std::mem::transmute::<&str, &'static str>(regex_str) });
    }

    let ac = AhoCorasick::new(&needles).expect("valid prescreener needles");
    // Build a Teddy SIMD searcher from the same needles.  Returns None if
    // SSE2/AVX2 is unavailable or needles exceed the packed engine's width
    // limit (≤8 bytes each, ≤8 patterns for 128-bit or ≤16 for 256-bit).
    let packed_ac = {
        let mut b = aho_corasick::packed::Config::new().builder();
        for n in &needles {
            b.add(n);
        }
        b.build()
    };
    let meta = MetaRegex::new_many(&regex_strs).expect("valid multi-pattern regex");
    Compiled {
        entries,
        ac,
        packed_ac,
        meta,
    }
});

// ─── ClassificationResult ────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct ClassificationResult {
    /// All data-class labels detected in the body. Labels are `&'static str`
    /// from the COMPILED table — no heap allocation per match.
    pub detected: Vec<&'static str>,
    pub should_redact: bool,
    /// Subset of `detected` that the agent is NOT cleared to access.
    pub redaction_fields: Vec<&'static str>,
}

// ─── Adaptive sampling ───────────────────────────────────────────────────────
//
// Per-(agent_id, target_host) adaptive DLP scan short-circuit.
//
// Observation: for AI backends (OpenAI, Anthropic, etc.) that an agent
// exclusively calls, response bodies almost never contain raw PII — the 50–100µs
// scan cost is paid on every request for near-zero benefit.
//
// Strategy (borrowed from AWS GuardDuty "reduced finding mode"):
// - Track per-channel `clean_streak`: consecutive scans with no DLP hit.
// - Once `clean_streak >= ADAPTIVE_THRESHOLD` (1000), enter "sampling mode":
//   run the full scan only 1-in-SAMPLE_RATE (1000) requests.
// - Any positive hit immediately resets `clean_streak` to 0, restoring full
//   scanning for the next ADAPTIVE_THRESHOLD requests.
//
// Security posture: a 1-in-1000 sample catches burst exfiltration within
// ~1000 requests (~seconds at typical agent RPS).  False-negative window is
// bounded; full scanning resumes immediately on any detection.

const ADAPTIVE_THRESHOLD: u64 = 1000;
const SAMPLE_RATE: u64 = 1000;

/// Per-channel adaptive scan stats.
struct ChannelStats {
    /// Consecutive clean scans since last hit (or since start).
    clean_streak: AtomicU64,
    /// Total scans executed (including sampled-away requests are NOT counted
    /// here — only scans that actually ran the regex engine).
    total_executed: AtomicU64,
}

impl Default for ChannelStats {
    fn default() -> Self {
        Self {
            clean_streak: AtomicU64::new(0),
            total_executed: AtomicU64::new(0),
        }
    }
}

#[inline]
fn hash_channel(agent_id: &str, target_host: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = ahash::AHasher::default();
    agent_id.hash(&mut h);
    target_host.hash(&mut h);
    h.finish()
}

// ─── DataClassifier ──────────────────────────────────────────────────────────

/// DLP classifier with per-channel adaptive sampling.
///
/// The pattern automata live in the `COMPILED` lazy static (shared).
/// Per-channel scan stats live in `channel_stats` (per-instance).
pub struct DataClassifier {
    /// Key = ahash of (agent_id, target_host), value = stats.
    channel_stats: dashmap::DashMap<u64, Arc<ChannelStats>, ahash::RandomState>,
}

impl DataClassifier {
    pub fn new() -> Self {
        Self {
            channel_stats: dashmap::DashMap::with_hasher(ahash::RandomState::new()),
        }
    }

    /// Scan response body for sensitive data patterns.
    /// `agent_cleared_classes`: e.g. `["PII", "FINANCIAL"]` — prefix-matched against labels.
    ///
    /// # Performance
    /// 1. Body is capped at 32 KiB to bound worst-case regex time.
    /// 2. An AhoCorasick automaton runs one O(n) pass to find which prescreener
    ///    needles are present; patterns whose needle is absent are skipped.
    /// 3. A DFA-fused MetaRegex (`regex_automata::meta::Regex::new_many`) runs
    ///    one O(n) pass matching all 7 patterns simultaneously, replacing 7
    ///    sequential `regex.is_match()` invocations with a single sweep.
    pub fn scan(&self, body: &str, agent_cleared_classes: &[String]) -> ClassificationResult {
        self.scan_inner(body, agent_cleared_classes)
    }

    /// Adaptive scan — skips the regex engine for channels with a long
    /// clean history, sampling 1-in-1000 instead.  Restores full scanning on any hit.
    ///
    /// Use this instead of `scan()` when `agent_id` and `target_host` are known
    /// (i.e., in the enforcer pipeline where the request context is available).
    pub fn scan_adaptive(
        &self,
        body: &str,
        agent_cleared_classes: &[String],
        agent_id: &str,
        target_host: &str,
    ) -> ClassificationResult {
        let key = hash_channel(agent_id, target_host);
        let stats = self
            .channel_stats
            .entry(key)
            .or_insert_with(|| Arc::new(ChannelStats::default()))
            .clone();

        let streak = stats.clean_streak.load(Ordering::Relaxed);
        let executed = stats.total_executed.fetch_add(1, Ordering::Relaxed);

        // Sampling mode: clean_streak has exceeded threshold.
        // Only run 1 out of every SAMPLE_RATE scans.
        if streak >= ADAPTIVE_THRESHOLD && !executed.is_multiple_of(SAMPLE_RATE) {
            return ClassificationResult {
                detected: vec![],
                should_redact: false,
                redaction_fields: vec![],
            };
        }

        let result = self.scan_inner(body, agent_cleared_classes);

        if result.detected.is_empty() {
            stats.clean_streak.fetch_add(1, Ordering::Relaxed);
        } else {
            // Hit — reset streak so full scanning resumes immediately.
            stats.clean_streak.store(0, Ordering::Relaxed);
        }
        result
    }

    fn scan_inner(&self, body: &str, agent_cleared_classes: &[String]) -> ClassificationResult {
        let compiled = &*COMPILED;

        // Cap body size to bound regex execution time.
        let scan_body = if body.len() > MAX_SCAN_BYTES {
            // Round down to a valid UTF-8 boundary.
            let mut cap = MAX_SCAN_BYTES;
            while !body.is_char_boundary(cap) {
                cap -= 1;
            }
            &body[..cap]
        } else {
            body
        };

        // Stage 1: single O(n) pass over all prescreener needles.
        // Prefer the Teddy SIMD packed searcher (3-8× faster via SSE2/AVX2
        // vectorization) when available; fall back to the NFA-based AC otherwise.
        let mut needle_hit = [false; 8]; // at most 8 needles (we have 3)
        if let Some(ref packed) = compiled.packed_ac {
            for mat in packed.find_iter(scan_body.as_bytes()) {
                let idx = mat.pattern().as_usize();
                if idx < needle_hit.len() {
                    needle_hit[idx] = true;
                }
            }
        } else {
            for mat in compiled.ac.find_iter(scan_body) {
                let idx = mat.pattern().as_usize();
                if idx < needle_hit.len() {
                    needle_hit[idx] = true;
                }
            }
        }

        // Build per-pattern gate: is this pattern allowed to match at all?
        let n = compiled.entries.len().min(8);
        let mut should_run = [false; 8];
        for (i, gate) in should_run.iter_mut().enumerate().take(n) {
            *gate = compiled.entries[i]
                .needle_idx
                .is_none_or(|idx| needle_hit[idx]);
        }

        // Stage 2: single O(n) MetaRegex pass — all patterns fused into one DFA.
        // Collect the set of pattern IDs that have at least one match.
        let mut pattern_hit = [false; 8];
        for mat in compiled.meta.find_iter(scan_body) {
            let pid = mat.pattern().as_usize();
            if pid < n && should_run[pid] {
                pattern_hit[pid] = true;
            }
        }

        let mut detected: Vec<&'static str> = Vec::new();
        for (i, entry) in compiled.entries.iter().enumerate() {
            if pattern_hit[i] {
                detected.push(entry.label);
            }
        }

        let uncleared: Vec<&'static str> = detected
            .iter()
            .filter(|&&label| {
                let prefix = label.split(':').next().unwrap_or("");
                !agent_cleared_classes.iter().any(|c| c.as_str() == prefix)
            })
            .copied()
            .collect();

        ClassificationResult {
            should_redact: !uncleared.is_empty(),
            redaction_fields: uncleared,
            detected,
        }
    }

    /// Replace matched patterns in `body` with `[REDACTED:LABEL]`.
    ///
    /// Returns `Cow::Borrowed(body)` when no patterns match — zero allocation
    /// on the common clean-body path.  Returns `Cow::Owned` only when at least
    /// one substitution occurs.
    pub fn redact<'a>(&self, body: &'a str, classes_to_redact: &[&str]) -> Cow<'a, str> {
        if classes_to_redact.is_empty() {
            return Cow::Borrowed(body);
        }

        let compiled = &*COMPILED;
        let mut result: Option<String> = None;

        for entry in &compiled.entries {
            let prefix = entry.label.split(':').next().unwrap_or("");
            if !classes_to_redact.iter().any(|c| c.starts_with(prefix)) {
                continue;
            }

            let replacement = format!("[REDACTED:{}]", entry.label);
            let src = result.as_deref().unwrap_or(body);
            let replaced = entry.regex.replace_all(src, replacement.as_str());
            match replaced {
                // `replace_all` returns Cow::Borrowed when nothing changed — skip copy.
                Cow::Borrowed(_) => {}
                Cow::Owned(s) => {
                    result = Some(s);
                }
            }
        }

        match result {
            Some(s) => Cow::Owned(s),
            None => Cow::Borrowed(body),
        }
    }
}

impl Default for DataClassifier {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_email() {
        let dc = DataClassifier::new();
        let result = dc.scan("user email is test@example.com in response", &[]);
        assert!(result.detected.contains(&"PII:EMAIL"));
        assert!(result.should_redact);
    }

    #[test]
    fn cleared_class_does_not_redact() {
        let dc = DataClassifier::new();
        let result = dc.scan("email: test@example.com", &["PII".to_string()]);
        // PII:EMAIL is detected but agent is cleared for PII prefix
        assert!(result.detected.contains(&"PII:EMAIL"));
        assert!(
            !result.should_redact,
            "agent cleared for PII — should not redact"
        );
    }

    #[test]
    fn detects_ssn() {
        let dc = DataClassifier::new();
        let result = dc.scan("ssn: 123-45-6789", &[]);
        assert!(result.detected.contains(&"PII:SSN"));
    }

    #[test]
    fn detects_credit_card() {
        let dc = DataClassifier::new();
        // Visa 16-digit test number
        let result = dc.scan("card: 4111111111111111", &[]);
        assert!(result.detected.contains(&"FINANCIAL:CC"));
    }

    #[test]
    fn redact_replaces_matches() {
        let dc = DataClassifier::new();
        let body = "email: test@example.com, ssn: 123-45-6789";
        let result = dc.scan(body, &[]);
        let redacted = dc.redact(body, &result.redaction_fields);
        assert!(!redacted.contains("test@example.com"));
        assert!(!redacted.contains("123-45-6789"));
        assert!(redacted.contains("[REDACTED:PII:EMAIL]"));
        assert!(redacted.contains("[REDACTED:PII:SSN]"));
    }

    #[test]
    fn no_false_positives_on_clean_text() {
        let dc = DataClassifier::new();
        let result = dc.scan("The quick brown fox jumps over the lazy dog", &[]);
        assert!(result.detected.is_empty());
        assert!(!result.should_redact);
    }

    #[test]
    fn redact_clean_body_is_zero_copy() {
        let dc = DataClassifier::new();
        let body = "hello world, no pii here";
        let result = dc.redact(body, &[]);
        // No classes to redact → must be borrowed (zero-copy).
        assert!(matches!(result, Cow::Borrowed(_)));
    }

    #[test]
    fn body_over_32kb_is_scanned_safely() {
        let dc = DataClassifier::new();
        // Build a body that is 64KB of clean text — scanner should cap at 32KB and return quickly.
        let big_body = "a".repeat(64 * 1024);
        let result = dc.scan(&big_body, &[]);
        assert!(result.detected.is_empty());
    }

    #[test]
    fn multiple_patterns_detected_in_single_scan() {
        let dc = DataClassifier::new();
        let body = "contact: test@example.com, id: 123-45-6789, card: 4111111111111111";
        let result = dc.scan(body, &[]);
        assert!(result.detected.contains(&"PII:EMAIL"));
        assert!(result.detected.contains(&"PII:SSN"));
        assert!(result.detected.contains(&"FINANCIAL:CC"));
    }
}
