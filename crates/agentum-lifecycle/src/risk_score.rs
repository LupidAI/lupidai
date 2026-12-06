//! Risk score computation — see spec §2.

use agentum_core::models::risk::{RiskCounts, RiskLabel};

/// Per-event score weight for a Critical-severity finding (spec §2.1).
pub const CRITICAL_WEIGHT: f64 = 10.0;
/// Per-event score weight for a High-severity finding (spec §2.1).
pub const HIGH_WEIGHT: f64 = 4.0;
/// Per-event score weight for a Medium-severity finding (spec §2.1).
pub const MEDIUM_WEIGHT: f64 = 1.0;
/// Per-event score weight for a Low-severity finding (spec §2.1).
pub const LOW_WEIGHT: f64 = 0.2;

/// Per-bucket noise cap (spec §2.2). Each (event_type, severity) bucket
/// contributes at most this much to the weighted score.
pub const BUCKET_CAP: f64 = 1000.0;

/// Severity bucket used for risk score weighting and bucket-array indexing.
/// The discriminants are part of the public contract — they MUST stay aligned
/// with the `[u64; N_SEV]` bucket arrays inside [`Breakdown`] (locked by the
/// compile-time `const _: ()` block below). Ordering: 0 = worst.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Critical = 0,
    High = 1,
    Medium = 2,
    Low = 3,
}

// Lock the discriminant ↔ array-index correspondence used by max_severity
// and the [u64; N_SEV] bucket arrays. Renumbering a variant must be a
// compile error, not a silent index drift.
const _: () = {
    assert!(Severity::Critical as usize == 0);
    assert!(Severity::High as usize == 1);
    assert!(Severity::Medium as usize == 2);
    assert!(Severity::Low as usize == 3);
};
const N_SEV: usize = 4;

/// Per-category, per-severity count buckets. Each inner `[u64; N_SEV]` is
/// indexed by [`Severity`] discriminant; see the `const _: ()` block in this
/// module for the locked discriminant ↔ index correspondence. Consumed by
/// [`weighted_score`], [`compute_label`], and [`breakdown_to_counts`].
#[derive(Debug, Clone, Copy, Default)]
pub struct Breakdown {
    pub blocks: [u64; N_SEV],
    pub redactions: [u64; N_SEV],
    pub hitl_denials: [u64; N_SEV],
    pub anomalies: [u64; N_SEV],
    pub exfil: [u64; N_SEV],
    pub quota: [u64; N_SEV],
}

fn severity_weight(sev_idx: usize) -> f64 {
    match sev_idx {
        0 => CRITICAL_WEIGHT,
        1 => HIGH_WEIGHT,
        2 => MEDIUM_WEIGHT,
        3 => LOW_WEIGHT,
        _ => 0.0,
    }
}

fn bucket_contribution(count: u64, sev_idx: usize) -> f64 {
    let raw = count as f64 * severity_weight(sev_idx);
    raw.min(BUCKET_CAP)
}

fn category_contribution(arr: &[u64; N_SEV]) -> f64 {
    (0..N_SEV).map(|i| bucket_contribution(arr[i], i)).sum()
}

/// Sum of per-category, per-severity bucket contributions, each capped at
/// [`BUCKET_CAP`] (spec §2.2).
pub fn weighted_score(b: &Breakdown) -> f64 {
    category_contribution(&b.blocks)
        + category_contribution(&b.redactions)
        + category_contribution(&b.hitl_denials)
        + category_contribution(&b.anomalies)
        + category_contribution(&b.exfil)
        + category_contribution(&b.quota)
}

/// Project a `Breakdown` into the wire-shape `RiskCounts` (severity collapsed).
pub fn breakdown_to_counts(b: &Breakdown) -> RiskCounts {
    fn sum(arr: &[u64; N_SEV]) -> u64 {
        arr.iter().copied().fold(0u64, |a, b| a.saturating_add(b))
    }
    RiskCounts {
        blocks: sum(&b.blocks),
        redactions: sum(&b.redactions),
        hitl_denials: sum(&b.hitl_denials),
        anomalies: sum(&b.anomalies),
        exfil: sum(&b.exfil),
        quota: sum(&b.quota),
    }
}

/// Highest severity present in any bucket. None = no events at all.
pub fn max_severity(b: &Breakdown) -> Option<Severity> {
    let any = |arr: &[u64; N_SEV], i: usize| arr[i] > 0;
    for (i, sev) in [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
    ]
    .into_iter()
    .enumerate()
    {
        if any(&b.blocks, i)
            || any(&b.redactions, i)
            || any(&b.hitl_denials, i)
            || any(&b.anomalies, i)
            || any(&b.exfil, i)
            || any(&b.quota, i)
        {
            return Some(sev);
        }
    }
    None
}

/// Floor label dictated by max severity present.
pub fn severity_floor(b: &Breakdown) -> RiskLabel {
    match max_severity(b) {
        Some(Severity::Critical) => RiskLabel::Critical,
        Some(Severity::High) => RiskLabel::AtRisk,
        Some(Severity::Medium) => RiskLabel::Watch,
        Some(Severity::Low) | None => RiskLabel::Healthy,
    }
}

/// Promotion thresholds — see spec §2.3. Starting values; tune against real
/// traffic as a follow-up.
pub const PROMOTE_CRITICAL_AT: f64 = 100.0;
pub const PROMOTE_AT_RISK_AT: f64 = 50.0;
pub const PROMOTE_WATCH_AT: f64 = 10.0;

/// Map a [`weighted_score`] value to the `RiskLabel` it promotes a tenant to.
pub fn promoted_label(score: f64) -> RiskLabel {
    if score > PROMOTE_CRITICAL_AT {
        RiskLabel::Critical
    } else if score > PROMOTE_AT_RISK_AT {
        RiskLabel::AtRisk
    } else if score > PROMOTE_WATCH_AT {
        RiskLabel::Watch
    } else {
        RiskLabel::Healthy
    }
}

/// Worst of (max-severity floor, weighted-score promotion).
pub fn compute_label(b: &Breakdown) -> RiskLabel {
    let floor = severity_floor(b);
    let promoted = promoted_label(weighted_score(b));
    floor.max(promoted)
}

/// Sum a slice of child [`RiskCounts`] into a single parent counts shape.
/// Uses `saturating_add` so a u64-overflow at scope-rollup time will not
/// panic on a release build.
pub fn rollup_counts(children: &[RiskCounts]) -> RiskCounts {
    let mut r = RiskCounts::default();
    for c in children {
        r.blocks = r.blocks.saturating_add(c.blocks);
        r.redactions = r.redactions.saturating_add(c.redactions);
        r.hitl_denials = r.hitl_denials.saturating_add(c.hitl_denials);
        r.anomalies = r.anomalies.saturating_add(c.anomalies);
        r.exfil = r.exfil.saturating_add(c.exfil);
        r.quota = r.quota.saturating_add(c.quota);
    }
    r
}

/// Worst label across a slice of children. Empty slice → `Healthy`.
pub fn rollup_label(children: &[RiskLabel]) -> RiskLabel {
    children.iter().copied().max().unwrap_or(RiskLabel::Healthy)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weighted_score_of_empty_breakdown_is_zero() {
        let b = Breakdown::default();
        assert_eq!(weighted_score(&b), 0.0);
    }

    #[test]
    fn weighted_score_caps_low_redactions_at_bucket_ceiling() {
        // 100_000 Low redactions × 0.2 = 20_000 raw, capped at BUCKET_CAP (1000).
        let mut b = Breakdown::default();
        b.redactions[Severity::Low as usize] = 100_000;
        let s = weighted_score(&b);
        assert!(
            (s - BUCKET_CAP).abs() < 1e-6,
            "expected ~{}, got {}",
            BUCKET_CAP,
            s
        );
    }

    #[test]
    fn one_critical_block_contributes_exactly_critical_weight() {
        let mut b = Breakdown::default();
        b.blocks[Severity::Critical as usize] = 1;
        assert_eq!(weighted_score(&b), CRITICAL_WEIGHT);
    }

    #[test]
    fn weights_are_ordered() {
        const { assert!(CRITICAL_WEIGHT > HIGH_WEIGHT) };
        const { assert!(HIGH_WEIGHT > MEDIUM_WEIGHT) };
        const { assert!(MEDIUM_WEIGHT > LOW_WEIGHT) };
    }

    #[test]
    fn empty_breakdown_is_healthy() {
        let b = Breakdown::default();
        assert_eq!(compute_label(&b), RiskLabel::Healthy);
    }

    #[test]
    fn single_critical_block_yields_critical_label() {
        let mut b = Breakdown::default();
        b.blocks[Severity::Critical as usize] = 1;
        assert_eq!(compute_label(&b), RiskLabel::Critical);
    }

    #[test]
    fn high_volume_high_severity_promotes_to_critical() {
        // 500 High events × weight 4 = 2000, capped at BUCKET_CAP (1000).
        // Even capped, 1000 > 100 threshold → promoted Critical.
        let mut b = Breakdown::default();
        b.blocks[Severity::High as usize] = 500;
        assert_eq!(compute_label(&b), RiskLabel::Critical);
    }

    #[test]
    fn medium_only_below_threshold_is_watch() {
        let mut b = Breakdown::default();
        b.redactions[Severity::Medium as usize] = 5; // weight 1 × 5 = 5; floor=Watch; promoted=Healthy.
        assert_eq!(compute_label(&b), RiskLabel::Watch);
    }

    #[test]
    fn low_only_with_volume_promotes_to_watch_via_weighted_score() {
        // 60 Low × 0.2 = 12 → > 10 promotes to Watch. Floor is Healthy.
        let mut b = Breakdown::default();
        b.redactions[Severity::Low as usize] = 60;
        assert_eq!(compute_label(&b), RiskLabel::Watch);
    }

    #[test]
    fn floor_wins_when_floor_is_higher_than_promoted() {
        // Single Critical: floor=Critical, weighted=10.0 (Healthy — strict `>` threshold). max(Critical, Healthy) = Critical.
        let mut b = Breakdown::default();
        b.blocks[Severity::Critical as usize] = 1;
        assert_eq!(compute_label(&b), RiskLabel::Critical);
    }

    #[test]
    fn rollup_sums_counts_across_children() {
        let a = RiskCounts {
            blocks: 5,
            redactions: 10,
            ..Default::default()
        };
        let b = RiskCounts {
            blocks: 3,
            redactions: 0,
            hitl_denials: 1,
            ..Default::default()
        };
        let r = rollup_counts(&[a, b]);
        assert_eq!(r.blocks, 8);
        assert_eq!(r.redactions, 10);
        assert_eq!(r.hitl_denials, 1);
    }

    #[test]
    fn rollup_label_picks_worst_child() {
        let labels = [RiskLabel::Healthy, RiskLabel::AtRisk, RiskLabel::Watch];
        assert_eq!(rollup_label(&labels), RiskLabel::AtRisk);
    }

    #[test]
    fn rollup_label_of_empty_is_healthy() {
        let labels: [RiskLabel; 0] = [];
        assert_eq!(rollup_label(&labels), RiskLabel::Healthy);
    }
}
