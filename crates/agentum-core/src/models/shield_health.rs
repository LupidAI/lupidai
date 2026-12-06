//! Shield daemon composite health signal — derived from heartbeat freshness,
//! eBPF program-attached status, and segment recency. See
//! `docs/superpowers/specs/2026-06-05-audit-and-alert-page-iteration.md` §2.1.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShieldState {
    Healthy,
    HostOffline,
    ShieldBroken,
    ShieldQuiet,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShieldHealth {
    pub state: ShieldState,
    pub computed_at: DateTime<Utc>,
    pub last_heartbeat_at: Option<DateTime<Utc>>,
    pub last_segment_at: Option<DateTime<Utc>>,
    pub programs_attached: Option<bool>,
    pub heartbeat_interval_seconds: i64,
}

#[derive(Debug, Clone)]
pub struct ShieldHealthInput {
    pub now: DateTime<Utc>,
    pub last_heartbeat_at: Option<DateTime<Utc>>,
    pub programs_attached: Option<bool>,
    pub last_segment_at: Option<DateTime<Utc>>,
    pub heartbeat_interval_seconds: i64,
}

impl ShieldHealth {
    pub fn compute(input: ShieldHealthInput) -> Self {
        let interval = chrono::Duration::seconds(input.heartbeat_interval_seconds);
        let stale_window = interval * 3;
        let segment_window = interval * 5;

        let heartbeat_stale = input
            .last_heartbeat_at
            .map(|hb| input.now - hb > stale_window)
            .unwrap_or(true);
        let programs_detached = matches!(input.programs_attached, Some(false));
        let segment_late = input
            .last_segment_at
            .map(|seg| input.now - seg > segment_window)
            .unwrap_or(false);

        let state = if heartbeat_stale {
            ShieldState::HostOffline
        } else if programs_detached {
            ShieldState::ShieldBroken
        } else if input.last_segment_at.is_some() && segment_late {
            ShieldState::ShieldQuiet
        } else {
            ShieldState::Healthy
        };

        Self {
            state,
            computed_at: input.now,
            last_heartbeat_at: input.last_heartbeat_at,
            last_segment_at: input.last_segment_at,
            programs_attached: input.programs_attached,
            heartbeat_interval_seconds: input.heartbeat_interval_seconds,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration, Utc};

    fn input(
        hb_age_s: Option<i64>,
        programs: Option<bool>,
        seg_age_s: Option<i64>,
    ) -> ShieldHealthInput {
        let now = Utc::now();
        ShieldHealthInput {
            now,
            last_heartbeat_at: hb_age_s.map(|s| now - Duration::seconds(s)),
            programs_attached: programs,
            last_segment_at: seg_age_s.map(|s| now - Duration::seconds(s)),
            heartbeat_interval_seconds: 60,
        }
    }

    #[test]
    fn no_heartbeat_means_host_offline() {
        let h = ShieldHealth::compute(input(None, Some(true), None));
        assert_eq!(h.state, ShieldState::HostOffline);
    }

    #[test]
    fn stale_heartbeat_means_host_offline() {
        // 200s > 3 * 60s
        let h = ShieldHealth::compute(input(Some(200), Some(true), None));
        assert_eq!(h.state, ShieldState::HostOffline);
    }

    #[test]
    fn fresh_heartbeat_but_programs_detached_means_shield_broken() {
        let h = ShieldHealth::compute(input(Some(30), Some(false), None));
        assert_eq!(h.state, ShieldState::ShieldBroken);
    }

    #[test]
    fn missing_programs_field_treated_as_healthy_for_old_daemons() {
        let h = ShieldHealth::compute(input(Some(30), None, None));
        assert_eq!(h.state, ShieldState::Healthy);
    }

    #[test]
    fn fresh_enrollment_with_no_segments_is_healthy() {
        let h = ShieldHealth::compute(input(Some(30), Some(true), None));
        assert_eq!(h.state, ShieldState::Healthy);
    }

    #[test]
    fn late_segments_with_fresh_heartbeat_means_shield_quiet() {
        // 400s > 5 * 60s
        let h = ShieldHealth::compute(input(Some(30), Some(true), Some(400)));
        assert_eq!(h.state, ShieldState::ShieldQuiet);
    }

    #[test]
    fn recent_segments_means_healthy() {
        let h = ShieldHealth::compute(input(Some(30), Some(true), Some(60)));
        assert_eq!(h.state, ShieldState::Healthy);
    }
}
