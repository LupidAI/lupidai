//! `RevisionState` — typed mirror of the `agent_revisions.state` CHECK constraint.
//!
//! The enum has 8 active states + 6 terminal states (14 total), matching
//! the CHECK constraint enumerated in migration 137, which is already
//! deployed and is authoritative — we match it.
//!
//! ```text
//! draft, validating, simulating, awaiting_approval, approved,
//! applied, rolling_out, live,
//! invalid, rejected, superseded, expired, rolled_back, emergency_rolled_back
//! ```
//!
//! Two contracts:
//!   * [`RevisionState::as_db_str`] round-trips against the DB CHECK
//!     constraint above; [`RevisionState::from_db_str`] is its inverse.
//!     Any drift between this enum and migration 137 is a compile-time
//!     bug surface (the inline tests pin every variant by name).
//!   * [`RevisionState::legal_transitions`] is the authoritative
//!     edge-set for the state machine; [`crate::state_machine::transition`]
//!     reads it to decide whether to attempt the CAS at all.
//!
//! `Serialize`/`Deserialize` are wired with `rename_all = "snake_case"` so
//! external surfaces (audit detail JSON, future API responses) emit the
//! same string the DB stores.

use serde::{Deserialize, Serialize};

/// Lifecycle state of an `agent_revisions` row.
///
/// Variants are ordered to match the diagram: the 8 active states first
/// (draft → … → live), then the 6 terminals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevisionState {
    // ── Active states ────────────────────────────────────────────────
    Draft,
    Validating,
    Simulating,
    AwaitingApproval,
    Approved,
    Applied,
    RollingOut,
    Live,

    // ── Terminal states ──────────────────────────────────────────────
    Invalid,
    Rejected,
    Expired,
    Superseded,
    RolledBack,
    EmergencyRolledBack,
}

impl RevisionState {
    /// All 14 variants — used by tests + any future enumeration callers.
    pub const ALL: [RevisionState; 14] = [
        RevisionState::Draft,
        RevisionState::Validating,
        RevisionState::Simulating,
        RevisionState::AwaitingApproval,
        RevisionState::Approved,
        RevisionState::Applied,
        RevisionState::RollingOut,
        RevisionState::Live,
        RevisionState::Invalid,
        RevisionState::Rejected,
        RevisionState::Expired,
        RevisionState::Superseded,
        RevisionState::RolledBack,
        RevisionState::EmergencyRolledBack,
    ];

    /// Wire format — exactly the string stored in `agent_revisions.state`.
    ///
    /// Must match migration 137's CHECK constraint. The mapping is
    /// pinned by `as_db_str_round_trips` in the inline test module.
    pub fn as_db_str(self) -> &'static str {
        match self {
            RevisionState::Draft => "draft",
            RevisionState::Validating => "validating",
            RevisionState::Simulating => "simulating",
            RevisionState::AwaitingApproval => "awaiting_approval",
            RevisionState::Approved => "approved",
            RevisionState::Applied => "applied",
            RevisionState::RollingOut => "rolling_out",
            RevisionState::Live => "live",
            RevisionState::Invalid => "invalid",
            RevisionState::Rejected => "rejected",
            RevisionState::Expired => "expired",
            RevisionState::Superseded => "superseded",
            RevisionState::RolledBack => "rolled_back",
            RevisionState::EmergencyRolledBack => "emergency_rolled_back",
        }
    }

    /// Inverse of [`Self::as_db_str`]. Returns `None` for any string the
    /// DB CHECK would reject — callers that read raw `state` strings
    /// from a row should pipe through here and surface unknowns rather
    /// than guessing.
    pub fn from_db_str(s: &str) -> Option<Self> {
        Some(match s {
            "draft" => RevisionState::Draft,
            "validating" => RevisionState::Validating,
            "simulating" => RevisionState::Simulating,
            "awaiting_approval" => RevisionState::AwaitingApproval,
            "approved" => RevisionState::Approved,
            "applied" => RevisionState::Applied,
            "rolling_out" => RevisionState::RollingOut,
            "live" => RevisionState::Live,
            "invalid" => RevisionState::Invalid,
            "rejected" => RevisionState::Rejected,
            "expired" => RevisionState::Expired,
            "superseded" => RevisionState::Superseded,
            "rolled_back" => RevisionState::RolledBack,
            "emergency_rolled_back" => RevisionState::EmergencyRolledBack,
            _ => return None,
        })
    }

    /// True when this state is a final resting place — no outgoing
    /// transitions are legal. There are 6 terminals.
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            RevisionState::Invalid
                | RevisionState::Rejected
                | RevisionState::Expired
                | RevisionState::Superseded
                | RevisionState::RolledBack
                | RevisionState::EmergencyRolledBack
        )
    }

    /// Edge-set from this state. Empty for terminals.
    ///
    /// ```text
    /// draft             → validating | applied | awaiting_approval
    /// validating        → simulating | invalid
    /// simulating        → awaiting_approval | approved | invalid
    /// awaiting_approval → approved | rejected | expired | superseded
    /// approved          → applied | superseded
    /// applied           → rolling_out | live | rolled_back
    /// rolling_out       → live | rolled_back
    /// live              → rolled_back | emergency_rolled_back | superseded
    /// ```
    pub fn legal_transitions(self) -> &'static [RevisionState] {
        match self {
            // Z24 console fast path: a self-approving (at-or-above-threshold,
            // non-Operator) console edit legally jumps draft → applied; a
            // below-threshold proposal legally parks at awaiting_approval.
            // The CLI manifest-push pipeline still walks draft → validating → ….
            RevisionState::Draft => &[
                RevisionState::Validating,
                RevisionState::Applied,
                RevisionState::AwaitingApproval,
            ],
            RevisionState::Validating => &[RevisionState::Simulating, RevisionState::Invalid],
            RevisionState::Simulating => &[
                RevisionState::AwaitingApproval,
                RevisionState::Approved,
                RevisionState::Invalid,
            ],
            RevisionState::AwaitingApproval => &[
                RevisionState::Approved,
                RevisionState::Rejected,
                RevisionState::Expired,
                RevisionState::Superseded,
            ],
            RevisionState::Approved => &[RevisionState::Applied, RevisionState::Superseded],
            RevisionState::Applied => &[
                RevisionState::RollingOut,
                RevisionState::Live,
                RevisionState::RolledBack,
            ],
            RevisionState::RollingOut => &[RevisionState::Live, RevisionState::RolledBack],
            RevisionState::Live => &[
                RevisionState::RolledBack,
                RevisionState::EmergencyRolledBack,
                RevisionState::Superseded,
            ],
            // Terminals have no outgoing edges.
            RevisionState::Invalid
            | RevisionState::Rejected
            | RevisionState::Expired
            | RevisionState::Superseded
            | RevisionState::RolledBack
            | RevisionState::EmergencyRolledBack => &[],
        }
    }

    /// True iff `to` is in `self.legal_transitions()`.
    pub fn can_transition_to(self, to: RevisionState) -> bool {
        self.legal_transitions().contains(&to)
    }
}

#[cfg(test)]
mod tests {
    //! Pure-Rust unit tests for the enum. No DB needed; these are the
    //! compile-time anchor that catches drift between the Rust enum and
    //! migration 137's CHECK constraint.

    use super::*;

    /// Every variant round-trips through `as_db_str` → `from_db_str`.
    /// Also fixes the canonical wire string so a future "rename to be
    /// more descriptive" refactor is caught at the test boundary.
    #[test]
    fn as_db_str_round_trips() {
        let cases = [
            (RevisionState::Draft, "draft"),
            (RevisionState::Validating, "validating"),
            (RevisionState::Simulating, "simulating"),
            (RevisionState::AwaitingApproval, "awaiting_approval"),
            (RevisionState::Approved, "approved"),
            (RevisionState::Applied, "applied"),
            (RevisionState::RollingOut, "rolling_out"),
            (RevisionState::Live, "live"),
            (RevisionState::Invalid, "invalid"),
            (RevisionState::Rejected, "rejected"),
            (RevisionState::Expired, "expired"),
            (RevisionState::Superseded, "superseded"),
            (RevisionState::RolledBack, "rolled_back"),
            (RevisionState::EmergencyRolledBack, "emergency_rolled_back"),
        ];
        for (state, wire) in cases {
            assert_eq!(state.as_db_str(), wire, "as_db_str for {state:?}");
            assert_eq!(
                RevisionState::from_db_str(wire),
                Some(state),
                "from_db_str for {wire}",
            );
        }
        // Every variant covered.
        assert_eq!(cases.len(), RevisionState::ALL.len());
    }

    #[test]
    fn unknown_db_str_is_none() {
        assert_eq!(RevisionState::from_db_str(""), None);
        assert_eq!(RevisionState::from_db_str("LIVE"), None);
        assert_eq!(RevisionState::from_db_str("done"), None);
    }

    #[test]
    fn terminals_are_terminal_and_have_no_edges() {
        let terminals = [
            RevisionState::Invalid,
            RevisionState::Rejected,
            RevisionState::Expired,
            RevisionState::Superseded,
            RevisionState::RolledBack,
            RevisionState::EmergencyRolledBack,
        ];
        for t in terminals {
            assert!(t.is_terminal(), "{t:?} must be terminal");
            assert!(
                t.legal_transitions().is_empty(),
                "{t:?} must have no outgoing edges"
            );
        }
        // Exactly 6 terminals — pin the count so a future
        // "extract a sub-terminal" refactor is caught.
        assert_eq!(
            RevisionState::ALL
                .iter()
                .filter(|s| s.is_terminal())
                .count(),
            6,
        );
    }

    #[test]
    fn actives_are_not_terminal_and_have_edges() {
        let actives = [
            RevisionState::Draft,
            RevisionState::Validating,
            RevisionState::Simulating,
            RevisionState::AwaitingApproval,
            RevisionState::Approved,
            RevisionState::Applied,
            RevisionState::RollingOut,
            RevisionState::Live,
        ];
        for s in actives {
            assert!(!s.is_terminal(), "{s:?} must not be terminal");
            assert!(
                !s.legal_transitions().is_empty(),
                "{s:?} must have outgoing edges"
            );
        }
        assert_eq!(actives.len(), 8);
    }

    #[test]
    fn legal_edges_match_spec() {
        let expected: &[(RevisionState, &[RevisionState])] = &[
            (
                RevisionState::Draft,
                &[
                    RevisionState::Validating,
                    RevisionState::Applied,
                    RevisionState::AwaitingApproval,
                ],
            ),
            (
                RevisionState::Validating,
                &[RevisionState::Simulating, RevisionState::Invalid],
            ),
            (
                RevisionState::Simulating,
                &[
                    RevisionState::AwaitingApproval,
                    RevisionState::Approved,
                    RevisionState::Invalid,
                ],
            ),
            (
                RevisionState::AwaitingApproval,
                &[
                    RevisionState::Approved,
                    RevisionState::Rejected,
                    RevisionState::Expired,
                    RevisionState::Superseded,
                ],
            ),
            (
                RevisionState::Approved,
                &[RevisionState::Applied, RevisionState::Superseded],
            ),
            (
                RevisionState::Applied,
                &[
                    RevisionState::RollingOut,
                    RevisionState::Live,
                    RevisionState::RolledBack,
                ],
            ),
            (
                RevisionState::RollingOut,
                &[RevisionState::Live, RevisionState::RolledBack],
            ),
            (
                RevisionState::Live,
                &[
                    RevisionState::RolledBack,
                    RevisionState::EmergencyRolledBack,
                    RevisionState::Superseded,
                ],
            ),
        ];
        for (from, edges) in expected {
            assert_eq!(
                from.legal_transitions(),
                *edges,
                "edges for {from:?} drift from spec",
            );
        }
    }

    #[test]
    fn can_transition_to_matches_legal_transitions() {
        // Sanity: every legal edge is allowed; every non-edge is denied.
        for from in RevisionState::ALL {
            for to in RevisionState::ALL {
                let expected = from.legal_transitions().contains(&to);
                assert_eq!(
                    from.can_transition_to(to),
                    expected,
                    "{from:?} → {to:?} mismatch",
                );
            }
        }
    }

    /// GR-12 / Z24: the console fast path relies on these two `Draft`
    /// edges being legal so `state_machine::transition` (which consults
    /// `legal_transitions`) accepts the jump without a bare UPDATE.
    #[test]
    fn console_fast_path_draft_edges_are_legal() {
        assert!(
            RevisionState::Draft.can_transition_to(RevisionState::Applied),
            "draft → applied must be legal for the console fast path",
        );
        assert!(
            RevisionState::Draft.can_transition_to(RevisionState::AwaitingApproval),
            "draft → awaiting_approval must be legal for the queued console path",
        );
        // The CLI pipeline edge is preserved.
        assert!(RevisionState::Draft.can_transition_to(RevisionState::Validating));
    }

    #[test]
    fn serde_uses_snake_case() {
        let serialised = serde_json::to_string(&RevisionState::AwaitingApproval)
            .expect("serialise infallible for unit enum");
        assert_eq!(serialised, "\"awaiting_approval\"");
        let parsed: RevisionState =
            serde_json::from_str("\"emergency_rolled_back\"").expect("snake_case deserialises");
        assert_eq!(parsed, RevisionState::EmergencyRolledBack);
    }
}
