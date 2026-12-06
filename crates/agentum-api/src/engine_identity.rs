//! R98 (D-4) — the endpoint engine's own identity.
//!
//! The shield daemon enrols via `POST /launcher/enroll` before `/device/enroll`.
//! Without a project-scoped key that enrol used to mint ONE tenant-wide
//! `agentum-shield` agent (`framework = 'launcher'`, no exec identity, no
//! project) that `/device/enroll` step 6b then back-linked to every device
//! sharing its machine_id, so it leaked into `GET /agents`, the device views
//! and the `max_agents` quota.
//!
//! The fix has two halves:
//! * **New enrols** — an engine enrol (typed `identity_kind = "device_engine"`
//!   on the request, or the legacy shield shape: `name = "agentum-shield"`)
//!   resolves to the device's OWN identity `device:<hostname>`, the same row
//!   `/device/enroll` binds. One identity per device; no shared row.
//! * **Existing rows** — migration `233_agents_identity_kind.sql` adds the
//!   typed `agents.identity_kind` column (`'agent'` | `'engine'`) and marks the
//!   legacy `agentum-shield` rows `'engine'`. They stay active (deployed
//!   daemons still hold cached credentials for them) but every listing /
//!   quota / device view filters them out via [`NOT_ENGINE_SQL`].

/// Request marker the shield daemon sends on its own enrol
/// (`crates/agentum-shield/src/register.rs::EnrollIdentityKind`).
pub const ENROL_KIND_DEVICE_ENGINE: &str = "device_engine";

/// The name every pre-R98 shield daemon enrols with. Recognised ONLY at the
/// enrol boundary as a back-compat stand-in for the typed marker (old
/// binaries cannot send it); never used to filter listings.
pub const LEGACY_ENGINE_ENROL_NAME: &str = "agentum-shield";

/// `agents.identity_kind` values (migration 233, CHECK-constrained).
pub const IDENTITY_KIND_AGENT: &str = "agent";
pub const IDENTITY_KIND_ENGINE: &str = "engine";

/// Predicate excluding engine identities, for queries aliasing `agents` as `a`.
pub const NOT_ENGINE_SQL: &str = "a.identity_kind <> 'engine'";

/// Same predicate for un-aliased `FROM agents` queries.
pub const NOT_ENGINE_SQL_BARE: &str = "identity_kind <> 'engine'";

/// Is this `/launcher/enroll` the endpoint engine enrolling itself?
///
/// Agent-kind project enrols (the R22 / PDP-sidecar engine plane) are never a
/// device engine: their agent is addressed by `body.name`.
pub fn is_device_engine_enrol(identity_kind: Option<&str>, name: &str, agent_kind: bool) -> bool {
    if agent_kind {
        return false;
    }
    match identity_kind.map(str::trim).filter(|k| !k.is_empty()) {
        Some(k) => k.eq_ignore_ascii_case(ENROL_KIND_DEVICE_ENGINE),
        None => name.trim() == LEGACY_ENGINE_ENROL_NAME,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_marker_is_a_device_engine() {
        assert!(is_device_engine_enrol(
            Some("device_engine"),
            "anything",
            false
        ));
        assert!(is_device_engine_enrol(Some(" DEVICE_ENGINE "), "x", false));
    }

    #[test]
    fn legacy_shield_name_without_marker_is_a_device_engine() {
        assert!(is_device_engine_enrol(None, "agentum-shield", false));
        assert!(is_device_engine_enrol(Some(""), "agentum-shield", false));
    }

    #[test]
    fn ordinary_launcher_agents_are_not_engines() {
        assert!(!is_device_engine_enrol(None, "sdk-lite-bot", false));
        assert!(!is_device_engine_enrol(None, "agent-1", false));
        // An explicit non-engine marker wins over the legacy name.
        assert!(!is_device_engine_enrol(
            Some("agent"),
            "agentum-shield",
            false
        ));
    }

    #[test]
    fn agent_kind_project_enrol_is_never_a_device_engine() {
        assert!(!is_device_engine_enrol(
            Some("device_engine"),
            "agentum-shield",
            true
        ));
        assert!(!is_device_engine_enrol(None, "agentum-shield", true));
    }

    #[test]
    fn exclusion_predicates_are_typed_not_name_based() {
        for sql in [NOT_ENGINE_SQL, NOT_ENGINE_SQL_BARE] {
            assert!(sql.contains("identity_kind"));
            assert!(sql.contains(IDENTITY_KIND_ENGINE));
            assert!(!sql.contains("agentum-shield"));
            assert!(!sql.contains("name"));
        }
    }
}
