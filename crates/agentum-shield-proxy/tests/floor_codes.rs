//! R01 §3.4 cross-crate pin: the endpoint default template's floor list
//! (`agentum_policy_bundle::ENDPOINT_FLOOR_CODES`) is EXACTLY the analyzer's
//! legacy floor codes (`agentum_llm_filter::LEGACY_FLOOR_CODES`), same order.
//!
//! Neither crate depends on the other, so the pin lives here, in the endpoint
//! crate that links both. If the analyzer gains or renames a legacy code the
//! default baseline must follow (or the change is a deliberate baseline
//! decision that updates both lists).

#[test]
fn endpoint_floor_codes_equal_legacy_floor_codes() {
    assert_eq!(
        agentum_policy_bundle::ENDPOINT_FLOOR_CODES,
        agentum_llm_filter::LEGACY_FLOOR_CODES
    );
    assert_eq!(agentum_policy_bundle::ENDPOINT_FLOOR_CODES.len(), 19);
}

/// Every baseline code is a real analyzer floor code, and the codes the
/// baseline leaves out are exactly the four advisory ones (owner decision:
/// default devices behave exactly as now).
#[test]
fn baseline_omits_exactly_the_advisory_codes() {
    let baseline = agentum_policy_bundle::ENDPOINT_FLOOR_CODES;
    for code in baseline {
        assert!(
            agentum_llm_filter::FLOOR_CODES.contains(code),
            "{code} is not an analyzer floor code"
        );
    }
    let mut omitted: Vec<&str> = agentum_llm_filter::FLOOR_CODES
        .iter()
        .copied()
        .filter(|c| !baseline.contains(c))
        .collect();
    omitted.sort_unstable();
    assert_eq!(
        omitted,
        [
            "db_client_escape",
            "interactive_program",
            "interactive_remote",
            "ssh_tunnel_or_exec"
        ]
    );
}

/// The shipped SRE agent enforcement policy (R01, an argument-level
/// allow-list) no longer copies the legacy floor list: it governs most of
/// those hazards through facts (`files.*`, `kube.*`, `code.*`, …) and names
/// only the floor codes it still needs. Every code it names must be a real
/// analyzer floor code, or the forbid silently never matches.
#[test]
fn sre_agent_policy_floor_codes_are_analyzer_codes() {
    const POLICY: &str =
        include_str!("../../../deploy/onprem-single-tenant/policies/sre-agent.cedar");
    let mut named: Vec<&str> = Vec::new();
    for (i, _) in POLICY.match_indices("floor.contains") {
        let rest = &POLICY[i..];
        let open = rest.find('(').expect("call opens") + 1;
        let close = open + rest[open..].find(')').expect("call closes");
        named.extend(
            rest[open..close]
                .split(',')
                .map(|c| {
                    c.trim()
                        .trim_start_matches('[')
                        .trim_end_matches(']')
                        .trim()
                })
                .map(|c| c.trim_matches('"'))
                .filter(|c| !c.is_empty()),
        );
    }
    assert!(named.len() >= 10, "{named:?}");
    for code in &named {
        assert!(
            agentum_llm_filter::FLOOR_CODES.contains(code),
            "sre-agent.cedar names {code:?}, which is not an analyzer floor code"
        );
    }
    // The hygiene floor (§8) still forbids the non-system program paths and
    // the kubectl raw / local-write / URL hazards outright.
    for code in ["exec_path", "kube_raw", "kube_writes_local", "kube_url_arg"] {
        assert!(named.contains(&code), "{code} missing from the §8 floor");
    }
}
