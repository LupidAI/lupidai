//! R23 review: `agentum-pdp` is a DEV-dependency of this crate only (the
//! retired Gate-3 tests evaluate Cedar with a real local PDP). `agentum-pdp`
//! depends on this crate, so a normal dependency would be a cycle and would
//! pull the PDP into every endpoint binary through the neutral MITM core.

/// The `[dependencies]` / `[build-dependencies]` / `[target.*.dependencies]`
/// sections of the manifest name no `agentum-pdp`.
#[test]
fn agentum_pdp_is_never_a_normal_dependency() {
    let manifest = include_str!("../Cargo.toml");
    let mut section = String::new();
    for line in manifest.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            section = t.to_string();
            continue;
        }
        let is_normal = section.ends_with("dependencies]") && !section.contains("dev-dependencies");
        let names_pdp = t.starts_with("agentum-pdp") || t.contains("package = \"agentum-pdp\"");
        assert!(
            !(is_normal && names_pdp),
            "agentum-pdp in {section}: it may only be a dev-dependency"
        );
    }
    assert!(
        manifest.contains("[dev-dependencies]"),
        "the manifest layout changed; update this fence"
    );
}
