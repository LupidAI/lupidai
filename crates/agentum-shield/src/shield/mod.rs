//! Agentum Shield — device-level governance daemon.
//!
//! The Shield runs as a system service and governs ALL agents on the device:
//! - Universal TLS interception via eBPF uprobes (P.2a libssl + P.2b rustls)
//! - Selective transparent proxy via PAC file (routes only LLM API domains)
//! - MCP auto-configuration for Claude Code, Cursor, Codex
//! - Cedar policy enforcement on every LLM API request
//! - V.2 exec-layer observability + process-rule enforcement
//! - Audit trail + SIEM integration
//! - Heartbeat + central policy sync
//!
//! Submodule layout (Option-A module-hygiene refactor):
//!
//! | module | role |
//! |---|---|
//! | [`audit`]  | endpoint audit pipeline bootstrap (process-lifetime `OnceLock`) |
//! | [`config`] | [`ShieldConfig`] — knobs consumed by [`run_shield`] |
//! | [`info`]   | `~/.agentum/shield.json` coordination file — [`ShieldInfo`] + [`detect_running_shield`] |
//! | [`enrollment`] | H3 persisted enrollment credential + restart fallback |
//! | [`device_key`] | N1 durable device API key: persistence + post-enrol credential precedence |
//! | [`plane`]  | pure data-plane decisions: tier (H1), system proxy (C2), agent id (H5) |
//! | [`run`]    | [`run_shield`] — phase-by-phase daemon bootstrap + shutdown |

mod audit;
mod config;
mod device_key;
mod enforcement;
mod enrollment;
mod info;
mod plane;
mod run;
mod tier1;
pub mod upgrade;

// ── Public surface ──────────────────────────────────────────────────────
// `shield::run_shield`, `shield::ShieldConfig`, `shield::ShieldInfo`,
// `shield::detect_running_shield` are the in-crate entry points callers
// already use; re-export them from the facade so those paths keep
// resolving after the split.

pub use config::ShieldConfig;
pub use info::detect_running_shield;
// `ShieldInfo` is the return type of `detect_running_shield`. Callers
// normally use field access on the returned value without naming the
// type, which makes rustc's unused_imports lint flag this re-export;
// keep it behind an `allow` since the type still needs to be reachable
// as `shield::ShieldInfo` for explicit annotations.
#[allow(unused_imports)]
pub use info::ShieldInfo;
pub use run::run_shield;

/// R09 (issue #9) — `agentum-shield upgrade`. Prints the outcome, persists it
/// to `upgrade_last.json`, and fails (non-zero) on a rollback / error.
pub async fn run_upgrade(opts: upgrade::UpgradeOpts) -> anyhow::Result<()> {
    let layout = upgrade::Layout::system();
    let svc = upgrade::SystemdService {
        unit: "agentum-shield".into(),
        data_plane_port: plane::DATA_PLANE_PORT,
    };
    match upgrade::run(opts, &layout, &svc).await {
        Ok(r) => {
            upgrade::record(&layout, &r);
            println!("{}: {}", r.outcome, r.detail);
            Ok(())
        }
        Err(e) => Err(anyhow::anyhow!("upgrade failed: {e}")),
    }
}
