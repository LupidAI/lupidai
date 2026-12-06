use std::sync::Arc;

use anyhow::Result;
use clap::Subcommand;

use crate::api_client::ApiClient;
use crate::output::{print_json, print_table, OutputFormat};

#[derive(Debug, Subcommand)]
pub enum AuditCmd {
    /// Query the audit log
    Query {
        #[arg(long)]
        agent_id: Option<String>,
        #[arg(long)]
        session_id: Option<String>,
        #[arg(long)]
        event_type: Option<String>,
        /// RFC3339 lower bound (inclusive)
        #[arg(long)]
        from: Option<String>,
        /// RFC3339 upper bound (inclusive)
        #[arg(long)]
        to: Option<String>,
        #[arg(long, default_value = "100")]
        limit: u32,
        #[arg(long, default_value = "0")]
        offset: u32,
        /// Export results to a CSV file at this path
        #[arg(long)]
        export: Option<String>,
    },
    /// Prune audit events older than a cutoff date
    Prune {
        /// RFC3339 cutoff datetime — events before this are deleted (min 7 days old)
        #[arg(long)]
        before: String,
        /// Dry run — show count without deleting
        #[arg(long)]
        dry_run: bool,
    },
    /// Ingest a single audit event
    Ingest {
        #[arg(long)]
        agent_id: String,
        #[arg(long)]
        session_id: String,
        #[arg(long)]
        event_type: String,
        /// JSON string with additional details
        #[arg(long)]
        details: Option<String>,
    },
    /// Generate a fresh Ed25519 audit-integrity ANCHOR keypair (offline; no
    /// server or DB contact).
    ///
    /// Prints the PRIVATE key (the value for `AGENTUM_AUDIT_ANCHOR_KEY` or to
    /// store in Vault — NEVER commit it), the derived `anchor_key_id`, and the
    /// PUBLIC key (for the pinned config + out-of-band distribution to external
    /// auditors). The anchor keypair is the trust root that certifies the audit
    /// verifying keys: possession of the PRIVATE half — not DB write access —
    /// is what lets a deploy mint/bless key certs (SoD control CC7.2 /
    /// HIPAA §164.312(b)).
    AnchorKeygen,
    /// One-time bootstrap: anchor-certify EXISTING NULL-cert audit verifying-key
    /// rows so an anchored deploy does not fail-close every historical batch.
    ///
    /// A row is blessed ONLY if the integrity-ledger cross-check confirms the key
    /// actually signed at least one batch that verifies against its public key;
    /// rows with zero verifying batches are REFUSED (never-used → likely
    /// DBA-planted) and reported suspicious. Requires a sign-eligible anchor
    /// (`AGENTUM_AUDIT_ANCHOR_KEY` / Vault) configured on the SERVER. Idempotent.
    AnchorBless {
        /// Bless only this tenant's uncertified rows.
        #[arg(long, conflicts_with = "all")]
        tenant: Option<String>,
        /// Bless every tenant's uncertified rows (platform-operator only).
        #[arg(long)]
        all: bool,
        /// Report what WOULD be blessed vs refused; change nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Opt-in backfill: collapse EXISTING duplicate `agent_users` rows into a
    /// single canonical user. Forward-only ingest canonicalization (US-3a) only
    /// fixes NEW traffic; this cleans up the rows that landed before the
    /// identity key was declared.
    ///
    /// Groups the non-anonymous rows per `(tenant, agent)` by their NORMALIZED
    /// `canonical_user_id` (trim + lowercase-if-email — the same normalization
    /// ingest uses). For each colliding group the earliest-`first_seen_at` row
    /// is the survivor; the rest are aliased to it (read-time resolution then
    /// maps their history to the survivor), their activity counters are summed
    /// in, and the survivor's `merged_from` provenance is recorded. Anonymous
    /// rows are NEVER merged; ClickHouse is never rewritten; grouping is
    /// deterministic-only (no probabilistic / IP merge). Idempotent.
    ///
    /// Dry-run by default (`--dry-run` or no flag reports only); `--apply`
    /// performs the merge.
    CanonicalizeUsers {
        /// Canonicalize only this tenant's rows.
        #[arg(long, conflicts_with = "all")]
        tenant: Option<String>,
        /// Canonicalize every tenant's rows (platform-operator only).
        #[arg(long)]
        all: bool,
        /// Restrict the sweep to one agent.
        #[arg(long)]
        agent: Option<String>,
        /// Report what WOULD be merged; change nothing (the default).
        #[arg(long, conflicts_with = "apply")]
        dry_run: bool,
        /// Perform the merge (opt-in — dry-run is the default without this).
        #[arg(long)]
        apply: bool,
    },
    /// Verify an offline audit-export bundle ENTIRELY offline (no server/DB
    /// contact). Cross-checks each verifying key's anchor cert against the
    /// SUPPLIED anchor public key, verifies each batch signature against its
    /// (anchor-verified) key, and walks the prev_root→merkle_root chain.
    ///
    /// The anchor public key is a SEPARATE input — it MUST be obtained
    /// out-of-band (signed release artifact / onboarding fingerprint), NEVER
    /// read from the bundle. That is the whole out-of-band trust model: a bundle
    /// exported by a compromised operator cannot also dictate the anchor it is
    /// checked against. Prints per-batch PASS/FAIL + an overall verdict and
    /// exits non-zero (fail-closed) on any failure.
    VerifyBundle {
        /// Path to the `audit-export.json` bundle produced by
        /// `GET /audit/integrity/export/:tenant_id`.
        #[arg(long)]
        bundle: String,
        /// The anchor PUBLIC key (out-of-band): a `-----BEGIN ED25519 PUBLIC
        /// KEY-----` PEM block, a base64-encoded PEM block, or a bare 64-hex /
        /// base64 32-byte key. Supplied by the auditor, never from the bundle.
        #[arg(long)]
        anchor_pubkey: String,
        /// The `anchor_key_id` the supplied pubkey corresponds to. If omitted it
        /// is derived from the pubkey (`sha256(pubkey)[..8]` hex) — matching the
        /// server's `derive_anchor_key_id`.
        #[arg(long)]
        anchor_key_id: Option<String>,
    },
}

pub async fn run(cmd: AuditCmd, api: Arc<ApiClient>, fmt: OutputFormat) -> Result<()> {
    match cmd {
        AuditCmd::Query {
            agent_id,
            session_id,
            event_type,
            from,
            to,
            limit,
            offset,
            export,
        } => {
            let mut path = format!("audit?limit={limit}&offset={offset}");
            if let Some(a) = &agent_id {
                path.push_str(&format!("&agent_id={a}"));
            }
            if let Some(s) = &session_id {
                path.push_str(&format!("&session_id={s}"));
            }
            if let Some(e) = &event_type {
                path.push_str(&format!("&event_type={e}"));
            }
            if let Some(f) = &from {
                path.push_str(&format!("&from={f}"));
            }
            if let Some(t) = &to {
                path.push_str(&format!("&to={t}"));
            }

            let json = api.send_json(api.get(&path)).await?;

            if let Some(path) = export {
                write_csv(&json, &path)?;
                println!("Exported to {path}");
            } else if fmt == OutputFormat::Table {
                let events = json["events"]
                    .as_array()
                    .cloned()
                    .or_else(|| json.as_array().cloned())
                    .unwrap_or_default();
                let rows = events
                    .iter()
                    .map(|e| {
                        vec![
                            e["ts"].as_str().unwrap_or("").to_string(),
                            e["event_type"].as_str().unwrap_or("").to_string(),
                            e["agent_id"].as_str().unwrap_or("").to_string(),
                            e["outcome"].as_str().unwrap_or("").to_string(),
                            e["resource"].as_str().unwrap_or("").to_string(),
                        ]
                    })
                    .collect();
                print_table(
                    &["ts", "event_type", "agent_id", "outcome", "resource"],
                    rows,
                );
            } else {
                print_json(&json);
            }
        }
        AuditCmd::Prune { before, dry_run } => {
            let body = serde_json::json!({ "before": before, "dry_run": dry_run });
            let json = api.send_json(api.post("audit/prune").json(&body)).await?;
            print_json(&json);
        }
        AuditCmd::Ingest {
            agent_id,
            session_id,
            event_type,
            details,
        } => {
            let details_val: serde_json::Value = details
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or(serde_json::json!({}));
            let body = serde_json::json!({
                "agent_id":   agent_id,
                "session_id": session_id,
                "event_type": event_type,
                "detail":     details_val,
                "outcome":    "ok",
            });
            let json = api.send_json(api.post("audit/ingest").json(&body)).await?;
            print_json(&json);
        }
        AuditCmd::AnchorKeygen => {
            // Offline — no `api` contact. Emit the keypair + operator guidance.
            let keypair = generate_anchor_keypair();
            if fmt == OutputFormat::Json {
                print_json(&serde_json::json!({
                    "anchor_key_id": keypair.anchor_key_id,
                    "private_key_hex": keypair.private_key_hex,
                    "public_key_pem": keypair.public_key_pem,
                    "public_key_pem_base64": keypair.public_key_pem_base64,
                }));
            } else {
                print_anchor_keygen_human(&keypair);
            }
        }
        AuditCmd::AnchorBless {
            tenant,
            all,
            dry_run,
        } => {
            // Path scope: `all` (cross-tenant sweep) or a concrete tenant id.
            let scope = if all {
                "all".to_string()
            } else if let Some(t) = tenant {
                t
            } else {
                anyhow::bail!("anchor-bless requires either --tenant <id> or --all");
            };
            let mut path = format!("audit/integrity/anchor-bless/{scope}");
            if dry_run {
                path.push_str("?dry_run=true");
            }
            let json = api.send_json(api.post(&path)).await?;
            print_json(&json);
        }
        AuditCmd::CanonicalizeUsers {
            tenant,
            all,
            agent,
            dry_run: _,
            apply,
        } => {
            // Path scope: `all` (cross-tenant sweep) or a concrete tenant id.
            let scope = if all {
                "all".to_string()
            } else if let Some(t) = tenant {
                t
            } else {
                anyhow::bail!("canonicalize-users requires either --tenant <id> or --all");
            };
            // Dry-run is the default; `--apply` is the only way to mutate. The
            // `--dry-run` flag is accepted for explicitness but is a no-op
            // relative to the default (they cannot both be set).
            let effective_dry_run = !apply;
            let mut path = format!("audit/canonicalize-users/{scope}?dry_run={effective_dry_run}");
            if let Some(a) = agent.filter(|a| !a.is_empty()) {
                path.push_str(&format!("&agent_id={a}"));
            }
            let json = api.send_json(api.post(&path)).await?;
            print_json(&json);
        }
        AuditCmd::VerifyBundle {
            bundle,
            anchor_pubkey,
            anchor_key_id,
        } => {
            // Fully offline — never touches `api`. Read the bundle from disk,
            // verify against the SUPPLIED anchor pubkey (separate input), and
            // exit non-zero (fail-closed) on any failure.
            let bundle_text = std::fs::read_to_string(&bundle)
                .map_err(|e| anyhow::anyhow!("read bundle {bundle}: {e}"))?;
            let report = verify_bundle(&bundle_text, &anchor_pubkey, anchor_key_id.as_deref())?;
            if fmt == OutputFormat::Json {
                print_json(&report.to_json());
            } else {
                report.print_human();
            }
            if !report.overall_pass {
                // Fail-closed: any cert mismatch, signature failure, chain break,
                // or missing cert in an anchored bundle exits non-zero.
                std::process::exit(1);
            }
        }
    }
    Ok(())
}

/// Per-batch verdict in an offline bundle verification.
struct BatchVerdict {
    batch_id: i64,
    pass: bool,
    reason: String,
}

/// The result of an offline `verify-bundle` run.
struct VerifyReport {
    format: String,
    tenant_id: String,
    anchor_status: String,
    keys_checked: usize,
    keys_failed: Vec<String>,
    batches: Vec<BatchVerdict>,
    overall_pass: bool,
}

impl VerifyReport {
    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "format": self.format,
            "tenant_id": self.tenant_id,
            "anchor_status": self.anchor_status,
            "keys_checked": self.keys_checked,
            "keys_failed": self.keys_failed,
            "batches": self.batches.iter().map(|b| serde_json::json!({
                "batch_id": b.batch_id,
                "result": if b.pass { "PASS" } else { "FAIL" },
                "reason": b.reason,
            })).collect::<Vec<_>>(),
            "overall": if self.overall_pass { "PASS" } else { "FAIL" },
        })
    }

    fn print_human(&self) {
        println!("Audit-export offline verification");
        println!("  format:        {}", self.format);
        println!("  tenant_id:     {}", self.tenant_id);
        println!("  anchor_status: {}", self.anchor_status);
        println!(
            "  keys:          {} checked, {} failed",
            self.keys_checked,
            self.keys_failed.len()
        );
        for kid in &self.keys_failed {
            println!("    FAIL key {kid}: anchor cert did not verify");
        }
        println!("  batches:");
        for b in &self.batches {
            let tag = if b.pass { "PASS" } else { "FAIL" };
            println!("    [{tag}] batch {} — {}", b.batch_id, b.reason);
        }
        println!(
            "  OVERALL: {}",
            if self.overall_pass { "PASS" } else { "FAIL" }
        );
    }
}

/// A verifying-key row extracted from the bundle, with its anchor cert columns.
struct BundleKey {
    key_id: String,
    public_key_pem: String,
    created_at: Option<String>,
    rotated_at: Option<String>,
    anchor_signature: Option<String>,
    anchor_key_id: Option<String>,
    cert_signed_at: Option<String>,
}

/// Parse the anchor public key from the SUPPLIED out-of-band material. Accepts a
/// PEM block, a base64-encoded PEM block, or bare hex/base64 32-byte key. Reuses
/// the server-side `parse_anchor_public_key_pem` so the parse is identical.
fn parse_supplied_anchor_pubkey(material: &str) -> Result<ed25519_dalek::VerifyingKey> {
    use base64::Engine;
    let trimmed = material.trim();

    // PEM block as-is.
    if trimmed.starts_with("-----") {
        return agentum_audit::parse_anchor_public_key_pem(trimmed)
            .map_err(|e| anyhow::anyhow!("anchor pubkey PEM: {e}"));
    }

    // Bare 64-hex 32-byte key → wrap into the PEM form the parser expects.
    if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        let bytes =
            hex::decode(trimmed).map_err(|e| anyhow::anyhow!("anchor pubkey hex decode: {e}"))?;
        let pem = format!(
            "-----BEGIN ED25519 PUBLIC KEY-----\n{}\n-----END ED25519 PUBLIC KEY-----",
            base64::engine::general_purpose::STANDARD.encode(&bytes)
        );
        return agentum_audit::parse_anchor_public_key_pem(&pem)
            .map_err(|e| anyhow::anyhow!("anchor pubkey hex: {e}"));
    }

    // Otherwise assume base64 — either a base64-wrapped PEM block or a raw
    // base64 key. Decode once; if it looks like PEM text, feed it through;
    // else treat it as raw key bytes.
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .map_err(|e| anyhow::anyhow!("anchor pubkey base64 decode: {e}"))?;
    if let Ok(text) = std::str::from_utf8(&decoded) {
        if text.trim_start().starts_with("-----") {
            return agentum_audit::parse_anchor_public_key_pem(text)
                .map_err(|e| anyhow::anyhow!("anchor pubkey base64-PEM: {e}"));
        }
    }
    // Raw base64 key bytes — re-wrap into PEM.
    let pem =
        format!("-----BEGIN ED25519 PUBLIC KEY-----\n{trimmed}\n-----END ED25519 PUBLIC KEY-----");
    agentum_audit::parse_anchor_public_key_pem(&pem)
        .map_err(|e| anyhow::anyhow!("anchor pubkey base64: {e}"))
}

/// Parse a bundle timestamp into `DateTime<Utc>`, accepting BOTH normalised
/// RFC3339-`Z` (what a fixed M1-G export emits) AND raw Postgres
/// `CAST(timestamptz AS TEXT)` form (`2026-07-13 04:57:18.729989+00` — space
/// separator, short `+00` offset) that legacy bundles carry. Mirrors the
/// server-side `parse_pg_timestamp` so `verify-bundle` is robust to either
/// producer format.
fn parse_bundle_ts(raw: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    let s = raw.trim();
    if let Ok(t) = chrono::DateTime::parse_from_rfc3339(s) {
        return Some(t.with_timezone(&chrono::Utc));
    }
    // Postgres `CAST(timestamptz AS TEXT)` → space separator + short offset.
    let candidate = s.replacen(' ', "T", 1);
    let candidate = if candidate.ends_with("+00") {
        format!("{candidate}:00")
    } else {
        candidate
    };
    if let Ok(t) = chrono::DateTime::parse_from_rfc3339(&candidate) {
        return Some(t.with_timezone(&chrono::Utc));
    }
    // Bare naive form (no offset) — assume UTC.
    chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.f")
        .map(|t| chrono::DateTime::<chrono::Utc>::from_naive_utc_and_offset(t, chrono::Utc))
        .ok()
}

/// Normalise a timestamp string from the bundle into the EXACT textual form the
/// server bound into the anchor cert (`normalize_cert_timestamp` = micros
/// RFC3339). Parsing then re-normalising reproduces the signed bytes regardless
/// of the DB's text representation — this is the byte-for-byte match the signer
/// requires (invariant I1). Idempotent on already-normalised `...Z` inputs.
/// Accepts legacy raw-PG format too (M1-G). Fail-closed: an unparseable
/// timestamp is an error.
fn normalize_cert_ts(raw: &str) -> Result<String> {
    let parsed = parse_bundle_ts(raw)
        .ok_or_else(|| anyhow::anyhow!("cert timestamp {raw:?}: unparseable"))?;
    Ok(agentum_audit::normalize_cert_timestamp(parsed))
}

/// Offline verification of an audit-export bundle against a SUPPLIED anchor
/// public key. The anchor pubkey is NEVER read from the bundle — it is the
/// separate `anchor_pubkey` argument (out-of-band trust model). Reuses the
/// `agentum-audit` canonical-bytes + `AnchorKeyring` verify helpers verbatim so
/// the auditor recompute byte-matches the signer (invariant I1).
fn verify_bundle(
    bundle_text: &str,
    anchor_pubkey_material: &str,
    anchor_key_id_arg: Option<&str>,
) -> Result<VerifyReport> {
    use agentum_audit::{AnchorKeyring, TrustedAnchor};

    let bundle: serde_json::Value =
        serde_json::from_str(bundle_text).map_err(|e| anyhow::anyhow!("parse bundle JSON: {e}"))?;

    let format = bundle["format"].as_str().unwrap_or("").to_string();
    if format != "agentum-audit-export-v1" {
        anyhow::bail!("unsupported bundle format {format:?} (expected agentum-audit-export-v1)");
    }
    let tenant_id = bundle["tenant_id"].as_str().unwrap_or("").to_string();
    let anchor_status = bundle["anchor_status"].as_str().unwrap_or("").to_string();

    // Build a verify-only keyring from the SUPPLIED anchor pubkey (never the
    // bundle). No window bounds — the CLI trusts the operator-supplied anchor
    // for the whole range; window enforcement is a server-side posture.
    let anchor_pubkey = parse_supplied_anchor_pubkey(anchor_pubkey_material)?;
    let anchor_id = match anchor_key_id_arg {
        Some(id) => id.to_string(),
        None => agentum_audit::derive_anchor_key_id(&anchor_pubkey),
    };
    let keyring = AnchorKeyring::new(vec![TrustedAnchor::verify_only(
        anchor_id.clone(),
        anchor_pubkey,
        None,
        None,
    )])
    .map_err(|e| anyhow::anyhow!("build anchor keyring: {e}"))?;

    // ── Keys: verify each anchor cert against the supplied anchor pubkey ──────
    let key_vals = bundle["keys"].as_array().cloned().unwrap_or_default();
    let mut keys: Vec<BundleKey> = Vec::with_capacity(key_vals.len());
    for k in &key_vals {
        keys.push(BundleKey {
            key_id: k["key_id"].as_str().unwrap_or("").to_string(),
            public_key_pem: k["public_key_pem"].as_str().unwrap_or("").to_string(),
            created_at: k["created_at"].as_str().map(str::to_string),
            rotated_at: k["rotated_at"].as_str().map(str::to_string),
            anchor_signature: k["anchor_signature"].as_str().map(str::to_string),
            anchor_key_id: k["anchor_key_id"].as_str().map(str::to_string),
            cert_signed_at: k["cert_signed_at"].as_str().map(str::to_string),
        });
    }

    let anchored = anchor_status == "anchored";
    let mut keys_failed: Vec<String> = Vec::new();
    // key_id → verified public_key_pem (only keys whose cert verified, when
    // anchored). In an unanchored bundle certs are absent by definition; we
    // still expose the pubkeys for batch-sig checks but flag the weaker posture.
    let mut trusted_pem: std::collections::HashMap<String, String> =
        std::collections::HashMap::with_capacity(keys.len());

    for key in &keys {
        if anchored {
            // Anchored bundle: EVERY key must carry a cert that verifies against
            // the supplied anchor pubkey. A missing cert or a cert over
            // substituted values fails closed.
            let (Some(sig), Some(cert_anchor_id), Some(cert_signed_at), Some(created_at)) = (
                key.anchor_signature.as_deref(),
                key.anchor_key_id.as_deref(),
                key.cert_signed_at.as_deref(),
                key.created_at.as_deref(),
            ) else {
                keys_failed.push(key.key_id.clone());
                continue;
            };

            // Recompute the EXACT cert bytes the server signed (normalised
            // timestamps — invariant I1). Any parse failure is fail-closed.
            let created_norm = match normalize_cert_ts(created_at) {
                Ok(s) => s,
                Err(_) => {
                    keys_failed.push(key.key_id.clone());
                    continue;
                }
            };
            let rotated_norm: Option<String> = match key.rotated_at.as_deref() {
                Some(raw) => match normalize_cert_ts(raw) {
                    Ok(s) => Some(s),
                    Err(_) => {
                        keys_failed.push(key.key_id.clone());
                        continue;
                    }
                },
                None => None,
            };
            let signed_norm = match normalize_cert_ts(cert_signed_at) {
                Ok(s) => s,
                Err(_) => {
                    keys_failed.push(key.key_id.clone());
                    continue;
                }
            };
            let signed_ts = match chrono::DateTime::parse_from_rfc3339(cert_signed_at.trim()) {
                Ok(t) => t.with_timezone(&chrono::Utc),
                Err(_) => {
                    keys_failed.push(key.key_id.clone());
                    continue;
                }
            };

            let cert_bytes = agentum_audit::canonical_anchor_cert_bytes(
                cert_anchor_id,
                &key.key_id,
                &tenant_id,
                &key.public_key_pem,
                &created_norm,
                rotated_norm.as_deref(),
                &signed_norm,
            );

            if keyring.verify_cert(&cert_bytes, cert_anchor_id, sig, signed_ts) {
                trusted_pem.insert(key.key_id.clone(), key.public_key_pem.clone());
            } else {
                keys_failed.push(key.key_id.clone());
            }
        } else {
            // Unanchored bundle — no cert to check (documented weaker posture).
            // Expose the pubkey for batch-sig verification but do not claim
            // anchor trust.
            trusted_pem.insert(key.key_id.clone(), key.public_key_pem.clone());
        }
    }

    // ── Batches: verify each signature + walk the chain ──────────────────────
    let batch_vals = bundle["batches"].as_array().cloned().unwrap_or_default();
    let mut batches: Vec<BatchVerdict> = Vec::with_capacity(batch_vals.len());
    let mut expected_prev: Option<String> = None;
    let mut chain_broken = false;

    for (idx, b) in batch_vals.iter().enumerate() {
        let batch_id = b["batch_id"].as_i64().unwrap_or(idx as i64);
        let merkle_root = b["merkle_root"].as_str().unwrap_or("").to_string();
        let previous_root = b["previous_root"].as_str().map(str::to_string);
        let btenant = b["tenant_id"].as_str().unwrap_or(&tenant_id).to_string();
        let event_count = b["event_count"].as_i64().unwrap_or(0);

        // 1) Chain linkage: previous_root must equal the prior batch's
        //    merkle_root (first batch's previous_root may be null).
        let linkage_ok = match (expected_prev.as_deref(), previous_root.as_deref()) {
            (None, None) => true,         // first batch, no prior root.
            (Some(e), Some(a)) => e == a, // must match prior merkle_root.
            _ => false,
        };
        if !linkage_ok {
            chain_broken = true;
            batches.push(BatchVerdict {
                batch_id,
                pass: false,
                reason: "chain break: previous_root does not match prior batch's merkle_root"
                    .to_string(),
            });
            expected_prev = Some(merkle_root);
            continue;
        }

        // 2) Signature verification (skip only if unsigned — pre-migration).
        let sig_hex = b["signature"].as_str();
        let signing_key_id = b["signing_key_id"].as_str();
        let mut batch_reason = "signature + chain linkage OK".to_string();
        let mut batch_pass = true;

        if let (Some(sig_hex), Some(key_id)) = (sig_hex, signing_key_id) {
            match trusted_pem.get(key_id) {
                None => {
                    batch_pass = false;
                    batch_reason = if anchored {
                        format!("signing key {key_id} has no anchor-verified cert in the bundle")
                    } else {
                        format!("signing key {key_id} not present in the bundle")
                    };
                }
                Some(pem) => {
                    // Recompute canonical_row_bytes EXACTLY as the signer did.
                    let first_ts = b["first_ts"].as_str().unwrap_or("");
                    let last_ts = b["last_ts"].as_str().unwrap_or("");
                    let (first_dt, last_dt) = match (
                        chrono::DateTime::parse_from_rfc3339(first_ts.trim()),
                        chrono::DateTime::parse_from_rfc3339(last_ts.trim()),
                    ) {
                        (Ok(f), Ok(l)) => {
                            (f.with_timezone(&chrono::Utc), l.with_timezone(&chrono::Utc))
                        }
                        _ => {
                            batches.push(BatchVerdict {
                                batch_id,
                                pass: false,
                                reason: "unparseable first_ts/last_ts".to_string(),
                            });
                            expected_prev = Some(merkle_root);
                            continue;
                        }
                    };
                    let event_ids: Vec<uuid::Uuid> = b["event_ids"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(|v| v.as_str())
                                .filter_map(|s| uuid::Uuid::parse_str(s).ok())
                                .collect()
                        })
                        .unwrap_or_default();

                    let canonical = agentum_audit::canonical_row_bytes(
                        &btenant,
                        &merkle_root,
                        previous_root.as_deref(),
                        event_count,
                        first_dt,
                        last_dt,
                        &event_ids,
                    );

                    match verify_batch_signature(pem, sig_hex, &canonical) {
                        Ok(()) => {}
                        Err(e) => {
                            batch_pass = false;
                            batch_reason = format!("signature verification failed: {e}");
                        }
                    }
                }
            }
        } else {
            batch_reason = "unsigned batch (pre-migration); chain linkage OK".to_string();
        }

        if !batch_pass {
            chain_broken = true;
        }
        batches.push(BatchVerdict {
            batch_id,
            pass: batch_pass,
            reason: batch_reason,
        });
        expected_prev = Some(merkle_root);
    }

    let overall_pass = !chain_broken && keys_failed.is_empty();

    Ok(VerifyReport {
        format,
        tenant_id,
        anchor_status,
        keys_checked: keys.len(),
        keys_failed,
        batches,
        overall_pass,
    })
}

/// Verify one batch's Ed25519 signature over its canonical row bytes using the
/// (anchor-verified) verifying-key PEM. Reuses the server-side PEM parser via
/// `agentum-audit`. Fail-closed: any parse/decode/verify failure is an error.
fn verify_batch_signature(pem: &str, sig_hex: &str, canonical: &[u8]) -> Result<()> {
    use ed25519_dalek::{Signature, Verifier};

    let verifying_key = agentum_audit::parse_anchor_public_key_pem(pem)
        .map_err(|e| anyhow::anyhow!("parse public_key_pem: {e}"))?;
    let sig_bytes =
        hex::decode(sig_hex).map_err(|e| anyhow::anyhow!("signature hex decode: {e}"))?;
    let signature =
        Signature::try_from(sig_bytes.as_slice()).map_err(|e| anyhow::anyhow!("bad sig: {e}"))?;
    verifying_key
        .verify(canonical, &signature)
        .map_err(|e| anyhow::anyhow!("Ed25519 verify: {e}"))
}

/// A freshly-generated audit anchor keypair, in the forms the operator needs.
struct AnchorKeypair {
    /// Derived `sha256(pubkey)[..8]` hex — the `anchor_key_id` the deploy pins.
    anchor_key_id: String,
    /// 32-byte Ed25519 seed, hex — the `AGENTUM_AUDIT_ANCHOR_KEY` value / Vault
    /// secret. This is the SECRET half; never commit it.
    private_key_hex: String,
    /// The verifying (public) key as PEM — for the pinned config + auditors.
    public_key_pem: String,
    /// Base64 of the PEM text — the form `AGENTUM_AUDIT_ANCHOR_VERIFY_KEYS`
    /// expects for a retired verify-only anchor (`id:pem_base64[:nb][:na]`).
    public_key_pem_base64: String,
}

/// Generate a fresh Ed25519 anchor keypair using the OS CSPRNG, then render it
/// through the SAME `agentum-audit` helpers the server uses at boot so the id +
/// PEM forms are guaranteed to round-trip (`derive_anchor_key_id`,
/// `parse_anchor_public_key_pem`, `parse_anchor_signing_key`).
fn generate_anchor_keypair() -> AnchorKeypair {
    use base64::Engine;
    use ed25519_dalek::SigningKey;

    let signing_key = SigningKey::generate(&mut rand::rngs::OsRng);
    let verifying_key = signing_key.verifying_key();

    let private_key_hex = hex::encode(signing_key.to_bytes());
    let anchor_key_id = agentum_audit::derive_anchor_key_id(&verifying_key);
    let public_key_pem = format!(
        "-----BEGIN ED25519 PUBLIC KEY-----\n{}\n-----END ED25519 PUBLIC KEY-----",
        base64::engine::general_purpose::STANDARD.encode(verifying_key.to_bytes())
    );
    let public_key_pem_base64 =
        base64::engine::general_purpose::STANDARD.encode(public_key_pem.as_bytes());

    AnchorKeypair {
        anchor_key_id,
        private_key_hex,
        public_key_pem,
        public_key_pem_base64,
    }
}

/// Human-readable keygen output with explicit operator guidance on where each
/// half goes (secret → Vault/secret-store; public + id → config + auditors).
fn print_anchor_keygen_human(kp: &AnchorKeypair) {
    println!("Audit-integrity anchor keypair (Ed25519) — generated offline.\n");
    println!("anchor_key_id (pin in config):");
    println!("  {}\n", kp.anchor_key_id);
    println!("PRIVATE KEY — SECRET. Store in Vault or set AGENTUM_AUDIT_ANCHOR_KEY.");
    println!("NEVER commit this to source control.");
    println!("  AGENTUM_AUDIT_ANCHOR_KEY={}\n", kp.private_key_hex);
    println!("PUBLIC KEY (PEM) — pin in config; distribute to external auditors out-of-band:");
    println!("{}\n", kp.public_key_pem);
    println!("PUBLIC KEY (base64 PEM) — for a retired verify-only anchor entry in");
    println!(
        "AGENTUM_AUDIT_ANCHOR_VERIFY_KEYS (`{{id}}:{{pem_base64}}[:not_before[:not_after]]`):"
    );
    println!("  {}:{}\n", kp.anchor_key_id, kp.public_key_pem_base64);
    println!("Next steps:");
    println!("  1. Store the PRIVATE key in your secret store (Vault ref or env).");
    println!("  2. Restart the API with the anchor configured.");
    println!("  3. Run `lupid audit anchor-bless --all --dry-run` to preview, then");
    println!("     `lupid audit anchor-bless --all` to certify existing keys.");
}

/// Write audit events from the API response to a CSV file.
fn write_csv(json: &serde_json::Value, path: &str) -> Result<()> {
    use std::io::Write;

    let events = json["events"]
        .as_array()
        .map(|v| v.as_slice())
        .unwrap_or(&[]);

    let mut file = std::fs::File::create(path)?;
    writeln!(
        file,
        "event_id,event_type,ts,agent_id,session_id,actor,tool,resource,outcome,rule_id,risk_score,detail"
    )?;
    for ev in events {
        let row = [
            csv_field(ev, "event_id"),
            csv_field(ev, "event_type"),
            csv_field(ev, "ts"),
            csv_field(ev, "agent_id"),
            csv_field(ev, "session_id"),
            csv_field(ev, "actor"),
            csv_field(ev, "tool"),
            csv_field(ev, "resource"),
            csv_field(ev, "outcome"),
            csv_field(ev, "rule_id"),
            csv_field(ev, "risk_score"),
            csv_field(ev, "detail"),
        ]
        .join(",");
        writeln!(file, "{row}")?;
    }
    Ok(())
}

fn csv_field(ev: &serde_json::Value, key: &str) -> String {
    let raw = match &ev[key] {
        serde_json::Value::Null => String::new(),
        serde_json::Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    format!("\"{}\"", raw.replace('"', "\"\""))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_field_handles_null() {
        let v = serde_json::json!({"key": null});
        assert_eq!(csv_field(&v, "key"), "\"\"");
    }

    #[test]
    fn csv_field_escapes_quotes() {
        let v = serde_json::json!({"key": "say \"hello\""});
        assert_eq!(csv_field(&v, "key"), "\"say \"\"hello\"\"\"");
    }

    #[test]
    fn query_url_includes_from_and_to_params() {
        let mut path = "audit?limit=100&offset=0".to_string();
        let from = Some("2025-01-01T00:00:00Z".to_string());
        let to = Some("2025-12-31T23:59:59Z".to_string());
        if let Some(f) = &from {
            path.push_str(&format!("&from={f}"));
        }
        if let Some(t) = &to {
            path.push_str(&format!("&to={t}"));
        }
        assert!(path.contains("from=2025-01-01"));
        assert!(path.contains("to=2025-12-31"));
    }

    #[test]
    fn prune_cmd_variants_compile() {
        let _p = AuditCmd::Prune {
            before: "2025-01-01T00:00:00Z".into(),
            dry_run: false,
        };
        let _i = AuditCmd::Ingest {
            agent_id: "a".into(),
            session_id: "s".into(),
            event_type: "tool_call".into(),
            details: None,
        };
    }

    #[test]
    fn anchor_keygen_produces_parseable_keypair() {
        // The generated keypair must round-trip through the SAME server-side
        // helpers: the private key parses, the public PEM parses, and the
        // printed anchor_key_id matches the id derived from the private key's
        // public half.
        let kp = generate_anchor_keypair();

        let signing_key = agentum_audit::parse_anchor_signing_key(&kp.private_key_hex)
            .expect("private key hex must parse");
        let verifying_key = agentum_audit::parse_anchor_public_key_pem(&kp.public_key_pem)
            .expect("public PEM must parse");

        // Public half derived from the private key equals the printed PEM's key.
        assert_eq!(
            signing_key.verifying_key().to_bytes(),
            verifying_key.to_bytes()
        );
        // The printed id equals the id the server derives from the same pubkey.
        assert_eq!(
            kp.anchor_key_id,
            agentum_audit::derive_anchor_key_id(&signing_key.verifying_key())
        );
        assert_eq!(kp.anchor_key_id.len(), 16);

        // The base64-PEM form decodes back to the PEM text (the
        // AGENTUM_AUDIT_ANCHOR_VERIFY_KEYS input form).
        use base64::Engine;
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(&kp.public_key_pem_base64)
            .expect("base64 PEM must decode");
        assert_eq!(String::from_utf8(decoded).unwrap(), kp.public_key_pem);
    }

    #[test]
    fn anchor_keygen_is_random_each_call() {
        let a = generate_anchor_keypair();
        let b = generate_anchor_keypair();
        assert_ne!(a.private_key_hex, b.private_key_hex);
        assert_ne!(a.anchor_key_id, b.anchor_key_id);
    }

    // ─── verify-bundle offline verifier (M1-C) ──────────────────────────────

    use ed25519_dalek::{Signer, SigningKey};

    fn ed25519_pubkey_pem(vk: &ed25519_dalek::VerifyingKey) -> String {
        use base64::Engine;
        format!(
            "-----BEGIN ED25519 PUBLIC KEY-----\n{}\n-----END ED25519 PUBLIC KEY-----",
            base64::engine::general_purpose::STANDARD.encode(vk.to_bytes())
        )
    }

    /// Build a fully self-consistent 2-batch bundle signed by a batch key that
    /// is anchor-certified by `anchor_sk`. Returns `(bundle_json, anchor_pubkey_pem)`.
    /// This mirrors EXACTLY what the server writes: cert bytes via
    /// `canonical_anchor_cert_bytes` over normalised timestamps, batch sigs via
    /// `canonical_row_bytes`.
    fn build_valid_bundle(anchor_seed: u8, batch_seed: u8) -> (serde_json::Value, String) {
        let anchor_sk = SigningKey::from_bytes(&[anchor_seed; 32]);
        let anchor_vk = anchor_sk.verifying_key();
        let anchor_key_id = agentum_audit::derive_anchor_key_id(&anchor_vk);
        let anchor_pubkey_pem = ed25519_pubkey_pem(&anchor_vk);

        let batch_sk = SigningKey::from_bytes(&[batch_seed; 32]);
        let batch_vk = batch_sk.verifying_key();
        let batch_pem = ed25519_pubkey_pem(&batch_vk);
        let key_id = "key-1".to_string();
        let tenant_id = "tenant-A".to_string();

        // Key cert: sign canonical_anchor_cert_bytes over normalised timestamps.
        let created_at = agentum_audit::normalize_cert_timestamp(
            chrono::Utc::now() - chrono::Duration::hours(2),
        );
        let cert_signed_at = agentum_audit::normalize_cert_timestamp(chrono::Utc::now());
        let cert_bytes = agentum_audit::canonical_anchor_cert_bytes(
            &anchor_key_id,
            &key_id,
            &tenant_id,
            &batch_pem,
            &created_at,
            None,
            &cert_signed_at,
        );
        let anchor_sig = hex::encode(anchor_sk.sign(&cert_bytes).to_bytes());

        // Two chained batches signed by the batch key.
        let mk_batch = |batch_id: i64,
                        merkle_root: &str,
                        previous_root: Option<&str>,
                        first: chrono::DateTime<chrono::Utc>,
                        last: chrono::DateTime<chrono::Utc>,
                        ids: &[uuid::Uuid]|
         -> serde_json::Value {
            let canonical = agentum_audit::canonical_row_bytes(
                &tenant_id,
                merkle_root,
                previous_root,
                ids.len() as i64,
                first,
                last,
                ids,
            );
            let sig = hex::encode(batch_sk.sign(&canonical).to_bytes());
            serde_json::json!({
                "batch_id": batch_id,
                "tenant_id": tenant_id,
                "merkle_root": merkle_root,
                "previous_root": previous_root,
                "event_count": ids.len() as i64,
                "first_ts": first.to_rfc3339(),
                "last_ts": last.to_rfc3339(),
                "event_ids": ids.iter().map(|i| i.to_string()).collect::<Vec<_>>(),
                "signature": sig,
                "signing_key_id": key_id,
                "signed_at": cert_signed_at,
            })
        };

        let t0 = chrono::Utc::now() - chrono::Duration::hours(1);
        let t1 = chrono::Utc::now();
        let ids0 = [uuid::Uuid::from_u128(1), uuid::Uuid::from_u128(2)];
        let ids1 = [uuid::Uuid::from_u128(3)];
        let root0 = "root0000";
        let root1 = "root1111";
        let b0 = mk_batch(1, root0, None, t0, t0, &ids0);
        let b1 = mk_batch(2, root1, Some(root0), t1, t1, &ids1);

        let bundle = serde_json::json!({
            "format": "agentum-audit-export-v1",
            "tenant_id": tenant_id,
            "exported_at": chrono::Utc::now().to_rfc3339(),
            "anchor_status": "anchored",
            "keys": [{
                "key_id": key_id,
                "public_key_pem": batch_pem,
                "created_at": created_at,
                "rotated_at": null,
                "anchor_signature": anchor_sig,
                "anchor_key_id": anchor_key_id,
                "cert_signed_at": cert_signed_at,
            }],
            "batches": [b0, b1],
        });
        (bundle, anchor_pubkey_pem)
    }

    // (a) export shape carries the cert fields — the bundle a verifier consumes
    // must contain anchor_signature/anchor_key_id/cert_signed_at per key.
    #[test]
    fn bundle_export_carries_cert_fields() {
        let (bundle, _pk) = build_valid_bundle(1, 10);
        let k = &bundle["keys"][0];
        assert!(k["anchor_signature"].is_string());
        assert!(k["anchor_key_id"].is_string());
        assert!(k["cert_signed_at"].is_string());
        assert_eq!(bundle["anchor_status"], "anchored");
    }

    // (b) round-trip — a correctly built + signed chain verifies ALL PASS with
    // the correct anchor pubkey. THE key proof.
    #[test]
    fn bundle_round_trip_all_pass() {
        let (bundle, anchor_pk) = build_valid_bundle(2, 20);
        let report = verify_bundle(&bundle.to_string(), &anchor_pk, None).expect("verify must run");
        assert!(report.overall_pass, "round-trip must PASS");
        assert!(report.keys_failed.is_empty());
        assert_eq!(report.batches.len(), 2);
        assert!(report.batches.iter().all(|b| b.pass));
    }

    // (c) tampered public_key_pem → cert mismatch → FAIL.
    #[test]
    fn bundle_tampered_pubkey_fails() {
        let (mut bundle, anchor_pk) = build_valid_bundle(3, 30);
        // Substitute the batch key's PEM with an attacker key (as a DBA would).
        let evil = SigningKey::from_bytes(&[99u8; 32]);
        bundle["keys"][0]["public_key_pem"] =
            serde_json::Value::String(ed25519_pubkey_pem(&evil.verifying_key()));
        let report = verify_bundle(&bundle.to_string(), &anchor_pk, None).expect("verify must run");
        assert!(!report.overall_pass, "substituted pubkey must FAIL");
        assert_eq!(report.keys_failed, vec!["key-1".to_string()]);
    }

    // (d) tampered merkle_root → batch signature (or chain) break → FAIL.
    #[test]
    fn bundle_tampered_root_fails() {
        let (mut bundle, anchor_pk) = build_valid_bundle(4, 40);
        bundle["batches"][0]["merkle_root"] = serde_json::Value::String("TAMPERED".to_string());
        let report = verify_bundle(&bundle.to_string(), &anchor_pk, None).expect("verify must run");
        assert!(!report.overall_pass, "tampered merkle_root must FAIL");
        // The signature over the tampered batch no longer matches.
        assert!(!report.batches[0].pass);
    }

    // (e) wrong anchor pubkey → all certs reject → FAIL.
    #[test]
    fn bundle_wrong_anchor_fails() {
        let (bundle, _correct_pk) = build_valid_bundle(5, 50);
        // Supply a DIFFERENT anchor pubkey than the one that signed the certs.
        let wrong = SigningKey::from_bytes(&[123u8; 32]);
        let wrong_pk = ed25519_pubkey_pem(&wrong.verifying_key());
        let report = verify_bundle(&bundle.to_string(), &wrong_pk, None).expect("verify must run");
        assert!(!report.overall_pass, "wrong anchor must FAIL");
        assert_eq!(report.keys_failed, vec!["key-1".to_string()]);
    }

    // (f) unanchored bundle → verify reports the weaker posture (certs absent)
    // rather than silently passing on cert trust; batch sigs still checked.
    #[test]
    fn bundle_unanchored_marks_status() {
        // A batch key with NO anchor cert, bundle marked unanchored.
        let batch_sk = SigningKey::from_bytes(&[60u8; 32]);
        let batch_pem = ed25519_pubkey_pem(&batch_sk.verifying_key());
        let tenant_id = "tenant-U";
        let t0 = chrono::Utc::now();
        let ids = [uuid::Uuid::from_u128(7)];
        let canonical =
            agentum_audit::canonical_row_bytes(tenant_id, "rootU", None, 1, t0, t0, &ids);
        let sig = hex::encode(batch_sk.sign(&canonical).to_bytes());
        let bundle = serde_json::json!({
            "format": "agentum-audit-export-v1",
            "tenant_id": tenant_id,
            "exported_at": chrono::Utc::now().to_rfc3339(),
            "anchor_status": "unanchored",
            "keys": [{
                "key_id": "key-U",
                "public_key_pem": batch_pem,
                "created_at": t0.to_rfc3339(),
                "rotated_at": null,
                "anchor_signature": null,
                "anchor_key_id": null,
                "cert_signed_at": null,
            }],
            "batches": [{
                "batch_id": 1,
                "tenant_id": tenant_id,
                "merkle_root": "rootU",
                "previous_root": null,
                "event_count": 1,
                "first_ts": t0.to_rfc3339(),
                "last_ts": t0.to_rfc3339(),
                "event_ids": ids.iter().map(|i| i.to_string()).collect::<Vec<_>>(),
                "signature": sig,
                "signing_key_id": "key-U",
                "signed_at": t0.to_rfc3339(),
            }],
        });
        // Any anchor pubkey supplied; unanchored bundles skip cert checks.
        let any = SigningKey::from_bytes(&[200u8; 32]);
        let any_pk = ed25519_pubkey_pem(&any.verifying_key());
        let report = verify_bundle(&bundle.to_string(), &any_pk, None).expect("verify must run");
        assert_eq!(report.anchor_status, "unanchored");
        // No cert failures (there are no certs to check) and the batch sig is
        // valid, so overall passes but the report documents the weaker posture.
        assert!(report.keys_failed.is_empty());
        assert!(report.overall_pass);
    }

    /// Render a `DateTime<Utc>` in the raw Postgres `CAST(timestamptz AS TEXT)`
    /// form (space separator, short `+00` offset) that a LEGACY export bundle
    /// carried before M1-G. Used to prove `verify-bundle` normalises defensively.
    fn to_raw_pg(ts: &str) -> String {
        // Input is normalised RFC3339-`Z` (`...729989Z`). Convert to the PG
        // text shape: `T` → space, trailing `Z` → `+00`.
        let no_z = ts.strip_suffix('Z').unwrap_or(ts);
        format!("{}+00", no_z.replacen('T', " ", 1))
    }

    // (M1-G, spec case c) A LEGACY bundle whose `created_at` is in raw Postgres
    // format (space separator, `+00` offset) — as pre-M1-G exports emitted —
    // must still verify: `verify-bundle` normalises the timestamp before
    // recomputing the cert bytes, reproducing the exact signed form.
    #[test]
    fn bundle_legacy_raw_pg_created_at_verifies() {
        let (mut bundle, anchor_pk) = build_valid_bundle(6, 60);
        let normalized = bundle["keys"][0]["created_at"]
            .as_str()
            .expect("created_at is a string")
            .to_string();
        // Sanity: the fixture emits the normalised `...Z` form.
        assert!(normalized.ends_with('Z'), "fixture should be normalised");
        // Downgrade it to the raw-PG shape a legacy producer would have written.
        let raw = to_raw_pg(&normalized);
        assert!(raw.contains(' ') && raw.ends_with("+00"), "raw PG shape");
        bundle["keys"][0]["created_at"] = serde_json::Value::String(raw);

        let report = verify_bundle(&bundle.to_string(), &anchor_pk, None).expect("verify must run");
        assert!(
            report.overall_pass,
            "legacy raw-PG created_at must still verify via normalisation"
        );
        assert!(report.keys_failed.is_empty());
    }

    // (M1-G) `normalize_cert_ts` is idempotent on an already-normalised `...Z`
    // input, and accepts the raw-PG form — both collapse to the same canonical
    // string (the value the cert was signed over).
    #[test]
    fn normalize_cert_ts_is_idempotent_and_format_agnostic() {
        let canonical = agentum_audit::normalize_cert_timestamp(
            chrono::DateTime::parse_from_rfc3339("2026-07-13T04:57:18.729989Z")
                .unwrap()
                .with_timezone(&chrono::Utc),
        );
        // Idempotent on the already-canonical value.
        assert_eq!(normalize_cert_ts(&canonical).unwrap(), canonical);
        // Raw-PG form normalises to the SAME canonical string.
        let raw = "2026-07-13 04:57:18.729989+00";
        assert_eq!(normalize_cert_ts(raw).unwrap(), canonical);
    }

    #[test]
    fn write_csv_produces_header_and_rows() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.csv");
        let json = serde_json::json!({
            "events": [{
                "event_id": "e1", "event_type": "policy_allow",
                "ts": "2024-01-01T00:00:00Z", "agent_id": "a1",
                "session_id": "s1", "actor": "agent", "tool": "stripe.read",
                "resource": "stripe-api", "outcome": "allow",
                "rule_id": null, "risk_score": 0.0, "detail": "{}",
            }]
        });
        write_csv(&json, path.to_str().unwrap()).unwrap();
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.starts_with("event_id,event_type,ts"));
        assert!(content.contains("\"policy_allow\""));
    }
}
