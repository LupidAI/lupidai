//! Integration tests for the S2-D06 approval evaluator.
//!
//! Each test requires a live Postgres reachable via `DATABASE_URL`
//! with migrations through 141 applied. When the env var is unset or
//! the server is unreachable the test logs a `skipping` line and
//! returns, per `.claude/rules/tests.md`.
//!
//! Verification targets (mirrors the S2-D06 spec):
//!   1. `record_approval_decision` succeeds when SOD holds.
//!   2. SOD rejection when submitter == approver (before signing).
//!   3. `evaluate_approval` returns `Met` when manifest rules satisfied.
//!   4. `evaluate_approval` returns `Pending { missing_roles }` listing
//!      what's missing.
//!   5. Signing produces a 64-byte Ed25519 signature on the row.
//!   6. Two decisions per (revision, approver, class) violate UNIQUE.
//!   7. Attestation-class round-trip is exercised in inline unit tests
//!      (in `src/approval.rs`); this integration suite uses
//!      `ServerAttested` for the on-DB path.

use std::sync::Arc;

use agentum_identity::kms::LocalKmsProvider;
use agentum_manifest::types::{ApprovalBlock, ApprovalRule};
use agentum_revisions::approval::{
    evaluate_approval, list_decisions_for_revision, record_approval_decision,
    record_self_approval_decision, ApprovalError, ApprovalQuorumStatus, AttestationClass,
};
use agentum_revisions::dao::agent_revisions::{insert as insert_revision, AgentRevision};
use agentum_revisions::dao::approval_keys::PgApprovalKeysDao;
use agentum_revisions::encryption::PiiCipher;
use chrono::Utc;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use uuid::Uuid;

async fn try_pool() -> Option<PgPool> {
    let url = std::env::var("DATABASE_URL").ok()?;
    PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(std::time::Duration::from_secs(2))
        .connect(&url)
        .await
        .ok()
}

async fn build_dao(pool: PgPool) -> (PgApprovalKeysDao, Arc<PiiCipher>) {
    let hex = hex::encode([0x42u8; 32]);
    let kms = LocalKmsProvider::new(hex);
    let cipher = PiiCipher::from_kms(&kms).await.expect("kms ok");
    let cipher = Arc::new(cipher);
    let dao = PgApprovalKeysDao::new(pool, cipher.clone());
    (dao, cipher)
}

/// Build a minimal valid agent_revisions row for tests.
async fn seed_revision(pool: &PgPool, tenant_id: Uuid, submitter: Uuid) -> Uuid {
    let revision_id = Uuid::new_v4();
    let agent_id = Uuid::new_v4();
    let now = Utc::now();
    let rev = AgentRevision {
        revision_id,
        parent_revision_id: None,
        tenant_id,
        agent_id,
        state: "awaiting_approval".to_string(),
        manifest_yaml: "apiVersion: lupid.dev/v1\nkind: Agent\n".to_string(),
        manifest_hash: vec![0u8; 32],
        printer_version: 1,
        binding_mode: "advisory".to_string(),
        submitted_by: submitter,
        submitted_at: now,
        state_changed_at: now,
        state_changed_by: Some(submitter),
        cedar_text: None,
        is_live: false,
        governing_revision_id: None,
        source_system: None,
        source_commit_sha: None,
        proposed_via: "test".to_string(),
    };
    insert_revision(pool, &rev).await.expect("seed revision ok");
    revision_id
}

async fn cleanup(pool: &PgPool, tenant_id: Uuid) {
    // revision_approval_decisions first (FK to agent_revisions + approval_keys).
    let _ = sqlx::query("DELETE FROM revision_approval_decisions WHERE tenant_id = $1")
        .bind(tenant_id)
        .execute(pool)
        .await;
    let _ = sqlx::query("DELETE FROM agent_revisions WHERE tenant_id = $1")
        .bind(tenant_id)
        .execute(pool)
        .await;
    let _ = sqlx::query("DELETE FROM approval_keys WHERE tenant_id = $1")
        .bind(tenant_id)
        .execute(pool)
        .await;
}

#[tokio::test]
async fn record_decision_succeeds_when_sod_holds() {
    let Some(pool) = try_pool().await else {
        eprintln!("DATABASE_URL unset or unreachable; skipping");
        return;
    };
    let tenant_id = Uuid::new_v4();
    cleanup(&pool, tenant_id).await;
    let (keys, _cipher) = build_dao(pool.clone()).await;
    keys.create(tenant_id).await.expect("seed approval key ok");

    let submitter = Uuid::new_v4();
    let approver = Uuid::new_v4();
    assert_ne!(submitter, approver);
    let revision_id = seed_revision(&pool, tenant_id, submitter).await;

    let payload = b"canonical-manifest-bytes-for-this-revision";
    let decision = record_approval_decision(
        &pool,
        &keys,
        revision_id,
        approver,
        AttestationClass::ServerAttested,
        payload,
        &["security_lead".to_string()],
        // CAPSTONE-WEBAUTHN — server_attested carries no webauthn detail.
        None,
    )
    .await
    .expect("record ok");

    assert_eq!(decision.revision_id, revision_id);
    assert_eq!(decision.tenant_id, tenant_id);
    assert_eq!(decision.approver_pseudonym_id, approver);
    assert_eq!(decision.attestation_class, AttestationClass::ServerAttested);
    // Signature target #5: 64-byte Ed25519 sig.
    assert_eq!(
        decision.signature.len(),
        64,
        "Ed25519 signature must be exactly 64 bytes"
    );
    assert_eq!(decision.signed_canonical_bytes, payload);

    // The roles assertion should be persisted on the detail JSONB.
    let roles = decision
        .detail
        .get("roles")
        .and_then(|v| v.as_array())
        .expect("roles array present");
    assert_eq!(roles.len(), 1);
    assert_eq!(roles[0].as_str(), Some("security_lead"));

    cleanup(&pool, tenant_id).await;
}

/// POLR-3: the fast-path self-approval helper records a signed
/// `server_attested` decision EVEN WHEN `submitter == approver` (the strict
/// SOD gate is intentionally bypassed — the orchestrator's cascade gate
/// already authorized it), and the signature verifies against the tenant's
/// active public key over the supplied canonical bytes.
#[tokio::test]
async fn self_approval_records_signed_server_attested_row() {
    let Some(pool) = try_pool().await else {
        eprintln!("DATABASE_URL unset or unreachable; skipping");
        return;
    };
    let tenant_id = Uuid::new_v4();
    cleanup(&pool, tenant_id).await;
    let (keys, _cipher) = build_dao(pool.clone()).await;
    keys.create(tenant_id).await.expect("seed approval key ok");

    // submitter == approver — the fast-path self-approval shape the strict
    // `record_approval_decision` would (correctly) reject.
    let actor = Uuid::new_v4();
    let revision_id = seed_revision(&pool, tenant_id, actor).await;

    let payload = b"canonical-RevisionSubmitted-bytes";
    let decision = record_self_approval_decision(
        &pool,
        &keys,
        revision_id,
        actor,
        payload,
        &["owner".to_string()],
    )
    .await
    .expect("self-approval records despite submitter == approver");

    // Class is hard-pinned to server_attested so audits can distinguish a
    // fast-path self-approval from a two-person decision.
    assert_eq!(decision.attestation_class, AttestationClass::ServerAttested);
    assert_eq!(decision.approver_pseudonym_id, actor);
    assert_eq!(decision.signed_canonical_bytes, payload);
    assert_eq!(decision.signature.len(), 64);

    // Exactly one decision row for the revision.
    let recorded = list_decisions_for_revision(&pool, revision_id)
        .await
        .expect("list ok");
    assert_eq!(recorded.len(), 1, "fast-path apply leaves exactly one row");

    // Signature verifies against the tenant's active public key over the
    // exact canonical bytes — the cryptographic proof POLR-3 requires.
    let sig_bytes: [u8; 64] = decision
        .signature
        .as_slice()
        .try_into()
        .expect("64-byte signature");
    let signature = ed25519_dalek::Signature::from_bytes(&sig_bytes);
    agentum_revisions::signing::verify(&keys, decision.key_id, &signature, payload)
        .await
        .expect("server_attested signature verifies with tenant pubkey");

    cleanup(&pool, tenant_id).await;
}

#[tokio::test]
async fn sod_rejects_self_approval() {
    let Some(pool) = try_pool().await else {
        eprintln!("DATABASE_URL unset or unreachable; skipping");
        return;
    };
    let tenant_id = Uuid::new_v4();
    cleanup(&pool, tenant_id).await;
    let (keys, _cipher) = build_dao(pool.clone()).await;
    keys.create(tenant_id).await.expect("seed approval key ok");

    let actor = Uuid::new_v4();
    let revision_id = seed_revision(&pool, tenant_id, actor).await;

    let err = record_approval_decision(
        &pool,
        &keys,
        revision_id,
        actor, // <-- same as submitter
        AttestationClass::ServerAttested,
        b"payload",
        &["security_lead".to_string()],
        None,
    )
    .await
    .expect_err("SOD must reject self-approval");

    match err {
        ApprovalError::SegregationOfDutiesViolation {
            submitter,
            approver,
        } => {
            assert_eq!(submitter, actor);
            assert_eq!(approver, actor);
        }
        other => panic!("expected SegregationOfDutiesViolation, got {other:?}"),
    }

    // No row should have been inserted.
    let recorded = list_decisions_for_revision(&pool, revision_id)
        .await
        .expect("list ok");
    assert!(
        recorded.is_empty(),
        "SOD-rejected attempt must not persist a row"
    );

    cleanup(&pool, tenant_id).await;
}

#[tokio::test]
async fn evaluate_returns_met_when_all_rules_satisfied() {
    let Some(pool) = try_pool().await else {
        eprintln!("DATABASE_URL unset or unreachable; skipping");
        return;
    };
    let tenant_id = Uuid::new_v4();
    cleanup(&pool, tenant_id).await;
    let (keys, _cipher) = build_dao(pool.clone()).await;
    keys.create(tenant_id).await.expect("seed approval key ok");

    let submitter = Uuid::new_v4();
    let approver_a = Uuid::new_v4();
    let approver_b = Uuid::new_v4();
    let revision_id = seed_revision(&pool, tenant_id, submitter).await;

    // Record two decisions covering two distinct roles.
    let _ = record_approval_decision(
        &pool,
        &keys,
        revision_id,
        approver_a,
        AttestationClass::ServerAttested,
        b"payload-a",
        &["security_lead".to_string()],
        None,
    )
    .await
    .expect("approver_a ok");
    let _ = record_approval_decision(
        &pool,
        &keys,
        revision_id,
        approver_b,
        AttestationClass::ServerAttested,
        b"payload-b",
        &["compliance_lead".to_string()],
        None,
    )
    .await
    .expect("approver_b ok");

    let approval = ApprovalBlock {
        rules: vec![
            ApprovalRule {
                id: "r1".to_string(),
                if_predicate: None,
                diff_change: None,
                require: vec!["security_lead".to_string()],
                timeout: None,
            },
            ApprovalRule {
                id: "r2".to_string(),
                if_predicate: None,
                diff_change: None,
                require: vec!["compliance_lead".to_string()],
                timeout: None,
            },
        ],
        timeout: None,
    };

    let status = evaluate_approval(&pool, revision_id, &approval)
        .await
        .expect("evaluate ok");
    match status {
        ApprovalQuorumStatus::Met { decisions_counted } => {
            assert_eq!(decisions_counted, 2);
        }
        other => panic!("expected Met, got {other:?}"),
    }

    cleanup(&pool, tenant_id).await;
}

#[tokio::test]
async fn evaluate_returns_pending_with_missing_roles() {
    let Some(pool) = try_pool().await else {
        eprintln!("DATABASE_URL unset or unreachable; skipping");
        return;
    };
    let tenant_id = Uuid::new_v4();
    cleanup(&pool, tenant_id).await;
    let (keys, _cipher) = build_dao(pool.clone()).await;
    keys.create(tenant_id).await.expect("seed approval key ok");

    let submitter = Uuid::new_v4();
    let approver_a = Uuid::new_v4();
    let revision_id = seed_revision(&pool, tenant_id, submitter).await;

    // Only `security_lead` is satisfied — `compliance_lead` and
    // `legal_lead` are still missing.
    record_approval_decision(
        &pool,
        &keys,
        revision_id,
        approver_a,
        AttestationClass::ServerAttested,
        b"payload-a",
        &["security_lead".to_string()],
        None,
    )
    .await
    .expect("approver_a ok");

    let approval = ApprovalBlock {
        rules: vec![ApprovalRule {
            id: "r1".to_string(),
            if_predicate: None,
            diff_change: None,
            require: vec![
                "security_lead".to_string(),
                "compliance_lead".to_string(),
                "legal_lead".to_string(),
            ],
            timeout: None,
        }],
        timeout: None,
    };

    let status = evaluate_approval(&pool, revision_id, &approval)
        .await
        .expect("evaluate ok");
    match status {
        ApprovalQuorumStatus::Pending {
            missing_roles,
            decisions_counted,
        } => {
            assert_eq!(decisions_counted, 1);
            // BTreeSet ordering — alphabetical.
            assert_eq!(
                missing_roles,
                vec!["compliance_lead".to_string(), "legal_lead".to_string()],
            );
        }
        other => panic!("expected Pending, got {other:?}"),
    }

    cleanup(&pool, tenant_id).await;
}

#[tokio::test]
async fn duplicate_decision_violates_unique() {
    let Some(pool) = try_pool().await else {
        eprintln!("DATABASE_URL unset or unreachable; skipping");
        return;
    };
    let tenant_id = Uuid::new_v4();
    cleanup(&pool, tenant_id).await;
    let (keys, _cipher) = build_dao(pool.clone()).await;
    keys.create(tenant_id).await.expect("seed approval key ok");

    let submitter = Uuid::new_v4();
    let approver = Uuid::new_v4();
    let revision_id = seed_revision(&pool, tenant_id, submitter).await;

    record_approval_decision(
        &pool,
        &keys,
        revision_id,
        approver,
        AttestationClass::ServerAttested,
        b"payload",
        &["security_lead".to_string()],
        None,
    )
    .await
    .expect("first decision ok");

    let err = record_approval_decision(
        &pool,
        &keys,
        revision_id,
        approver,
        AttestationClass::ServerAttested,
        b"payload-2", // different bytes — uniqueness is on (rev, approver, class)
        &["security_lead".to_string()],
        None,
    )
    .await
    .expect_err("second decision must violate UNIQUE");

    match err {
        ApprovalError::DuplicateDecision {
            revision_id: rid,
            approver: a,
            class,
        } => {
            assert_eq!(rid, revision_id);
            assert_eq!(a, approver);
            assert_eq!(class, "server_attested");
        }
        other => panic!("expected DuplicateDecision, got {other:?}"),
    }

    // The first decision is still present.
    let all = list_decisions_for_revision(&pool, revision_id)
        .await
        .expect("list ok");
    assert_eq!(all.len(), 1);

    cleanup(&pool, tenant_id).await;
}
