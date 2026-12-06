//! Integration tests for the console fast-path orchestrator (POLR-3).
//!
//! Each test requires a live Postgres reachable via `DATABASE_URL` with the
//! `migrations/` set applied (through at least 161 for
//! `projects.approval_threshold_role`). When the env var is unset or the
//! server is unreachable the test logs `skipping` and returns, per
//! `.claude/rules/tests.md`.
//!
//! Verification target (POLR-3): a fast-path apply
//! (`propose_and_maybe_apply` → `AppliedLive`) leaves EXACTLY ONE signed
//! `server_attested` decision row, verifiable against the tenant's active
//! public key over the canonical `RevisionSubmitted` bytes.

use std::sync::Arc;

use agentum_identity::kms::LocalKmsProvider;
use agentum_revisions::approval::{list_decisions_for_revision, AttestationClass};
use agentum_revisions::dao::approval_keys::PgApprovalKeysDao;
use agentum_revisions::encryption::PiiCipher;
use agentum_revisions::{
    propose_and_maybe_apply, ApplyStep, CascadeRole, ProposalInput, ProposalOutcome,
    ProposedDiffClass,
};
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

async fn build_keys(pool: PgPool) -> PgApprovalKeysDao {
    let hex = hex::encode([0x42u8; 32]);
    let kms = LocalKmsProvider::new(hex);
    let cipher = PiiCipher::from_kms(&kms).await.expect("kms ok");
    PgApprovalKeysDao::new(pool, Arc::new(cipher))
}

async fn seed_project(pool: &PgPool, project_id: Uuid, tenant_id: Uuid, threshold: &str) {
    // `projects` FKs `workspace_id → workspaces`, and `workspaces` FKs
    // `tenant_id → tenants`, so the threshold lookup row only exists if the
    // whole `tenant → workspace → project` chain is seeded. Earlier the helper
    // inserted only the project (with a dangling workspace_id), so the FK
    // rejected it; the `let _` swallowed the error and every test 500'd with
    // "project not found for threshold lookup". Seed the full chain. Random
    // ids keep each test isolated; `cleanup` tears the chain down in FK order.
    let workspace_id = Uuid::new_v4();
    let _ = sqlx::query(
        "INSERT INTO tenants (tenant_id, name) VALUES ($1, $2) \
         ON CONFLICT (tenant_id) DO NOTHING",
    )
    .bind(tenant_id.to_string())
    .bind(format!("tenant-{}", tenant_id.simple()))
    .execute(pool)
    .await;
    let _ = sqlx::query(
        "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email) \
         VALUES ($1, $2, $3, $4, 'test@lupid.local') \
         ON CONFLICT (workspace_id) DO NOTHING",
    )
    .bind(workspace_id)
    .bind(tenant_id.to_string())
    .bind(format!("ws-{}", workspace_id.simple()))
    .bind(format!("ws-{}", workspace_id.simple()))
    .execute(pool)
    .await;
    // `projects.agent_id` is NOT NULL with no default (later migration) and has
    // no FK, so a random uuid satisfies it.
    let _ = sqlx::query(
        "INSERT INTO projects \
           (project_id, workspace_id, tenant_id, name, slug, archetype, agent_id, \
            created_by_email, approval_threshold_role) \
         VALUES ($1, $2, $3, $4, $5, 'agent', $6, 'test@lupid.local', $7) \
         ON CONFLICT (project_id) DO NOTHING",
    )
    .bind(project_id)
    .bind(workspace_id)
    .bind(tenant_id.to_string())
    .bind(format!("project-{}", project_id.simple()))
    .bind(format!("project-{}", project_id.simple()))
    .bind(Uuid::new_v4())
    .bind(threshold)
    .execute(pool)
    .await;
}

/// ENGINE-LIVE-ASSESSMENT 2026-06-20: set the tenant's `require_two_person`
/// switch in `tenant_settings`. `tenant_settings.tenant_id` is the tenant
/// UUID stringified (matching the orchestrator's `tenant_id.to_string()`
/// binding). A row must already exist via the FK to `tenants` (seed_project
/// inserts it). `value` of 1 = ON, 0 = OFF.
async fn set_require_two_person(pool: &PgPool, tenant_id: Uuid, value: i16) {
    let _ = sqlx::query(
        "INSERT INTO tenant_settings (tenant_id, require_two_person) VALUES ($1, $2) \
         ON CONFLICT (tenant_id) DO UPDATE SET require_two_person = EXCLUDED.require_two_person",
    )
    .bind(tenant_id.to_string())
    .bind(value)
    .execute(pool)
    .await;
}

async fn cleanup(pool: &PgPool, tenant_id: Uuid, project_id: Uuid) {
    let _ = sqlx::query("DELETE FROM tenant_settings WHERE tenant_id = $1")
        .bind(tenant_id.to_string())
        .execute(pool)
        .await;
    let _ = sqlx::query("DELETE FROM revision_approval_decisions WHERE tenant_id = $1")
        .bind(tenant_id)
        .execute(pool)
        .await;
    let _ = sqlx::query("DELETE FROM revision_events WHERE tenant_id = $1")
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
    let _ = sqlx::query("DELETE FROM projects WHERE project_id = $1")
        .bind(project_id)
        .execute(pool)
        .await;
    // FK order: projects (above) → workspaces → tenants. Scoped to this
    // test's random tenant_id, so it never touches real data.
    let _ = sqlx::query("DELETE FROM workspaces WHERE tenant_id = $1")
        .bind(tenant_id.to_string())
        .execute(pool)
        .await;
    let _ = sqlx::query("DELETE FROM tenants WHERE tenant_id = $1")
        .bind(tenant_id.to_string())
        .execute(pool)
        .await;
}

/// An `ApplyStep` that just records it ran — no real mutation needed to
/// exercise the orchestrator's signing + state-machine path.
struct NoopApply;

#[async_trait::async_trait]
impl ApplyStep for NoopApply {
    async fn apply(&self, _pool: &PgPool) -> Result<(), agentum_core::AgentumError> {
        Ok(())
    }
}

/// An `ApplyStep` that flips a shared flag when the orchestrator runs `apply()`.
/// Lets a test assert the mutation ran on the fast path but NOT on the queued
/// path (where the closure is dropped and the real mutation is replayed later
/// by the API's `replay_capability_toggle`).
#[derive(Clone, Default)]
struct ProbeApply(Arc<std::sync::atomic::AtomicBool>);

#[async_trait::async_trait]
impl ApplyStep for ProbeApply {
    async fn apply(&self, _pool: &PgPool) -> Result<(), agentum_core::AgentumError> {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
}

/// POLR-3: an Owner fast-path apply produces `AppliedLive` and leaves exactly
/// one signed `server_attested` decision row verifiable with the tenant key.
#[tokio::test]
async fn fast_path_apply_leaves_one_signed_server_attested_row() {
    let Some(pool) = try_pool().await else {
        eprintln!("DATABASE_URL unset or unreachable; skipping");
        return;
    };
    let tenant_id = Uuid::new_v4();
    let project_id = Uuid::new_v4();
    cleanup(&pool, tenant_id, project_id).await;

    let keys = build_keys(pool.clone()).await;
    keys.create(tenant_id).await.expect("seed approval key ok");
    seed_project(&pool, project_id, tenant_id, "Admin").await;

    let actor_pseudonym_id = Uuid::new_v4();
    let input = ProposalInput {
        console_fast_path: false,
        tenant_id,
        agent_id: Uuid::new_v4(),
        project_id,
        actor_pseudonym_id,
        // Owner >= Admin threshold → cascade SOD allows self-approve.
        actor_role: CascadeRole::Owner,
        // A genuinely fast-path-eligible class (low risk).
        diff_class: ProposedDiffClass::AgentMetaOnly,
        diff_payload: serde_json::json!({"purpose": "new purpose"}),
        title: "Edit agent: purpose".to_string(),
    };

    let outcome = propose_and_maybe_apply(&pool, &keys, input, NoopApply)
        .await
        .expect("fast-path proposal applies");

    let revision_id = match outcome {
        ProposalOutcome::AppliedLive { revision_id } => revision_id,
        ProposalOutcome::QueuedAwaitingApproval { .. } => {
            panic!("Owner at/above threshold on a low-risk class must fast-path apply")
        }
    };

    let decisions = list_decisions_for_revision(&pool, revision_id)
        .await
        .expect("list decisions");
    assert_eq!(
        decisions.len(),
        1,
        "fast-path apply must leave exactly one decision row"
    );
    let decision = &decisions[0];
    assert_eq!(decision.attestation_class, AttestationClass::ServerAttested);
    assert_eq!(decision.approver_pseudonym_id, actor_pseudonym_id);
    assert_eq!(decision.signature.len(), 64);

    // The signed bytes verify against the tenant's active public key.
    let sig_bytes: [u8; 64] = decision
        .signature
        .as_slice()
        .try_into()
        .expect("64-byte signature");
    let signature = ed25519_dalek::Signature::from_bytes(&sig_bytes);
    agentum_revisions::signing::verify(
        &keys,
        decision.key_id,
        &signature,
        &decision.signed_canonical_bytes,
    )
    .await
    .expect("server_attested signature verifies");

    cleanup(&pool, tenant_id, project_id).await;
}

/// POLR-2 / D4: a `CapabilityToggle` proposed by an Owner at/above the
/// project threshold fast-paths — `apply()` runs inline, the outcome is
/// `AppliedLive`, and a signed `server_attested` decision row is left.
#[tokio::test]
async fn capability_toggle_owner_fast_paths_and_runs_apply() {
    let Some(pool) = try_pool().await else {
        eprintln!("DATABASE_URL unset or unreachable; skipping");
        return;
    };
    let tenant_id = Uuid::new_v4();
    let project_id = Uuid::new_v4();
    cleanup(&pool, tenant_id, project_id).await;

    let keys = build_keys(pool.clone()).await;
    keys.create(tenant_id).await.expect("seed approval key ok");
    seed_project(&pool, project_id, tenant_id, "Admin").await;

    let probe = ProbeApply::default();
    let actor_pseudonym_id = Uuid::new_v4();
    let input = ProposalInput {
        console_fast_path: false,
        tenant_id,
        agent_id: Uuid::new_v4(),
        project_id,
        actor_pseudonym_id,
        actor_role: CascadeRole::Owner,
        diff_class: ProposedDiffClass::CapabilityToggle,
        diff_payload: serde_json::json!({
            "scope_dimension": "customer_id",
            "scope_value": "cust-123",
            "capability_id": "cap.web_search",
            "enabled": false,
        }),
        title: "capability toggle (customer_id=cust-123): cap.web_search -> off".to_string(),
    };

    let outcome = propose_and_maybe_apply(&pool, &keys, input, probe.clone())
        .await
        .expect("fast-path toggle applies");

    let revision_id = match outcome {
        ProposalOutcome::AppliedLive { revision_id } => revision_id,
        ProposalOutcome::QueuedAwaitingApproval { .. } => {
            panic!("Owner at/above threshold must fast-path a CapabilityToggle")
        }
    };
    assert!(
        probe.0.load(std::sync::atomic::Ordering::SeqCst),
        "fast-path apply() must run the toggle mutation inline"
    );

    let decisions = list_decisions_for_revision(&pool, revision_id)
        .await
        .expect("list decisions");
    assert_eq!(decisions.len(), 1, "fast-path leaves exactly one decision");
    assert_eq!(
        decisions[0].attestation_class,
        AttestationClass::ServerAttested
    );

    cleanup(&pool, tenant_id, project_id).await;
}

/// POLR-2 / D4: a `CapabilityToggle` proposed by an Operator (below the
/// project threshold) is QUEUED — `apply()` does NOT run inline (no state
/// change yet); the real mutation is replayed by the API on approval.
#[tokio::test]
async fn capability_toggle_operator_is_queued_without_applying() {
    let Some(pool) = try_pool().await else {
        eprintln!("DATABASE_URL unset or unreachable; skipping");
        return;
    };
    let tenant_id = Uuid::new_v4();
    let project_id = Uuid::new_v4();
    cleanup(&pool, tenant_id, project_id).await;

    let keys = build_keys(pool.clone()).await;
    keys.create(tenant_id).await.expect("seed approval key ok");
    // Threshold Owner → an Operator proposer is below threshold → queued.
    seed_project(&pool, project_id, tenant_id, "Owner").await;

    let probe = ProbeApply::default();
    let input = ProposalInput {
        console_fast_path: false,
        tenant_id,
        agent_id: Uuid::new_v4(),
        project_id,
        actor_pseudonym_id: Uuid::new_v4(),
        actor_role: CascadeRole::Operator,
        diff_class: ProposedDiffClass::CapabilityToggle,
        diff_payload: serde_json::json!({
            "scope_dimension": "customer_id",
            "scope_value": "cust-123",
            "capability_id": "cap.web_search",
            "enabled": false,
        }),
        title: "capability toggle (customer_id=cust-123): cap.web_search -> off".to_string(),
    };

    let outcome = propose_and_maybe_apply(&pool, &keys, input, probe.clone())
        .await
        .expect("queued toggle proposal");

    match outcome {
        ProposalOutcome::QueuedAwaitingApproval { .. } => {}
        ProposalOutcome::AppliedLive { .. } => {
            panic!("an Operator below threshold must NOT fast-path a CapabilityToggle")
        }
    }
    assert!(
        !probe.0.load(std::sync::atomic::Ordering::SeqCst),
        "queued path must NOT run apply() inline (no state change until approval)"
    );

    cleanup(&pool, tenant_id, project_id).await;
}

// ─── SCHEMA-CONSOLE-AUTHORING (2026-06-17) ──────────────────────────────────
//
// `IdentitySchema` is normally always-two-person (`fast_path_eligible` returns
// false). The owner-authorized `console_fast_path` flag — set ONLY by the
// direct install endpoint (`POST /agents/:id/schema`, console / `lupid schema
// push`) — admits IdentitySchema to the self-approval fast path, still gated
// by the cascade-SOD role/threshold check. The manifest/revision path leaves
// the flag false, so IdentitySchema there keeps two-person review. These four
// tests pin that contract.

/// console_fast_path + Owner → applies live (apply() runs inline).
#[tokio::test]
async fn schema_console_fast_path_owner_applies_live() {
    let Some(pool) = try_pool().await else {
        eprintln!("DATABASE_URL unset or unreachable; skipping");
        return;
    };
    let tenant_id = Uuid::new_v4();
    let project_id = Uuid::new_v4();
    cleanup(&pool, tenant_id, project_id).await;
    let keys = build_keys(pool.clone()).await;
    keys.create(tenant_id).await.expect("seed approval key ok");
    seed_project(&pool, project_id, tenant_id, "Admin").await;

    let probe = ProbeApply::default();
    let input = ProposalInput {
        console_fast_path: true,
        tenant_id,
        agent_id: Uuid::new_v4(),
        project_id,
        actor_pseudonym_id: Uuid::new_v4(),
        actor_role: CascadeRole::Owner,
        diff_class: ProposedDiffClass::IdentitySchema,
        diff_payload: serde_json::json!({ "op": "install" }),
        title: "Install identity schema".to_string(),
    };
    let outcome = propose_and_maybe_apply(&pool, &keys, input, probe.clone())
        .await
        .expect("console fast-path schema install applies");
    assert!(
        matches!(outcome, ProposalOutcome::AppliedLive { .. }),
        "console_fast_path + Owner IdentitySchema must apply live, got {outcome:?}"
    );
    assert!(
        probe.0.load(std::sync::atomic::Ordering::SeqCst),
        "fast-path apply() must run the schema install inline"
    );
    cleanup(&pool, tenant_id, project_id).await;
}

/// console_fast_path + Admin at threshold=Admin → applies live.
#[tokio::test]
async fn schema_console_fast_path_admin_at_admin_threshold_applies_live() {
    let Some(pool) = try_pool().await else {
        eprintln!("DATABASE_URL unset or unreachable; skipping");
        return;
    };
    let tenant_id = Uuid::new_v4();
    let project_id = Uuid::new_v4();
    cleanup(&pool, tenant_id, project_id).await;
    let keys = build_keys(pool.clone()).await;
    keys.create(tenant_id).await.expect("seed approval key ok");
    seed_project(&pool, project_id, tenant_id, "Admin").await;

    let input = ProposalInput {
        console_fast_path: true,
        tenant_id,
        agent_id: Uuid::new_v4(),
        project_id,
        actor_pseudonym_id: Uuid::new_v4(),
        actor_role: CascadeRole::Admin,
        diff_class: ProposedDiffClass::IdentitySchema,
        diff_payload: serde_json::json!({ "op": "install" }),
        title: "Install identity schema".to_string(),
    };
    let outcome = propose_and_maybe_apply(&pool, &keys, input, NoopApply)
        .await
        .expect("admin@admin-threshold console install applies");
    assert!(
        matches!(outcome, ProposalOutcome::AppliedLive { .. }),
        "Admin at threshold=Admin must fast-path with console_fast_path, got {outcome:?}"
    );
    cleanup(&pool, tenant_id, project_id).await;
}

/// console_fast_path + Admin at threshold=Owner → still QUEUED (cascade SOD
/// gates: an Admin cannot self-approve when the project requires Owner).
#[tokio::test]
async fn schema_console_fast_path_admin_below_owner_threshold_is_queued() {
    let Some(pool) = try_pool().await else {
        eprintln!("DATABASE_URL unset or unreachable; skipping");
        return;
    };
    let tenant_id = Uuid::new_v4();
    let project_id = Uuid::new_v4();
    cleanup(&pool, tenant_id, project_id).await;
    let keys = build_keys(pool.clone()).await;
    keys.create(tenant_id).await.expect("seed approval key ok");
    seed_project(&pool, project_id, tenant_id, "Owner").await;

    let probe = ProbeApply::default();
    let input = ProposalInput {
        console_fast_path: true,
        tenant_id,
        agent_id: Uuid::new_v4(),
        project_id,
        actor_pseudonym_id: Uuid::new_v4(),
        actor_role: CascadeRole::Admin,
        diff_class: ProposedDiffClass::IdentitySchema,
        diff_payload: serde_json::json!({ "op": "install" }),
        title: "Install identity schema".to_string(),
    };
    let outcome = propose_and_maybe_apply(&pool, &keys, input, probe.clone())
        .await
        .expect("admin-below-owner-threshold install proposal");
    assert!(
        matches!(outcome, ProposalOutcome::QueuedAwaitingApproval { .. }),
        "Admin below Owner threshold must queue even with console_fast_path, got {outcome:?}"
    );
    assert!(
        !probe.0.load(std::sync::atomic::Ordering::SeqCst),
        "queued path must NOT run apply() inline"
    );
    cleanup(&pool, tenant_id, project_id).await;
}

/// console_fast_path = FALSE (the manifest/revision path) + Owner → still
/// QUEUED: IdentitySchema without the flag keeps its two-person review. This
/// proves the manifest path is untouched by the console override.
#[tokio::test]
async fn schema_without_console_fast_path_still_queues_even_for_owner() {
    let Some(pool) = try_pool().await else {
        eprintln!("DATABASE_URL unset or unreachable; skipping");
        return;
    };
    let tenant_id = Uuid::new_v4();
    let project_id = Uuid::new_v4();
    cleanup(&pool, tenant_id, project_id).await;
    let keys = build_keys(pool.clone()).await;
    keys.create(tenant_id).await.expect("seed approval key ok");
    seed_project(&pool, project_id, tenant_id, "Admin").await;

    let probe = ProbeApply::default();
    let input = ProposalInput {
        console_fast_path: false,
        tenant_id,
        agent_id: Uuid::new_v4(),
        project_id,
        actor_pseudonym_id: Uuid::new_v4(),
        actor_role: CascadeRole::Owner,
        diff_class: ProposedDiffClass::IdentitySchema,
        diff_payload: serde_json::json!({ "op": "install" }),
        title: "Install identity schema (manifest path)".to_string(),
    };
    let outcome = propose_and_maybe_apply(&pool, &keys, input, probe.clone())
        .await
        .expect("manifest-path schema proposal");
    assert!(
        matches!(outcome, ProposalOutcome::QueuedAwaitingApproval { .. }),
        "IdentitySchema without console_fast_path must always queue (two-person), got {outcome:?}"
    );
    assert!(
        !probe.0.load(std::sync::atomic::Ordering::SeqCst),
        "queued path must NOT run apply() inline"
    );
    cleanup(&pool, tenant_id, project_id).await;
}

// ─── ENGINE-LIVE-ASSESSMENT 2026-06-20 (Revision) — enforceable + audited ──
//
// `require_two_person` ON refuses submitter==approver self-approval even on
// the cascade fast-path; OFF keeps the fast-path but the single-actor approval
// is ALWAYS stamped visible (`detail.self_approved = true`).

/// require_two_person ON: an Owner at/above threshold who would otherwise
/// fast-path is REFUSED self-approval and QUEUED for a distinct approver.
#[tokio::test]
async fn require_two_person_on_rejects_owner_self_approve() {
    let Some(pool) = try_pool().await else {
        eprintln!("DATABASE_URL unset or unreachable; skipping");
        return;
    };
    let tenant_id = Uuid::new_v4();
    let project_id = Uuid::new_v4();
    cleanup(&pool, tenant_id, project_id).await;
    let keys = build_keys(pool.clone()).await;
    keys.create(tenant_id).await.expect("seed approval key ok");
    seed_project(&pool, project_id, tenant_id, "Admin").await;
    // Tenant requires two-person control.
    set_require_two_person(&pool, tenant_id, 1).await;

    let probe = ProbeApply::default();
    let input = ProposalInput {
        console_fast_path: false,
        tenant_id,
        agent_id: Uuid::new_v4(),
        project_id,
        actor_pseudonym_id: Uuid::new_v4(),
        // Owner >= Admin threshold → cascade SOD would normally allow self-approve.
        actor_role: CascadeRole::Owner,
        diff_class: ProposedDiffClass::AgentMetaOnly,
        diff_payload: serde_json::json!({"purpose": "new purpose"}),
        title: "Edit agent: purpose".to_string(),
    };

    let outcome = propose_and_maybe_apply(&pool, &keys, input, probe.clone())
        .await
        .expect("two-person proposal queues");

    assert!(
        matches!(outcome, ProposalOutcome::QueuedAwaitingApproval { .. }),
        "require_two_person ON must QUEUE an Owner self-approval, got {outcome:?}"
    );
    assert!(
        !probe.0.load(std::sync::atomic::Ordering::SeqCst),
        "queued path must NOT run apply() inline"
    );

    cleanup(&pool, tenant_id, project_id).await;
}

/// require_two_person ON also blocks the SCHEMA-CONSOLE-AUTHORING fast-path
/// override (console_fast_path + IdentitySchema): the two-person switch gates
/// the WHOLE self-approval branch.
#[tokio::test]
async fn require_two_person_on_blocks_console_fast_path_schema() {
    let Some(pool) = try_pool().await else {
        eprintln!("DATABASE_URL unset or unreachable; skipping");
        return;
    };
    let tenant_id = Uuid::new_v4();
    let project_id = Uuid::new_v4();
    cleanup(&pool, tenant_id, project_id).await;
    let keys = build_keys(pool.clone()).await;
    keys.create(tenant_id).await.expect("seed approval key ok");
    seed_project(&pool, project_id, tenant_id, "Admin").await;
    set_require_two_person(&pool, tenant_id, 1).await;

    let probe = ProbeApply::default();
    let input = ProposalInput {
        console_fast_path: true,
        tenant_id,
        agent_id: Uuid::new_v4(),
        project_id,
        actor_pseudonym_id: Uuid::new_v4(),
        actor_role: CascadeRole::Owner,
        diff_class: ProposedDiffClass::IdentitySchema,
        diff_payload: serde_json::json!({ "op": "install" }),
        title: "Install identity schema".to_string(),
    };
    let outcome = propose_and_maybe_apply(&pool, &keys, input, probe.clone())
        .await
        .expect("two-person schema proposal queues");
    assert!(
        matches!(outcome, ProposalOutcome::QueuedAwaitingApproval { .. }),
        "require_two_person ON must QUEUE even the console_fast_path schema override, got {outcome:?}"
    );
    assert!(
        !probe.0.load(std::sync::atomic::Ordering::SeqCst),
        "queued path must NOT run apply() inline"
    );
    cleanup(&pool, tenant_id, project_id).await;
}

/// require_two_person OFF (explicit 0): the Owner fast-path applies live AND
/// the signed decision row carries `detail.self_approved = true` so the
/// single-actor approval is always visible to operators/auditors.
#[tokio::test]
async fn require_two_person_off_applies_but_stamps_self_approved() {
    let Some(pool) = try_pool().await else {
        eprintln!("DATABASE_URL unset or unreachable; skipping");
        return;
    };
    let tenant_id = Uuid::new_v4();
    let project_id = Uuid::new_v4();
    cleanup(&pool, tenant_id, project_id).await;
    let keys = build_keys(pool.clone()).await;
    keys.create(tenant_id).await.expect("seed approval key ok");
    seed_project(&pool, project_id, tenant_id, "Admin").await;
    // Explicit OFF (mirrors an existing tenant that opted out / the NULL
    // legacy posture).
    set_require_two_person(&pool, tenant_id, 0).await;

    let actor_pseudonym_id = Uuid::new_v4();
    let input = ProposalInput {
        console_fast_path: false,
        tenant_id,
        agent_id: Uuid::new_v4(),
        project_id,
        actor_pseudonym_id,
        actor_role: CascadeRole::Owner,
        diff_class: ProposedDiffClass::AgentMetaOnly,
        diff_payload: serde_json::json!({"purpose": "new purpose"}),
        title: "Edit agent: purpose".to_string(),
    };

    let outcome = propose_and_maybe_apply(&pool, &keys, input, NoopApply)
        .await
        .expect("fast-path proposal applies");
    let revision_id = match outcome {
        ProposalOutcome::AppliedLive { revision_id } => revision_id,
        ProposalOutcome::QueuedAwaitingApproval { .. } => {
            panic!("require_two_person OFF must keep the Owner fast-path")
        }
    };

    let decisions = list_decisions_for_revision(&pool, revision_id)
        .await
        .expect("list decisions");
    assert_eq!(decisions.len(), 1, "fast-path leaves exactly one decision");
    let decision = &decisions[0];
    assert_eq!(decision.attestation_class, AttestationClass::ServerAttested);
    // The single-actor approval is VISIBLE.
    assert_eq!(
        decision.detail.get("self_approved"),
        Some(&serde_json::Value::Bool(true)),
        "fast-path self-approval must stamp detail.self_approved = true, got: {:?}",
        decision.detail
    );

    cleanup(&pool, tenant_id, project_id).await;
}

/// require_two_person ABSENT (no tenant_settings row at all): an existing
/// tenant that never opted in keeps the legacy fast-path (NOT bricked). This
/// pins the "do not retroactively break existing tenants" design decision.
#[tokio::test]
async fn require_two_person_absent_keeps_legacy_fast_path() {
    let Some(pool) = try_pool().await else {
        eprintln!("DATABASE_URL unset or unreachable; skipping");
        return;
    };
    let tenant_id = Uuid::new_v4();
    let project_id = Uuid::new_v4();
    cleanup(&pool, tenant_id, project_id).await;
    let keys = build_keys(pool.clone()).await;
    keys.create(tenant_id).await.expect("seed approval key ok");
    seed_project(&pool, project_id, tenant_id, "Admin").await;
    // Deliberately NO set_require_two_person → no tenant_settings row.

    let input = ProposalInput {
        console_fast_path: false,
        tenant_id,
        agent_id: Uuid::new_v4(),
        project_id,
        actor_pseudonym_id: Uuid::new_v4(),
        actor_role: CascadeRole::Owner,
        diff_class: ProposedDiffClass::AgentMetaOnly,
        diff_payload: serde_json::json!({"purpose": "new purpose"}),
        title: "Edit agent: purpose".to_string(),
    };
    let outcome = propose_and_maybe_apply(&pool, &keys, input, NoopApply)
        .await
        .expect("absent-settings proposal applies");
    assert!(
        matches!(outcome, ProposalOutcome::AppliedLive { .. }),
        "absent tenant_settings row must keep the legacy fast-path, got {outcome:?}"
    );

    cleanup(&pool, tenant_id, project_id).await;
}

/// Asymmetric F-4: a posture change that WEAKENS governance
/// (`PostureWeakening`) ALWAYS queues for a second approver — even for an
/// at-or-above-threshold actor on a tenant with two-person OFF (no
/// `tenant_settings` row). This is the asymmetry vs `AgentMetaOnly`
/// (`require_two_person_absent_keeps_legacy_fast_path` above), which fast-paths
/// under the identical setup. Disabling enforcement is the dangerous direction,
/// so it can never self-approve on the fast path.
#[tokio::test]
async fn posture_weakening_always_queues_even_with_two_person_off() {
    let Some(pool) = try_pool().await else {
        eprintln!("DATABASE_URL unset or unreachable; skipping");
        return;
    };
    let tenant_id = Uuid::new_v4();
    let project_id = Uuid::new_v4();
    cleanup(&pool, tenant_id, project_id).await;
    let keys = build_keys(pool.clone()).await;
    keys.create(tenant_id).await.expect("seed approval key ok");
    seed_project(&pool, project_id, tenant_id, "Admin").await;
    // Deliberately NO set_require_two_person → no tenant_settings row (2p OFF).

    let probe = ProbeApply::default();
    let input = ProposalInput {
        // Even with console_fast_path ON + Owner at/above threshold, a
        // PostureWeakening class is NOT admitted to the self-approval branch
        // (only IdentitySchema is, via the console override).
        console_fast_path: true,
        tenant_id,
        agent_id: Uuid::new_v4(),
        project_id,
        actor_pseudonym_id: Uuid::new_v4(),
        actor_role: CascadeRole::Owner,
        diff_class: ProposedDiffClass::PostureWeakening,
        diff_payload: serde_json::json!({ "governance_posture": "observe" }),
        title: "Edit agent: governance_posture".to_string(),
    };
    let outcome = propose_and_maybe_apply(&pool, &keys, input, probe.clone())
        .await
        .expect("posture-weakening proposal queues");
    assert!(
        matches!(outcome, ProposalOutcome::QueuedAwaitingApproval { .. }),
        "PostureWeakening must queue even with two-person OFF and an at-threshold \
         Owner, got {outcome:?}"
    );
    assert!(
        !probe.0.load(std::sync::atomic::Ordering::SeqCst),
        "queued PostureWeakening path must NOT run apply() inline"
    );

    cleanup(&pool, tenant_id, project_id).await;
}

/// Task J (J-2): a posture STRENGTHENING (observe → enforce) applies
/// immediately for an at-threshold actor even when the tenant REQUIRES
/// two-person — re-arming enforcement must never wait for a second approver.
#[tokio::test]
async fn posture_strengthening_applies_even_with_two_person_on() {
    for two_person in [1_i16, 0_i16] {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let project_id = Uuid::new_v4();
        cleanup(&pool, tenant_id, project_id).await;
        let keys = build_keys(pool.clone()).await;
        keys.create(tenant_id).await.expect("seed approval key ok");
        seed_project(&pool, project_id, tenant_id, "Admin").await;
        set_require_two_person(&pool, tenant_id, two_person).await;

        let probe = ProbeApply::default();
        let input = ProposalInput {
            console_fast_path: false,
            tenant_id,
            agent_id: Uuid::new_v4(),
            project_id,
            actor_pseudonym_id: Uuid::new_v4(),
            actor_role: CascadeRole::Owner,
            diff_class: ProposedDiffClass::PostureStrengthening,
            diff_payload: serde_json::json!({ "governance_posture": "enforce" }),
            title: "Edit agent: governance_posture".to_string(),
        };
        let outcome = propose_and_maybe_apply(&pool, &keys, input, probe.clone())
            .await
            .expect("posture-strengthening proposal applies");
        assert!(
            matches!(outcome, ProposalOutcome::AppliedLive { .. }),
            "PostureStrengthening must apply immediately (require_two_person={two_person}), got {outcome:?}"
        );
        assert!(
            probe.0.load(std::sync::atomic::Ordering::SeqCst),
            "fast-path strengthening must run apply() inline"
        );
        cleanup(&pool, tenant_id, project_id).await;
    }
}

/// Task J (J-2): the two-person exemption is for strengthening only — a
/// posture WEAKENING still queues with two-person ON (and OFF, see above).
#[tokio::test]
async fn posture_weakening_queues_with_two_person_on() {
    let Some(pool) = try_pool().await else {
        eprintln!("DATABASE_URL unset or unreachable; skipping");
        return;
    };
    let tenant_id = Uuid::new_v4();
    let project_id = Uuid::new_v4();
    cleanup(&pool, tenant_id, project_id).await;
    let keys = build_keys(pool.clone()).await;
    keys.create(tenant_id).await.expect("seed approval key ok");
    seed_project(&pool, project_id, tenant_id, "Admin").await;
    set_require_two_person(&pool, tenant_id, 1).await;

    let probe = ProbeApply::default();
    let input = ProposalInput {
        console_fast_path: false,
        tenant_id,
        agent_id: Uuid::new_v4(),
        project_id,
        actor_pseudonym_id: Uuid::new_v4(),
        actor_role: CascadeRole::Owner,
        diff_class: ProposedDiffClass::PostureWeakening,
        diff_payload: serde_json::json!({ "governance_posture": "observe" }),
        title: "Edit agent: governance_posture".to_string(),
    };
    let outcome = propose_and_maybe_apply(&pool, &keys, input, probe.clone())
        .await
        .expect("posture-weakening proposal queues");
    assert!(
        matches!(outcome, ProposalOutcome::QueuedAwaitingApproval { .. }),
        "PostureWeakening must queue with two-person ON, got {outcome:?}"
    );
    assert!(!probe.0.load(std::sync::atomic::Ordering::SeqCst));
    cleanup(&pool, tenant_id, project_id).await;
}
