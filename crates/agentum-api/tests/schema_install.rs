//! S1-08 — integration coverage for `POST /api/v1/tenants/:tid/schema`.
//!
//! These tests exercise the transactional install DAO against a real
//! Postgres backend (via `TEST_DATABASE_URL`) and, where applicable,
//! the ClickHouse `apply_tenant_schema` path (via `CLICKHOUSE_URL`).
//!
//! The full end-to-end HTTP flow (auth middleware, role gate, route
//! wiring) is exercised by the in-tree `agentum-integration-tests`
//! harness; these tests focus on the load-bearing invariants the
//! spec enumerates:
//!
//! 1. v1 install creates a row with `applied_at` set.
//! 2. Identical re-install short-circuits via the dedupe index → no
//!    new row, original row returned.
//! 3. v2 add retires v1, inserts v2.
//! 4. `FOR UPDATE` lock serialises concurrent installs.
//!
//! ## Gating
//!
//! - `TEST_DATABASE_URL` unset → tests print a skip line and return Ok.
//! - `CLICKHOUSE_URL` unset → ClickHouse-touching assertions skip but
//!   the Postgres path still runs (mirrors
//!   `crates/agentum-audit/tests/dim_overflow_write.rs`).

use std::env;
use std::sync::Arc;

use agentum_api::dao::tenant_schema::{InsertOutcome, NewAgentSchemaRow, PgAgentSchemaDao};
use sqlx::any::AnyPoolOptions;
use uuid::Uuid;

/// Bootstrap an isolated Postgres schema for one test. Returns `None`
/// when `TEST_DATABASE_URL` is unset — the test prints a skip and
/// returns cleanly.
async fn bootstrap_pool(label: &str) -> Option<sqlx::AnyPool> {
    let db_url = match env::var("TEST_DATABASE_URL") {
        Ok(v) => v,
        Err(_) => {
            eprintln!("{label} skipped — set TEST_DATABASE_URL to run");
            return None;
        }
    };

    sqlx::any::install_default_drivers();

    let schema = format!("test_s1_08_{}", Uuid::new_v4().simple());

    // Bootstrap connection on the default search_path.
    let bootstrap = match AnyPoolOptions::new()
        .max_connections(1)
        .connect(&db_url)
        .await
    {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{label} skipped — could not connect to TEST_DATABASE_URL: {e}");
            return None;
        }
    };
    sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
        .execute(&bootstrap)
        .await
        .expect("create test schema");
    bootstrap.close().await;

    let url_with_schema = if db_url.contains('?') {
        format!("{db_url}&options=-csearch_path%3D{schema}")
    } else {
        format!("{db_url}?options=-csearch_path%3D{schema}")
    };
    let pool = AnyPoolOptions::new()
        .max_connections(4)
        .connect(&url_with_schema)
        .await
        .expect("connect with search_path");

    // Apply just the two migrations the DAO depends on. We avoid running
    // every migration because most are unrelated to S1-08 and slow the
    // suite down considerably.
    sqlx::query("CREATE EXTENSION IF NOT EXISTS pgcrypto")
        .execute(&pool)
        .await
        .ok();
    sqlx::query(include_str!("../../../migrations/100_tenant_schemas.sql"))
        .execute(&pool)
        .await
        .expect("apply migration 100");
    sqlx::query(include_str!(
        "../../../migrations/102_tenant_schemas_dedupe_idx.sql"
    ))
    .execute(&pool)
    .await
    .expect("apply migration 102");

    // PRE-S2-08 — migration 134 renames tenant_schemas → agent_schemas and
    // tightens the PK to include agent_id. The migration's backfill SELECT
    // references the `agents` table; we create a minimal stub here so the
    // SELECT parses (no rows exist yet, so the UPDATE is a no-op).
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS agents ( \
             agent_id UUID PRIMARY KEY, \
             tenant_id UUID NOT NULL, \
             created_at TIMESTAMPTZ NOT NULL DEFAULT NOW() \
         )",
    )
    .execute(&pool)
    .await
    .expect("create stub agents table");
    // The `scope_index` table is referenced by migration 134's step 8; we
    // also create a stub (matching `migrations/101_scope_index.sql`).
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS scope_index ( \
             tenant_id UUID NOT NULL, \
             scope_dimension TEXT NOT NULL, \
             scope_value TEXT NOT NULL, \
             first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), \
             last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), \
             event_count BIGINT NOT NULL DEFAULT 0, \
             metadata JSONB NOT NULL DEFAULT '{}'::jsonb, \
             archived_at TIMESTAMPTZ, \
             CONSTRAINT scope_index_pkey PRIMARY KEY (tenant_id, scope_dimension, scope_value) \
         )",
    )
    .execute(&pool)
    .await
    .expect("create stub scope_index table");

    sqlx::query(include_str!(
        "../../../migrations/134_rename_tenant_schemas_to_agent_schemas.sql"
    ))
    .execute(&pool)
    .await
    .expect("apply migration 134");

    Some(pool)
}

/// Smallest valid TenantSchema JSON — one dimension, no scoping, no
/// ClickHouse hint. The handler accepts arbitrary `serde_json::Value`
/// and validates via `TenantSchema::parse_value`; the DAO doesn't
/// re-parse, it just stores the canonicalised JSON.
fn sample_definition(name: &str) -> serde_json::Value {
    serde_json::json!({
        "version": 1,
        "dimensions": [
            {
                "name": name,
                "source": { "kind": "context", "path": "user.email" }
            }
        ]
    })
}

#[tokio::test]
async fn insert_then_idempotent_reinstall() {
    let Some(pool) = bootstrap_pool("insert_then_idempotent_reinstall").await else {
        return;
    };
    let dao = PgAgentSchemaDao::new(pool.clone());
    let tenant = Uuid::new_v4();
    let agent = Uuid::new_v4();
    let definition = sample_definition("account_id");

    // First install — Inserted.
    {
        let mut tx = pool.begin().await.expect("begin");
        let version = dao
            .next_version(tenant, agent, &mut tx)
            .await
            .expect("next_version");
        assert_eq!(version, 1);
        let row = NewAgentSchemaRow {
            tenant_id: tenant,
            agent_id: agent,
            version,
            definition: definition.clone(),
            scoping_dimension: None,
            manifest_revision_id: None,
        };
        let outcome = dao.insert(row, &mut tx).await.expect("insert");
        assert!(matches!(outcome, InsertOutcome::Inserted(_)));
        dao.mark_applied(tenant, agent, version, &mut tx)
            .await
            .expect("mark_applied");
        dao.retire_previous(tenant, agent, version, &mut tx)
            .await
            .expect("retire_previous");
        tx.commit().await.expect("commit");
    }

    // Second install with byte-identical canonical JSON → DuplicateExisting.
    {
        let mut tx = pool.begin().await.expect("begin");
        // next_version will allocate v2; the on-conflict path then steers
        // us onto the idempotent path. The handler rolls the tx back on
        // DuplicateExisting so the v2 number is never persisted.
        let version = dao
            .next_version(tenant, agent, &mut tx)
            .await
            .expect("next_version");
        assert_eq!(version, 2);
        let row = NewAgentSchemaRow {
            tenant_id: tenant,
            agent_id: agent,
            version,
            definition: definition.clone(),
            scoping_dimension: None,
            manifest_revision_id: None,
        };
        let outcome = dao.insert(row, &mut tx).await.expect("insert");
        match outcome {
            InsertOutcome::DuplicateExisting(r) => {
                assert_eq!(r.version, 1, "duplicate should return the v1 row");
            }
            InsertOutcome::Inserted(_) => panic!("expected DuplicateExisting, got Inserted"),
        }
        tx.rollback().await.ok();
    }

    // The single live row remains v1.
    let live = dao.get_live(tenant, agent).await.expect("get_live");
    let live = live.expect("expected a live schema row");
    assert_eq!(live.version, 1);
}

/// G14 / R47 regression — re-installing a definition whose JSON keys are
/// NOT in sorted order must still hit the idempotent `DuplicateExisting`
/// path (not `RowNotFound`/422). The conflict-fallback SELECT now matches
/// on canonical JSONB content equality (`definition = $3::jsonb`), which
/// Postgres normalises key-order-independently, so an identical-content
/// re-POST resolves to the original v1 row at the same version.
#[tokio::test]
async fn idempotent_reinstall_with_unsorted_json_keys() {
    let Some(pool) = bootstrap_pool("idempotent_reinstall_with_unsorted_json_keys").await else {
        return;
    };
    let dao = PgAgentSchemaDao::new(pool.clone());
    let tenant = Uuid::new_v4();
    let agent = Uuid::new_v4();

    // Deliberately NON-sorted top-level keys ("version" before "dimensions"
    // is already non-alphabetical; the nested "source" map is also
    // reverse-sorted). Parsing through serde_json::Value here loses nothing
    // semantically — the point is that the stored JSONB canonicalises this
    // and a re-POST must still dedupe regardless of key ordering.
    let unsorted: serde_json::Value = serde_json::from_str(
        r#"{
            "version": 1,
            "dimensions": [
                { "source": { "path": "user.email", "kind": "context" }, "name": "account_id" }
            ]
        }"#,
    )
    .expect("parse unsorted definition");

    // First install — Inserted at v1.
    {
        let mut tx = pool.begin().await.expect("begin");
        let version = dao
            .next_version(tenant, agent, &mut tx)
            .await
            .expect("next_version");
        assert_eq!(version, 1);
        let row = NewAgentSchemaRow {
            tenant_id: tenant,
            agent_id: agent,
            version,
            definition: unsorted.clone(),
            scoping_dimension: None,
            manifest_revision_id: None,
        };
        assert!(matches!(
            dao.insert(row, &mut tx).await.expect("insert v1"),
            InsertOutcome::Inserted(_)
        ));
        dao.mark_applied(tenant, agent, version, &mut tx)
            .await
            .expect("mark_applied");
        dao.retire_previous(tenant, agent, version, &mut tx)
            .await
            .expect("retire");
        tx.commit().await.expect("commit");
    }

    // Re-install the SAME definition, but with the keys in yet another
    // order. Must resolve to DuplicateExisting at v1 — never RowNotFound.
    let reordered: serde_json::Value = serde_json::from_str(
        r#"{
            "dimensions": [
                { "name": "account_id", "source": { "kind": "context", "path": "user.email" } }
            ],
            "version": 1
        }"#,
    )
    .expect("parse reordered definition");

    {
        let mut tx = pool.begin().await.expect("begin");
        let version = dao
            .next_version(tenant, agent, &mut tx)
            .await
            .expect("next_version");
        assert_eq!(version, 2, "candidate version is MAX+1 before conflict");
        let row = NewAgentSchemaRow {
            tenant_id: tenant,
            agent_id: agent,
            version,
            definition: reordered,
            scoping_dimension: None,
            manifest_revision_id: None,
        };
        match dao.insert(row, &mut tx).await.expect("insert reordered") {
            InsertOutcome::DuplicateExisting(r) => {
                assert_eq!(
                    r.version, 1,
                    "key-reordered re-install must return the original v1 row"
                );
            }
            InsertOutcome::Inserted(_) => {
                panic!("expected DuplicateExisting for key-reordered identical content")
            }
        }
        tx.rollback().await.ok();
    }

    // Live row is unchanged at v1.
    let live = dao
        .get_live(tenant, agent)
        .await
        .expect("get_live")
        .expect("must have a live row");
    assert_eq!(live.version, 1);
}

#[tokio::test]
async fn v2_install_retires_v1() {
    let Some(pool) = bootstrap_pool("v2_install_retires_v1").await else {
        return;
    };
    let dao = PgAgentSchemaDao::new(pool.clone());
    let tenant = Uuid::new_v4();
    let agent = Uuid::new_v4();

    // v1
    {
        let mut tx = pool.begin().await.expect("begin");
        let version = dao
            .next_version(tenant, agent, &mut tx)
            .await
            .expect("next_version");
        let row = NewAgentSchemaRow {
            tenant_id: tenant,
            agent_id: agent,
            version,
            definition: sample_definition("account_id"),
            scoping_dimension: None,
            manifest_revision_id: None,
        };
        assert!(matches!(
            dao.insert(row, &mut tx).await.expect("insert v1"),
            InsertOutcome::Inserted(_)
        ));
        dao.mark_applied(tenant, agent, version, &mut tx)
            .await
            .expect("mark_applied");
        dao.retire_previous(tenant, agent, version, &mut tx)
            .await
            .expect("retire");
        tx.commit().await.expect("commit");
    }

    // v2 with a different dim → retires v1, becomes live.
    {
        let mut tx = pool.begin().await.expect("begin");
        let version = dao
            .next_version(tenant, agent, &mut tx)
            .await
            .expect("next_version");
        assert_eq!(version, 2);
        let row = NewAgentSchemaRow {
            tenant_id: tenant,
            agent_id: agent,
            version,
            definition: sample_definition("organisation_id"),
            scoping_dimension: None,
            manifest_revision_id: None,
        };
        assert!(matches!(
            dao.insert(row, &mut tx).await.expect("insert v2"),
            InsertOutcome::Inserted(_)
        ));
        dao.mark_applied(tenant, agent, version, &mut tx)
            .await
            .expect("mark_applied");
        dao.retire_previous(tenant, agent, version, &mut tx)
            .await
            .expect("retire");
        tx.commit().await.expect("commit");
    }

    let live = dao
        .get_live(tenant, agent)
        .await
        .expect("get_live")
        .expect("must have a live row");
    assert_eq!(live.version, 2);

    // v1 row is retired.
    let row =
        sqlx::query("SELECT retired_at FROM agent_schemas WHERE tenant_id = $1 AND agent_id = $2 AND version = 1")
            .bind(tenant.to_string())
            .bind(agent.to_string())
            .fetch_one(&pool)
            .await
            .expect("fetch v1 row");
    let retired_at: Option<String> = sqlx::Row::try_get(&row, "retired_at").ok();
    assert!(
        retired_at.is_some(),
        "v1 must have retired_at set after v2 install"
    );
}

#[tokio::test]
async fn concurrent_installers_serialise_via_for_update() {
    let Some(pool) = bootstrap_pool("concurrent_installers_serialise_via_for_update").await else {
        return;
    };
    let dao = Arc::new(PgAgentSchemaDao::new(pool.clone()));
    let tenant = Uuid::new_v4();
    let agent = Uuid::new_v4();
    let definition = sample_definition("account_id");

    // Both tasks call next_version inside a FOR UPDATE-backed tx; the
    // dedupe index then steers the loser to DuplicateExisting.
    let d1 = dao.clone();
    let pool1 = pool.clone();
    let def1 = definition.clone();
    let t1 = tokio::spawn(async move {
        let mut tx = pool1.begin().await.expect("begin");
        let v = d1
            .next_version(tenant, agent, &mut tx)
            .await
            .expect("next_version");
        let row = NewAgentSchemaRow {
            tenant_id: tenant,
            agent_id: agent,
            version: v,
            definition: def1,
            scoping_dimension: None,
            manifest_revision_id: None,
        };
        let outcome = d1.insert(row, &mut tx).await.expect("insert");
        match &outcome {
            InsertOutcome::Inserted(_) => {
                d1.mark_applied(tenant, agent, v, &mut tx)
                    .await
                    .expect("apply");
                d1.retire_previous(tenant, agent, v, &mut tx)
                    .await
                    .expect("retire");
                tx.commit().await.expect("commit");
            }
            InsertOutcome::DuplicateExisting(_) => {
                tx.rollback().await.ok();
            }
        }
        matches!(outcome, InsertOutcome::Inserted(_))
    });

    let d2 = dao.clone();
    let pool2 = pool.clone();
    let def2 = definition.clone();
    let t2 = tokio::spawn(async move {
        let mut tx = pool2.begin().await.expect("begin");
        let v = d2
            .next_version(tenant, agent, &mut tx)
            .await
            .expect("next_version");
        let row = NewAgentSchemaRow {
            tenant_id: tenant,
            agent_id: agent,
            version: v,
            definition: def2,
            scoping_dimension: None,
            manifest_revision_id: None,
        };
        let outcome = d2.insert(row, &mut tx).await.expect("insert");
        match &outcome {
            InsertOutcome::Inserted(_) => {
                d2.mark_applied(tenant, agent, v, &mut tx)
                    .await
                    .expect("apply");
                d2.retire_previous(tenant, agent, v, &mut tx)
                    .await
                    .expect("retire");
                tx.commit().await.expect("commit");
            }
            InsertOutcome::DuplicateExisting(_) => {
                tx.rollback().await.ok();
            }
        }
        matches!(outcome, InsertOutcome::Inserted(_))
    });

    let r1 = t1.await.expect("t1 join");
    let r2 = t2.await.expect("t2 join");

    // Exactly one task should have observed Inserted; the other gets
    // DuplicateExisting because the dedupe index fired.
    assert_ne!(
        r1, r2,
        "concurrent identical installs must produce one Inserted and one DuplicateExisting"
    );
}
