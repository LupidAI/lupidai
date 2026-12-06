//! R12 live smoke test — drives a real signed segment through `POST
//! /api/v1/logs` against a running stack and verifies that the durable
//! `endpoint_chain_state` row appears in Postgres. Optionally exercises
//! the R11 reset endpoint when an admin API key is provided.
//!
//! Gated on env vars so it never runs in default CI:
//!   AGENTUM_LIVE_URL  — base URL for the API (e.g. http://localhost:7070)
//!   AGENTUM_LIVE_PG   — Postgres URL (e.g. postgres://agentum:agentum_secret@localhost:5432/agentum)
//!   AGENTUM_LIVE_API_KEY — optional; if set, also exercises the reset path.
//!
//! Run with:
//!   AGENTUM_LIVE_URL=http://localhost:7070 \
//!   AGENTUM_LIVE_PG='postgres://agentum:agentum_secret@localhost:5432/agentum' \
//!   cargo test -p agentum-integration-tests --test r12_live -- --ignored --nocapture

use agentum_audit::endpoint::{
    event::{AuditEvent, Decision, EventKind},
    SegmentWriter, SigningKey,
};

fn env_or_skip(key: &str) -> Option<String> {
    match std::env::var(key) {
        Ok(v) if !v.is_empty() => Some(v),
        _ => {
            eprintln!("r12_live: skipping — env var {key} not set");
            None
        }
    }
}

fn build_signed_segment_body(
    seg_dir: &std::path::Path,
    key: &SigningKey,
    tenant: &str,
    device: &str,
) -> Vec<u8> {
    let mut w = SegmentWriter::open(seg_dir).expect("segment writer");
    let mut ev = AuditEvent::new(
        tenant,
        device,
        EventKind::DecisionEmitted {
            decision: Decision::Allow,
            matched_policy_ids: vec!["r12-live".into()],
            gate1_ok: true,
            gate2_ok: true,
            gate3_ok: true,
            eval_duration_ns: 42,
            detail: None,
        },
    );
    ev.ts_unix_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(1_700_000_000_000_000_000);
    w.append(&ev).expect("append");
    let (_, sig_path) = w.finalize(key).expect("finalize").expect("non-empty");

    let seg = std::fs::read(sig_path.with_extension("seg")).expect("seg read");
    let idx = std::fs::read(sig_path.with_extension("idx")).expect("idx read");
    let sig = std::fs::read(&sig_path).expect("sig read");

    let mut body = Vec::with_capacity(12 + seg.len() + idx.len() + sig.len());
    body.extend_from_slice(&(seg.len() as u32).to_be_bytes());
    body.extend_from_slice(&seg);
    body.extend_from_slice(&(idx.len() as u32).to_be_bytes());
    body.extend_from_slice(&idx);
    body.extend_from_slice(&(sig.len() as u32).to_be_bytes());
    body.extend_from_slice(&sig);
    zstd::encode_all(&body[..], 3).expect("zstd")
}

#[tokio::test]
#[ignore = "env-gated; needs running agentum + Postgres"]
async fn r12_live_segment_creates_durable_row() {
    let Some(url) = env_or_skip("AGENTUM_LIVE_URL") else {
        return;
    };
    let Some(pg_url) = env_or_skip("AGENTUM_LIVE_PG") else {
        return;
    };

    let td = tempfile::TempDir::new().expect("tempdir");
    let key = SigningKey::load_or_generate(&td.path().join("k")).expect("key");
    let pubkey_hex = hex::encode(key.verifying_key_bytes());
    let tenant = format!("r12-live-{}", uuid::Uuid::new_v4());
    let device = format!("dev-r12-{}", uuid::Uuid::new_v4());
    let seg_dir = td.path().join("seg");
    let body = build_signed_segment_body(&seg_dir, &key, &tenant, &device);

    let resp = reqwest::Client::new()
        .post(format!("{}/api/v1/logs", url.trim_end_matches('/')))
        .body(body)
        .send()
        .await
        .expect("post /api/v1/logs");
    let status = resp.status();
    let txt = resp.text().await.unwrap_or_default();
    assert_eq!(status.as_u16(), 202, "expected 202; got {status}: {txt}");

    let pool = sqlx::postgres::PgPool::connect(&pg_url)
        .await
        .expect("pg connect");
    use sqlx::Row;
    let row = sqlx::query(
        "SELECT last_seq, last_merkle_root_hex FROM endpoint_chain_state \
         WHERE tenant_id = $1 AND device_id = $2 AND pubkey_hex = $3",
    )
    .bind(&tenant)
    .bind(&device)
    .bind(&pubkey_hex)
    .fetch_optional(&pool)
    .await
    .expect("pg query");

    let row = row.expect("durable row should exist after ingest");
    let last_seq: i64 = row.try_get("last_seq").expect("last_seq column");
    assert_eq!(
        last_seq, 0,
        "first segment is seq=0 (TOFU pin) — got {last_seq}"
    );

    if let Ok(api_key) = std::env::var("AGENTUM_LIVE_API_KEY") {
        if !api_key.is_empty() {
            let resp = reqwest::Client::new()
                .post(format!(
                    "{}/api/v1/logs/chain/reset",
                    url.trim_end_matches('/')
                ))
                .header("X-API-Key", &api_key)
                .json(&serde_json::json!({
                    "tenant_id": tenant,
                    "device_id": device,
                    "pubkey_hex": pubkey_hex,
                }))
                .send()
                .await
                .expect("post /logs/chain/reset");
            let s = resp.status();
            let body_txt = resp.text().await.unwrap_or_default();
            assert!(s.is_success(), "expected reset 2xx; got {s}: {body_txt}");

            let after = sqlx::query(
                "SELECT 1 AS one FROM endpoint_chain_state \
                 WHERE tenant_id = $1 AND device_id = $2 AND pubkey_hex = $3",
            )
            .bind(&tenant)
            .bind(&device)
            .bind(&pubkey_hex)
            .fetch_optional(&pool)
            .await
            .expect("pg query");
            assert!(after.is_none(), "row must be deleted after reset");
        }
    }

    sqlx::query("DELETE FROM endpoint_chain_state WHERE tenant_id = $1")
        .bind(&tenant)
        .execute(&pool)
        .await
        .ok();
}
