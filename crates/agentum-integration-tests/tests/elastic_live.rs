//! Live Elasticsearch smoke test for the `elastic_ecs` SIEM backend.
//!
//! Verifies that the bytes `StructuredJSONFormatter::ecs()` emits are
//! accepted by a real Elasticsearch instance and that the dotted-field shape
//! survives index + search. The wiremock-backed test in `siem_e2e.rs` already
//! locks the formatter's *shape* in place; this test catches the orthogonal
//! "does Elasticsearch actually accept this shape" failure mode.
//!
//! Gated on env so default CI never runs it:
//!   AGENTUM_LIVE_ELASTICSEARCH_URL — e.g. http://localhost:9200
//!
//! Run with:
//!   AGENTUM_LIVE_ELASTICSEARCH_URL=http://localhost:9200 \
//!     cargo test -p agentum-integration-tests --test elastic_live -- --nocapture
//!
//! Spin up a single-node ES for this test:
//!   docker run -d --rm --name agentum-es-test -p 9200:9200 \
//!     -e "discovery.type=single-node" \
//!     -e "xpack.security.enabled=false" \
//!     -e "ES_JAVA_OPTS=-Xms1g -Xmx1g" \
//!     docker.elastic.co/elasticsearch/elasticsearch:8.15.3

use agentum_lifecycle::siem::{
    json::StructuredJSONFormatter, NotificationTrigger, PolicyDenyEvent, SIEMFormatter,
};

fn env_or_skip(key: &str) -> Option<String> {
    match std::env::var(key) {
        Ok(v) if !v.is_empty() => Some(v),
        _ => {
            eprintln!("elastic_live: skipping — env var {key} not set");
            None
        }
    }
}

#[tokio::test]
async fn elastic_ecs_formatter_indexes_into_real_elasticsearch() {
    let Some(es_url) = env_or_skip("AGENTUM_LIVE_ELASTICSEARCH_URL") else {
        return;
    };
    let es_url = es_url.trim_end_matches('/').to_string();

    let formatter = StructuredJSONFormatter::ecs();
    let trigger = NotificationTrigger::PolicyDeny(PolicyDenyEvent {
        tenant_id: "00000000-0000-0000-0000-000000000001".into(),
        agent_id: "550e8400-e29b-41d4-a716-446655440000".into(),
        session_id: "live-sess-1".into(),
        action: "http.post".into(),
        resource: "api.openai.com".into(),
        cedar_policy_id: Some("policy::deny_openai".into()),
        request_host: "api.openai.com".into(),
        request_summary: "POST /v1/completions".into(),
        timestamp: chrono::Utc::now(),
    });

    let payload = formatter
        .format(&trigger)
        .expect("ECS formatter must succeed");

    let index = format!(
        "agentum-events-livetest-{}",
        chrono::Utc::now().timestamp_millis()
    );

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .expect("reqwest client");

    let post = client
        .post(format!("{es_url}/{index}/_doc"))
        .header("Content-Type", formatter.content_type())
        .body(payload.body.clone())
        .send()
        .await
        .expect("POST to Elasticsearch");
    let post_status = post.status();
    let post_body = post.text().await.unwrap_or_default();
    assert!(
        post_status.is_success(),
        "Elasticsearch rejected the ECS document: HTTP {post_status} body={post_body}"
    );

    // Force a refresh so the document is searchable immediately.
    let refresh = client
        .post(format!("{es_url}/{index}/_refresh"))
        .send()
        .await
        .expect("refresh request");
    assert!(refresh.status().is_success(), "refresh failed");

    let search = client
        .get(format!("{es_url}/{index}/_search"))
        .query(&[("q", "event.action:policy_deny")])
        .send()
        .await
        .expect("search request");
    assert!(search.status().is_success(), "search failed");
    let body: serde_json::Value = search.json().await.expect("search body");
    let total = body["hits"]["total"]["value"].as_i64().unwrap_or(-1);
    assert_eq!(
        total, 1,
        "expected exactly 1 hit for event.action:policy_deny, got {total}; body={body}"
    );

    let hit = &body["hits"]["hits"][0]["_source"];
    assert_eq!(hit["event.kind"], "alert", "event.kind mismatch");
    assert_eq!(
        hit["event.dataset"], "agentum.policy_deny",
        "event.dataset mismatch"
    );
    assert_eq!(hit["event.outcome"], "failure", "event.outcome mismatch");
    assert_eq!(
        hit["organization.id"], "00000000-0000-0000-0000-000000000001",
        "organization.id mismatch"
    );
    assert!(
        hit["@timestamp"].as_str().is_some(),
        "@timestamp must be present"
    );

    // Tidy up the index we created (best-effort).
    let _ = client.delete(format!("{es_url}/{index}")).send().await;
}
