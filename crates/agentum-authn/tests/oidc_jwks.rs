//! Task K — OIDC operator-token verification against a local JWKS.
//!
//! Every test spins up a loopback `wiremock` server that plays the issuer
//! (discovery document + JWKS). Keys are generated in-test (RSA via `rsa`,
//! P-256 via `ring`); nothing touches the network beyond 127.0.0.1.

use std::sync::OnceLock;
use std::time::Duration;

use agentum_authn::{OidcVerifier, OidcVerifierConfig};
use agentum_core::AgentumError;
use base64::Engine as _;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use serde_json::{json, Value};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const EMAIL: &str = "op@example.com";
const PROJECT_AUD: &str = "project-123";
const CLIENT_AUD: &str = "client-456@agentum";
const ROLES_CLAIM: &str = "urn:zitadel:iam:org:project:roles";

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// ── Key material (generated in-test) ──────────────────────────────────────

struct TestKey {
    alg: Algorithm,
    kid: String,
    encoding: EncodingKey,
    jwk: Value,
}

fn rsa_key(kid: &str) -> TestKey {
    use rsa::pkcs1::EncodeRsaPrivateKey;
    use rsa::traits::PublicKeyParts;
    let mut rng = rand::rngs::OsRng;
    let key = rsa::RsaPrivateKey::new(&mut rng, 2048).expect("rsa keygen");
    let der = key.to_pkcs1_der().expect("pkcs1 der");
    TestKey {
        alg: Algorithm::RS256,
        kid: kid.to_string(),
        encoding: EncodingKey::from_rsa_der(der.as_bytes()),
        jwk: json!({
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": kid,
            "n": b64(&key.n().to_bytes_be()),
            "e": b64(&key.e().to_bytes_be()),
        }),
    }
}

/// RSA keygen is slow in debug builds — generate the two RSA keys once.
fn rsa_primary() -> &'static TestKey {
    static K: OnceLock<TestKey> = OnceLock::new();
    K.get_or_init(|| rsa_key("rsa-1"))
}
fn rsa_other_same_kid() -> &'static TestKey {
    static K: OnceLock<TestKey> = OnceLock::new();
    K.get_or_init(|| rsa_key("rsa-1"))
}

fn ec_key(kid: &str) -> TestKey {
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).expect("ec keygen");
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
        .expect("ec parse");
    let public = pair.public_key().as_ref(); // 0x04 || X || Y
    assert_eq!(public.len(), 65);
    TestKey {
        alg: Algorithm::ES256,
        kid: kid.to_string(),
        encoding: EncodingKey::from_ec_der(pkcs8.as_ref()),
        jwk: json!({
            "kty": "EC",
            "crv": "P-256",
            "use": "sig",
            "alg": "ES256",
            "kid": kid,
            "x": b64(&public[1..33]),
            "y": b64(&public[33..65]),
        }),
    }
}

// ── Token + issuer helpers ────────────────────────────────────────────────

fn claims(iss: &str) -> Value {
    let t = now();
    json!({
        "iss": iss,
        "sub": "user-1",
        "aud": [CLIENT_AUD, PROJECT_AUD],
        "azp": CLIENT_AUD,
        "exp": t + 600,
        "iat": t - 5,
        "nbf": t - 5,
        "email": EMAIL,
        "email_verified": true,
        ROLES_CLAIM: { "superadmin": { "org1": "org.example" } },
    })
}

fn sign(key: &TestKey, claims: &Value) -> String {
    let mut h = Header::new(key.alg);
    h.kid = Some(key.kid.clone());
    encode(&h, claims, &key.encoding).expect("sign")
}

/// Mount discovery + JWKS for `server` acting as issuer `iss`.
async fn mount_issuer(server: &MockServer, iss: &str, keys: &[&TestKey]) {
    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "issuer": iss,
            "jwks_uri": format!("{iss}/oauth/v2/keys"),
        })))
        .mount(server)
        .await;
    let jwks: Vec<Value> = keys.iter().map(|k| k.jwk.clone()).collect();
    Mock::given(method("GET"))
        .and(path("/oauth/v2/keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "keys": jwks })))
        .mount(server)
        .await;
}

/// A config that trusts the loopback `iss` over plain HTTP (explicit opt-in)
/// with the operator audiences set.
fn opted_in_config(iss: &str) -> OidcVerifierConfig {
    OidcVerifierConfig {
        allowed_issuers: vec![iss.to_string()],
        insecure_issuers: vec![iss.to_string()],
        operator_audiences: vec![CLIENT_AUD.to_string()],
        ..OidcVerifierConfig::default()
    }
}

fn verifier(cfg: OidcVerifierConfig) -> OidcVerifier {
    OidcVerifier::with_config(cfg).expect("build verifier")
}

fn assert_invalid(res: Result<agentum_authn::OidcClaims, AgentumError>, needle: &str) {
    match res {
        Err(AgentumError::InvalidToken(msg)) => {
            assert!(msg.contains(needle), "expected `{needle}` in `{msg}`")
        }
        Err(other) => panic!("expected InvalidToken({needle}), got {other:?}"),
        Ok(c) => panic!("expected rejection ({needle}), token accepted: {c:?}"),
    }
}

// ── Acceptance ────────────────────────────────────────────────────────────

#[tokio::test]
async fn valid_rs256_token_from_opted_in_http_issuer_accepted() {
    let server = MockServer::start().await;
    let iss = server.uri();
    let key = rsa_primary();
    mount_issuer(&server, &iss, &[key]).await;
    let v = verifier(opted_in_config(&iss));
    let tok = sign(key, &claims(&iss));
    let c = v
        .verify_operator_token(&tok, EMAIL)
        .await
        .expect("valid token must verify");
    assert_eq!(c.iss, iss);
    assert_eq!(c.sub, "user-1");
}

#[tokio::test]
async fn valid_es256_token_accepted_and_email_case_insensitive() {
    let server = MockServer::start().await;
    let iss = server.uri();
    let key = ec_key("ec-1");
    mount_issuer(&server, &iss, &[&key]).await;
    let v = verifier(opted_in_config(&iss));
    let tok = sign(&key, &claims(&iss));
    v.verify_operator_token(&tok, "OP@Example.com")
        .await
        .expect("ES256 token must verify");
}

#[tokio::test]
async fn role_claim_keys_survive_verification() {
    let server = MockServer::start().await;
    let iss = server.uri();
    let key = ec_key("ec-roles");
    mount_issuer(&server, &iss, &[&key]).await;
    let v = verifier(opted_in_config(&iss));
    let mut c = claims(&iss);
    c[ROLES_CLAIM] = json!({
        "auditor": { "org1": "org.example" },
        "support": { "org1": "org.example" }
    });
    let out = v
        .verify_operator_token(&sign(&key, &c), EMAIL)
        .await
        .expect("verify");
    let mut keys = out.zitadel_project_role_keys();
    keys.sort();
    assert_eq!(keys, vec!["auditor".to_string(), "support".to_string()]);
}

#[tokio::test]
async fn audience_matching_client_id_only_is_accepted() {
    let server = MockServer::start().await;
    let iss = server.uri();
    let key = ec_key("ec-aud");
    mount_issuer(&server, &iss, &[&key]).await;
    let mut cfg = opted_in_config(&iss);
    cfg.operator_audiences = vec!["unrelated".into(), CLIENT_AUD.into()];
    let v = verifier(cfg);
    v.verify_operator_token(&sign(&key, &claims(&iss)), EMAIL)
        .await
        .expect("any configured audience in `aud` is enough");
}

#[tokio::test]
async fn operator_audience_read_from_file() {
    let server = MockServer::start().await;
    let iss = server.uri();
    let key = ec_key("ec-file");
    mount_issuer(&server, &iss, &[&key]).await;
    let dir = tempfile::tempdir().expect("tempdir");
    let f = dir.path().join("clientId");
    std::fs::write(&f, format!("{CLIENT_AUD}\n")).expect("write");
    let missing = dir.path().join("other-not-yet-written");
    let mut cfg = opted_in_config(&iss);
    cfg.operator_audiences = vec![];
    cfg.operator_audience_files = vec![missing, f];
    let v = verifier(cfg);
    v.verify_operator_token(&sign(&key, &claims(&iss)), EMAIL)
        .await
        .expect("audience from file must be honoured");
}

#[tokio::test]
async fn internal_url_mapping_fetches_via_internal_base_with_public_host_header() {
    // The token's issuer is the public URL (what Zitadel stamps into `iss`);
    // the API reaches Zitadel through an in-cluster base URL and must send
    // the public authority as Host (Zitadel validates Host).
    let server = MockServer::start().await;
    let public_iss = "http://zitadel.public.example:8080";
    let key = ec_key("ec-internal");
    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .and(header("host", "zitadel.public.example:8080"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "issuer": public_iss,
            "jwks_uri": format!("{public_iss}/oauth/v2/keys"),
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/oauth/v2/keys"))
        .and(header("host", "zitadel.public.example:8080"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "keys": [key.jwk] })))
        .expect(1)
        .mount(&server)
        .await;
    let mut cfg = opted_in_config(public_iss);
    cfg.issuer_internal_urls = vec![(public_iss.to_string(), server.uri())];
    let v = verifier(cfg);
    v.verify_operator_token(&sign(&key, &claims(public_iss)), EMAIL)
        .await
        .expect("internal-URL mapped issuer must verify");
}

#[tokio::test]
async fn jwks_is_cached_between_verifications() {
    let server = MockServer::start().await;
    let iss = server.uri();
    let key = ec_key("ec-cache");
    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "issuer": iss,
            "jwks_uri": format!("{iss}/oauth/v2/keys"),
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/oauth/v2/keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "keys": [key.jwk] })))
        .expect(1)
        .mount(&server)
        .await;
    let v = verifier(opted_in_config(&iss));
    for _ in 0..3 {
        v.verify_operator_token(&sign(&key, &claims(&iss)), EMAIL)
            .await
            .expect("verify");
    }
}

#[tokio::test]
async fn kid_miss_refreshes_jwks_once_and_picks_up_rotated_key() {
    let server = MockServer::start().await;
    let iss = server.uri();
    let old = ec_key("ec-old");
    let new = ec_key("ec-new");
    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "issuer": iss,
            "jwks_uri": format!("{iss}/oauth/v2/keys"),
        })))
        .mount(&server)
        .await;
    // First JWKS fetch: only the old key. Later fetches: old + new.
    Mock::given(method("GET"))
        .and(path("/oauth/v2/keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "keys": [old.jwk] })))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/oauth/v2/keys"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "keys": [old.jwk.clone(), new.jwk.clone()] })),
        )
        .with_priority(2)
        .mount(&server)
        .await;
    let mut cfg = opted_in_config(&iss);
    cfg.kid_miss_refresh_interval = Duration::ZERO;
    let v = verifier(cfg);
    v.verify_operator_token(&sign(&old, &claims(&iss)), EMAIL)
        .await
        .expect("old key verifies from first fetch");
    v.verify_operator_token(&sign(&new, &claims(&iss)), EMAIL)
        .await
        .expect("rotated key verifies after a kid-miss refresh");
}

// ── Rejection ─────────────────────────────────────────────────────────────

#[tokio::test]
async fn wrong_iss_not_in_allowlist_rejected_without_network() {
    let server = MockServer::start().await;
    let iss = server.uri();
    let key = ec_key("ec-wrong-iss");
    // No request may reach the server: the allowlist check precedes fetches.
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    let v = verifier(opted_in_config("http://127.0.0.1:1"));
    assert_invalid(
        v.verify_operator_token(&sign(&key, &claims(&iss)), EMAIL)
            .await,
        "issuer_not_allowed",
    );
}

#[tokio::test]
async fn discovery_issuer_mismatch_rejected() {
    let server = MockServer::start().await;
    let iss = server.uri();
    let key = ec_key("ec-disc");
    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "issuer": "http://someone-else.example",
            "jwks_uri": format!("{iss}/oauth/v2/keys"),
        })))
        .mount(&server)
        .await;
    let v = verifier(opted_in_config(&iss));
    assert_invalid(
        v.verify_operator_token(&sign(&key, &claims(&iss)), EMAIL)
            .await,
        "discovery issuer mismatch",
    );
}

#[tokio::test]
async fn wrong_aud_rejected() {
    let server = MockServer::start().await;
    let iss = server.uri();
    let key = ec_key("ec-aud-bad");
    mount_issuer(&server, &iss, &[&key]).await;
    let v = verifier(opted_in_config(&iss));
    let mut c = claims(&iss);
    c["aud"] = json!(["some-other-app"]);
    assert_invalid(
        v.verify_operator_token(&sign(&key, &c), EMAIL).await,
        "oidc verify",
    );
}

#[tokio::test]
async fn missing_aud_rejected_on_operator_path() {
    let server = MockServer::start().await;
    let iss = server.uri();
    let key = ec_key("ec-aud-missing");
    mount_issuer(&server, &iss, &[&key]).await;
    let v = verifier(opted_in_config(&iss));
    let mut c = claims(&iss);
    if let Some(o) = c.as_object_mut() {
        o.remove("aud");
    }
    assert_invalid(
        v.verify_operator_token(&sign(&key, &c), EMAIL).await,
        "oidc verify",
    );
}

#[tokio::test]
async fn operator_audience_unconfigured_rejects() {
    let server = MockServer::start().await;
    let iss = server.uri();
    let key = ec_key("ec-aud-none");
    mount_issuer(&server, &iss, &[&key]).await;
    let mut cfg = opted_in_config(&iss);
    cfg.operator_audiences = vec![];
    let v = verifier(cfg);
    assert_invalid(
        v.verify_operator_token(&sign(&key, &claims(&iss)), EMAIL)
            .await,
        "operator audience not configured",
    );
}

#[tokio::test]
async fn expired_token_rejected() {
    let server = MockServer::start().await;
    let iss = server.uri();
    let key = ec_key("ec-exp");
    mount_issuer(&server, &iss, &[&key]).await;
    let v = verifier(opted_in_config(&iss));
    let mut c = claims(&iss);
    c["exp"] = json!(now() - 3600);
    c["iat"] = json!(now() - 7200);
    c["nbf"] = json!(now() - 7200);
    assert_invalid(
        v.verify_operator_token(&sign(&key, &c), EMAIL).await,
        "oidc verify",
    );
}

#[tokio::test]
async fn not_yet_valid_token_rejected() {
    let server = MockServer::start().await;
    let iss = server.uri();
    let key = ec_key("ec-nbf");
    mount_issuer(&server, &iss, &[&key]).await;
    let v = verifier(opted_in_config(&iss));
    let mut c = claims(&iss);
    c["nbf"] = json!(now() + 3600);
    assert_invalid(
        v.verify_operator_token(&sign(&key, &c), EMAIL).await,
        "oidc verify",
    );
}

#[tokio::test]
async fn bad_signature_rejected() {
    // Signed by a different RSA key that claims the published kid.
    let server = MockServer::start().await;
    let iss = server.uri();
    mount_issuer(&server, &iss, &[rsa_primary()]).await;
    let v = verifier(opted_in_config(&iss));
    let tok = sign(rsa_other_same_kid(), &claims(&iss));
    assert_invalid(v.verify_operator_token(&tok, EMAIL).await, "oidc verify");
}

#[tokio::test]
async fn tampered_payload_rejected() {
    let server = MockServer::start().await;
    let iss = server.uri();
    let key = ec_key("ec-tamper");
    mount_issuer(&server, &iss, &[&key]).await;
    let v = verifier(opted_in_config(&iss));
    let tok = sign(&key, &claims(&iss));
    let parts: Vec<&str> = tok.split('.').collect();
    let mut c = claims(&iss);
    c["email"] = json!("attacker@example.com");
    let forged = format!(
        "{}.{}.{}",
        parts[0],
        b64(c.to_string().as_bytes()),
        parts[2]
    );
    assert_invalid(
        v.verify_operator_token(&forged, "attacker@example.com")
            .await,
        "oidc verify",
    );
}

#[tokio::test]
async fn alg_none_rejected() {
    let server = MockServer::start().await;
    let iss = server.uri();
    mount_issuer(&server, &iss, &[&ec_key("ec-none")]).await;
    let v = verifier(opted_in_config(&iss));
    let tok = format!(
        "{}.{}.",
        b64(br#"{"alg":"none","typ":"JWT","kid":"ec-none"}"#),
        b64(claims(&iss).to_string().as_bytes())
    );
    assert_invalid(v.verify_operator_token(&tok, EMAIL).await, "oidc");
}

#[tokio::test]
async fn hs256_alg_confusion_rejected() {
    // An HMAC token naming a published RSA kid must never verify.
    let server = MockServer::start().await;
    let iss = server.uri();
    mount_issuer(&server, &iss, &[rsa_primary()]).await;
    let v = verifier(opted_in_config(&iss));
    let mut h = Header::new(Algorithm::HS256);
    h.kid = Some("rsa-1".into());
    let tok = encode(&h, &claims(&iss), &EncodingKey::from_secret(b"guess")).expect("sign");
    assert_invalid(
        v.verify_operator_token(&tok, EMAIL).await,
        "alg_not_allowed",
    );
}

#[tokio::test]
async fn jwk_alg_mismatch_rejected() {
    // ES256 token whose kid points at an RSA JWK.
    let server = MockServer::start().await;
    let iss = server.uri();
    let ec = ec_key("shared-kid");
    let mut rsa_jwk = rsa_primary().jwk.clone();
    rsa_jwk["kid"] = json!("shared-kid");
    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "issuer": iss,
            "jwks_uri": format!("{iss}/oauth/v2/keys"),
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/oauth/v2/keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "keys": [rsa_jwk] })))
        .mount(&server)
        .await;
    let v = verifier(opted_in_config(&iss));
    assert_invalid(
        v.verify_operator_token(&sign(&ec, &claims(&iss)), EMAIL)
            .await,
        "jwk",
    );
}

#[tokio::test]
async fn unknown_kid_rejected() {
    let server = MockServer::start().await;
    let iss = server.uri();
    mount_issuer(&server, &iss, &[&ec_key("ec-published")]).await;
    let mut cfg = opted_in_config(&iss);
    cfg.kid_miss_refresh_interval = Duration::ZERO;
    let v = verifier(cfg);
    let stray = ec_key("ec-unpublished");
    assert_invalid(
        v.verify_operator_token(&sign(&stray, &claims(&iss)), EMAIL)
            .await,
        "kid not in jwks",
    );
}

#[tokio::test]
async fn http_issuer_without_insecure_opt_in_rejected_without_network() {
    let server = MockServer::start().await;
    let iss = server.uri();
    let key = ec_key("ec-http");
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    let mut cfg = opted_in_config(&iss);
    cfg.insecure_issuers = vec![];
    let v = verifier(cfg);
    assert_invalid(
        v.verify_operator_token(&sign(&key, &claims(&iss)), EMAIL)
            .await,
        "insecure_issuer_not_opted_in",
    );
}

#[tokio::test]
async fn insecure_opt_in_is_an_exact_match() {
    let server = MockServer::start().await;
    let iss = server.uri();
    let key = ec_key("ec-exact");
    mount_issuer(&server, &iss, &[&key]).await;
    let mut cfg = opted_in_config(&iss);
    cfg.insecure_issuers = vec![format!("{iss}/"), iss.replace("127.0.0.1", "localhost")];
    let v = verifier(cfg);
    assert_invalid(
        v.verify_operator_token(&sign(&key, &claims(&iss)), EMAIL)
            .await,
        "insecure_issuer_not_opted_in",
    );
}

#[tokio::test]
async fn http_jwks_uri_on_foreign_origin_rejected() {
    // An opted-in HTTP issuer may only serve its JWKS from its own origin.
    let server = MockServer::start().await;
    let iss = server.uri();
    let key = ec_key("ec-foreign");
    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "issuer": iss,
            "jwks_uri": "http://evil.example/keys",
        })))
        .mount(&server)
        .await;
    let v = verifier(opted_in_config(&iss));
    assert_invalid(
        v.verify_operator_token(&sign(&key, &claims(&iss)), EMAIL)
            .await,
        "jwks_uri",
    );
}

#[tokio::test]
async fn jwks_fetch_failure_rejected() {
    let server = MockServer::start().await;
    let iss = server.uri();
    let key = ec_key("ec-jwks-500");
    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "issuer": iss,
            "jwks_uri": format!("{iss}/oauth/v2/keys"),
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/oauth/v2/keys"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&server)
        .await;
    let v = verifier(opted_in_config(&iss));
    assert_invalid(
        v.verify_operator_token(&sign(&key, &claims(&iss)), EMAIL)
            .await,
        "jwks",
    );
}

#[tokio::test]
async fn discovery_unreachable_rejected() {
    // Issuer points at a closed port — connection refused → reject.
    let iss = "http://127.0.0.1:9";
    let key = ec_key("ec-unreach");
    let v = verifier(opted_in_config(iss));
    assert_invalid(
        v.verify_operator_token(&sign(&key, &claims(iss)), EMAIL)
            .await,
        "oidc discovery",
    );
}

#[tokio::test]
async fn oversized_jwks_body_rejected() {
    let server = MockServer::start().await;
    let iss = server.uri();
    let key = ec_key("ec-big");
    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "issuer": iss,
            "jwks_uri": format!("{iss}/oauth/v2/keys"),
        })))
        .mount(&server)
        .await;
    let huge = format!(
        r#"{{"keys":[{}],"pad":"{}"}}"#,
        key.jwk,
        "x".repeat(2 * 1024 * 1024)
    );
    Mock::given(method("GET"))
        .and(path("/oauth/v2/keys"))
        .respond_with(ResponseTemplate::new(200).set_body_string(huge))
        .mount(&server)
        .await;
    let v = verifier(opted_in_config(&iss));
    assert_invalid(
        v.verify_operator_token(&sign(&key, &claims(&iss)), EMAIL)
            .await,
        "too large",
    );
}

#[tokio::test]
async fn email_mismatch_rejected() {
    let server = MockServer::start().await;
    let iss = server.uri();
    let key = ec_key("ec-email");
    mount_issuer(&server, &iss, &[&key]).await;
    let v = verifier(opted_in_config(&iss));
    assert_invalid(
        v.verify_operator_token(&sign(&key, &claims(&iss)), "someone-else@example.com")
            .await,
        "email mismatch",
    );
}

/// Task M #9 — the operator path requires `email_verified == true` (a
/// missing, false or non-boolean claim is rejected).
#[tokio::test]
async fn unverified_email_rejected() {
    let server = MockServer::start().await;
    let iss = server.uri();
    let key = ec_key("ec-ev");
    mount_issuer(&server, &iss, &[&key]).await;
    let v = verifier(opted_in_config(&iss));
    for bad in [json!(false), json!("true"), json!(1), Value::Null] {
        let mut c = claims(&iss);
        c["email_verified"] = bad.clone();
        assert_invalid(
            v.verify_operator_token(&sign(&key, &c), EMAIL).await,
            "email_verified",
        );
    }
    let mut c = claims(&iss);
    if let Some(o) = c.as_object_mut() {
        o.remove("email_verified");
    }
    assert_invalid(
        v.verify_operator_token(&sign(&key, &c), EMAIL).await,
        "email_verified",
    );
}

/// Task M #9 — `azp`, when present, must be a configured operator audience
/// (the client id); absent `azp` keeps the `aud`-only check.
#[tokio::test]
async fn azp_must_match_the_client_id_when_present() {
    let server = MockServer::start().await;
    let iss = server.uri();
    let key = ec_key("ec-azp");
    mount_issuer(&server, &iss, &[&key]).await;
    let mut cfg = opted_in_config(&iss);
    cfg.operator_audiences = vec![CLIENT_AUD.into()];
    let v = verifier(cfg);
    let mut c = claims(&iss);
    c["azp"] = json!(CLIENT_AUD);
    v.verify_operator_token(&sign(&key, &c), EMAIL)
        .await
        .expect("azp == client id is accepted");
    c["azp"] = json!("some-other-client");
    assert_invalid(v.verify_operator_token(&sign(&key, &c), EMAIL).await, "azp");
    c["azp"] = json!(42);
    assert_invalid(v.verify_operator_token(&sign(&key, &c), EMAIL).await, "azp");
}

/// Task M fix round 1 — a multi-entry `aud` REQUIRES `azp`, and `azp` must
/// be a configured audience (the client id). A single-entry `aud` keeps
/// `azp` optional.
#[tokio::test]
async fn multi_audience_requires_azp() {
    let server = MockServer::start().await;
    let iss = server.uri();
    let key = ec_key("ec-multi");
    mount_issuer(&server, &iss, &[&key]).await;
    let v = verifier(opted_in_config(&iss));
    // aud = [client, project] without azp ⇒ rejected.
    let mut c = claims(&iss);
    if let Some(o) = c.as_object_mut() {
        o.remove("azp");
    }
    assert_invalid(v.verify_operator_token(&sign(&key, &c), EMAIL).await, "azp");
    // azp naming the (unconfigured) project ⇒ rejected.
    c["azp"] = json!(PROJECT_AUD);
    assert_invalid(v.verify_operator_token(&sign(&key, &c), EMAIL).await, "azp");
    // azp = client id ⇒ accepted.
    c["azp"] = json!(CLIENT_AUD);
    v.verify_operator_token(&sign(&key, &c), EMAIL)
        .await
        .expect("multi aud with azp = client id");
    // Single-entry aud without azp ⇒ still accepted.
    let mut c = claims(&iss);
    c["aud"] = json!([CLIENT_AUD]);
    if let Some(o) = c.as_object_mut() {
        o.remove("azp");
    }
    v.verify_operator_token(&sign(&key, &c), EMAIL)
        .await
        .expect("single aud, no azp");
    c["aud"] = json!(CLIENT_AUD);
    v.verify_operator_token(&sign(&key, &c), EMAIL)
        .await
        .expect("string aud, no azp");
}

/// Task M #9 — concurrent cold-cache verifications fetch the JWKS ONCE
/// (single-flight), not once per request.
#[tokio::test]
async fn concurrent_cold_cache_fetches_jwks_once() {
    let server = MockServer::start().await;
    let iss = server.uri();
    let key = ec_key("ec-sf");
    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({
                    "issuer": iss,
                    "jwks_uri": format!("{iss}/oauth/v2/keys"),
                }))
                .set_delay(Duration::from_millis(150)),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/oauth/v2/keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "keys": [key.jwk] })))
        .expect(1)
        .mount(&server)
        .await;
    let v = verifier(opted_in_config(&iss));
    let tok = sign(&key, &claims(&iss));
    let mut handles = Vec::new();
    for _ in 0..6 {
        let (v, tok) = (v.clone(), tok.clone());
        handles.push(tokio::spawn(async move {
            v.verify_operator_token(&tok, EMAIL).await.map(|_| ())
        }));
    }
    for h in handles {
        h.await.expect("join").expect("verify");
    }
    server.verify().await;
}

/// Task M #9 — concurrent kid misses on a warm cache trigger ONE refresh.
#[tokio::test]
async fn concurrent_kid_misses_refresh_once() {
    let server = MockServer::start().await;
    let iss = server.uri();
    let old = ec_key("ec-sf-old");
    let new = ec_key("ec-sf-new");
    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "issuer": iss,
            "jwks_uri": format!("{iss}/oauth/v2/keys"),
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/oauth/v2/keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "keys": [old.jwk] })))
        .up_to_n_times(1)
        .with_priority(1)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/oauth/v2/keys"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "keys": [old.jwk.clone(), new.jwk.clone()] }))
                .set_delay(Duration::from_millis(150)),
        )
        .with_priority(2)
        .expect(1)
        .mount(&server)
        .await;
    let mut cfg = opted_in_config(&iss);
    cfg.kid_miss_refresh_interval = Duration::ZERO;
    let v = verifier(cfg);
    v.verify_operator_token(&sign(&old, &claims(&iss)), EMAIL)
        .await
        .expect("warm the cache");
    let tok = sign(&new, &claims(&iss));
    let mut handles = Vec::new();
    for _ in 0..6 {
        let (v, tok) = (v.clone(), tok.clone());
        handles.push(tokio::spawn(async move {
            v.verify_operator_token(&tok, EMAIL).await.map(|_| ())
        }));
    }
    for h in handles {
        h.await.expect("join").expect("verify");
    }
    server.verify().await;
}

#[tokio::test]
async fn ci_push_path_verify_does_not_require_aud() {
    // `verify` (revision push-token CI path) keeps its no-aud contract.
    let server = MockServer::start().await;
    let iss = server.uri();
    let key = ec_key("ec-ci");
    mount_issuer(&server, &iss, &[&key]).await;
    let mut cfg = opted_in_config(&iss);
    cfg.operator_audiences = vec![];
    let v = verifier(cfg);
    let mut c = claims(&iss);
    if let Some(o) = c.as_object_mut() {
        o.remove("aud");
    }
    v.verify(&sign(&key, &c)).await.expect("CI token verifies");
}

// ── Env/config parsing ────────────────────────────────────────────────────

fn lookup<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
    move |k| {
        pairs
            .iter()
            .find(|(n, _)| *n == k)
            .map(|(_, v)| v.to_string())
    }
}

#[test]
fn env_allowed_issuers_is_read() {
    let cfg = OidcVerifierConfig::from_lookup(
        &[],
        lookup(&[(
            "AGENTUM_OIDC_ALLOWED_ISSUERS",
            "https://a.example, http://z:8080",
        )]),
    )
    .expect("parse");
    assert_eq!(
        cfg.allowed_issuers,
        vec!["https://a.example".to_string(), "http://z:8080".to_string()]
    );
    assert!(cfg.insecure_issuers.is_empty(), "insecure is default-off");
}

#[test]
fn env_overrides_config_file_list_and_unset_falls_back() {
    let file = vec!["https://from-file.example".to_string()];
    let from_env = OidcVerifierConfig::from_lookup(
        &file,
        lookup(&[("AGENTUM_OIDC_ALLOWED_ISSUERS", "https://from-env.example")]),
    )
    .expect("parse");
    assert_eq!(from_env.allowed_issuers, vec!["https://from-env.example"]);
    let from_file = OidcVerifierConfig::from_lookup(&file, lookup(&[])).expect("parse");
    assert_eq!(from_file.allowed_issuers, file);
    let default = OidcVerifierConfig::from_lookup(&[], lookup(&[])).expect("parse");
    assert_eq!(
        default.allowed_issuers,
        vec![agentum_authn::DEFAULT_ALLOWED_ISSUER_GITHUB_ACTIONS.to_string()]
    );
}

#[test]
fn env_full_onprem_shape_parses() {
    let cfg = OidcVerifierConfig::from_lookup(
        &[],
        lookup(&[
            ("AGENTUM_OIDC_ALLOWED_ISSUERS", "http://localhost:8080"),
            (
                "AGENTUM_OIDC_ALLOW_INSECURE_ISSUERS",
                "http://localhost:8080",
            ),
            (
                "AGENTUM_OIDC_ISSUER_INTERNAL_URLS",
                "http://localhost:8080=http://lupid-zitadel:8080",
            ),
            ("AGENTUM_OIDC_OPERATOR_AUDIENCES", "p1, ,c1"),
            (
                "AGENTUM_OIDC_OPERATOR_AUDIENCE_FILES",
                "/var/run/zitadel/projectId,/var/run/zitadel/clientId",
            ),
        ]),
    )
    .expect("parse");
    assert_eq!(cfg.insecure_issuers, vec!["http://localhost:8080"]);
    assert_eq!(
        cfg.issuer_internal_urls,
        vec![(
            "http://localhost:8080".to_string(),
            "http://lupid-zitadel:8080".to_string()
        )]
    );
    assert_eq!(cfg.operator_audiences, vec!["p1", "c1"]);
    assert_eq!(cfg.operator_audience_files.len(), 2);
}

#[test]
fn malformed_internal_url_mapping_is_a_config_error() {
    let err = OidcVerifierConfig::from_lookup(
        &[],
        lookup(&[("AGENTUM_OIDC_ISSUER_INTERNAL_URLS", "no-equals-sign")]),
    )
    .expect_err("must reject");
    assert!(matches!(err, AgentumError::Config(_)), "{err:?}");
}

#[test]
fn insecure_opt_in_must_be_http_url() {
    let err = OidcVerifierConfig::from_lookup(
        &[],
        lookup(&[("AGENTUM_OIDC_ALLOW_INSECURE_ISSUERS", "ftp://x")]),
    )
    .expect_err("must reject");
    assert!(matches!(err, AgentumError::Config(_)), "{err:?}");
}
