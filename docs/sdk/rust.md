# Rust SDK

The Rust SDK (`agentum-sdk` crate) provides Tower middleware for automatic request signing and authorization, a session guard for managing agent sessions, and proxy configuration helpers.

---

## Installation

Add to `Cargo.toml`:

```toml
[dependencies]
agentum-sdk = { path = "../agentum-sdk" }  # From workspace
# or
agentum-sdk = "0.1"  # From crates.io (when published)
```

---

## Tower Middleware (Recommended)

The `AgentumLayer` wraps any Tower HTTP service and automatically:
- Adds `Authorization: Bearer <jwt>` to outgoing requests
- Routes requests through the Agentum gateway

```rust
use agentum_sdk::{AgentumClient, AgentumLayer};
use reqwest::Client;

// Create Agentum client (handles session management)
let agentum = AgentumClient::new(
    "550e8400-e29b-41d4-a716-446655440000",  // agent_id
    "eyJhbGci...",                            // JWT
    "http://localhost:7070",                  // gateway URL
)?;

// Build reqwest client with Agentum middleware
let client = reqwest::Client::builder()
    .proxy(reqwest::Proxy::all("http://localhost:7070")?)
    .default_headers({
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            "Authorization",
            format!("Bearer {}", agentum.jwt()).parse()?,
        );
        headers
    })
    .build()?;

// All requests now go through Agentum
let response = client
    .get("https://api.openai.com/v1/models")
    .send()
    .await?;
```

---

## Session Guard

The `SessionGuard` manages the agent's JWT session lifecycle:

```rust
use agentum_sdk::{AgentumClient, SessionGuard};

let client = AgentumClient::new(
    agent_id,
    "http://localhost:7071",  // API URL for session management
    secret_bytes,
)?;

// Issue a new session
let guard = SessionGuard::new(client).await?;

// Guard provides the current JWT (automatically refreshed before expiry)
let jwt = guard.jwt().await?;

// On drop: automatically ends the session
drop(guard);
```

---

## Explicit Authorization Check

```rust
use agentum_sdk::{AgentumClient, Decision};

let client = AgentumClient::new(agent_id, jwt, "http://localhost:7080")?;

// Single authorization check (via local PDP)
let decision = client.authorize("http.post", "api.stripe.com").await?;

match decision {
    Decision::Allow { rule_id } => {
        println!("Allowed by rule: {:?}", rule_id);
        // Proceed with operation
    }
    Decision::Deny { reason } => {
        eprintln!("Denied: {}", reason);
        return Err(anyhow!("Authorization denied"));
    }
}
```

---

## Batch Authorization

```rust
use agentum_sdk::{AgentumClient, AuthzRequest};

let decisions = client.authorize_batch(vec![
    AuthzRequest { action: "http.get",    resource: "api.openai.com" },
    AuthzRequest { action: "http.post",   resource: "api.stripe.com" },
    AuthzRequest { action: "http.delete", resource: "production-db"  },
]).await?;

for (request, decision) in decisions {
    println!("{}: {}", request.action, decision.decision);
}
```

---

## Proxy Configuration

```rust
use agentum_sdk::proxy_config::ProxyConfig;

// Configure reqwest to use Agentum gateway
let config = ProxyConfig {
    gateway_url: "http://localhost:7070".to_string(),
    verify_tls: false,  // For local dev
};

let client = config.build_reqwest_client(jwt)?;
```

---

## Configuration via Environment

```bash
export AGENTUM_AGENT_ID="550e8400-e29b-41d4-a716-446655440000"
export AGENTUM_AGENT_JWT="eyJhbGci..."
export AGENTUM_GATEWAY_URL="http://localhost:7070"
export AGENTUM_PDP_URL="http://localhost:7080"
```

```rust
use agentum_sdk::AgentumClient;

// Reads from environment variables automatically
let client = AgentumClient::from_env()?;
```

---

## Integration with Axum

If your agent is itself an Axum server that makes outgoing API calls:

```rust
use agentum_sdk::AgentumLayer;
use axum::{Router, routing::get};

// Build router with Agentum layer for outgoing requests
let app = Router::new()
    .route("/call-external", get(call_external_handler));

// The AgentumLayer is applied to the reqwest client, not the Axum router
// Your handler uses the Agentum-configured client:
async fn call_external_handler(
    State(agentum_client): State<reqwest::Client>,
) -> impl IntoResponse {
    let response = agentum_client
        .get("https://api.openai.com/v1/models")
        .send()
        .await?;
    // ...
}
```

---

## Tower Service Integration

For full Tower ecosystem integration:

```rust
use agentum_sdk::AgentumLayer;
use tower::ServiceBuilder;

let service = ServiceBuilder::new()
    .layer(AgentumLayer::new(agentum_client))
    .service(inner_service);
```

The `AgentumLayer`:
1. Injects `Authorization: Bearer <jwt>` header
2. Configures proxy routing through gateway
3. Handles JWT refresh transparently
