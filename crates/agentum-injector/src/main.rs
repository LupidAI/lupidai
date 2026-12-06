use std::net::SocketAddr;

use axum::{
    routing::{get, post},
    Router,
};
use tracing::info;

mod patch;
mod webhook;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "agentum_injector=info".parse().unwrap()),
        )
        .init();

    let config = webhook::InjectorConfig {
        proxy_image: std::env::var("AGENTUM_PROXY_IMAGE")
            .unwrap_or_else(|_| "agentum/proxy:latest".into()),
        init_image: std::env::var("AGENTUM_INIT_IMAGE")
            .unwrap_or_else(|_| "agentum/proxy-init:latest".into()),
        gateway_url: std::env::var("AGENTUM_GATEWAY")
            .unwrap_or_else(|_| "http://agentum-gateway:7070".into()),
        ca_configmap: std::env::var("AGENTUM_CA_CONFIGMAP")
            .unwrap_or_else(|_| "agentum-ca-cert".into()),
    };

    let app = Router::new()
        .route("/mutate", post(webhook::handle_mutate))
        .route("/healthz", get(|| async { "ok" }))
        .with_state(config);

    let addr: SocketAddr = "0.0.0.0:8443".parse()?;
    info!("agentum-injector listening on {addr}");

    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}
