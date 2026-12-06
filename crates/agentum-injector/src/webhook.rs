//! Kubernetes MutatingAdmissionWebhook handler.
//!
//! Receives AdmissionReview requests from the K8s API server, decides whether
//! to inject the Agentum proxy sidecar, generates JSON patches, and returns
//! an AdmissionReview response.

use axum::{extract::State, Json};
use base64::Engine;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::patch;

/// Injector configuration, loaded from environment variables.
#[derive(Debug, Clone)]
pub struct InjectorConfig {
    pub proxy_image: String,
    pub init_image: String,
    pub gateway_url: String,
    pub ca_configmap: String,
}

// -- K8s Admission Review types (inline, no k8s-openapi dependency) -----------

#[derive(Debug, Deserialize)]
pub struct AdmissionReview {
    // reason: round-tripped from K8s admission webhook payload for debug/audit;
    // kept to preserve wire-format fidelity even though no code path reads them.
    #[serde(rename = "apiVersion")]
    #[allow(dead_code)]
    pub api_version: Option<String>,
    #[allow(dead_code)]
    pub kind: Option<String>,
    pub request: Option<AdmissionRequest>,
}

#[derive(Debug, Deserialize)]
pub struct AdmissionRequest {
    pub uid: String,
    pub namespace: Option<String>,
    pub object: Option<serde_json::Value>, // Pod spec as raw JSON
}

#[derive(Debug, Serialize)]
pub struct AdmissionReviewResponse {
    #[serde(rename = "apiVersion")]
    pub api_version: String,
    pub kind: String,
    pub response: AdmissionResponse,
}

#[derive(Debug, Serialize)]
pub struct AdmissionResponse {
    pub uid: String,
    pub allowed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub patch: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", rename = "patchType")]
    pub patch_type: Option<String>,
}

// -- Handler ------------------------------------------------------------------

pub async fn handle_mutate(
    State(config): State<InjectorConfig>,
    Json(review): Json<AdmissionReview>,
) -> Json<AdmissionReviewResponse> {
    let uid = review
        .request
        .as_ref()
        .map(|r| r.uid.clone())
        .unwrap_or_default();

    let namespace = review
        .request
        .as_ref()
        .and_then(|r| r.namespace.clone())
        .unwrap_or_else(|| "unknown".into());

    let pod = review.request.as_ref().and_then(|r| r.object.as_ref());

    let (patches, should_inject) = match pod {
        Some(pod) if should_inject_pod(pod) => {
            let patches = patch::generate_patches(&config, pod);
            info!(
                namespace = %namespace,
                uid = %uid,
                patches = patches.len(),
                "Injecting Agentum sidecar"
            );
            (patches, true)
        }
        Some(_) => {
            info!(
                namespace = %namespace,
                uid = %uid,
                "Skipping injection (not eligible)"
            );
            (vec![], false)
        }
        None => {
            warn!(uid = %uid, "No pod object in admission request");
            (vec![], false)
        }
    };

    let (patch_b64, patch_type) = if should_inject && !patches.is_empty() {
        let patch_json = serde_json::to_vec(&patches).unwrap_or_default();
        (
            Some(base64::engine::general_purpose::STANDARD.encode(&patch_json)),
            Some("JSONPatch".to_string()),
        )
    } else {
        (None, None)
    };

    Json(AdmissionReviewResponse {
        api_version: "admission.k8s.io/v1".into(),
        kind: "AdmissionReview".into(),
        response: AdmissionResponse {
            uid,
            allowed: true, // Always allow -- we add sidecars, never block pods
            patch: patch_b64,
            patch_type,
        },
    })
}

/// Determine if a pod should receive the Agentum sidecar.
fn should_inject_pod(pod: &serde_json::Value) -> bool {
    let annotations = pod.get("metadata").and_then(|m| m.get("annotations"));

    // Skip if already injected
    if let Some(ann) = annotations {
        if ann.get("agentum.io/injected").and_then(|v| v.as_str()) == Some("true") {
            return false;
        }
        // Skip if explicitly excluded
        if ann.get("agentum.io/inject").and_then(|v| v.as_str()) == Some("false") {
            return false;
        }
    }

    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_inject_normal_pod() {
        let pod = serde_json::json!({
            "metadata": { "name": "my-pod", "annotations": {} },
            "spec": { "containers": [{"name": "app", "image": "myapp:latest"}] }
        });
        assert!(should_inject_pod(&pod));
    }

    #[test]
    fn should_not_inject_already_injected() {
        let pod = serde_json::json!({
            "metadata": {
                "name": "my-pod",
                "annotations": { "agentum.io/injected": "true" }
            }
        });
        assert!(!should_inject_pod(&pod));
    }

    #[test]
    fn should_not_inject_excluded() {
        let pod = serde_json::json!({
            "metadata": {
                "name": "my-pod",
                "annotations": { "agentum.io/inject": "false" }
            }
        });
        assert!(!should_inject_pod(&pod));
    }

    #[test]
    fn should_inject_no_annotations() {
        let pod = serde_json::json!({
            "metadata": { "name": "my-pod" },
            "spec": {}
        });
        assert!(should_inject_pod(&pod));
    }
}
