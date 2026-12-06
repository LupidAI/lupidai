//! Governance gap detection -- identifies pods in governed namespaces
//! that were created before the webhook was installed (pre-existing pods).
//!
//! These pods are ungoverned because the MutatingWebhookConfiguration only
//! fires on CREATE. The watcher reports them as "governance pending" so
//! administrators can trigger rolling restarts.

use serde::Serialize;

/// Summary of governance status for a namespace.
#[derive(Debug, Clone, Serialize)]
pub struct NamespaceGovernanceStatus {
    pub namespace: String,
    pub total_pods: u32,
    pub injected_pods: u32,
    pub pending_pods: u32,
    pub pending_pod_names: Vec<String>,
}

impl NamespaceGovernanceStatus {
    pub fn governance_percentage(&self) -> f32 {
        if self.total_pods == 0 {
            return 100.0;
        }
        (self.injected_pods as f32 / self.total_pods as f32) * 100.0
    }
}

/// Analyze a list of pods (as JSON values) and determine governance status.
/// Each pod should have metadata.annotations and metadata.name.
pub fn analyze_pods(namespace: &str, pods: &[serde_json::Value]) -> NamespaceGovernanceStatus {
    let mut injected = 0u32;
    let mut pending_names = Vec::new();

    for pod in pods {
        let name = pod
            .pointer("/metadata/name")
            .and_then(|n| n.as_str())
            .unwrap_or("unknown")
            .to_string();

        let is_injected = pod
            .pointer("/metadata/annotations/agentum.io~1injected")
            .or_else(|| {
                // Also check without tilde escaping (plain JSON from API)
                pod.get("metadata")
                    .and_then(|m| m.get("annotations"))
                    .and_then(|a| a.get("agentum.io/injected"))
            })
            .and_then(|v| v.as_str())
            == Some("true");

        if is_injected {
            injected += 1;
        } else {
            pending_names.push(name);
        }
    }

    NamespaceGovernanceStatus {
        namespace: namespace.to_string(),
        total_pods: pods.len() as u32,
        injected_pods: injected,
        pending_pods: pending_names.len() as u32,
        pending_pod_names: pending_names,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn all_injected() {
        let pods = vec![
            json!({"metadata": {"name": "pod-1", "annotations": {"agentum.io/injected": "true"}}}),
            json!({"metadata": {"name": "pod-2", "annotations": {"agentum.io/injected": "true"}}}),
        ];
        let status = analyze_pods("default", &pods);
        assert_eq!(status.total_pods, 2);
        assert_eq!(status.injected_pods, 2);
        assert_eq!(status.pending_pods, 0);
        assert_eq!(status.governance_percentage(), 100.0);
    }

    #[test]
    fn mixed_governance() {
        let pods = vec![
            json!({"metadata": {"name": "pod-1", "annotations": {"agentum.io/injected": "true"}}}),
            json!({"metadata": {"name": "pod-2", "annotations": {}}}),
            json!({"metadata": {"name": "pod-3"}}),
        ];
        let status = analyze_pods("my-ns", &pods);
        assert_eq!(status.total_pods, 3);
        assert_eq!(status.injected_pods, 1);
        assert_eq!(status.pending_pods, 2);
        assert_eq!(status.pending_pod_names, vec!["pod-2", "pod-3"]);
    }

    #[test]
    fn empty_namespace() {
        let status = analyze_pods("empty", &[]);
        assert_eq!(status.total_pods, 0);
        assert_eq!(status.governance_percentage(), 100.0);
    }
}
