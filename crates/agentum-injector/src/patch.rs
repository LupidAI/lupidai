//! JSON Patch generation for Agentum sidecar injection.
//!
//! Generates RFC 6902 JSON Patch operations to inject:
//! 1. Init container (iptables rules)
//! 2. Sidecar container (agentum-proxy)
//! 3. CA certificate volume
//! 4. Injection annotation

use serde::Serialize;
use serde_json::json;

use crate::webhook::InjectorConfig;

/// A single JSON Patch operation (RFC 6902).
#[derive(Debug, Serialize)]
pub struct PatchOperation {
    pub op: String,
    pub path: String,
    pub value: serde_json::Value,
}

/// Generate all JSON Patch operations for sidecar injection.
pub fn generate_patches(config: &InjectorConfig, pod: &serde_json::Value) -> Vec<PatchOperation> {
    let mut patches = Vec::new();

    // Ensure initContainers array exists
    if pod.pointer("/spec/initContainers").is_none() {
        patches.push(PatchOperation {
            op: "add".into(),
            path: "/spec/initContainers".into(),
            value: json!([]),
        });
    }

    // Ensure volumes array exists
    if pod.pointer("/spec/volumes").is_none() {
        patches.push(PatchOperation {
            op: "add".into(),
            path: "/spec/volumes".into(),
            value: json!([]),
        });
    }

    // 1. Init container -- iptables rules
    patches.push(PatchOperation {
        op: "add".into(),
        path: "/spec/initContainers/-".into(),
        value: json!({
            "name": "agentum-init",
            "image": config.init_image,
            "securityContext": {
                "capabilities": { "add": ["NET_ADMIN"] },
                "runAsNonRoot": false,
                "runAsUser": 0
            },
            "command": ["sh", "-c",
                "iptables -t nat -A OUTPUT -p tcp --dport 443 -j REDIRECT --to-port 7070 && \
                 iptables -t nat -A OUTPUT -p tcp --dport 80 -j REDIRECT --to-port 7070"
            ]
        }),
    });

    // 2. Sidecar container -- agentum-proxy
    patches.push(PatchOperation {
        op: "add".into(),
        path: "/spec/containers/-".into(),
        value: json!({
            "name": "agentum-proxy",
            "image": config.proxy_image,
            "ports": [{"containerPort": 7070, "name": "proxy"}],
            "args": ["--mode", "sidecar"],
            "env": [
                {"name": "AGENTUM_GATEWAY", "value": config.gateway_url},
                {"name": "AGENTUM_MODE", "value": "sidecar"}
            ],
            "resources": {
                "requests": {"cpu": "50m", "memory": "64Mi"},
                "limits": {"cpu": "200m", "memory": "128Mi"}
            },
            "readinessProbe": {
                "httpGet": {"path": "/healthz", "port": 7070},
                "periodSeconds": 5,
                "initialDelaySeconds": 2
            },
            "volumeMounts": [{
                "name": "agentum-ca",
                "mountPath": "/etc/agentum/certs",
                "readOnly": true
            }]
        }),
    });

    // 3. CA certificate volume
    patches.push(PatchOperation {
        op: "add".into(),
        path: "/spec/volumes/-".into(),
        value: json!({
            "name": "agentum-ca",
            "configMap": {"name": config.ca_configmap}
        }),
    });

    // 4. Injection annotation
    // Ensure annotations exist first
    if pod.pointer("/metadata/annotations").is_none() {
        patches.push(PatchOperation {
            op: "add".into(),
            path: "/metadata/annotations".into(),
            value: json!({}),
        });
    }
    patches.push(PatchOperation {
        op: "add".into(),
        // In JSON Pointer, "/" in keys is escaped as "~1"
        path: "/metadata/annotations/agentum.io~1injected".into(),
        value: json!("true"),
    });

    patches
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> InjectorConfig {
        InjectorConfig {
            proxy_image: "agentum/proxy:test".into(),
            init_image: "agentum/proxy-init:test".into(),
            gateway_url: "http://agentum-gateway:7070".into(),
            ca_configmap: "agentum-ca-cert".into(),
        }
    }

    #[test]
    fn generates_correct_patch_count() {
        let pod = json!({
            "metadata": {"name": "test-pod", "annotations": {}},
            "spec": {
                "containers": [{"name": "app", "image": "myapp:latest"}],
                "initContainers": [],
                "volumes": []
            }
        });
        let patches = generate_patches(&test_config(), &pod);
        // init container + sidecar + volume + annotation = 4
        assert_eq!(patches.len(), 4);
    }

    #[test]
    fn creates_init_containers_array_if_missing() {
        let pod = json!({
            "metadata": {"name": "test-pod"},
            "spec": {"containers": [{"name": "app"}]}
        });
        let patches = generate_patches(&test_config(), &pod);
        // Should have extra patches to create missing arrays + annotations
        assert!(patches.iter().any(|p| p.path == "/spec/initContainers"));
    }

    #[test]
    fn sidecar_has_correct_image() {
        let pod = json!({
            "metadata": {"name": "test-pod", "annotations": {}},
            "spec": {"containers": [], "initContainers": [], "volumes": []}
        });
        let patches = generate_patches(&test_config(), &pod);
        let sidecar = patches
            .iter()
            .find(|p| p.path == "/spec/containers/-")
            .unwrap();
        assert_eq!(sidecar.value["image"], "agentum/proxy:test");
        assert_eq!(sidecar.value["name"], "agentum-proxy");
    }

    #[test]
    fn annotation_uses_escaped_slash() {
        let pod = json!({
            "metadata": {"name": "test-pod", "annotations": {}},
            "spec": {"containers": [], "initContainers": [], "volumes": []}
        });
        let patches = generate_patches(&test_config(), &pod);
        let annotation = patches
            .iter()
            .find(|p| p.path.contains("agentum.io"))
            .unwrap();
        assert_eq!(
            annotation.path,
            "/metadata/annotations/agentum.io~1injected"
        );
        assert_eq!(annotation.value, "true");
    }

    #[test]
    fn init_container_has_net_admin() {
        let pod = json!({
            "metadata": {"name": "test-pod", "annotations": {}},
            "spec": {"containers": [], "initContainers": [], "volumes": []}
        });
        let patches = generate_patches(&test_config(), &pod);
        let init = patches
            .iter()
            .find(|p| p.path == "/spec/initContainers/-")
            .unwrap();
        assert_eq!(
            init.value["securityContext"]["capabilities"]["add"][0],
            "NET_ADMIN"
        );
    }

    #[test]
    fn ca_volume_references_configmap() {
        let pod = json!({
            "metadata": {"name": "test-pod", "annotations": {}},
            "spec": {"containers": [], "initContainers": [], "volumes": []}
        });
        let patches = generate_patches(&test_config(), &pod);
        let vol = patches
            .iter()
            .find(|p| p.path == "/spec/volumes/-")
            .unwrap();
        assert_eq!(vol.value["configMap"]["name"], "agentum-ca-cert");
    }
}
