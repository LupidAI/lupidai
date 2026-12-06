//! R23 WP-C acceptance tests: the describer, flag values, per-program
//! masking, remote profile / region.

use agentum_policy_model::context::{CallMeta, Plane, CONTEXT_FIELDS};
use agentum_policy_model::descriptor::{DescriptorSet, ToolDescriptor};
use agentum_policy_model::facet::conformance_errors;
use agentum_policy_model::mcp::McpDirectory;
use serde_json::{json, Value};

use crate::describe::{tool_call, Described, DescribedRequest};

mod describe;
mod flags;
mod mask;
mod remote;
mod secrets;

/// Describe `bash` running `cmd` (built-in descriptors, endpoint plane).
fn bash(cmd: &str) -> Described {
    call("bash", &json!({ "command": cmd }))
}

/// Describe a call of `tool` with `arguments` (built-in descriptors, no
/// registered MCP server, endpoint plane).
fn call(tool: &str, arguments: &Value) -> Described {
    call_with(
        DescriptorSet::builtin(),
        McpDirectory::empty(),
        tool,
        arguments,
    )
}

fn call_with(ds: &DescriptorSet, dir: &McpDirectory, tool: &str, arguments: &Value) -> Described {
    let described = tool_call(
        ds,
        dir,
        Plane::Endpoint,
        tool,
        &arguments.to_string(),
        &CallMeta::default(),
    );
    for r in &described.requests {
        // Every context every test builds is a complete v3 context.
        let errors = conformance_errors(&r.context.value, CONTEXT_FIELDS);
        assert!(errors.is_empty(), "{}: {errors:?}", r.action);
    }
    described
}

fn actions(d: &Described) -> Vec<&str> {
    d.requests.iter().map(|r| r.action.as_str()).collect()
}

/// The request with this action (the first one).
#[track_caller]
fn request<'a>(d: &'a Described, action: &str) -> &'a DescribedRequest {
    match d.requests.iter().find(|r| r.action == action) {
        Some(r) => r,
        None => panic!("no request {action}: {:?}", actions(d)),
    }
}

/// The context of the request with this action.
#[track_caller]
fn ctx<'a>(d: &'a Described, action: &str) -> &'a Value {
    &request(d, action).context.value
}

/// The context of the one program request of `bash` running `cmd`.
#[track_caller]
fn program(cmd: &str, action: &str) -> Value {
    ctx(&bash(cmd), action).clone()
}

fn descriptor(v: Value) -> ToolDescriptor {
    let d: ToolDescriptor = serde_json::from_value(v).expect("descriptor");
    assert_eq!(d.validate(), Vec::new(), "descriptor is valid");
    d
}
