//! R23 §4.3 / §7: what the endpoint describes a tool call with.
//!
//! Which tools are shells, which argument is a command, a path, a URL, and
//! which registered MCP server a call is about is DATA: the tool descriptors
//! and the MCP servers of the loaded bundle, held by the engine and swapped
//! with every bundle it loads (`LocalEngine::describe_inputs`). This module
//! adds the one thing the bundle cannot know: the deprecated
//! `AGENTUM_SHELL_TOOLS` variable of this device.
//!
//! # `AGENTUM_SHELL_TOOLS` (deprecated)
//!
//! Before R23 the variable named the shell tools. It is still honoured as a
//! fallback: every listed name that no descriptor (built-in or from the
//! bundle) describes gets a synthetic `kind: shell` descriptor
//! (`source: "env"`, its command in `command` or `cmd`). A name a descriptor
//! already describes is left to that descriptor. Using it is logged once at
//! WARN and reported by [`deprecated_env`] (for the heartbeat). Removing it
//! from a device is an owner-approved change.

use std::sync::{Arc, Mutex, OnceLock};

use agentum_llm_filter::describe::Described;
use agentum_pdp::engine::LocalEngine;
use agentum_pdp::state::DescribeInputs;
use agentum_policy_model::context::CallMeta;
use agentum_policy_model::descriptor::{DescriptorSet, ToolDescriptor};
use agentum_policy_model::mcp::McpDirectory;

/// The deprecated variable naming extra shell tools.
pub const SHELL_TOOLS_ENV: &str = "AGENTUM_SHELL_TOOLS";

/// The tool names of an `AGENTUM_SHELL_TOOLS` value: comma-separated,
/// trimmed, blanks dropped. Unset or blank = none.
pub fn parse_shell_tools_env(value: Option<&str>) -> Vec<String> {
    value
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// The names in this process's `AGENTUM_SHELL_TOOLS`, read once. The first
/// read logs a deprecation WARN when the variable is set.
pub fn env_shell_tools() -> &'static [String] {
    static NAMES: OnceLock<Vec<String>> = OnceLock::new();
    NAMES.get_or_init(|| {
        let names = parse_shell_tools_env(std::env::var(SHELL_TOOLS_ENV).ok().as_deref());
        if !names.is_empty() {
            tracing::warn!(
                variable = SHELL_TOOLS_ENV,
                tools = ?names,
                "{SHELL_TOOLS_ENV} is deprecated (R23): shell tools are described by tool \
                 descriptors in the policy bundle. The listed names without a descriptor are \
                 still treated as shell tools; remove the variable once descriptors cover them"
            );
            metrics::gauge!("agentum_shield_proxy_deprecated_env", "variable" => SHELL_TOOLS_ENV)
                .set(1.0);
        }
        names
    })
}

/// The deprecated variables this process uses, for the heartbeat
/// (`deprecated_env: ["AGENTUM_SHELL_TOOLS"]`). Empty when none is set.
pub fn deprecated_env() -> Vec<&'static str> {
    deprecated_env_for(env_shell_tools())
}

/// [`deprecated_env`] for a given `AGENTUM_SHELL_TOOLS` list.
pub fn deprecated_env_for(env_shell_tools: &[String]) -> Vec<&'static str> {
    if env_shell_tools.is_empty() {
        Vec::new()
    } else {
        vec![SHELL_TOOLS_ENV]
    }
}

/// The descriptors and MCP directory one tool call is described with: the
/// engine's (built-ins + the loaded bundle's), plus the
/// `AGENTUM_SHELL_TOOLS` fallback.
pub struct EndpointDescribe {
    inputs: Arc<DescribeInputs>,
    /// The descriptor set with the env fallback added; `None` = the
    /// engine's set as it is (no fallback names).
    with_env: Option<Arc<DescriptorSet>>,
}

impl EndpointDescribe {
    /// What `engine` describes calls with now, with this process's
    /// `AGENTUM_SHELL_TOOLS` fallback.
    pub fn of(engine: &LocalEngine) -> Self {
        Self::with_env(engine, env_shell_tools())
    }

    /// [`Self::of`] with an explicit fallback list (tests).
    pub fn with_env(engine: &LocalEngine, env_shell_tools: &[String]) -> Self {
        let inputs = engine.describe_inputs();
        let with_env = (!env_shell_tools.is_empty()).then(|| env_set(&inputs, env_shell_tools));
        Self { inputs, with_env }
    }

    /// The descriptors in force.
    pub fn descriptors(&self) -> &DescriptorSet {
        self.with_env.as_deref().unwrap_or(&self.inputs.descriptors)
    }

    /// The registered MCP servers of the loaded bundle.
    pub fn mcp(&self) -> &McpDirectory {
        &self.inputs.mcp
    }

    /// Describe one tool call on the endpoint plane.
    pub fn tool_call(
        &self,
        tool_name: &str,
        arguments_json: &str,
        meta: &CallMeta<'_>,
    ) -> Described {
        agentum_mitm_core::endpoint_describe::endpoint_tool_call(
            self.descriptors(),
            self.mcp(),
            tool_name,
            arguments_json,
            meta,
            None,
        )
    }

    /// The context of the base request of a tool call checked by name.
    pub fn tool_context(&self, tool_name: &str, arguments_json: &str) -> serde_json::Value {
        agentum_mitm_core::endpoint_describe::endpoint_tool_context(
            self.descriptors(),
            self.mcp(),
            tool_name,
            arguments_json,
        )
    }
}

/// The engine's descriptor set plus the env fallback, built once per
/// (loaded bundle, list) and reused until the engine loads another bundle.
fn env_set(inputs: &Arc<DescribeInputs>, env_shell_tools: &[String]) -> Arc<DescriptorSet> {
    type Cached = (Arc<DescribeInputs>, Vec<String>, Arc<DescriptorSet>);
    static CACHE: Mutex<Option<Cached>> = Mutex::new(None);
    let mut cache = CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((held, names, set)) = cache.as_ref() {
        if Arc::ptr_eq(held, inputs) && names.as_slice() == env_shell_tools {
            return Arc::clone(set);
        }
    }
    // Re-inserting every reachable descriptor in order (built-ins first,
    // then the bundle's) rebuilds the engine's set exactly; the env names
    // are added after, only where nothing matches.
    let extra: Vec<ToolDescriptor> = inputs.descriptors.iter().cloned().collect();
    let set = Arc::new(DescriptorSet::with_overrides_and_env(
        &extra,
        env_shell_tools,
    ));
    *cache = Some((
        Arc::clone(inputs),
        env_shell_tools.to_vec(),
        Arc::clone(&set),
    ));
    set
}
