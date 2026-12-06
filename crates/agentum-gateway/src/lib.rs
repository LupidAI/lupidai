pub mod buffer_pool;
pub mod credential_resolver;
pub mod device_policy_loader;
pub mod ebpf_cache;
pub mod enforcer;
pub mod force_h1;
pub mod h2_translate;
pub mod hitl_escalation;
pub mod http2_pool;
pub mod interception_health;
pub mod llm_domains;
pub mod local_ca;
pub mod mcp_directory;
pub mod mitm_impl;
pub mod net_enforce;
pub mod policy_sync;
pub mod proxy;
pub mod shadow_probe;
pub mod tool_accumulator;
pub mod tool_authz;
pub mod tool_filter;
pub mod upstream_pool;
pub mod usage_parser;

pub use buffer_pool::BufferPool;
pub use ebpf_cache::{parse_src_ip, EbpfCache};
pub use enforcer::{EnforcerDecision, EnforcerPipeline, RequestContext};
pub use hitl_escalation::{GatewayHitlClient, GatewayHitlConfig};
pub use http2_pool::{Http2Pool, UpstreamProtocol};
pub use local_ca::{HostCert, LocalCa};
pub use net_enforce::{detect_agent_cgroup, get_original_dst, NetEnforcer};
pub use proxy::{
    build_h2_connector, build_upstream_tls_connector, connect_upstream_tcp, pre_warm_tls_acceptors,
    run_proxy, GatewayMode, GatewayState,
};
pub use shadow_probe::ShadowProbe;
pub use tool_accumulator::{CompletedToolCall, ToolCallAccumulator};
pub use tool_filter::{detect_provider, override_streaming_if_needed, LlmProvider};
pub use upstream_pool::UpstreamPool;

#[cfg(feature = "bench-internals")]
pub use proxy::bench_internals;
