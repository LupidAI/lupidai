//! R23 Verification 5: `describe::tool_call` for a 200-byte `Bash` call must
//! cost at most the pre-R23 `shell_requests` + 15% (`cargo bench -p
//! agentum-llm-filter --bench describe`; the baseline is the same command
//! through `shell_requests` on the commit before R23).
use std::hint::black_box;

use agentum_llm_filter::describe;
use agentum_policy_model::context::{CallMeta, Plane};
use agentum_policy_model::descriptor::DescriptorSet;
use agentum_policy_model::mcp::McpDirectory;
use criterion::{criterion_group, criterion_main, Criterion};

/// A realistic 200-byte `Bash` call: a pipeline with a nested `kubectl`.
const ARGS_200B: &str = r#"{"command":"kubectl get pods -n production -o wide | grep -v Running | awk '{print $1}' | xargs -I{} kubectl describe pod {} -n production | grep -A5 Events | head -n 50 && echo done-x-r23-bench-run"}"#;

fn bench_describe(c: &mut Criterion) {
    assert_eq!(ARGS_200B.len(), 200, "the call must stay 200 bytes");
    let ds = DescriptorSet::builtin();
    let dir = McpDirectory::default();
    let meta = CallMeta::default();
    c.bench_function("describe_tool_call_bash_200b", |b| {
        b.iter(|| {
            describe::tool_call(
                ds,
                &dir,
                Plane::Endpoint,
                black_box("Bash"),
                black_box(ARGS_200B),
                &meta,
            )
        })
    });
}

criterion_group!(benches, bench_describe);
criterion_main!(benches);
