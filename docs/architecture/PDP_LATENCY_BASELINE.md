# PDP Latency Baseline

> Measured numbers for the local PDP sidecar's authorization path. These
> supersede earlier unsourced "5 µs end-to-end" / "1 µs" / "sub-millisecond"
> figures that may still appear in older material.
>
> **Use this doc for latency claims.** Figures quoted in
> `docs/architecture/data-flow.md`, `overview.md` and
> `docs/security/authorization.md` should cite or match it.

---

## 1. Profile

The baseline below was measured on developer hardware. **Customer numbers
will differ** — Apple Silicon, Linux x86_64, and AWS Graviton each have
distinct branch-predictor / memory-subsystem characteristics. Republish on
materially different infrastructure.

| Knob | Value |
|------|-------|
| CPU | Apple M1 Pro (8 performance + 2 efficiency cores) |
| Memory | 16 GB unified |
| OS / kernel | macOS 15.7.5 (Darwin 24.6.0, arm64) |
| Rust | 1.95.0 (`rustc 1.95.0 (59807616e 2026-04-14)`) |
| Cedar | `cedar-policy = 4.9.1` |
| Tokio | `tokio = 1.50.0` |
| Criterion | `0.5.1` (`html_reports`) |
| Build profile | `bench` (`opt-level = 3`, default `release` settings) |
| Bench harness | `crates/agentum-pdp/benches/{engine_bench,transport}.rs` |
| Sample size | Criterion default (100 samples) |

The PDP server's full middleware stack (`build_router_with_auth(...,
TransportAuth::PeerCred)` on the UDS path, `TransportAuth::ServiceToken` on
the TCP path) is in the loop — UDS peer-cred validation runs on every
request.

## 2. Methodology

**Two harnesses, three transports.**

- **`engine_bench.rs`** (in-process Cedar evaluation, four scenarios):
  - `authorize_cache_hit` — warm cache, single repeated `(principal, action,
    resource)` tuple. One atomic load + one cache lookup. Floor for the
    engine.
  - `authorize_cache_miss` — unique `resource-{counter}` per iteration with
    a single-rule `permit(principal, action, resource);` policy. Measures
    Cedar evaluation + cache insert with no rule fan-out.
  - `authorize_cache_miss_realistic_50_rules` — same cache-miss pattern but
    against `benches/fixtures/realistic_policy.cedar`: ~25 permit + ~25
    forbid rules, 10 carrying `@advice("require_hitl:…")`, 15 gated on
    `principal.capabilities.<cap>`. The enforcement bundle pre-populates
    those capability flags so the gates participate in evaluation rather
    than short-circuiting on undefined-attribute errors. This is the bench
    that resembles production policy density.
  - `policy_load` — `engine.load(...)` alternating between two distinct
    one-rule policies (forces actual installs rather than the
    combined-hash dedup short-circuit).

- **`transport.rs`** (three scenarios over the same `PERMIT_ALL` policy so
  the Cedar work is identical and the deltas are pure transport overhead):
  - `transport.uds.roundtrip.permit_all` — full `/v1/authorize`
    round-trip over `tokio::net::UnixStream` to a PDP server bound on a
    `tempdir` socket. The accept loop is a miniature of
    `crates/agentum-pdp/src/main.rs::run_uds_server` — it injects a real
    `tokio::net::unix::UCred` extension so the
    `TransportAuth::PeerCred` middleware passes for the running uid.
  - `transport.tcp.roundtrip.permit_all` — same payload over a `127.0.0.1:0`
    `axum::serve` binding. `TransportAuth::ServiceToken` (with no token
    required) so the middleware overhead matches the UDS path's
    peer-cred check.
  - `transport.inproc.reference.permit_all` — direct
    `engine.authorize(...)` with no transport. The floor for transport
    subtraction: **(uds − inproc) ≈ OS UDS round-trip cost**.

**Why raw HTTP/1.1 framing instead of a high-level client.** The
transport bench writes a single fixed `POST /v1/authorize HTTP/1.1` request
with `Connection: close` and reads to end-of-body. No `reqwest`, no
`hyperlocal`, no `unix-socket` feature flag. The goal is to measure
**OS-level UDS round-trip cost**, not a client library. Pre-formatting the
request bytes once outside the timed loop keeps the hot path to
`write_all` + `flush` + `read_to_end`, so the measurement is dominated by
syscalls + the server's handler chain rather than per-iteration allocation.

**Criterion shape.** Async benches build a 2-worker multi-thread Tokio
runtime inside the bench function and drive `b.iter_custom(|iters| {
rt.block_on(async { ... }) })`, mirroring the only pre-existing async
Criterion prior art in the workspace (`crates/agentum-shield/benches/uprobe_pipeline.rs:348-352`).
This excludes runtime-startup cost from the timing window.

Percentiles below are computed from the raw `sample.json` (`times[i] /
iters[i]` for each Criterion sample), not from `estimates.json` (which
only reports mean/median/std-dev). Linear interpolation at p50/p95/p99.

## 3. Results

All numbers from a single run on the profile above.

### 3.1 Engine (`engine_bench`)

| Scenario                                  | p50      | p95      | p99      | mean     |
|-------------------------------------------|----------|----------|----------|----------|
| `authorize_cache_hit`                     | 191.2 ns | 220.6 ns | 265.1 ns | 197.2 ns |
| `authorize_cache_miss` (1-rule)           | 16.78 µs | 21.02 µs | 25.43 µs | 17.55 µs |
| `authorize_cache_miss_realistic_50_rules` | 73.10 µs | 100.79 µs | 123.62 µs | 76.20 µs |
| `policy_load` (alternating two policies)  | 25.29 µs | 33.54 µs | 37.00 µs | 26.33 µs |

### 3.2 Transport (`transport`)

| Scenario                                  | p50      | p95      | p99      | mean     |
|-------------------------------------------|----------|----------|----------|----------|
| `transport.inproc.reference.permit_all`   | 172.3 ns | 234.8 ns | 389.9 ns | 185.3 ns |
| `transport.uds.roundtrip.permit_all`      | 105.33 µs | 180.20 µs | 332.81 µs | 114.46 µs |
| `transport.tcp.roundtrip.permit_all`      | 265.07 µs | 402.38 µs | 569.61 µs | 287.83 µs |

### 3.3 Derived numbers

Transport overhead is (transport row − in-process reference row):

| Transport | p50 overhead | p95 overhead | p99 overhead |
|-----------|--------------|--------------|--------------|
| UDS (`unix:`)         | ~105 µs | ~180 µs | ~332 µs |
| TCP (`127.0.0.1:0`)   | ~265 µs | ~402 µs | ~569 µs |

> **Honest framing for marketing / customer-facing material**, per the
> prescription above:
>
> - "Sub-100 µs **p50** local-PDP round-trip over UDS on Apple M1 Pro,
>   measured (`transport.uds.roundtrip.permit_all`)."
> - "Sub-millisecond **p99** local-PDP round-trip — `~333 µs p99 over UDS`
>   on the profile above."
> - "**Cedar-only microbenchmark** (cache miss, 1 rule) `~17 µs p50` /
>   `~25 µs p99`."
> - **Do NOT quote 5 µs end-to-end.** The closest defensible cache-only
>   number is `~191 ns p50` for an in-process cache hit
>   (`authorize_cache_hit`), and that excludes the transport, the JSON
>   parse, and the middleware chain.

## 4. Re-bench cadence

- **Always** on Cedar version bump (`cedar-policy` in `Cargo.toml`). Cedar
  4.x evaluator perf has shifted across minor releases.
- **Always** on Tokio version bump (`tokio` in `Cargo.toml` /
  `Cargo.lock`). The reactor / runtime work both touch the UDS round-trip.
- **Always** on the kernel/OS major version of the publish profile (Darwin
  major bump; Linux ≥1-version bump on the publish runner).
- **Quarterly** otherwise — drop into a `bench/<date>` branch, re-run both
  harnesses, replace the tables above. Don't paper over a regression — file
  an issue first.

Customer-side numbers will vary by CPU, container runtime, kernel
scheduler tuning, and contention from co-tenants. Use this baseline as the
*shape* of the curve, not the exact numbers for any given deployment.

## 5. How to reproduce

```bash
# From repo root.
cargo bench -p agentum-pdp --bench engine_bench   # 4 scenarios
cargo bench -p agentum-pdp --bench transport      # 3 scenarios
```

Smoke run (compile only, ~2-3 minutes total) — used to verify the harness
end-to-end without spending 60+ seconds on each scenario:

```bash
cargo bench -p agentum-pdp --bench engine_bench -- \
    --warm-up-time 1 --measurement-time 2 --sample-size 10
cargo bench -p agentum-pdp --bench transport -- \
    --warm-up-time 1 --measurement-time 2 --sample-size 10
```

Raw per-sample data is written to
`target/criterion/<scenario>/new/sample.json`. To recompute the percentile
table:

```python
import json
d = json.load(open("target/criterion/<scenario>/new/sample.json"))
per_iter = sorted(t / i for t, i in zip(d["times"], d["iters"]))
def pct(p):
    k = (len(per_iter) - 1) * p
    f = int(k); c = min(f + 1, len(per_iter) - 1)
    return per_iter[f] if f == c else per_iter[f] + (per_iter[c] - per_iter[f]) * (k - f)
print({"p50": pct(0.5), "p95": pct(0.95), "p99": pct(0.99)})
```

## 6. Cross-references

- [`crates/agentum-pdp/benches/engine_bench.rs`](../../crates/agentum-pdp/benches/engine_bench.rs),
  [`crates/agentum-pdp/benches/transport.rs`](../../crates/agentum-pdp/benches/transport.rs)
  — harness code.

## Re-running this baseline

This is a developer / release-engineering procedure, **not a CI gate**.

### Save a baseline (first time on a given machine)
```
cargo bench -p agentum-pdp -- --save-baseline machine-$(hostname -s)
```
Criterion writes per-bench JSON under `target/criterion/<bench>/<baseline-name>/`.
The `target/` tree is gitignored — baselines live on the developer's machine, not
in version control.

### Compare a later run
```
cargo bench -p agentum-pdp -- --baseline machine-$(hostname -s)
```
Criterion prints per-bench `change: [-X.X% +Y.Y%]` lines.

### What counts as a regression
Laptop noise on these benches is large — the original baseline's UDS p99
(~333 µs) was ~3.2× p50 (~105 µs). Treat **≥2× p50 regression across multiple
runs on the same hardware** as the "investigate" threshold; smaller deltas
are usually noise. A single run showing +50% means very little.

### When to re-run
- Rust toolchain / Tokio / Cedar version bump
- Major refactors of `crates/agentum-pdp/src/{engine,server}.rs`
- Pre-release sanity check (cut a fresh baseline, compare to the prior
  release's recorded numbers in this doc)

### Why this isn't a CI gate
CI runs on shared `ubuntu-latest` GitHub Actions runners with ±20–30%
noisy-neighbor variance. A regression check on those runners would either
false-positive on routine load swings or be loose enough to catch nothing
real. If the project ever adds a self-hosted perf-stable runner, revisit.
