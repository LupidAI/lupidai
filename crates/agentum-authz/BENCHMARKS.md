# PolicyEngine benchmarks

Run with: `cargo bench -p agentum-authz`

Quick run (`--measurement-time 1 --warm-up-time 1`): adequate for regression
checks during development. Full criterion run is ~30 s/case and produces
HTML reports under `target/criterion/`.

## Baseline (cedar-policy 4.9.1, pre-R13 bump)

Recorded 2026-05-11 on macOS (M-class) with no other compute load.

| Bench | p50 | p99 expected ceiling | Notes |
|---|---|---|---|
| `cache_hit` | **43 ns** | <100 ns | `check_cached()` — papaya pin + 5-tuple key + clone |
| `cache_miss_run_cedar` | **4.35 µs** | <10 µs | Full Cedar `is_authorized` + advice collect + cache insert |
| `reload_inline_50_policies` | **490 µs** | <2 ms | `load_inline` of 50-policy bundle; SHA-256 hash + advice validate + ArcSwap store |
| `advice_parse` | **4.4 ns** | <50 ns | `HitlAdvice::from_advice` over 4 typical directives |

## How to use this for regression detection

1. Before any PR that touches `policy.rs` (or its callees), run:
   ```bash
   cargo bench -p agentum-authz --bench policy_engine -- --measurement-time 1
   ```
2. Compare each line's p50 (middle column of `[lo p50 hi]`) against the
   baseline above. A regression worth flagging is **>10%** slowdown for
   `cache_hit` or `cache_miss_run_cedar` — those are the user-facing hot
   paths. Reload and advice_parse have more headroom; flag at >50%.
3. If a regression is real (not noise), record the new number here with
   the commit SHA + reason in a new "After <ticket>" section below.

## After R13 (cedar-policy 4.10.0)

Recorded 2026-05-11 immediately after `cargo update -p cedar-policy` from 4.9.1 → 4.10.0.

| Bench | p50 (4.9.1) | p50 (4.10.0) | Δ |
|---|---|---|---|
| `cache_hit` | 43.6 ns | 45.3 ns | +4% (within noise) |
| `cache_miss_run_cedar` | 4.35 µs | 4.38 µs | +0.7% |
| `reload_inline_50_policies` | 490 µs | 503 µs | +2.7% |
| `advice_parse` | 4.36 ns | 4.45 ns | +2% (within noise) |

All four metrics within ±5%, no regression. `make test --workspace` green
on the bumped version (542 + 63 + 136 + ... unit tests, all pass).
