# pii-patterns/

Single source of truth for the **canonical PII regex pack** shared between
the Rust `agentum-dlp` crate and the TypeScript `@lupid/sdk-js` PII scanner.

## Canonical location

`pii-patterns/default.yaml` lives at the **repo root**. The Rust side
embeds it at compile time via:

```rust
include_str!("../../../pii-patterns/default.yaml")
```

from `crates/agentum-dlp/src/detector.rs`. The TS side will load it at
build time (Y04). If you move this directory, you must update the
`include_str!` path in `detector.rs` AND the TS build script AND this
README — they are the only three places coupled to the path.

## File format

```yaml
version: 1                      # u32, bump on a breaking schema change
description: |                  # optional, free text
  ...
patterns:                       # ordered list
  - id: email                   # snake_case stable ID — never rename
    label: "Email address"      # human-readable
    pattern: '...'              # PCRE-compatible regex (single-quoted)
    severity: medium            # low | medium | high | critical
    description: "..."          # optional, recommended for non-obvious shapes
```

### Why YAML and not JSON

- Multi-line `description` blocks read cleanly.
- Regexes survive without `\\` escape doubling.
- Comments document intent next to the pattern.

The Rust loader uses `serde_yaml`; the future TS loader will use any
spec-compliant YAML 1.2 parser. Both must accept the same file byte-for-byte.

## Stable IDs

The current 14 IDs (in registration order):

```
email
phone_us
ssn_us
credit_card
ip_address
aws_access_key_id
aws_secret_access_key
github_token
slack_token
openai_key
anthropic_key
google_api_key
jwt_token
private_key_pem
```

These IDs are the contract between languages. Adding a pattern is
backwards-compatible. **Renaming or removing one is not** — both
Rust `FindingKind` (`crates/agentum-dlp/src/classifier.rs`) and operator
policies key off the name. If you ever need to deprecate an ID, leave it
in place and add a `deprecated: true` flag in a later schema version.

## Validators run in code, not in YAML

Two IDs (`ssn_us`, `credit_card`) carry a regex shape **plus** an
algorithmic validator on the Rust side:

- `ssn_us`: SSA validity rules (area code != 000/666/9xx; group != 00;
  serial != 0000). See `SsnUsClassifier` in `detector.rs`.
- `credit_card`: Luhn checksum. See `CreditCardClassifier` in `detector.rs`.

The YAML captures the candidate shape so the TS scanner can do the same
two-stage flow (regex → validator). The validators themselves stay
language-side because regex engines do not express them.

## Severity vocabulary

`low | medium | high | critical`. Matches the Rust `Severity` enum at
`crates/agentum-dlp/src/classifier.rs`. The runtime `default_severity()`
on `FindingKind` is the authoritative mapping for action lookup — the
YAML `severity` is informational and used by tooling (UI badges, audit
filters). If they drift, the Rust value wins on the hot path; Y09 will
fail the build to surface the drift.

## Parity gate (Y09 — pending)

When Y09 lands, CI will:

1. Compute `blake3(pii-patterns/default.yaml)` and assert the Rust and
   TS test fixtures embed the same hash.
2. Run a per-pattern smoke test in both engines against a shared corpus.

Until Y09, the Rust `cargo test -p agentum-dlp` unit tests
(`default_yaml_parses`, `default_yaml_has_exactly_fourteen_patterns`,
`default_yaml_ids_match_canonical_list`, `every_yaml_pattern_compiles_as_regex`)
catch local drift; cross-language drift is detectable only after Y04
adopts this file.

## Related specs

- **Y01** (this file) — establish the YAML pack and Rust adoption.
- **Y02** — `PiiManifestBlock` TS type + JSONPath migration of `PiiRule`.
- **Y03** — field-rule trie referencing pattern IDs from this file.
- **Y04** — TS default text scanner (Stage C) — consumer of this file.
- **Y07** — server-side redaction-health sampler — same Detector.
- **Y09** — Rust/TS parity CI gate.

See [`docs/operations/lupid-pii.md`](../docs/operations/lupid-pii.md) for the PII masking pipeline.
