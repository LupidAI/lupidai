# ADR-0016: Canonical-printer `printer_version` pinning + append-only contract

**Status:** Accepted (2026-05-19) — facts verified against codebase HEAD on the same date
**Deciders:** Backend (Rust), Authz, Compliance
**Supersedes:** none
**Related:** ADR-0015 (Cedar capability syntax — bound to printer_version 1), ADR-0001 (ClickHouse audit store), the manifest and revisions design, M08 (configurable Rekor URL — separate prereq)
**Blocks:** the manifest printer core, the revision hash chain and `lupid revision verify`, which all depend on this version contract.

> **Note:** this ADR was written before implementation. The `agentum-manifest` crate and the `agent_revisions` table now exist; statements below that describe them as absent ("greenfield", "does not exist") describe the pre-implementation state.

---

## Context — verified codebase state

### Existing hashing primitive

`crates/agentum-authz/src/policy.rs:91-97`:

```rust
pub fn compute_policy_hash_from_source(source: &str) -> PolicyHash {
    let mut hasher = Sha256::new();
    hasher.update(source.as_bytes());
    hasher.finalize().into()
}
```

`PolicyHash = [u8; 32]` at `policy.rs:31`. Six production call sites: `policy.rs:770, 821, 1213, 1395, 1468` and `crates/agentum-authz/src/storage/pg.rs:126`. Hashes raw source bytes; no canonicalization. Doc comment explicitly notes it is **invariant to Cedar formatter changes** (a Cedar 4.10→4.11 bump that changes `Policy::to_string()` whitespace does not invalidate cached decisions) and **sensitive to source-level edits**.

A legacy `compute_policy_hash(set: &PolicySet)` at `policy.rs:58-69` hashes Cedar's `Policy::to_string()` output and is **explicitly marked test-only / legacy** with a warning: "Do not mix the two hash forms in comparison." This is the existing evidence that Cedar's `Display` impl is NOT deterministic across versions — exactly the reason Spec 2 must ship its own printer.

### Existing Ed25519 + canonicalization (audit-scoped, not manifest-scoped)

`crates/agentum-audit/src/integrity.rs`:

- `canonical_event_bytes(ev: &AuditEvent) -> Vec<u8>` at lines 69-118 — NUL-byte (`\x00`) separated encoding, fixed field order (not sorted), prefix `b"v2\x00"` or `b"v1\x00"` per `sequence_no.is_some()`, `risk_score` formatted as `{:.6}` to avoid f32 display non-determinism, `detail` JSON via `serde_json::to_string` (deterministic because `Value::Object` uses `BTreeMap` default — no `preserve_order` feature in this workspace).
- `canonical_row_bytes(...)` at lines 132-164 — same NUL-separated discipline, prefix `b"row-v1\x00"`.
- `IntegritySigner` trait at lines 217-227.
- `IntegrityRecord` at lines 233-249.
- `DbIntegritySigner` at lines 671-747 — Ed25519 via `ed25519_dalek`. **Private keys are in-memory only** (`integrity.rs:667-670` doc comment confirms); never written to Postgres. On restart, new keys are minted; old batches verify against persisted public keys in `audit_integrity_keys`.
- `audit_integrity_keys.public_key_pem` uses a **non-standard PEM format** at `integrity.rs:708` — raw base64 of the 32-byte key with custom header `-----BEGIN ED25519 PUBLIC KEY-----`, NOT RFC 8410 SubjectPublicKeyInfo DER. External verifiers cannot parse with standard tooling.

The `IntegritySigner` infrastructure is **for audit-row integrity only**. ADR-0016's manifest signing is a separate domain — Spec 2 will either extend `IntegritySigner` with a manifest-key variant or introduce a new signer.

### Existing canonical-text functions in `crates/`

| Function | File | Purpose |
|---|---|---|
| `canonical_event_bytes` | `agentum-audit/src/integrity.rs:69-118` | AuditEvent → bytes |
| `canonical_row_bytes` | `agentum-audit/src/integrity.rs:132-164` | Integrity batch row → bytes |
| `event_hash_hex` | `agentum-audit/src/integrity.rs:121-125` | SHA-256 hex over canonical_event_bytes |
| `merkle_root` | `agentum-audit/src/integrity.rs:173-208` | Binary merkle tree over hex leaves |

No canonicalization in `agentum-authz/` beyond the legacy `compute_policy_hash`. **No `agentum-manifest` crate exists.** The `compile.rs`, `canonicalize.rs`, `emit_v1`, `emit_v2` functions referenced in this ADR and Spec 2 are entirely greenfield.

### What does NOT exist (greenfield surface)

Verified via exhaustive grep:

- **`printer_version` references in code:** zero. Term appeared only in this ADR at the time of writing.
- **`manifest_hash` references in code or migrations:** zero. Appears only in spec/plan docs. The `migrations/100_tenant_schemas.sql:20` stub has `manifest_revision_id UUID` (FK placeholder) but no `manifest_hash` column.
- **`agent_revisions` table:** does not exist. Spec 2 Layer A creates it.
- **Rekor / Sigstore / TUF / transparency-log integration:** **zero** code, zero Cargo dependencies. Mentioned only in spec docs and M08 (which tracks adding the configurable URL).
- **`agentum-manifest` crate:** does not exist (32 workspace members listed; not among them).
- **`pub fn print` / `fn print` functions in Cedar-related crates:** zero. No printer of any kind.
- **`proptest` / `goldenfile` / `insta::` test helpers:** zero across `crates/` and `agentum-cli/`. Existing determinism assertions for policy hashing are inline example-based unit tests at `policy.rs:2875-2903`. New determinism test infrastructure needs to be built.

### Cedar `Display` is not deterministic

Confirmed by the doc comment on `compute_policy_hash` at `policy.rs:42-57`: the legacy function "is sensitive to Cedar formatter changes across minor versions" — which is the documented reason the new `compute_policy_hash_from_source` was introduced. Generalizing: any Spec-2 hashing that goes through Cedar's `Display` would inherit the same instability. Spec 2's printer must own its output format end-to-end.

## Decision

1. **Pin `printer_version` in the manifest envelope.** Every manifest carries `spec.runtime.printer_version: 1` (integer; not semver). v1 is the only printer at MVP-1 GA.

2. **`compile.rs` is a `match printer_version` dispatch.** Each printer version lives in a separate function (`emit_v1`, `emit_v2`, …). **Append-only**: an existing printer function is never edited. Bug fixes ship as v2; customers migrate via an explicit revision push.

3. **`manifest_hash` includes the printer version as a prefix line in the canonical text:**

   ```
   # printer_version: 1
   # --- schema ---
   <Cedar schema, deterministically formatted>
   # --- policies ---
   <Cedar policies, deterministically formatted>
   ```

   `manifest_hash = SHA-256(hash_input.as_bytes())` where `hash_input` is the exact bytes above. Different printer versions deterministically produce different hashes; no subtle collision class.

4. **Every `revision_events` row carries `printer_version`** alongside `manifest_hash`. `lupid revision verify` resolves the row's pinned version and instantiates *that* printer, not the latest.

5. **Determinism rules** for printer v1 (full list in `S2-10`):
   - All maps emit with keys in lexicographic byte order.
   - Capability sets emit sorted; duplicates collapsed at parse.
   - Policies emit in `(principal_type, action_uid, sha256(when_clause))` sort.
   - Whitespace canonical: one space between tokens, one newline between statements, no trailing whitespace, no tabs.
   - Comments limited to `# printer_version: N` + section dividers.
   - Floats use `serde_json` canonical form.
   - UTF-8 NFC normalization on every string literal.
   - `@advice(...)` annotations sort lexicographically per policy.
   - Attribute order in entity declarations is lexicographic.

6. **Determinism contract is CI-enforced.** `crates/agentum-manifest/src/printer/v1/tests/golden/` holds a 20-fixture corpus + frozen expected output. `cargo test -p agentum-manifest` asserts byte-exact equality on every run. **Modifying an expected file is a CI lint error** (the lint must be installed; existing `crates/` have no golden-file framework, so this lint is greenfield infrastructure built in S2-11).

7. **Cross-language reference.** A Python reference implementation (S2-12) lives in `crates/agentum-manifest/src/printer/v1/tests/python_reference/canonicalize.py` and asserts byte-identical output for the same 20-fixture corpus. **Documentation-only** — the Rust printer is the authoritative emitter for production.

8. **Capability syntax bound to printer version.** `emit_v1` always emits ADR-0015's `principal.capabilities.contains("cap.X")` form. Any future Cedar syntax (e.g., a Cedar 5.x builtin) is a new printer_version, never a v1 amendment.

9. **Signing key infrastructure.** Manifest signing reuses the `IntegritySigner` trait shape from `agentum-audit/src/integrity.rs:217-227` but with a separate concrete impl and a **separate key table** (`approval_keys` per Spec 2 Layer A S2-05; or a sibling `manifest_signing_keys` if domain separation is preferred). The non-standard PEM format used by `audit_integrity_keys:public_key_pem` is **not reused** — Spec 2's manifest signing uses standard RFC 8410 SubjectPublicKeyInfo so external `cosign` / `openssl` verifiers can validate without custom code.

10. **Transparency-log integration (Rekor) is out of scope of this ADR but referenced.** The hash chain commit-intent protocol (S2-21) submits `manifest_hash` to Rekor. Today no Rekor integration exists; M08 ships it. ADR-0016 only locks the printer output that the commit-intent protocol will use.

## Consequences

**Positive**
- `manifest_hash` is permanently reproducible from the on-disk manifest + pinned printer version, regardless of how the Lupid codebase evolves.
- `lupid revision verify` gives a deterministic verdict.
- Printer evolution is permitted but never silent — version bumps are explicit and customer-visible in the manifest.
- Golden-corpus tests catch accidental determinism breaks (locale, env, hash seed) at every CI run.
- Standard PEM format makes verification with `cosign` / `openssl` straightforward, in contrast to `audit_integrity_keys`'s non-standard format.

**Negative**
- Carrying old printer functions in the binary indefinitely is a small code-bloat cost. Negligible (each printer is <1KLOC; the workspace is many MB).
- A manifest pinned to v1 doesn't benefit from a v2 printer's emission improvements until the customer pushes a new revision with `printer_version: 2`. Intentional — compliance > convenience.
- Golden-file testing is new in this workspace; the test infrastructure is greenfield (S2-11 builds it).
- Manifest signing's key infrastructure is partially shared with audit signing but the impl is separate — minor duplication. Mitigated by the trait abstraction.

**Neutral**
- Customer-facing: the `printer_version` field appears in their manifest YAML. Default is `printer_version: 1`; customers never need to think about it. A future v2 prompts the customer through `lupid revision diff` (informational).

## Alternatives considered

- **No version pinning ("printer is always the latest").** Rejected — every printer change breaks hash reproducibility globally. Compliance audit becomes "we trust nobody has touched the printer since this revision was signed" — exactly the trust we are eliminating.
- **Per-printer-commit SHA pinning.** Rejected — too granular; a typo fix shouldn't bump the version. Integer `printer_version` with append-only release rules is the right granularity.
- **Hash the manifest YAML directly** (skip canonicalization). Rejected — YAML is not canonical (key order, comments, whitespace, anchor/alias variants). Same logical manifest produces different hashes; defeats the integrity primitive.
- **Reuse Cedar's `Policy::to_string()`** for the printer output. Rejected — explicitly proven non-deterministic across Cedar version bumps via the existing legacy `compute_policy_hash` warning at `policy.rs:42-57`.
- **Reuse `audit_integrity` PEM format and key table.** Rejected — the non-standard PEM blocks external verification. Manifest signing's compliance value depends on external verifiability via standard tooling.

## Rollout

1. ADR merged before `S2-10` (`agentum-manifest::printer::v1`) is authored.
2. `emit_v1` is the first and only printer at MVP-1 GA.
3. Golden-corpus test infrastructure ships with `S2-11`.
4. Cross-language Python reference ships with `S2-12`.
5. Bootstrap migration of pre-Spec-2 tenants (`S2-22`) uses `emit_v1` to produce genesis-revision Cedar text.
6. Future printers (v2, …) follow this ADR's append-only rule; require their own ADR for new syntax (e.g., Cedar 5.x adoption).
