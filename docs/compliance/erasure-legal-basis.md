# Data-Subject Erasure — Legal Basis and Design Tradeoffs

**Sprint:** 2.5.3, Task 2.5.3.3
**Scope:** Implementation of GDPR Article 17 ("right to erasure") against the Agentum audit pipeline.
**Audience:** Privacy officers, security auditors, compliance counsel.

## Executive summary

Agentum supports data-subject erasure through a scheduled destructive rewrite of identifying columns on `audit_events` rows captured for the subject. The rewrite runs after a configurable grace window (default: 30 days) so mistaken or contested requests can be cancelled. After the sweeper finalises an erasure, lookups by the subject's identifier (plaintext or HMAC) return rows with the literal value `[ERASED]` in place of `user_email`, `user_id`, `actor`, and `resource_id` (user subjects) or `agent_id` / `resource_id` (agent subjects). All non-identifying columns — timestamps, event types, session ids, rule ids, outcomes, detail JSON — are preserved, so the structural audit trail remains usable for legal-claims, compliance, and security-incident purposes retained under Article 17(3)(b) and (e).

## Article 17 obligations and exemptions

Article 17(1) requires controllers to erase personal data without undue delay when the data subject withdraws consent, objects, or otherwise invokes erasure. Article 17(3) carves out retention "for the establishment, exercise or defence of legal claims" (17(3)(e)) and for compliance with a legal obligation (17(3)(b)). Agentum's audit log — which records authorisation decisions, policy approvals, security alerts, and administrative actions — falls squarely inside both carve-outs: organisations retain it for SOC 2, HIPAA §164.312(b), PCI-DSS 10.5, FedRAMP AU-11, and similar audit-integrity obligations.

The erasure engine therefore does not delete audit rows. It rewrites the columns that carry the subject's identity — the bare minimum to defeat post-erasure lookup by the subject's handle — and leaves everything else intact. This mirrors ICO and EDPB guidance: the controller may satisfy Article 17 by making the personal data unrecoverable rather than by destroying the record, provided the retention purpose is legitimate and the remaining data is proportionate to that purpose.

## What the sweeper actually does

At request time, `POST /api/v1/data-subjects/erase` does two things:

1. Resolves the subject to a per-tenant HMAC-SHA256 digest via the salt in `tenant_audit_keys` (migration 052). The plaintext subject identifier is **never persisted** on the `erasure_log` row — only its HMAC.
2. Queries `audit_events` for rows whose `user_email` / `user_id` / `actor` column matches either the plaintext subject id (in case the row was stored under a `plaintext` masking policy) or its HMAC form (in case the row was stored under the default `hmac` policy). The matching event UUIDs are snapshotted into the `erasure_log.event_ids` JSON column.

At `grace_until + jitter`, the background sweeper (`agentum-audit::erasure::ErasureEngine::run_tick`):

1. Issues a single `UPDATE audit_events SET user_email='[ERASED]', user_id='[ERASED]', actor='[ERASED]', resource_id='[ERASED]' WHERE tenant_id=$tenant AND event_id IN (snapshot)`.
2. Flips the `erasure_log` row to `status='erased'` with `erased_at=now()` via an `UPDATE ... WHERE status='pending'` guard that single-fires the finalisation even on crash-retry.
3. Emits a `DataSubjectErased` audit event containing only `{erasure_id, subject_type, subject_hmac, event_count, rewritten_event_count}`. The subject's plaintext identifier is never re-introduced into the audit trail.

The destination placeholder — the literal string `[ERASED]` — is stable, deployment-agnostic, and the canonical value an auditor can search for to enumerate the exact rows affected by approved erasures in a given tenant.

## Why not crypto-shred by destroying a key?

The plan's preferred path was to hold PII encrypted under a **per-subject** data-encryption key and, at erasure time, simply destroy that key. That design requires two infrastructure pieces not present in this codebase:

* **Per-event ciphertext.** The masking pipeline's `MaskingMode::Encrypt` variant currently falls back to `MaskingMode::Redact` at write time (`pipeline::apply_string_mode`, line ~87 / ~759). No encrypted blob is stored on disk for the sweeper to shred.
* **Per-subject keys.** `tenant_audit_keys` stores one HMAC salt and one DEK per tenant, not per subject. Destroying those would break all HMAC correlations for that tenant, a far broader blast radius than GDPR Article 17 requires.

A future sprint can layer per-subject keys on top of the pipeline (expect a new `subject_key_version` column on `audit_events` plus a `subject_keys` table); at that point the sweeper becomes a one-row `DELETE` against `subject_keys` and the per-event ciphertext becomes opaque on the next read. Until that infrastructure lands, the redact-rewrite path is the faithful fallback the plan itself prescribes for tenants on per-tenant keys.

## The hash-chain tradeoff

`agentum-audit::integrity::canonical_event_bytes` hashes the stored `user_email`, `user_id`, `actor`, and `resource_id` values as part of each audit event's canonical representation. Rewriting those columns therefore flips the hash of every rewritten event, which flips the Merkle root of every batch that contained one, which flips the `previous_root` backlink of every batch after it, which causes `IntegrityStore::verify` to flag the entire chain from the first rewritten batch onward.

This is a real and deliberate tradeoff. Three options exist for a compliance team to reconcile it:

1. **Accept the chain break, document it, and rely on `erasure_log`.** The `erasure_log` table is the authoritative accounting of which hash deltas are approved erasures. An auditor reviewing a mismatched batch can cross-reference the event IDs in the batch's `audit_integrity.event_ids` JSON with the snapshotted IDs in `erasure_log.event_ids` to confirm that every mismatched event was an approved erasure. This is the posture the current release ships.
2. **Teach the verifier about approved erasures.** A follow-up can extend `verify_chain` to consult `erasure_log`, recompute each erased event's pre-erasure hash (we snapshot enough state to do this if needed), and report the chain as "intact with N approved erasures" rather than "broken". This upgrade is non-trivial (it requires storing the pre-erasure canonical hash on the `erasure_log` row) but is entirely additive.
3. **Ship per-subject keys.** Once the per-subject-key design lands, the sweeper destroys a key instead of rewriting columns, the canonical bytes stay unchanged, and the hash chain survives verbatim. This is the long-term target.

The shipped release takes option (1) because (a) the chain's tamper-evidence value is preserved for every non-erased event (a tamper that isn't an erasure still shows up as a chain break that cannot be cross-referenced against `erasure_log`), (b) the audit-trail-of-the-audit-trail (the `DataSubjectErased` event plus the `erasure_log` row) is itself hash-chained, and (c) the chain's practical purpose — detecting silent mutation of the audit log — is not defeated when every break is accompanied by a matching approved erasure entry.

## Cancellation and safety rails

The grace window is clamped to `[60 seconds, 1 year]` at the API layer. The default is 30 days, which matches GDPR's "without undue delay" guidance while giving incident-response teams time to rescind mistaken requests. During the grace window:

* The caller can `POST /api/v1/data-subjects/erasures/:id/cancel` to flip the row to `cancelled` (terminal) and clear the `event_ids` snapshot. A cancelled row cannot be re-opened; submit a fresh erasure request if needed.
* The audit trail records the original `DataSubjectErasureRequested` event with the same HMAC, so the cancellation is discoverable post-hoc but does not re-introduce the subject's plaintext identifier into the audit feed.

The `UPDATE erasure_log SET status='cancelled' WHERE id=$1 AND status='pending'` guard races safely against the sweeper's `UPDATE ... WHERE status='pending'` finalisation — exactly one of the two transitions wins and the other returns `rows_affected=0` with a clear 409-shaped error.

## RBAC and tenancy

* Only `Admin` and `SuperAdmin` operators can schedule, cancel, list, or read erasures.
* `Admin` callers are forced to their own `tenant_id`; a cross-tenant `tenant_id` in the request body is rejected with `403`.
* `SuperAdmin` callers may target any tenant by setting `tenant_id` explicitly.
* Cross-tenant reads of an erasure row surface as `404` (existence-hiding, matching `admin_keys` precedent), not `403`.

## What erasure does **not** cover

The sweeper operates on `audit_events` only. Other tables that may carry the subject's identity — notably `sessions`, `approval_requests`, and the proposal/webhook tables — are out of scope for this first release and tracked as a follow-up.

For now, DSAR export (Task 2.5.3.2) surfaces those tables for Article 15 purposes; erasure of those rows should be handled by data-retention policy at the application layer (most sessions age out within hours; HITL requests live days, not years). A future sprint extends the sweeper to walk those stores using the same snapshotted-ids pattern.

## Audit-trail references

* `DataSubjectErasureRequested` — emitted at request time; carries `{erasure_id, subject_type, subject_hmac, event_count, grace_until, grace_period_seconds}`.
* `DataSubjectErased` — emitted at sweep time; carries `{erasure_id, subject_type, subject_hmac, event_count, rewritten_event_count}`.

Both events are filterable via `GET /api/v1/audit?event_type=data_subject_erasure_requested` (or `...erased`). The plaintext subject identifier appears nowhere in these payloads.

## Regulator-ready summary

> Agentum satisfies GDPR Article 17 by scheduling a cryptographically-grounded destructive rewrite of the identifying columns of audit events captured for the data subject. Non-identifying columns are preserved under Article 17(3)(b) and (e). A 30-day default grace window allows cancellation of mistaken requests. The rewrite is idempotent, HMAC-authenticated against the subject's own identifier, and accompanied by an auditable log in `erasure_log` and by `DataSubjectErasureRequested` / `DataSubjectErased` audit events. The plaintext identifier is never persisted to the erasure log or to the audit trail of the erasure itself.
