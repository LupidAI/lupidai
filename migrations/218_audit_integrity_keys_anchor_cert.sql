-- Migration 218 — M1-A1: anchor-signed verifying-key certificate columns.
--
-- FOUNDATION slice of the M1 audit-integrity trust-anchor fix (design:
-- .claude/plan/audit/M1_AUDIT_KEY_ANCHOR_DESIGN_2026-07-12.md). The audit
-- tamper-evidence chain resolves its Ed25519 VERIFYING keys from this
-- DBA-writable table; a DBA can substitute `public_key_pem` and re-sign a
-- tampered batch so `verify()` reports GREEN (violates SOC2 CC7.2 /
-- HIPAA §164.312(b) separation-of-duties). The fix is a tiny internal CA:
-- a config-pinned anchor key signs each verifying-key row into a certificate;
-- verify cross-checks the cert against the pinned anchor pubkey BEFORE
-- trusting the row. A DBA has neither Vault nor env access, so cannot forge
-- a matching cert.
--
-- THIS SLICE (M1-A1) adds the PRIMITIVE columns ONLY. They are unread at
-- runtime until M1-A2 wires cert emission (mint/rotate) + the config-gated
-- fail-closed verify. All columns are nullable (uncertified rows exist until
-- the deliberate one-time `lupid audit anchor-bless` retro-signs history).
--
--   * `anchor_signature` TEXT — hex Ed25519 signature over the cert's canonical
--     bytes (`integrity::canonical_anchor_cert_bytes`, domain-prefixed
--     `anchor-cert-v1\0`). NULL = uncertified row (pre-anchor / not yet blessed).
--
--   * `anchor_key_id` TEXT — which config-pinned anchor signed this cert. FK-free;
--     matches an `anchor_key_id` in the boot AnchorKeyring (never the DB — the
--     whole point is a DBA cannot add a trusted anchor). Carries the rotation
--     seam so retired anchors keep verifying in-window history.
--
--   * `cert_signed_at` TEXT — RFC3339 timestamp bound INTO the cert bytes
--     (anti-back-dating + windowed-anchor `[not_before, not_after]` check).
--     Stored as TEXT (not TIMESTAMPTZ) to keep the sqlx::AnyPool bind trivial
--     across Postgres + SQLite (the both-forms timestamp-parser trap).
--
-- Forward-only, additive, idempotent (`ADD COLUMN IF NOT EXISTS`). No down
-- migration. Does NOT touch existing columns; the anchor cert is purely
-- ADDITIVE to the existing verifying-key row (invariant I1: the audit hash
-- canonical bytes are unchanged).

ALTER TABLE audit_integrity_keys ADD COLUMN IF NOT EXISTS anchor_signature TEXT;
ALTER TABLE audit_integrity_keys ADD COLUMN IF NOT EXISTS anchor_key_id    TEXT;
ALTER TABLE audit_integrity_keys ADD COLUMN IF NOT EXISTS cert_signed_at   TEXT;
