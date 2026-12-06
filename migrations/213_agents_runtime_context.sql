-- W3-S2 — Infra runtime context capture.
--
-- Nullable JSON blob describing WHERE an Infra (K8s / cluster) agent runs:
-- {cluster, namespace, environment}. Captured at launcher enrol (S2) and
-- folded into the agent row so central can render/attribute fleet members.
--
-- Additive + nullable only: headless and existing enrol paths are untouched
-- and every legacy `agents` row keeps NULL. Mirrors the nullable-TEXT ALTER
-- precedent of `032_launcher_endpoint_fields.sql`. Forward-only; no down.
ALTER TABLE agents ADD COLUMN IF NOT EXISTS runtime_context TEXT;
