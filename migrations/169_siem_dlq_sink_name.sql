-- OPEN-45 S04: track which named sink a dead-lettered SIEM event was bound
-- for, so DLQ replay (Phase 2) can route the retry back to the correct
-- named sink via SIEMDispatcher::dispatch_to_named_sink() instead of the
-- legacy per-tenant siem_config dispatch().
--
-- Nullable + backwards-compatible: the existing compliance-critical and
-- per-tenant-config delivery paths write NULL (replay via dispatch());
-- named-sink failures write the sink name (replay via dispatch_to_named_sink()).
--
-- NOTE: per-rule sink routing itself is stored inside the existing
-- alert_rules.action JSONB column (the Action struct gained a `sinks` field,
-- serde-default []), so no alert_rules schema change is required.
ALTER TABLE siem_dead_letter_queue
    ADD COLUMN IF NOT EXISTS sink_name TEXT;
