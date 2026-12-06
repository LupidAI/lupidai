-- R34 — Drop the dead `json_shape` column (Option A in the spec).
--
-- R30 added `json_shape` as a per-row selector between Agentum's v1 flat
-- envelope and ECS dotted fields for the StructuredJson backend, but the
-- dispatcher never read it: formatter selection is driven exclusively by
-- `SIEMBackend` (`StructuredJson` -> v1, `ElasticEcs` -> ECS). Two
-- sources of truth, one silently ignored -- customers selecting
-- `backend=structured_json` + `json_shape=ecs` got v1 output without any
-- error signal.
--
-- Resolution: `SIEMBackend` is the single source of truth. The column is
-- removed here; matching code paths (UpdateConfigRequest, get_config
-- response, dispatcher SELECT, JsonShape enum, format_v1/format_ecs
-- branch) are removed in the same commit. Backfilling existing rows is a
-- non-goal -- the column is already write-only-from-dispatcher's-view.

ALTER TABLE siem_config DROP COLUMN IF EXISTS json_shape;
