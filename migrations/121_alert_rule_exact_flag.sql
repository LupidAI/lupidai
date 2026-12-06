-- Migration 104: R25 remediation — first-class `exact` flag on alert_rules.
--
-- Replaces the `exact:`-prefix-on-metric_arg hack (rule_compiler.rs
-- EXACT_METRIC_ARG_PREFIX / strip_exact_prefix). `exact` is the operator's
-- "this distinct_count / p_risk rule needs an audit-grade exact answer"
-- signal: when set, plane='auto' routes the rule to the scheduled plane
-- (exact uniqExact / quantile) instead of the streaming sketch. `metric_arg`
-- now carries ONLY the distinct field / percentile.
--
-- Forward-only, idempotent (CLAUDE.md migration rule).
ALTER TABLE alert_rules
    ADD COLUMN IF NOT EXISTS exact BOOLEAN NOT NULL DEFAULT false;
