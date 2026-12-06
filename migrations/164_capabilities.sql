-- migrations/164_capabilities.sql
--
-- S3-03: Capability registry foundation.
--
-- Two tables per revision per project:
--   * capabilities         — declarative tree of named, hierarchical permissions
--   * capability_closure   — denormalised ancestor/descendant for O(1) tree queries
--
-- Both keyed by (tenant_id, project_id, revision_id, capability_id) per WS-13's
-- 1:1 project↔agent enforcement. agent_name column kept for readability + audit
-- correlation but does NOT participate in the PK.
--
-- See .claude/plan/CAPABILITY_REGISTRY_AND_TOGGLES.md §Data model lines 222–262
-- for the canonical schema this migration realises verbatim.

CREATE TABLE capabilities (
  tenant_id              UUID NOT NULL,
  project_id             UUID NOT NULL REFERENCES projects(project_id) ON DELETE CASCADE,
  agent_name             TEXT NOT NULL,
  revision_id            UUID NOT NULL,
  capability_id          TEXT NOT NULL,
  parent_id              TEXT,
  display                TEXT,
  description            TEXT,
  customer_visible       BOOLEAN NOT NULL DEFAULT FALSE,
  default_enabled        BOOLEAN NOT NULL,
  risk                   TEXT NOT NULL CHECK (risk IN ('low','medium','high')),
  irreversible_when_disabled BOOLEAN NOT NULL DEFAULT FALSE,
  tools                  TEXT[] NOT NULL DEFAULT '{}',
  requires_caps          TEXT[] NOT NULL DEFAULT '{}',
  display_order          INTEGER NOT NULL,
  declared_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),

  PRIMARY KEY (tenant_id, project_id, revision_id, capability_id)
);

-- Reverse lookup: given a tool name, which capabilities bind it?
-- Used by S3-18 (Cedar rule emitter) to know "if tool T is called, which cap
-- must be in the effective set for it to be allowed?" gin is the right index
-- shape for TEXT[] containment queries (`tools && ARRAY['flow.delete']`).
CREATE INDEX capabilities_tools_gin
  ON capabilities USING GIN (tools);

-- Lookup by parent for tree-walk fallback (when closure table isn't yet built
-- for a revision, e.g. mid-apply).
CREATE INDEX capabilities_by_parent
  ON capabilities (tenant_id, project_id, revision_id, parent_id);


CREATE TABLE capability_closure (
  tenant_id     UUID NOT NULL,
  project_id    UUID NOT NULL REFERENCES projects(project_id) ON DELETE CASCADE,
  agent_name    TEXT NOT NULL,
  revision_id   UUID NOT NULL,
  ancestor      TEXT NOT NULL,
  descendant    TEXT NOT NULL,
  depth         INTEGER NOT NULL,                -- 0 for self-edge

  PRIMARY KEY (tenant_id, project_id, revision_id, ancestor, descendant)
);

CREATE INDEX capability_closure_by_descendant
  ON capability_closure (tenant_id, project_id, revision_id, descendant);
