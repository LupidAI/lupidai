-- HITL-GAP-03 / GR-48c: hitl_grants → approval_requests FK must cascade on delete.
--
-- Migration 173 created the FK `request_id REFERENCES approval_requests(request_id)`
-- with NO `ON DELETE` clause. A future purge of `approval_requests` (or the new
-- expired-grant sweeper added alongside this migration) would trip the FK and
-- abort. Re-create the constraint with `ON DELETE CASCADE` so deleting an approval
-- request transparently removes its derived grant rows.
--
-- Postgres/sqlx only (forward-only, append-only). The constraint name Postgres
-- auto-assigned in 173 is the conventional `hitl_grants_request_id_fkey`; drop it
-- IF EXISTS so this migration is safe regardless of how the original was named.
ALTER TABLE hitl_grants
    DROP CONSTRAINT IF EXISTS hitl_grants_request_id_fkey;

ALTER TABLE hitl_grants
    ADD CONSTRAINT hitl_grants_request_id_fkey
    FOREIGN KEY (request_id)
    REFERENCES approval_requests(request_id)
    ON DELETE CASCADE;
