-- CAPSTONE-WEBAUTHN — `webauthn_ceremony_states` table: short-lived,
-- single-use challenge state bridging the begin/finish halves of both
-- WebAuthn ceremonies (registration and approval assertion).
--
-- The `webauthn-rs` library requires that the in-progress
-- `PasskeyRegistration` / `PasskeyAuthentication` value produced by the
-- begin call be persisted server-side and replayed into the matching
-- finish call (failure to do so opens replay attacks). We persist it here
-- as `state_json` keyed by an opaque `ceremony_id` the browser echoes back.
--
-- Single-use semantics: the finish / approve handlers consume the row with
-- `DELETE ... RETURNING`, so a ceremony challenge can never be replayed.
-- `expires_at` gives a short TTL (e.g. 5 minutes); an expired or missing
-- row is rejected.
--
-- Revision binding (assertion only): `revision_id` records which revision
-- the assertion challenge is bound to, so `client_attested` approval can
-- assert that the consumed ceremony was minted for THIS exact revision —
-- an assertion minted for revision A can never approve revision B.
--
-- See `.claude/plan/issues/CAPSTONE-WEBAUTHN-CLIENT-ATTESTED.md` for the spec.

CREATE TABLE IF NOT EXISTS webauthn_ceremony_states (
    ceremony_id       UUID PRIMARY KEY,
    tenant_id         UUID NOT NULL,
    operator_subject  TEXT NOT NULL,
    -- 'registration' | 'assertion'.
    ceremony_kind     TEXT NOT NULL,
    -- For assertion ceremonies: the revision this challenge is bound to.
    -- NULL for registration ceremonies.
    revision_id       UUID,
    -- Serialised webauthn-rs PasskeyRegistration / PasskeyAuthentication.
    state_json        JSONB NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at        TIMESTAMPTZ NOT NULL,

    CONSTRAINT webauthn_ceremony_kind_chk
        CHECK (ceremony_kind IN ('registration', 'assertion'))
);

-- Expiry sweep helper.
CREATE INDEX IF NOT EXISTS webauthn_ceremony_states_expiry_idx
    ON webauthn_ceremony_states (expires_at);
