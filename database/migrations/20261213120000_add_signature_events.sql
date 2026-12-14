-- An append-only record of every signing attempt, when SIGNATURE_AUDIT=on: who signed, with
-- which authorization, over which transport, what kind, the event id, the relay of a relay
-- AUTH event and the group of a group event, and whether it was signed or refused and why.
-- Never the content, the other tags or any key.
CREATE TABLE signature_events (
    id BIGSERIAL PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    tenant_id BIGINT NOT NULL,
    user_pubkey TEXT NOT NULL,
    authorization_id BIGINT NOT NULL,
    is_oauth BOOLEAN NOT NULL,
    transport TEXT NOT NULL CHECK (transport IN ('http', 'nip46')),
    method TEXT NOT NULL,
    kind INTEGER,
    event_id TEXT,
    relay TEXT,
    group_id TEXT,
    outcome TEXT NOT NULL CHECK (outcome IN ('signed', 'refused')),
    reason TEXT,
    request_id TEXT
);

CREATE INDEX signature_events_user_created_idx
    ON signature_events (tenant_id, user_pubkey, created_at DESC);
CREATE INDEX signature_events_authorization_created_idx
    ON signature_events (authorization_id, created_at DESC);

-- Append-only: rows are never changed, and deleted only by a retention job that says so in
-- its own transaction (SET LOCAL keycast.signature_events_retention = 'on').
CREATE FUNCTION signature_events_append_only() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'DELETE'
       AND current_setting('keycast.signature_events_retention', true) = 'on' THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'signature_events is append-only';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER signature_events_append_only
    BEFORE UPDATE OR DELETE ON signature_events
    FOR EACH ROW EXECUTE FUNCTION signature_events_append_only();

-- TRUNCATE skips row triggers: refuse it with a statement trigger, with the same opt-in.
CREATE FUNCTION signature_events_no_truncate() RETURNS trigger AS $$
BEGIN
    IF current_setting('keycast.signature_events_retention', true) = 'on' THEN
        RETURN NULL;
    END IF;
    RAISE EXCEPTION 'signature_events is append-only';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER signature_events_no_truncate
    BEFORE TRUNCATE ON signature_events
    FOR EACH STATEMENT EXECUTE FUNCTION signature_events_no_truncate();

-- Support may read the audit: it holds no secret, content or token.
GRANT SELECT (
    id, created_at, tenant_id, user_pubkey, authorization_id, is_oauth, transport, method,
    kind, event_id, relay, group_id, outcome, reason, request_id
) ON public.signature_events TO support_reader;
