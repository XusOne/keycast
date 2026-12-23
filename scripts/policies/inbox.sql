-- Create or update the `inbox` policy: a chat client signs in to the organization's relay and
-- posts, replies, reacts and deletes in the person's own channels, and saves its read state.
-- Nothing else is signed. See docs/INBOX_POLICY.md. Safe to run again.
--
--   psql "$DATABASE_URL" -v ON_ERROR_STOP=1 \
--     -v relays='{"<org id>": ["wss://relay.example.org"]}' \
--     -v everywhere='["https://id.example.org"]' \
--     -f scripts/policies/inbox.sql
--
-- relays: each organization's relays, by the id the OIDC_ORG_CLAIM claim carries.
-- everywhere: `relay` values any organization's grant may sign in to; '[]' for none.
BEGIN;

INSERT INTO policies (name, slug, display_name, description)
SELECT 'Inbox', 'inbox', 'Inbox',
       'Sign in to your organization''s relay, and post, reply, react and delete in your channels'
WHERE NOT EXISTS (SELECT 1 FROM policies WHERE slug = 'inbox');

WITH unlinked AS (
    DELETE FROM policy_permissions
    WHERE policy_id = (SELECT id FROM policies WHERE slug = 'inbox')
    RETURNING permission_id
)
DELETE FROM permissions WHERE id IN (SELECT permission_id FROM unlinked);

WITH created AS (
    INSERT INTO permissions (identifier, config)
    VALUES
        ('allowed_kinds', '{"allowed_kinds": [22242, 9, 11, 1111, 7, 5, 30078]}'),
        ('tag_constraints', jsonb_build_object('rules', jsonb_build_array(jsonb_build_object(
            'kinds', '[22242]'::jsonb,
            'tag', 'relay',
            'allowed', :'everywhere'::jsonb,
            'allowed_by_org', :'relays'::jsonb
        )))::text),
        ('member_channels', '{"kinds": [9, 11, 1111, 7, 5]}'),
        ('read_state', '{}'),
        ('encrypt_to_self', '{}')
    RETURNING id
)
INSERT INTO policy_permissions (policy_id, permission_id)
SELECT policies.id, created.id FROM policies, created WHERE policies.slug = 'inbox';

COMMIT;
