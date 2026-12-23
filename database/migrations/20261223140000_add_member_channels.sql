-- The channels a person may sign for in one organization, for the member_channels permission.
-- The identity provider's service replaces the whole list
-- (PUT /api/admin/users/{pubkey}/orgs/{org}/channels). No row means no channel. A list may
-- arrive before the account exists, so user_pubkey has no foreign key.
CREATE TABLE member_channels (
    tenant_id BIGINT NOT NULL,
    user_pubkey TEXT NOT NULL,
    org TEXT NOT NULL,
    revision BIGINT NOT NULL,
    channels TEXT[] NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, user_pubkey, org)
);

-- Support may read it: it explains a refused signature and holds no secret or content.
GRANT SELECT (tenant_id, user_pubkey, org, revision, channels, updated_at)
    ON public.member_channels TO support_reader;
