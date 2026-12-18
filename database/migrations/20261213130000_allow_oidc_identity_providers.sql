-- A generic OpenID Connect issuer signs people in too. Its identities are stored as
-- provider `oidc:<id>`, where <id> names the configured issuer, next to Google and Apple.
-- `claims` keeps the ID-token claims the deployment chose to record at the last sign-in
-- (OIDC_RECORDED_CLAIMS), e.g. an organization id; never a token.
ALTER TABLE user_identities DROP CONSTRAINT user_identities_provider_check;
ALTER TABLE user_identities ADD CONSTRAINT user_identities_provider_check
    CHECK (provider IN ('google', 'apple') OR provider ~ '^oidc:[a-z0-9][a-z0-9_-]{0,31}$');
ALTER TABLE user_identities ADD COLUMN claims JSONB;

-- The recorded claims are identity attributes the operator chose to keep, never a token.
GRANT SELECT (claims) ON public.user_identities TO support_reader;
