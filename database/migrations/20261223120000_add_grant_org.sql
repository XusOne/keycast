-- The organization a grant was made in, when people sign in through an OpenID Connect issuer
-- that names one (OIDC_ORG_CLAIM). It comes from the sign-in session and is fixed when the
-- code is issued, so one tenant can serve several organizations and a membership change in one
-- revokes that organization's grants only. NULL: a grant made without an organization, or
-- before this column; revoking any organization's grants revokes these too.
ALTER TABLE oauth_codes ADD COLUMN org TEXT;
ALTER TABLE oauth_authorizations ADD COLUMN org TEXT;

GRANT SELECT (org) ON public.oauth_codes TO support_reader;
GRANT SELECT (org) ON public.oauth_authorizations TO support_reader;
