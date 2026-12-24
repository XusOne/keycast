-- The DPoP key (RFC 7638 thumbprint) a refresh token is bound to (OAUTH_DPOP). NULL: not bound.
ALTER TABLE oauth_refresh_tokens ADD COLUMN IF NOT EXISTS dpop_jkt TEXT;
