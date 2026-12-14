// ABOUTME: Sign-in through a generic OpenID Connect issuer, configured from the environment
// ABOUTME: Maps a verified subject to a Keycast account (created on first sign-in, no email)

use crate::encryption::KeyManager;
use crate::repositories::{RepositoryError, UserIdentityRepository};
use nostr_sdk::Keys;
use secrecy::SecretString;
use serde_json::{Map, Value};
use sqlx::PgPool;

const MAX_SUBJECT_BYTES: usize = 255;
const MAX_RECORDED_CLAIM_BYTES: usize = 1024;

/// One configured issuer. Read from `OIDC_*` variables; absent `OIDC_ISSUER` means none.
#[derive(Debug, Clone)]
pub struct OidcSettings {
    /// Short name, stored as provider `oidc:<id>` (`OIDC_PROVIDER_ID`, default `oidc`).
    pub id: String,
    /// The issuer URL; discovery is read from `<issuer>/.well-known/openid-configuration`.
    pub issuer: String,
    pub client_id: String,
    pub client_secret: SecretString,
    /// Where the issuer sends the person back: this server's `/api/oidc/callback`.
    pub redirect_uri: String,
    /// Scopes asked for (`OIDC_SCOPES`, space-separated; `openid` always included).
    pub scopes: Vec<String>,
    /// The claim that identifies the person (`OIDC_SUBJECT_CLAIM`, default `sub`). A string.
    pub subject_claim: String,
    /// Claims that must be present and non-empty, or the sign-in is refused
    /// (`OIDC_REQUIRED_CLAIMS`, comma-separated).
    pub required_claims: Vec<String>,
    /// Claims kept on the identity link at each sign-in (`OIDC_RECORDED_CLAIMS`).
    pub recorded_claims: Vec<String>,
    /// Name shown on the sign-in button (`OIDC_DISPLAY_NAME`, default `Single sign-on`).
    pub display_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OidcSettingsError {
    #[error("{0} must be set when OIDC_ISSUER is set")]
    Missing(&'static str),
    #[error("{0}")]
    Invalid(String),
}

fn list(value: Option<String>, separator: char) -> Vec<String> {
    value
        .unwrap_or_default()
        .split(separator)
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_string)
        .collect()
}

impl OidcSettings {
    /// Read the settings from the environment. `Ok(None)` when `OIDC_ISSUER` is not set.
    pub fn from_env() -> Result<Option<Self>, OidcSettingsError> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// Read the settings through `lookup` (the environment in production).
    pub fn from_lookup(
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<Option<Self>, OidcSettingsError> {
        let get = |name: &str| {
            lookup(name)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let Some(issuer) = get("OIDC_ISSUER") else {
            return Ok(None);
        };
        let issuer = issuer.trim_end_matches('/').to_string();
        if !(issuer.starts_with("https://") || issuer.starts_with("http://localhost")) {
            return Err(OidcSettingsError::Invalid(
                "OIDC_ISSUER must be an https URL".to_string(),
            ));
        }
        let id = get("OIDC_PROVIDER_ID").unwrap_or_else(|| "oidc".to_string());
        if id.is_empty()
            || id.len() > 32
            || !id.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
            || !id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        {
            return Err(OidcSettingsError::Invalid(
                "OIDC_PROVIDER_ID must be 1 to 32 of a-z, 0-9, _ and -".to_string(),
            ));
        }
        let client_id =
            get("OIDC_CLIENT_ID").ok_or(OidcSettingsError::Missing("OIDC_CLIENT_ID"))?;
        let client_secret =
            get("OIDC_CLIENT_SECRET").ok_or(OidcSettingsError::Missing("OIDC_CLIENT_SECRET"))?;
        let redirect_uri =
            get("OIDC_REDIRECT_URI").ok_or(OidcSettingsError::Missing("OIDC_REDIRECT_URI"))?;
        let mut scopes = list(get("OIDC_SCOPES"), ' ');
        if !scopes.iter().any(|s| s == "openid") {
            scopes.insert(0, "openid".to_string());
        }
        Ok(Some(Self {
            id,
            issuer,
            client_id,
            client_secret: SecretString::from(client_secret),
            redirect_uri,
            scopes,
            subject_claim: get("OIDC_SUBJECT_CLAIM").unwrap_or_else(|| "sub".to_string()),
            required_claims: list(get("OIDC_REQUIRED_CLAIMS"), ','),
            recorded_claims: list(get("OIDC_RECORDED_CLAIMS"), ','),
            display_name: get("OIDC_DISPLAY_NAME").unwrap_or_else(|| "Single sign-on".to_string()),
        }))
    }

    /// The `user_identities.provider` value for this issuer.
    pub fn provider_name(&self) -> String {
        format!("oidc:{}", self.id)
    }

    /// From verified ID-token claims: the subject (from `subject_claim`) and the claims to
    /// record. Refused when the subject is missing, not a string or too long, or a required
    /// claim is missing or empty.
    pub fn identity_from_claims(
        &self,
        claims: &Map<String, Value>,
    ) -> Result<OidcIdentity, OidcClaimsError> {
        let subject = claims
            .get(&self.subject_claim)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= MAX_SUBJECT_BYTES)
            .ok_or(OidcClaimsError::MissingSubject)?
            .to_string();
        for name in &self.required_claims {
            let present = match claims.get(name) {
                None | Some(Value::Null) => false,
                Some(Value::String(s)) => !s.trim().is_empty(),
                Some(Value::Array(a)) => !a.is_empty(),
                Some(_) => true,
            };
            if !present {
                return Err(OidcClaimsError::MissingRequiredClaim(name.clone()));
            }
        }
        let mut recorded = Map::new();
        for name in &self.recorded_claims {
            if let Some(value) = claims.get(name) {
                if value.to_string().len() <= MAX_RECORDED_CLAIM_BYTES {
                    recorded.insert(name.clone(), value.clone());
                }
            }
        }
        Ok(OidcIdentity {
            subject,
            claims: Value::Object(recorded),
        })
    }
}

/// The person a verified ID token names, as Keycast keys them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcIdentity {
    pub subject: String,
    /// The recorded claims, as a JSON object.
    pub claims: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OidcClaimsError {
    #[error("the ID token has no usable subject")]
    MissingSubject,
    #[error("the ID token lacks the required claim {0}")]
    MissingRequiredClaim(String),
}

#[derive(Debug, thiserror::Error)]
pub enum OidcAccountError {
    #[error("key encryption failed: {0}")]
    Encryption(String),
    #[error(transparent)]
    Repository(#[from] RepositoryError),
}

/// The account for a verified OIDC identity, and whether it was created now. A linked
/// subject signs in to its account. An unknown one gets a new account with a fresh key; no
/// email is linked or required, so an issuer's subjects never merge with other accounts.
pub async fn resolve_oidc_account(
    pool: &PgPool,
    key_manager: &dyn KeyManager,
    tenant_id: i64,
    provider: &str,
    identity: &OidcIdentity,
) -> Result<(String, bool), OidcAccountError> {
    let repo = UserIdentityRepository::new(pool.clone());
    if let Some(pubkey) = repo
        .sign_in_oidc(tenant_id, provider, &identity.subject, &identity.claims)
        .await?
    {
        return Ok((pubkey.trim().to_string(), false));
    }
    let keys = Keys::generate();
    let encrypted = key_manager
        .encrypt(&keys.secret_key().to_secret_bytes())
        .await
        .map_err(|error| OidcAccountError::Encryption(error.to_string()))?;
    let pubkey = keys.public_key().to_hex();
    if repo
        .create_oidc_account(
            tenant_id,
            &pubkey,
            &encrypted,
            provider,
            &identity.subject,
            &identity.claims,
        )
        .await?
    {
        return Ok((pubkey, true));
    }
    // A concurrent sign-in linked the subject first.
    repo.sign_in_oidc(tenant_id, provider, &identity.subject, &identity.claims)
        .await?
        .map(|pubkey| (pubkey.trim().to_string(), false))
        .ok_or_else(|| {
            OidcAccountError::Repository(RepositoryError::Unavailable(
                "OIDC account resolution raced and found no account".to_string(),
            ))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn settings(extra: &[(&str, &str)]) -> Result<Option<OidcSettings>, OidcSettingsError> {
        let mut env: HashMap<&str, &str> = HashMap::from([
            ("OIDC_ISSUER", "https://id.example.org/"),
            ("OIDC_CLIENT_ID", "keycast"),
            ("OIDC_CLIENT_SECRET", "test-secret"),
            (
                "OIDC_REDIRECT_URI",
                "https://keys.example.org/api/oidc/callback",
            ),
        ]);
        env.extend(extra.iter().copied());
        OidcSettings::from_lookup(|name| env.get(name).map(|v| v.to_string()))
    }

    #[test]
    fn unset_issuer_means_no_provider() {
        assert!(OidcSettings::from_lookup(|_| None).unwrap().is_none());
    }

    #[test]
    fn defaults_and_provider_name() {
        let s = settings(&[]).unwrap().unwrap();
        assert_eq!(s.issuer, "https://id.example.org");
        assert_eq!(s.provider_name(), "oidc:oidc");
        assert_eq!(s.scopes, vec!["openid"]);
        assert_eq!(s.subject_claim, "sub");
        assert!(s.required_claims.is_empty());
        let s = settings(&[
            ("OIDC_PROVIDER_ID", "corp"),
            ("OIDC_SCOPES", "org email"),
            ("OIDC_SUBJECT_CLAIM", "member_id"),
            ("OIDC_REQUIRED_CLAIMS", "org, member_id"),
            ("OIDC_RECORDED_CLAIMS", "org"),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(s.provider_name(), "oidc:corp");
        assert_eq!(s.scopes, vec!["openid", "org", "email"]);
        assert_eq!(s.required_claims, vec!["org", "member_id"]);
        assert_eq!(s.recorded_claims, vec!["org"]);
        assert!(!format!("{s:?}").contains("test-secret"));
    }

    #[test]
    fn incomplete_or_unsafe_settings_are_refused() {
        assert_eq!(
            settings(&[("OIDC_CLIENT_SECRET", "")]).unwrap_err(),
            OidcSettingsError::Missing("OIDC_CLIENT_SECRET")
        );
        assert!(settings(&[("OIDC_ISSUER", "http://id.example.org")]).is_err());
        assert!(settings(&[("OIDC_PROVIDER_ID", "Corp")]).is_err());
        assert!(settings(&[("OIDC_PROVIDER_ID", "-x")]).is_err());
    }

    #[test]
    fn the_subject_comes_from_the_configured_claim_and_required_claims_are_enforced() {
        let s = settings(&[
            ("OIDC_SUBJECT_CLAIM", "member_id"),
            ("OIDC_REQUIRED_CLAIMS", "org"),
            ("OIDC_RECORDED_CLAIMS", "org,absent"),
        ])
        .unwrap()
        .unwrap();
        let claims = |v: Value| v.as_object().unwrap().clone();
        let identity = s
            .identity_from_claims(&claims(serde_json::json!({
                "sub": "user-1", "member_id": "member-1", "org": "org-1", "email": "a@example.org"
            })))
            .unwrap();
        assert_eq!(identity.subject, "member-1");
        assert_eq!(identity.claims, serde_json::json!({ "org": "org-1" }));

        assert_eq!(
            s.identity_from_claims(&claims(
                serde_json::json!({ "sub": "user-1", "org": "org-1" })
            )),
            Err(OidcClaimsError::MissingSubject)
        );
        assert_eq!(
            s.identity_from_claims(&claims(serde_json::json!({ "member_id": 7, "org": "o" }))),
            Err(OidcClaimsError::MissingSubject)
        );
        assert_eq!(
            s.identity_from_claims(&claims(serde_json::json!({ "member_id": "m", "org": " " }))),
            Err(OidcClaimsError::MissingRequiredClaim("org".to_string()))
        );
    }
}
