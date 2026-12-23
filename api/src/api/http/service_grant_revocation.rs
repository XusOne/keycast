// ABOUTME: Trusted service revokes every signing grant of one account, without deleting it
// ABOUTME: For an identity provider's membership change: the person left, or was suspended

use axum::{
    extract::{Path, State},
    http::HeaderMap,
    Json,
};
use keycast_core::repositories::{OAuthAuthorizationRepository, UserIdentityRepository};
use nostr_sdk::PublicKey;
use serde::{Deserialize, Serialize};

use crate::api::error::ApiError;
use crate::api::http::admin::authorize_configured_service_token;
use crate::api::http::routes::AuthState;

const TOKEN_ENV: &str = "KEYCAST_GRANT_REVOCATION_SERVICE_TOKEN";
pub(super) const AUDIT_ACTOR: &str = "service:grant-revocation";
const AUDIT_ACTION: &str = "service_grant_revocation";
const MAX_FIELD_BYTES: usize = 255;

/// Name the account by its pubkey, or by a linked provider identity.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeGrantsRequest {
    pub pubkey: Option<String>,
    pub provider: Option<String>,
    pub subject: Option<String>,
    /// Why, for the audit row (e.g. `member_removed`, `member_suspended`).
    pub reason: Option<String>,
    /// The organization the membership change concerns: only the grants made in it are revoked,
    /// and those with no recorded organization. Absent, every grant in the tenant is.
    #[serde(default, deserialize_with = "present_org")]
    pub org: Option<String>,
}

/// Body of the per-account form, `POST /api/admin/users/:pubkey/grants/revoke`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeUserGrantsRequest {
    pub reason: Option<String>,
    #[serde(default, deserialize_with = "present_org")]
    pub org: Option<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct RevokeGrantsResponse {
    /// Full 64-character hex pubkey, or null when the identity is linked to no account.
    pub pubkey: Option<String>,
    /// Authorizations revoked by this call; 0 when there was nothing left to revoke.
    pub revoked: usize,
    /// What the call covered: one organization's grants, or every grant in the tenant. A caller
    /// that named an organization can tell it from a server that revokes the whole tenant.
    pub scope: RevocationScope,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum RevocationScope {
    Org,
    Tenant,
}

/// Constant-time bearer check against the grant-revocation service credential. Like the
/// deletion credential, it does not fall back to `KEYCAST_SERVICE_TOKEN`: the caller needs
/// authority over grants only. It revokes them, and it sets the channels a grant may sign for
/// (`member_channels`), which can widen what a person's grants sign.
pub(super) fn authorize(headers: &HeaderMap) -> Result<(), ApiError> {
    authorize_configured_service_token(
        headers,
        TOKEN_ENV,
        "Grant revocation service credential not configured",
    )
}

/// A full public key, in the lowercase hex that accounts are stored under.
pub(super) fn account_pubkey(value: &str) -> Result<String, ApiError> {
    PublicKey::from_hex(value.trim())
        .map(|pubkey| pubkey.to_hex())
        .map_err(|_| ApiError::bad_request("pubkey must be a 64-character hex public key"))
}

/// Which account the request names.
#[derive(Debug, PartialEq, Eq)]
enum Target {
    Pubkey(String),
    Identity { provider: String, subject: String },
}

fn target(req: &RevokeGrantsRequest) -> Result<Target, ApiError> {
    let bounded = |value: &str, name: &str| {
        let value = value.trim();
        if value.is_empty() || value.len() > MAX_FIELD_BYTES {
            Err(ApiError::bad_request(format!(
                "{name} must be 1 to 255 bytes"
            )))
        } else {
            Ok(value.to_string())
        }
    };
    match (&req.pubkey, &req.provider, &req.subject) {
        (Some(pubkey), None, None) => account_pubkey(pubkey).map(Target::Pubkey),
        (None, Some(provider), Some(subject)) => Ok(Target::Identity {
            provider: bounded(provider, "provider")?,
            subject: bounded(subject, "subject")?,
        }),
        _ => Err(ApiError::bad_request(
            "name the account by pubkey, or by provider and subject",
        )),
    }
}

/// `POST /api/admin/grants/revoke`: revoke the account's active OAuth authorizations in this
/// tenant (with `org`, that organization's), consume their refresh tokens, and drop them from
/// the signers' caches.
/// The account and its key stay; the person can be granted again later. Idempotent.
pub async fn revoke_grants_service(
    tenant: crate::api::tenant::TenantExtractor,
    State(auth_state): State<AuthState>,
    headers: HeaderMap,
    Json(req): Json<RevokeGrantsRequest>,
) -> Result<Json<RevokeGrantsResponse>, ApiError> {
    authorize(&headers)?;
    let target = target(&req)?;
    revoke(
        &auth_state,
        tenant.0.id,
        target,
        req.reason.as_deref(),
        req.org.as_deref(),
    )
    .await
}

/// `POST /api/admin/users/:pubkey/grants/revoke`: the same, naming the account in the path.
pub async fn revoke_user_grants_service(
    tenant: crate::api::tenant::TenantExtractor,
    State(auth_state): State<AuthState>,
    headers: HeaderMap,
    Path(pubkey): Path<String>,
    body: axum::body::Bytes,
) -> Result<Json<RevokeGrantsResponse>, ApiError> {
    authorize(&headers)?;
    let req = parse_user_body(&body)?;
    let target = target(&RevokeGrantsRequest {
        pubkey: Some(pubkey),
        provider: None,
        subject: None,
        reason: None,
        org: None,
    })?;
    revoke(
        &auth_state,
        tenant.0.id,
        target,
        req.reason.as_deref(),
        req.org.as_deref(),
    )
    .await
}

/// An empty body is no options; anything else must be the JSON object, unknown fields refused.
fn parse_user_body(body: &[u8]) -> Result<RevokeUserGrantsRequest, ApiError> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(RevokeUserGrantsRequest::default());
    }
    serde_json::from_slice(body).map_err(|_| ApiError::bad_request("body must be {org?, reason?}"))
}

fn bounded_note(value: Option<&str>) -> Option<String> {
    value
        .map(|v| v.trim().chars().take(64).collect::<String>())
        .filter(|v| !v.is_empty())
}

/// The organization to narrow to. A present but empty or oversized one is refused, never
/// dropped or cut: that would revoke other grants than the caller meant.
fn revocation_org(value: Option<&str>) -> Result<Option<String>, ApiError> {
    value.map(bounded_org).transpose()
}

pub(super) fn bounded_org(value: &str) -> Result<String, ApiError> {
    let value = value.trim();
    if value.is_empty() || value.len() > MAX_FIELD_BYTES || value.contains('\0') {
        return Err(ApiError::bad_request("org must be 1 to 255 bytes"));
    }
    Ok(value.to_string())
}

/// A present `org` must be a string: `null` is refused, not read as "every organization".
fn present_org<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
}

async fn revoke(
    auth_state: &AuthState,
    tenant_id: i64,
    target: Target,
    reason: Option<&str>,
    org: Option<&str>,
) -> Result<Json<RevokeGrantsResponse>, ApiError> {
    let reason = bounded_note(reason);
    let org = revocation_org(org)?;
    let scope = if org.is_some() {
        RevocationScope::Org
    } else {
        RevocationScope::Tenant
    };
    let pool = auth_state.state.db.clone();

    let pubkey = match &target {
        Target::Pubkey(pubkey) => Some(pubkey.clone()),
        Target::Identity { provider, subject } => {
            UserIdentityRepository::new(pool.clone())
                .find_pubkey_by_provider_name(tenant_id, provider, subject)
                .await?
        }
    };
    let Some(pubkey) = pubkey else {
        return Ok(Json(RevokeGrantsResponse {
            pubkey: None,
            revoked: 0,
            scope,
        }));
    };

    let revoked = OAuthAuthorizationRepository::new(pool.clone())
        .revoke_for_user(&pubkey, tenant_id, org.as_deref())
        .await?;

    if let Some(tx) = &auth_state.auth_tx {
        use keycast_core::authorization_channel::AuthorizationCommand;
        for grant in &revoked {
            if let Err(error) = tx
                .send(AuthorizationCommand::Remove {
                    bunker_pubkey: grant.bunker_pubkey.trim().to_string(),
                })
                .await
            {
                tracing::error!(error = %error, "Failed to signal the signer to drop a revoked grant");
            }
        }
    }

    record_audit(
        auth_state,
        tenant_id,
        &pubkey,
        revoked.len(),
        reason.as_deref(),
        org.as_deref(),
    )
    .await;
    tracing::info!(
        event = "service_grant_revocation",
        tenant_id,
        user_pubkey = %pubkey,
        revoked = revoked.len(),
        "Grants revoked by trusted service"
    );
    Ok(Json(RevokeGrantsResponse {
        pubkey: Some(pubkey),
        revoked: revoked.len(),
        scope,
    }))
}

async fn record_audit(
    auth_state: &AuthState,
    tenant_id: i64,
    pubkey: &str,
    revoked: usize,
    reason: Option<&str>,
    org: Option<&str>,
) {
    use keycast_core::repositories::{AdminAuditEventRecord, AdminAuditEventRepository};
    let audit_repo = AdminAuditEventRepository::new(auth_state.state.db.clone());
    if let Err(error) = audit_repo
        .record(AdminAuditEventRecord {
            tenant_id,
            actor_pubkey: AUDIT_ACTOR.to_string(),
            action: AUDIT_ACTION.to_string(),
            target_resource_type: "user".to_string(),
            target_resource_id: Some(pubkey.to_string()),
            target_client_id: None,
            metadata_json: serde_json::json!({ "revoked": revoked, "reason": reason, "org": org }),
        })
        .await
    {
        tracing::error!(user_pubkey = %pubkey, error = %error, "Failed to write the grant revocation audit row");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(
        pubkey: Option<&str>,
        provider: Option<&str>,
        subject: Option<&str>,
    ) -> RevokeGrantsRequest {
        RevokeGrantsRequest {
            pubkey: pubkey.map(str::to_string),
            provider: provider.map(str::to_string),
            subject: subject.map(str::to_string),
            reason: None,
            org: None,
        }
    }

    #[test]
    fn the_account_is_named_by_a_full_pubkey_or_a_provider_identity() {
        let key = nostr_sdk::Keys::generate().public_key().to_hex();
        assert_eq!(
            target(&req(Some(&key), None, None)).unwrap(),
            Target::Pubkey(key.clone())
        );
        assert_eq!(
            target(&req(None, Some("oidc:issuer"), Some("member-1"))).unwrap(),
            Target::Identity {
                provider: "oidc:issuer".to_string(),
                subject: "member-1".to_string()
            }
        );
        for bad in [
            req(None, None, None),
            req(Some(&key), Some("google"), Some("s")),
            req(Some(&key[..63]), None, None),
            req(None, Some("google"), None),
            req(None, Some(""), Some("s")),
            req(None, Some("google"), Some(&"s".repeat(256))),
        ] {
            assert!(target(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn notes_are_trimmed_bounded_and_empty_ones_dropped() {
        assert_eq!(
            bounded_note(Some("  member_removed ")),
            Some("member_removed".to_string())
        );
        assert_eq!(bounded_note(Some("   ")), None);
        assert_eq!(bounded_note(None), None);
        assert_eq!(bounded_note(Some(&"x".repeat(100))).unwrap().len(), 64);
    }

    #[test]
    fn an_org_is_never_widened_to_the_whole_tenant() {
        assert_eq!(revocation_org(None).unwrap(), None);
        assert_eq!(
            revocation_org(Some(" org-1 ")).unwrap(),
            Some("org-1".to_string())
        );
        assert!(revocation_org(Some("  ")).is_err());
        assert!(revocation_org(Some(&"o".repeat(256))).is_err());
        assert_eq!(
            revocation_org(Some(&"o".repeat(255)))
                .unwrap()
                .unwrap()
                .len(),
            255
        );
    }

    #[test]
    fn the_response_names_its_scope() {
        for (scope, name) in [
            (RevocationScope::Org, "org"),
            (RevocationScope::Tenant, "tenant"),
        ] {
            let body = serde_json::to_value(RevokeGrantsResponse {
                pubkey: None,
                revoked: 0,
                scope,
            })
            .unwrap();
            assert_eq!(body["scope"], name);
        }
    }

    #[test]
    fn the_per_account_body_is_optional_and_strict() {
        for empty in [&b""[..], b"  \n", b"{}"] {
            let req = parse_user_body(empty).unwrap();
            assert!(req.org.is_none() && req.reason.is_none());
        }
        let full = parse_user_body(br#"{"org":"org-1","reason":"member_removed"}"#).unwrap();
        assert_eq!(full.org.as_deref(), Some("org-1"));
        assert!(parse_user_body(br#"{"pubkey":"x"}"#).is_err());
        assert!(parse_user_body(br#"{"org":null}"#).is_err());
        assert!(
            serde_json::from_str::<RevokeGrantsRequest>(r#"{"pubkey":"x","org":null}"#).is_err()
        );
        assert!(serde_json::from_str::<RevokeGrantsRequest>(r#"{"pubkey":"x"}"#).is_ok());
        assert!(parse_user_body(b"not json").is_err());
    }

    #[test]
    fn missing_or_empty_credentials_fail_closed() {
        unsafe { std::env::remove_var(TOKEN_ENV) };
        assert!(authorize(&HeaderMap::new()).is_err());
        unsafe { std::env::set_var(TOKEN_ENV, "  ") };
        let mut headers = HeaderMap::new();
        headers.insert("authorization", "Bearer   ".parse().unwrap());
        assert!(authorize(&headers).is_err());
        unsafe { std::env::set_var(TOKEN_ENV, "service-secret-for-test") };
        assert!(authorize(&headers).is_err());
        headers.insert(
            "authorization",
            "Bearer service-secret-for-test".parse().unwrap(),
        );
        assert!(authorize(&headers).is_ok());
        unsafe { std::env::remove_var(TOKEN_ENV) };
    }
}
