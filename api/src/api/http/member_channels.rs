// ABOUTME: Trusted service sets the channels a person may sign for in one organization
// ABOUTME: Whole-list replacement, read at the next signature by the member_channels permission

use axum::{
    body::Bytes,
    extract::{Path, State},
    http::HeaderMap,
    Json,
};
use keycast_core::repositories::{
    AdminAuditEventRecord, AdminAuditEventRepository, MemberChannelsRepository,
};
use serde::{Deserialize, Serialize};

use super::service_grant_revocation::{account_pubkey, authorize, bounded_org, AUDIT_ACTOR};
use crate::api::error::ApiError;
use crate::api::http::routes::AuthState;

const AUDIT_ACTION: &str = "service_member_channels";
/// Most channels in one list, and the longest channel id.
pub const MAX_CHANNELS: usize = 5_000;
const MAX_CHANNEL_BYTES: usize = 512;
/// Room for a full list of the longest ids, each with its quotes and comma.
pub const BODY_LIMIT: usize = MAX_CHANNELS * (MAX_CHANNEL_BYTES + 4) + 1024;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetMemberChannelsRequest {
    /// Orders the caller's lists: one with a lower revision than the stored list is ignored.
    pub revision: i64,
    /// The whole list. Empty: no channel.
    pub channels: Vec<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct SetMemberChannelsResponse {
    pub applied: bool,
    /// The revision now stored.
    pub revision: i64,
}

fn validate(req: &SetMemberChannelsRequest) -> Result<(), ApiError> {
    if req.revision < 0 {
        return Err(ApiError::bad_request("revision must not be negative"));
    }
    if req.channels.len() > MAX_CHANNELS {
        return Err(ApiError::bad_request("at most 5000 channels"));
    }
    // Postgres text holds no NUL.
    if req.channels.iter().any(|channel| {
        channel.trim().is_empty() || channel.len() > MAX_CHANNEL_BYTES || channel.contains('\0')
    }) {
        return Err(ApiError::bad_request("a channel must be 1 to 512 bytes"));
    }
    Ok(())
}

/// `PUT /api/admin/users/:pubkey/orgs/:org/channels`: replace the channels the person may sign
/// for in `org`. Applies to the next signature on every instance. An unknown account is not an
/// error: its list waits for it.
pub async fn set_member_channels_service(
    tenant: crate::api::tenant::TenantExtractor,
    State(auth_state): State<AuthState>,
    headers: HeaderMap,
    Path((pubkey, org)): Path<(String, String)>,
    body: Bytes,
) -> Result<Json<SetMemberChannelsResponse>, ApiError> {
    authorize(&headers)?;
    let pubkey = account_pubkey(&pubkey)?;
    let org = bounded_org(&org)?;
    // Parsed here, not by an extractor, so that the bearer is checked first.
    let req: SetMemberChannelsRequest = serde_json::from_slice(&body)
        .map_err(|error| ApiError::bad_request(format!("invalid body: {error}")))?;
    validate(&req)?;

    let tenant_id = tenant.0.id;
    let pool = &auth_state.state.db;
    let result = MemberChannelsRepository::new(pool.clone())
        .replace(tenant_id, &pubkey, &org, req.revision, &req.channels)
        .await?;
    if result.applied {
        let audit = AdminAuditEventRecord {
            tenant_id,
            actor_pubkey: AUDIT_ACTOR.to_string(),
            action: AUDIT_ACTION.to_string(),
            target_resource_type: "user".to_string(),
            target_resource_id: Some(pubkey.clone()),
            target_client_id: None,
            metadata_json: serde_json::json!({
                "org": org,
                "revision": req.revision,
                "channels": req.channels.len(),
            }),
        };
        if let Err(error) = AdminAuditEventRepository::new(pool.clone())
            .record(audit)
            .await
        {
            tracing::error!(user_pubkey = %pubkey, error = %error, "Failed to write the member channels audit row");
        }
    }
    tracing::info!(
        event = "service_member_channels",
        tenant_id,
        user_pubkey = %pubkey,
        applied = result.applied,
        revision = result.revision,
        channels = req.channels.len(),
        "Member channels set by trusted service"
    );
    Ok(Json(SetMemberChannelsResponse {
        applied: result.applied,
        revision: result.revision,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(revision: i64, channels: Vec<String>) -> SetMemberChannelsRequest {
        SetMemberChannelsRequest { revision, channels }
    }

    #[test]
    fn a_list_is_bounded_and_may_be_empty() {
        let longest = "c".repeat(MAX_CHANNEL_BYTES);
        assert!(validate(&request(0, vec![])).is_ok());
        assert!(validate(&request(1, vec![longest.clone(); MAX_CHANNELS])).is_ok());
        for bad in [
            request(-1, vec![]),
            request(1, vec!["c".to_string(); MAX_CHANNELS + 1]),
            request(1, vec![format!("{longest}c")]),
            request(1, vec!["a".to_string(), " ".to_string()]),
            request(1, vec!["a\0b".to_string()]),
        ] {
            assert!(validate(&bad).is_err());
        }
    }

    #[test]
    fn the_largest_list_fits_the_body_limit() {
        let body = serde_json::json!({
            "revision": i64::MAX,
            "channels": vec!["c".repeat(MAX_CHANNEL_BYTES); MAX_CHANNELS],
        });
        assert!(body.to_string().len() <= BODY_LIMIT);
    }
}
