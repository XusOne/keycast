// ABOUTME: What the grant that asks for a signature belongs to: its organization and channels
// ABOUTME: Loaded only for permissions that need it, and checked with them in one place

use crate::custom_permissions::tag_values;
use crate::traits::CustomPermission;
use nostr_sdk::UnsignedEvent;
use sqlx::PgPool;
use std::collections::HashSet;

/// The tag that names an event's channel.
pub const CHANNEL_TAG: &str = "h";

/// Facts about a grant that a permission may need besides the event. The default, for a grant
/// with no recorded organization, allows the least.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GrantScope {
    /// The organization the grant was made in.
    pub org: Option<String>,
    /// Which of the event's channels are on the person's list in that organization.
    pub listed_channels: HashSet<String>,
}

impl GrantScope {
    /// Load the scope of an OAuth grant for one event. Always read from the database, so a
    /// new channel list applies to the next signature. An unknown grant has the default scope.
    async fn load(
        pool: &PgPool,
        tenant_id: i64,
        bunker_pubkey: &str,
        event: &UnsignedEvent,
    ) -> Result<Self, sqlx::Error> {
        let mut channels = tag_values(event, CHANNEL_TAG);
        // Postgres text holds no NUL, so no listed channel has one.
        channels.retain(|channel| !channel.contains('\0'));
        let row: Option<(Option<String>, Vec<String>)> = sqlx::query_as(
            "SELECT a.org, ARRAY( \
                 SELECT asked.channel FROM unnest($3::text[]) AS asked(channel) \
                 WHERE asked.channel = ANY(c.channels)) \
             FROM oauth_authorizations a \
             LEFT JOIN member_channels c ON c.tenant_id = a.tenant_id \
                  AND c.user_pubkey = a.user_pubkey AND c.org = a.org \
             WHERE a.tenant_id = $1 AND a.bunker_public_key = $2",
        )
        .bind(tenant_id)
        .bind(bunker_pubkey)
        .bind(&channels)
        .fetch_optional(pool)
        .await?;
        Ok(row.map_or_else(Self::default, |(org, listed)| Self {
            org,
            listed_channels: listed.into_iter().collect(),
        }))
    }
}

/// The OAuth grant a signature is asked under.
#[derive(Debug, Clone, Copy)]
pub struct GrantRef<'a> {
    pub pool: &'a PgPool,
    pub tenant_id: i64,
    pub bunker_pubkey: &'a str,
}

/// A permission's refusal to sign.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignRefusal {
    /// The identifier of the permission that refused.
    pub permission: &'static str,
    /// Why, in the permission's words. Names the rule, never the event's content.
    pub reason: String,
}

/// Ask every permission whether the grant may sign `event`; the first refusal, if any. With no
/// `grant` (a signer that is not an OAuth grant), permissions that need one get the default
/// scope.
///
/// # Errors
///
/// The scope could not be loaded; nothing may be signed.
pub async fn sign_refusal(
    permissions: &[Box<dyn CustomPermission>],
    event: &UnsignedEvent,
    grant: Option<GrantRef<'_>>,
) -> Result<Option<SignRefusal>, sqlx::Error> {
    let scope = match grant {
        Some(grant) if permissions.iter().any(|p| p.needs_grant_scope(event)) => {
            GrantScope::load(grant.pool, grant.tenant_id, grant.bunker_pubkey, event).await?
        }
        _ => GrantScope::default(),
    };
    Ok(permissions.iter().find_map(|permission| {
        permission
            .refusal_in(event, &scope)
            .map(|reason| SignRefusal {
                permission: permission.identifier(),
                reason,
            })
    }))
}
