// ABOUTME: Repository for the channels a person may sign for in one organization
// ABOUTME: Whole-list replacement ordered by the caller's revision, so a late call changes nothing

use crate::repositories::RepositoryError;
use sqlx::PgPool;

/// What a replacement did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelsReplacement {
    /// False when a list with a higher revision was already stored; it stays.
    pub applied: bool,
    /// The revision stored after the call.
    pub revision: i64,
}

/// Repository for per-person, per-organization channel lists.
#[derive(Debug)]
pub struct MemberChannelsRepository {
    pool: PgPool,
}

impl MemberChannelsRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Replace the person's list in `org`, unless the stored one has a higher revision. The
    /// same revision may be sent again. The account need not exist yet.
    pub async fn replace(
        &self,
        tenant_id: i64,
        user_pubkey: &str,
        org: &str,
        revision: i64,
        channels: &[String],
    ) -> Result<ChannelsReplacement, RepositoryError> {
        let mut tx = self.pool.begin().await?;
        let applied = sqlx::query(
            "INSERT INTO member_channels (tenant_id, user_pubkey, org, revision, channels)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (tenant_id, user_pubkey, org) DO UPDATE
             SET revision = excluded.revision, channels = excluded.channels, updated_at = now()
             WHERE member_channels.revision <= excluded.revision",
        )
        .bind(tenant_id)
        .bind(user_pubkey)
        .bind(org)
        .bind(revision)
        .bind(channels)
        .execute(&mut *tx)
        .await?
        .rows_affected()
            == 1;
        // The upsert locked the row either way, so this is the list it was compared with.
        let revision = sqlx::query_scalar(
            "SELECT revision FROM member_channels
             WHERE tenant_id = $1 AND user_pubkey = $2 AND org = $3",
        )
        .bind(tenant_id)
        .bind(user_pubkey)
        .bind(org)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(ChannelsReplacement { applied, revision })
    }
}
