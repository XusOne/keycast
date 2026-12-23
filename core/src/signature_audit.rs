// ABOUTME: Append-only per-signature audit (`signature_events`), on when SIGNATURE_AUDIT=on
// ABOUTME: Records who signed which kind with which authorization, never content or keys

use nostr_sdk::UnsignedEvent;
use sqlx::PgPool;
use std::num::NonZeroU32;
use std::sync::OnceLock;

/// Environment variable that turns the audit on (`on`); anything else leaves it off.
pub const SIGNATURE_AUDIT_ENV: &str = "SIGNATURE_AUDIT";

/// Environment variable with the days an audit row is kept; unset keeps every row.
pub const SIGNATURE_AUDIT_RETENTION_ENV: &str = "SIGNATURE_AUDIT_RETENTION_DAYS";

/// Longest accepted retention, a hundred years.
const MAX_RETENTION_DAYS: u32 = 36_500;

/// Longest stored value of a free-text field (relay URL, group id, request id, reason).
const MAX_FIELD_BYTES: usize = 512;

/// Which path the request came in on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Http,
    Nip46,
}

impl Transport {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Nip46 => "nip46",
        }
    }
}

/// Whether the event was signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Signed; the event id.
    Signed { event_id: String },
    /// Signed something that is not an event (a creator-binding payload); no id.
    SignedPayload,
    /// Refused before signing; a stable reason code.
    Refused { reason: &'static str },
}

/// One row of `signature_events`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureEvent {
    pub tenant_id: i64,
    pub user_pubkey: String,
    pub authorization_id: i64,
    pub is_oauth: bool,
    pub transport: Transport,
    pub method: String,
    pub kind: Option<u16>,
    /// The `relay` tag of a relay AUTH event (kind 22242).
    pub relay: Option<String>,
    /// The `h` tag of a group event (NIP-29).
    pub group_id: Option<String>,
    pub outcome: Outcome,
    /// The caller's request id (an `X-Request-Id` header, or the NIP-46 request id).
    pub request_id: Option<String>,
}

/// Who asked, for [`SignatureEvent::for_event`].
#[derive(Debug, Clone)]
pub struct Signer<'a> {
    pub tenant_id: i64,
    pub user_pubkey: &'a str,
    pub authorization_id: i64,
    pub is_oauth: bool,
    pub transport: Transport,
    pub request_id: Option<&'a str>,
}

fn bounded(value: &str) -> String {
    let mut end = value.len().min(MAX_FIELD_BYTES);
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_string()
}

fn first_tag_value(event: &UnsignedEvent, name: &str) -> Option<String> {
    event.tags.iter().find_map(|tag| {
        let parts = tag.as_slice();
        (parts.first().map(String::as_str) == Some(name))
            .then(|| parts.get(1).map(|value| bounded(value)))
            .flatten()
    })
}

impl SignatureEvent {
    /// The row for a `sign_event` request: the kind, and for relay AUTH the relay and for
    /// group events the group, taken from the unsigned event. Content and other tags are
    /// never read.
    pub fn for_event(signer: &Signer<'_>, event: &UnsignedEvent, outcome: Outcome) -> Self {
        let kind: u16 = event.kind.into();
        Self {
            tenant_id: signer.tenant_id,
            user_pubkey: signer.user_pubkey.to_string(),
            authorization_id: signer.authorization_id,
            is_oauth: signer.is_oauth,
            transport: signer.transport,
            method: "sign_event".to_string(),
            kind: Some(kind),
            relay: (kind == 22242)
                .then(|| first_tag_value(event, "relay"))
                .flatten(),
            group_id: first_tag_value(event, "h"),
            outcome,
            request_id: signer.request_id.map(bounded),
        }
    }
}

impl SignatureEvent {
    /// The row for a signing method other than `sign_event`: `sign_canonical` (a
    /// creator-binding payload, no kind) or `nip17_wrap` (a kind 13 seal per recipient).
    pub fn for_method(
        signer: &Signer<'_>,
        method: &str,
        kind: Option<u16>,
        outcome: Outcome,
    ) -> Self {
        Self {
            tenant_id: signer.tenant_id,
            user_pubkey: signer.user_pubkey.to_string(),
            authorization_id: signer.authorization_id,
            is_oauth: signer.is_oauth,
            transport: signer.transport,
            method: bounded(method),
            kind,
            relay: None,
            group_id: None,
            outcome,
            request_id: signer.request_id.map(bounded),
        }
    }
}

/// Whether the deployment records signatures, read once from `SIGNATURE_AUDIT`.
pub fn enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| parse_enabled(std::env::var(SIGNATURE_AUDIT_ENV).ok().as_deref()))
}

fn parse_enabled(value: Option<&str>) -> bool {
    value.is_some_and(|value| value.trim().eq_ignore_ascii_case("on"))
}

/// Append one row. The caller answers only after this returns `Ok`, so a signature the
/// audit could not record is never handed out.
pub async fn record(pool: &PgPool, event: &SignatureEvent) -> Result<(), sqlx::Error> {
    let (outcome, event_id, reason) = match &event.outcome {
        Outcome::Signed { event_id } => ("signed", Some(event_id.as_str()), None),
        Outcome::SignedPayload => ("signed", None, None),
        Outcome::Refused { reason } => ("refused", None, Some(*reason)),
    };
    sqlx::query(
        "INSERT INTO signature_events \
         (tenant_id, user_pubkey, authorization_id, is_oauth, transport, method, kind, \
          event_id, relay, group_id, outcome, reason, request_id) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
    )
    .bind(event.tenant_id)
    .bind(&event.user_pubkey)
    .bind(event.authorization_id)
    .bind(event.is_oauth)
    .bind(event.transport.as_str())
    .bind(&event.method)
    .bind(event.kind.map(i32::from))
    .bind(event_id)
    .bind(&event.relay)
    .bind(&event.group_id)
    .bind(outcome)
    .bind(reason)
    .bind(&event.request_id)
    .execute(pool)
    .await?;
    Ok(())
}

/// Read how many days audit rows are kept.
///
/// # Errors
///
/// A set value that is not a whole number from 1 to 36500, so a typo stops the start instead
/// of keeping rows for ever or deleting them early.
pub fn retention_from_env() -> Result<Option<NonZeroU32>, String> {
    match std::env::var(SIGNATURE_AUDIT_RETENTION_ENV) {
        Ok(value) => parse_retention(&value),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(invalid_retention()),
    }
}

fn invalid_retention() -> String {
    format!(
        "{SIGNATURE_AUDIT_RETENTION_ENV} must be a whole number of days from 1 to \
         {MAX_RETENTION_DAYS}, or unset to keep every row"
    )
}

fn parse_retention(value: &str) -> Result<Option<NonZeroU32>, String> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    value
        .parse::<NonZeroU32>()
        .ok()
        .filter(|days| days.get() <= MAX_RETENTION_DAYS)
        .map(Some)
        .ok_or_else(invalid_retention)
}

/// Delete the audit rows older than `days`, among the `batch` oldest, and return how many.
/// Zero means none of the oldest rows has expired; anything else means more may be left.
///
/// The append-only trigger admits the delete because this transaction, and only this one, sets
/// `keycast.signature_events_retention`. Rows are taken in `id` order, which is the order they
/// were written, so no index on `created_at` is needed.
pub async fn prune(pool: &PgPool, days: NonZeroU32, batch: u32) -> Result<u64, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET LOCAL keycast.signature_events_retention = 'on'")
        .execute(&mut *tx)
        .await?;
    let deleted = sqlx::query(
        "DELETE FROM signature_events WHERE id IN ( \
             SELECT id FROM ( \
                 SELECT id, created_at FROM signature_events ORDER BY id LIMIT $2 \
             ) oldest \
             WHERE created_at < now() - make_interval(days => $1::int))",
    )
    .bind(i64::from(days.get()))
    .bind(i64::from(batch))
    .execute(&mut *tx)
    .await?
    .rows_affected();
    tx.commit().await?;
    Ok(deleted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostr_sdk::{EventBuilder, Keys, Kind, Tag};

    fn signer() -> Signer<'static> {
        Signer {
            tenant_id: 1,
            user_pubkey: "a".repeat(64).leak(),
            authorization_id: 7,
            is_oauth: true,
            transport: Transport::Http,
            request_id: Some("req-1"),
        }
    }

    fn event(kind: u16, tags: Vec<Vec<&str>>) -> UnsignedEvent {
        EventBuilder::new(Kind::from(kind), "secret content")
            .tags(tags.into_iter().map(|t| Tag::parse(t).unwrap()))
            .build(Keys::generate().public_key())
    }

    #[test]
    fn the_switch_is_on_only_when_set_to_on() {
        assert!(!parse_enabled(None));
        assert!(!parse_enabled(Some("")));
        assert!(!parse_enabled(Some("true")));
        assert!(parse_enabled(Some("on")));
        assert!(parse_enabled(Some(" ON ")));
    }

    #[test]
    fn retention_is_off_when_unset_and_a_bad_value_is_an_error() {
        assert_eq!(parse_retention(""), Ok(None));
        assert_eq!(parse_retention(" 365 "), Ok(NonZeroU32::new(365)));
        for bad in ["0", "-1", "36501", "1y", "off"] {
            assert!(parse_retention(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn relay_auth_records_its_relay_and_nothing_of_the_content() {
        let row = SignatureEvent::for_event(
            &signer(),
            &event(
                22242,
                vec![
                    vec!["relay", "wss://relay.example.org"],
                    vec!["challenge", "c"],
                ],
            ),
            Outcome::Signed {
                event_id: "e".repeat(64),
            },
        );
        assert_eq!(row.kind, Some(22242));
        assert_eq!(row.relay.as_deref(), Some("wss://relay.example.org"));
        assert_eq!(row.group_id, None);
        assert_eq!(row.request_id.as_deref(), Some("req-1"));
        assert!(!format!("{row:?}").contains("secret content"));
        assert!(!format!("{row:?}").contains("challenge"));
    }

    #[test]
    fn a_group_event_records_its_group_and_a_relay_tag_counts_only_on_auth() {
        let row = SignatureEvent::for_event(
            &signer(),
            &event(
                9,
                vec![vec!["h", "group-a"], vec!["relay", "wss://x.example.org"]],
            ),
            Outcome::Refused {
                reason: "permission_denied",
            },
        );
        assert_eq!(row.group_id.as_deref(), Some("group-a"));
        assert_eq!(row.relay, None);
    }

    #[test]
    fn other_methods_record_their_name_and_kind_only() {
        let row = SignatureEvent::for_method(
            &signer(),
            "nip17_wrap",
            Some(13),
            Outcome::Signed {
                event_id: "e".repeat(64),
            },
        );
        assert_eq!(
            (
                row.method.as_str(),
                row.kind,
                row.relay.clone(),
                row.group_id.clone()
            ),
            ("nip17_wrap", Some(13), None, None)
        );
        let row =
            SignatureEvent::for_method(&signer(), "sign_canonical", None, Outcome::SignedPayload);
        assert_eq!(row.kind, None);
        assert_eq!(row.outcome, Outcome::SignedPayload);
    }

    #[test]
    fn long_values_are_cut_on_a_character_boundary() {
        let long = "é".repeat(400);
        assert_eq!(bounded(&long).len(), 512);
        assert!(bounded(&long).chars().all(|c| c == 'é'));
    }
}

#[cfg(all(test, feature = "integration-tests"))]
mod database_tests {
    use super::*;

    async fn pool() -> PgPool {
        let url = std::env::var("DATABASE_URL")
            .unwrap_or_else(|_| "postgres://postgres:password@localhost/keycast_test".to_string());
        assert!(url.contains("localhost") || url.contains("127.0.0.1"));
        let pool = PgPool::connect(&url).await.expect("database");
        sqlx::migrate!("../database/migrations")
            .run(&pool)
            .await
            .expect("migrations");
        pool
    }

    fn row(user_pubkey: &str) -> SignatureEvent {
        SignatureEvent {
            tenant_id: 1,
            user_pubkey: user_pubkey.to_string(),
            authorization_id: 42,
            is_oauth: true,
            transport: Transport::Nip46,
            method: "sign_event".to_string(),
            kind: Some(22242),
            relay: Some("wss://relay.example.org".to_string()),
            group_id: None,
            outcome: Outcome::Signed {
                event_id: "f".repeat(64),
            },
            request_id: Some("r".to_string()),
        }
    }

    #[tokio::test]
    async fn rows_are_appended_and_never_changed_or_deleted() {
        let pool = pool().await;
        let user = uuid::Uuid::new_v4().simple().to_string().repeat(2);
        record(&pool, &row(&user)).await.expect("signed row");
        let mut refused = row(&user);
        refused.outcome = Outcome::Refused {
            reason: "permission_denied",
        };
        record(&pool, &refused).await.expect("refused row");

        let rows: Vec<(String, Option<String>, Option<String>, String)> = sqlx::query_as(
            "SELECT outcome, event_id, reason, transport FROM signature_events \
             WHERE user_pubkey = $1 ORDER BY id",
        )
        .bind(&user)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            rows,
            vec![
                (
                    "signed".to_string(),
                    Some("f".repeat(64)),
                    None,
                    "nip46".to_string()
                ),
                (
                    "refused".to_string(),
                    None,
                    Some("permission_denied".to_string()),
                    "nip46".to_string()
                ),
            ]
        );

        let update =
            sqlx::query("UPDATE signature_events SET outcome = 'signed' WHERE user_pubkey = $1")
                .bind(&user)
                .execute(&pool)
                .await;
        assert!(update.is_err(), "update must be refused");
        let delete = sqlx::query("DELETE FROM signature_events WHERE user_pubkey = $1")
            .bind(&user)
            .execute(&pool)
            .await;
        assert!(delete.is_err(), "delete must be refused");
        let truncate = sqlx::query("TRUNCATE signature_events")
            .execute(&pool)
            .await;
        assert!(truncate.is_err(), "truncate must be refused");

        // A retention job deletes only when it says so in its own transaction.
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL keycast.signature_events_retention = 'on'")
            .execute(&mut *tx)
            .await
            .unwrap();
        let deleted = sqlx::query("DELETE FROM signature_events WHERE user_pubkey = $1")
            .bind(&user)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        assert_eq!(deleted.rows_affected(), 2);
    }

    #[tokio::test]
    async fn pruning_deletes_only_rows_past_the_retention_in_batches() {
        let pool = pool().await;
        // A schema of its own: the prune takes the oldest rows of the whole table.
        let schema = format!("prune_{}", uuid::Uuid::new_v4().simple());
        let options = pool
            .connect_options()
            .as_ref()
            .clone()
            .options([("search_path", schema.as_str())]);
        for statement in [
            format!("CREATE SCHEMA {schema}"),
            format!("CREATE TABLE {schema}.signature_events (LIKE public.signature_events INCLUDING ALL)"),
            format!(
                "CREATE TRIGGER append_only BEFORE UPDATE OR DELETE ON {schema}.signature_events \
                 FOR EACH ROW EXECUTE FUNCTION public.signature_events_append_only()"
            ),
        ] {
            sqlx::query(&statement).execute(&pool).await.unwrap();
        }
        // One connection: a prune that needed a second would time out here.
        let own = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .unwrap();
        for age_days in [800, 400, 366, 364, 0] {
            sqlx::query(
                "INSERT INTO signature_events \
                 (created_at, tenant_id, user_pubkey, authorization_id, is_oauth, transport, \
                  method, outcome) \
                 VALUES (now() - make_interval(days => $1), 1, $2, 1, true, 'http', \
                         'sign_event', 'signed')",
            )
            .bind(age_days)
            .bind(age_days.to_string())
            .execute(&own)
            .await
            .unwrap();
        }
        let left = || async {
            sqlx::query_scalar::<_, String>("SELECT user_pubkey FROM signature_events ORDER BY id")
                .fetch_all(&own)
                .await
                .unwrap()
        };
        let year = NonZeroU32::new(365).unwrap();

        assert_eq!(prune(&own, year, 2).await.unwrap(), 2);
        assert_eq!(left().await, ["366", "364", "0"]);
        assert_eq!(prune(&own, year, 2).await.unwrap(), 1);
        assert_eq!(prune(&own, year, 2).await.unwrap(), 0);
        assert_eq!(left().await, ["364", "0"]);

        // The opt-in ended with the prune's transaction, on the same connection.
        assert!(sqlx::query("DELETE FROM signature_events")
            .execute(&own)
            .await
            .is_err());

        own.close().await;
        sqlx::query(&format!("DROP SCHEMA {schema} CASCADE"))
            .execute(&pool)
            .await
            .unwrap();
    }
}
