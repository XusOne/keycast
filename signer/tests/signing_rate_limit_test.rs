#![cfg(feature = "integration-tests")]

// ABOUTME: The per-person signing rate limit on the NIP-46 signer
// ABOUTME: A spent budget is answered as rate_limited, and shared with direct signing

use async_trait::async_trait;
use keycast_core::signing_handler::SigningHandler;
use keycast_core::signing_rate::{self, Admission, SigningBudget, SigningRateError};
use keycast_signer::Nip46Handler;
use nostr_sdk::nips::nip44;
use nostr_sdk::prelude::*;
use sqlx::PgPool;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

/// Admits the first `limit` signatures of the one person in this process.
struct TestBudget(AtomicU32);

/// Admit everything, but only after the grants of the expiry test have expired.
static SLOW: AtomicBool = AtomicBool::new(false);
const SLOW_ANSWER: Duration = Duration::from_millis(600);

#[async_trait]
impl SigningBudget for TestBudget {
    async fn take(&self, _: i64, _: &str, limit: NonZeroU32) -> Result<Admission, String> {
        if SLOW.load(Ordering::SeqCst) {
            tokio::time::sleep(SLOW_ANSWER).await;
            return Ok(Admission::Admitted);
        }
        if self.0.fetch_add(1, Ordering::SeqCst) < limit.get() {
            Ok(Admission::Admitted)
        } else {
            Ok(Admission::Exhausted { retry_after: 9 })
        }
    }
}

async fn oauth_handler(pool: &PgPool, user: &Keys, client: &Keys) -> Nip46Handler {
    let bunker = Keys::generate();
    sqlx::query(
        "INSERT INTO users (pubkey, tenant_id, created_at, updated_at) VALUES ($1, 1, NOW(), NOW())",
    )
    .bind(user.public_key().to_hex())
    .execute(pool)
    .await
    .unwrap();
    let id: i32 = sqlx::query_scalar(
        "INSERT INTO oauth_authorizations
         (user_pubkey, redirect_origin, client_id, bunker_public_key, secret_hash, relays,
          tenant_id, connected_client_pubkey, verified_client_pubkey, connected_at,
          handle_expires_at, created_at, updated_at)
         VALUES ($1, $2, 'Signing rate test', $3, 'hash', '[]', 1, $4, $4, NOW(),
                 NOW() + INTERVAL '30 days', NOW(), NOW())
         RETURNING id",
    )
    .bind(user.public_key().to_hex())
    .bind(format!(
        "https://signing-rate-{}.example.com",
        Uuid::new_v4()
    ))
    .bind(bunker.public_key().to_hex())
    .bind(client.public_key().to_hex())
    .fetch_one(pool)
    .await
    .unwrap();
    Nip46Handler::new_for_test(
        bunker,
        user.clone(),
        "hash".to_string(),
        id,
        1,
        true,
        pool.clone(),
    )
}

/// Send `sign_event` as the client does and return the decrypted answer.
async fn sign_over_nip46(
    handler: &Nip46Handler,
    client: &Keys,
    event: &UnsignedEvent,
) -> serde_json::Value {
    let request = serde_json::json!({
        "id": "req",
        "method": "sign_event",
        "params": [serde_json::to_string(event).unwrap()],
    });
    let response = handler
        .build_nip46_response_event(
            "sign_event",
            &request,
            &request["id"],
            &client.public_key().to_hex(),
            client.public_key(),
            EventId::all_zeros(),
            true,
        )
        .await
        .expect("a refusal is an answer, not a relay timeout");
    let body = nip44::decrypt(
        client.secret_key(),
        &handler.bunker_public_key(),
        &response.content,
    )
    .unwrap();
    serde_json::from_str(&body).unwrap()
}

#[tokio::test]
async fn nip46_and_direct_signing_share_the_budget_and_answer_rate_limited() {
    std::env::set_var("SIGNATURE_AUDIT", "on");
    signing_rate::install(
        NonZeroU32::new(2).unwrap(),
        Arc::new(TestBudget(AtomicU32::new(0))),
    )
    .unwrap();
    let pool = PgPool::connect(&std::env::var("DATABASE_URL").expect("DATABASE_URL"))
        .await
        .unwrap();
    let (user, client) = (Keys::generate(), Keys::generate());
    let handler = oauth_handler(&pool, &user, &client).await;
    let event = EventBuilder::text_note("hello").build(user.public_key());

    assert!(sign_over_nip46(&handler, &client, &event).await["result"].is_string());
    handler.sign_event_direct(event.clone()).await.unwrap();

    let refused = sign_over_nip46(&handler, &client, &event).await;
    assert_eq!(
        refused,
        serde_json::json!({ "id": "req", "error": "rate_limited" })
    );
    // The HTTP route reads the core error out of the box to answer 429.
    let direct = handler.sign_event_direct(event).await.unwrap_err();
    assert_eq!(
        direct.downcast_ref::<SigningRateError>(),
        Some(&SigningRateError::Limited { retry_after: 9 })
    );

    let rows: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT outcome, reason FROM signature_events WHERE user_pubkey = $1 ORDER BY id",
    )
    .bind(user.public_key().to_hex())
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        rows,
        vec![
            ("signed".to_string(), None),
            ("refused".to_string(), Some("rate_limited".to_string())),
        ]
    );

    // A grant that expires while the store takes its time signs nothing.
    SLOW.store(true, Ordering::SeqCst);
    let event = EventBuilder::text_note("too late").build(user.public_key());
    let expiring =
        |handler: Nip46Handler| handler.with_expires_at(Some(chrono::Utc::now() + SLOW_ANSWER / 2));
    let handler = expiring(handler);
    let refused = sign_over_nip46(&handler, &client, &event).await;
    assert_eq!(
        refused["error"],
        "Permission denied: Authorization has expired"
    );
    let direct = expiring(handler).sign_event_direct(event).await;
    assert_eq!(
        direct.unwrap_err().to_string(),
        "Permission denied: Authorization has expired"
    );
}
