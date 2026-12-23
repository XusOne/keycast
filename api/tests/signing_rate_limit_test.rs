#![cfg(feature = "integration-tests")]

// ABOUTME: The per-person signing rate limit on the HTTP signing routes
// ABOUTME: One budget for every method and route, refused as rate_limited, audited and counted

mod common;

use async_trait::async_trait;
use axum::{body::to_bytes, extract::State, http::HeaderMap, response::IntoResponse, Json};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use keycast_api::api::http::{
    auth::{sign_event, SignEventRequest},
    nostr_rpc::{nostr_rpc, NostrRpcRequest},
    routes::AuthState,
};
use keycast_api::handlers::http_rpc_handler::{HandlerError, HttpRpcHandler};
use keycast_api::ucan_auth::{nostr_pubkey_to_did, NostrKeyMaterial};
use keycast_core::metrics::METRICS;
use keycast_core::signing_rate::{self, Admission, SigningBudget};
use keycast_core::signing_session::SigningSession;
use nostr_sdk::prelude::*;
use serde_json::{json, Value};
use serial_test::serial;
use sqlx::PgPool;
use std::collections::HashMap;
use std::num::NonZeroU32;
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::time::Duration;
use ucan::builder::UcanBuilder;
use uuid::Uuid;

/// Signatures left per person; `None` is a store that does not answer.
static LEFT: LazyLock<Mutex<HashMap<String, Option<u32>>>> = LazyLock::new(Mutex::default);

/// This key's signatures are admitted, but only after its grant has expired.
static SLOW: OnceLock<String> = OnceLock::new();
const SLOW_ANSWER: Duration = Duration::from_millis(600);

struct TestBudget;

#[async_trait]
impl SigningBudget for TestBudget {
    async fn take(
        &self,
        tenant_id: i64,
        user_pubkey: &str,
        _limit: NonZeroU32,
    ) -> Result<Admission, String> {
        assert_eq!(tenant_id, 1, "the budget is the tenant's");
        if SLOW.get().is_some_and(|slow| slow == user_pubkey) {
            tokio::time::sleep(SLOW_ANSWER).await;
            return Ok(Admission::Admitted);
        }
        match LEFT.lock().unwrap().get_mut(user_pubkey) {
            Some(Some(0)) => Ok(Admission::Exhausted { retry_after: 17 }),
            Some(Some(left)) => {
                *left -= 1;
                Ok(Admission::Admitted)
            }
            _ => Err("test store is down".to_string()),
        }
    }
}

struct Person {
    keys: Keys,
    state: AuthState,
    token: String,
    pool: PgPool,
}

/// Installed once per process; every later call finds it there.
fn install_budget() {
    let _ = signing_rate::install(NonZeroU32::new(60).unwrap(), Arc::new(TestBudget));
}

/// A person with `left` signatures and a grant whose policy allows kinds 0, 1 and 13.
async fn person(left: Option<u32>) -> Person {
    std::env::set_var("SIGNATURE_AUDIT", "on");
    install_budget();

    let pool = common::setup_test_db().await;
    let (state, _producer) = common::create_test_auth_state(pool.clone());
    let keys = Keys::generate();
    let pubkey = keys.public_key().to_hex();
    LEFT.lock().unwrap().insert(pubkey.clone(), left);

    sqlx::query(
        "INSERT INTO users (pubkey, tenant_id, created_at, updated_at) VALUES ($1, 1, NOW(), NOW())",
    )
    .bind(&pubkey)
    .execute(&pool)
    .await
    .unwrap();
    let secret = state
        .state
        .key_manager
        .encrypt(&keys.secret_key().secret_bytes())
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO personal_keys (user_pubkey, encrypted_secret_key, tenant_id) VALUES ($1, $2, 1)",
    )
    .bind(&pubkey)
    .bind(&secret)
    .execute(&pool)
    .await
    .unwrap();

    let policy_id: i32 = sqlx::query_scalar(
        "WITH policy AS (INSERT INTO policies (name, created_at, updated_at)
             VALUES ($1, NOW(), NOW()) RETURNING id),
         permission AS (INSERT INTO permissions (identifier, config, created_at, updated_at)
             VALUES ('allowed_kinds', '{\"allowed_kinds\":[0,1,13]}', NOW(), NOW()) RETURNING id)
         INSERT INTO policy_permissions (policy_id, permission_id, created_at, updated_at)
         SELECT policy.id, permission.id, NOW(), NOW() FROM policy, permission
         RETURNING policy_id",
    )
    .bind(format!("Signing rate {}", Uuid::new_v4()))
    .fetch_one(&pool)
    .await
    .unwrap();
    let origin = format!("https://signing-rate-{}.example.com", Uuid::new_v4());
    let bunker = Keys::generate().public_key().to_hex();
    sqlx::query(
        "INSERT INTO oauth_authorizations
         (user_pubkey, redirect_origin, bunker_public_key, secret_hash, relays, policy_id,
          tenant_id, authorization_handle, handle_expires_at, created_at, updated_at)
         VALUES ($1, $2, $3, 'test_hash', '[]', $4, 1, $5, NOW() + INTERVAL '30 days', NOW(), NOW())",
    )
    .bind(&pubkey)
    .bind(&origin)
    .bind(&bunker)
    .bind(policy_id)
    .bind(hex::encode(rand::random::<[u8; 32]>()))
    .execute(&pool)
    .await
    .unwrap();

    let token = UcanBuilder::default()
        .issued_by(&NostrKeyMaterial::from_keys(keys.clone()))
        .for_audience(&nostr_pubkey_to_did(&keys.public_key()))
        .with_lifetime(3600)
        .with_fact(json!({
            "tenant_id": 1,
            "email": "signing-rate@example.com",
            "redirect_origin": origin,
            "bunker_pubkey": bunker,
        }))
        .build()
        .unwrap()
        .sign()
        .await
        .unwrap()
        .encode()
        .unwrap();
    Person {
        keys,
        state,
        token,
        pool,
    }
}

/// Status, `Retry-After` and body of an answer.
async fn answer(response: axum::response::Response) -> (u16, Option<String>, Value) {
    let status = response.status().as_u16();
    let retry_after = response
        .headers()
        .get("retry-after")
        .map(|value| value.to_str().unwrap().to_string());
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, retry_after, serde_json::from_slice(&body).unwrap())
}

impl Person {
    fn headers(&self) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            "Authorization",
            format!("Bearer {}", self.token).parse().unwrap(),
        );
        headers
    }

    fn event(&self, kind: u16) -> UnsignedEvent {
        EventBuilder::new(Kind::from(kind), "hello").build(self.keys.public_key())
    }

    async fn rpc(&self, method: &str, params: Vec<Value>) -> (u16, Option<String>, Value) {
        let request = NostrRpcRequest {
            method: method.to_string(),
            params,
        };
        answer(
            nostr_rpc(
                common::test_tenant(),
                State(self.state.clone()),
                self.headers(),
                Json(request),
            )
            .await
            .into_response(),
        )
        .await
    }

    async fn rpc_sign(&self, kind: u16) -> (u16, Option<String>, Value) {
        let event = serde_json::to_string(&self.event(kind)).unwrap();
        self.rpc("sign_event", vec![Value::String(event)]).await
    }

    async fn rpc_sign_canonical(&self) -> (u16, Option<String>, Value) {
        let payload = json!({
            "version": 1,
            "pubkey": self.keys.public_key().to_hex(),
            "sig_alg": "nostr.secp256k1",
            "created_at": "2026-04-29T00:00:00Z",
            "claims": { "nip05": "creator@example.com" },
            "referenced_assertions": ["c2pa.actions.v2"],
            "hard_binding": { "alg": "sha256", "value": "ab".repeat(32) }
        });
        let payload = STANDARD.encode(payload.to_string());
        self.rpc("sign_canonical", vec![Value::String(payload)])
            .await
    }

    async fn user_sign(&self) -> (u16, Option<String>, Value) {
        let event = serde_json::to_value(self.event(1)).unwrap();
        answer(
            sign_event(
                common::test_tenant(),
                State(self.state.clone()),
                self.headers(),
                Json(SignEventRequest { event }),
            )
            .await
            .into_response(),
        )
        .await
    }

    /// Method, outcome and reason of the person's audit rows, oldest first.
    async fn audit(&self) -> Vec<(String, String, Option<String>)> {
        sqlx::query_as(
            "SELECT method, outcome, reason FROM signature_events WHERE user_pubkey = $1 ORDER BY id",
        )
        .bind(self.keys.public_key().to_hex())
        .fetch_all(&self.pool)
        .await
        .unwrap()
    }
}

fn row(method: &str, outcome: &str, reason: Option<&str>) -> (String, String, Option<String>) {
    (
        method.to_string(),
        outcome.to_string(),
        reason.map(str::to_string),
    )
}

fn count(outcome: &str) -> u64 {
    let series = format!("keycast_signatures_total{{transport=\"http\",outcome=\"{outcome}\"}} ");
    METRICS
        .to_prometheus()
        .lines()
        .find_map(|line| line.strip_prefix(&series))
        .expect("series is always rendered")
        .parse()
        .unwrap()
}

#[tokio::test]
#[serial]
async fn one_budget_covers_every_http_signing_route() {
    let person = person(Some(3)).await;
    let (signed, limited, refused) = (count("signed"), count("rate_limited"), count("refused"));

    // A kind the policy refuses costs nothing.
    assert_eq!(person.rpc_sign(4).await.0, 403);
    assert_eq!(person.rpc_sign(1).await.0, 200);
    assert_eq!(person.rpc_sign_canonical().await.0, 200);
    assert_eq!(person.user_sign().await.0, 200);

    let retry = Some("17".to_string());
    let (status, retry_after, body) = person.rpc_sign(1).await;
    assert_eq!((status, &retry_after), (429, &retry));
    assert_eq!(body, json!({ "error": "rate_limited" }));
    let (status, retry_after, body) = person.rpc_sign_canonical().await;
    assert_eq!((status, &retry_after), (429, &retry));
    assert_eq!(body, json!({ "error": "rate_limited" }));
    let (status, retry_after, body) = person.user_sign().await;
    assert_eq!((status, &retry_after), (429, &retry));
    assert_eq!(body["error"], "rate_limited");

    // Reading the public key is not a signature.
    assert_eq!(person.rpc("get_public_key", vec![]).await.0, 200);

    assert_eq!(count("signed") - signed, 3);
    assert_eq!(count("rate_limited") - limited, 3);
    assert_eq!(count("refused") - refused, 1);
    assert_eq!(
        person.audit().await,
        vec![
            row("sign_event", "refused", Some("permission_denied")),
            row("sign_event", "signed", None),
            row("sign_canonical", "signed", None),
            row("sign_event", "refused", Some("rate_limited")),
            row("sign_canonical", "refused", Some("rate_limited")),
        ]
    );
}

#[tokio::test]
#[serial]
async fn each_gift_wrap_spends_one_and_the_rest_are_refused_in_their_slots() {
    let person = person(Some(2)).await;
    let rumor =
        EventBuilder::new(Kind::PrivateDirectMessage, "hello").build(person.keys.public_key());
    let recipients: Vec<String> = (0..4)
        .map(|_| Keys::generate().public_key().to_hex())
        .collect();

    let (status, _, body) = person
        .rpc("nip17_wrap_batch", vec![json!(rumor), json!(recipients)])
        .await;

    assert_eq!(status, 200, "{body}");
    let slots = body["result"].as_array().unwrap();
    assert_eq!(slots.len(), 4);
    assert!(slots[..2].iter().all(|slot| slot["gift_wrap"].is_object()));
    assert!(slots[2..]
        .iter()
        .all(|slot| *slot == json!({ "error": "rate_limited" })));
    assert_eq!(
        person.audit().await,
        vec![
            row("nip17_wrap", "signed", None),
            row("nip17_wrap", "signed", None),
            row("nip17_wrap", "refused", Some("rate_limited")),
            row("nip17_wrap", "refused", Some("rate_limited")),
        ]
    );
}

#[tokio::test]
#[serial]
async fn a_store_that_does_not_answer_signs_nothing() {
    let person = person(None).await;
    let unavailable = count("rate_unavailable");
    for (status, _, body) in [person.rpc_sign(1).await, person.user_sign().await] {
        assert_eq!(status, 503, "{body}");
        assert_eq!(body["error"], "signing rate limit unavailable");
    }
    assert_eq!(count("rate_unavailable") - unavailable, 2);
    assert_eq!(person.audit().await, vec![]);
}

#[tokio::test]
#[serial]
async fn a_grant_that_expires_while_the_store_answers_signs_nothing() {
    install_budget();
    let keys = Keys::generate();
    let event = EventBuilder::text_note("too late").build(keys.public_key());
    SLOW.set(keys.public_key().to_hex()).unwrap();
    let handler = HttpRpcHandler::new(
        Arc::new(SigningSession::new(keys)),
        1,
        1,
        Some(chrono::Utc::now() + SLOW_ANSWER / 2),
        None,
        vec![],
        true,
        [0; 32],
        [1; 32],
        None,
    );
    assert!(handler.is_valid());
    assert!(matches!(
        handler.sign_event(event).await,
        Err(HandlerError::AuthorizationInvalid)
    ));
}
