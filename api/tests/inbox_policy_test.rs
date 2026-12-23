#![cfg(feature = "integration-tests")]

// ABOUTME: The inbox policy end to end over the real routes: seeded by its script, one grant
// ABOUTME: per organization, channel lists set by the service, signatures asked by the client

mod common;

use axum::{body::Body, http::Request, Router};
use http_body_util::BodyExt;
use keycast_api::{
    api::{http::routes::api_routes, tenant::Tenant},
    email_delivery::EmailDeliveryService,
    email_service::DevEmailSender,
    state::KEYCAST_STATE,
    ucan_auth::{nostr_pubkey_to_did, NostrKeyMaterial},
};
use nostr_sdk::prelude::*;
use serde_json::{json, Value};
use sqlx::{postgres::PgPoolOptions, PgPool};
use std::sync::Arc;
use tower::ServiceExt;
use tower_http::cors::CorsLayer;
use ucan::builder::UcanBuilder;
use uuid::Uuid;

const SERVICE_TOKEN: &str = "grant-revocation-token-for-inbox-test";
const RELAY_1: &str = "wss://one.example.org";
const RELAY_2: &str = "wss://two.example.org";
const IDENTITY: &str = "https://id.example.org";

struct Inbox {
    app: Router,
    pool: PgPool,
    keys: Keys,
    policy_id: i32,
}

/// Run the operator's script as `psql` would, with its variables filled in.
async fn seed_policy(pool: &PgPool) -> i32 {
    let relays = json!({ "org-1": [RELAY_1], "org-2": [RELAY_2] });
    let script = include_str!("../../scripts/policies/inbox.sql")
        .replace(":'relays'", &format!("'{relays}'"))
        .replace(":'everywhere'", &format!("'[\"{IDENTITY}\"]'"));
    sqlx::raw_sql(&script).execute(pool).await.unwrap();
    sqlx::query_scalar("SELECT id FROM policies WHERE slug = 'inbox'")
        .fetch_one(pool)
        .await
        .unwrap()
}

impl Inbox {
    async fn start() -> Self {
        std::env::set_var("KEYCAST_GRANT_REVOCATION_SERVICE_TOKEN", SERVICE_TOKEN);
        std::env::set_var("REQUIRE_AUTHORIZATION_POLICY", "on");
        let pool = common::setup_test_db().await;
        // Twice: a second run replaces the permissions instead of adding to them.
        seed_policy(&pool).await;
        let policy_id = seed_policy(&pool).await;

        // One connection for the server: a handler that needed a second one while holding it
        // would time out.
        let server_pool = PgPoolOptions::new()
            .max_connections(1)
            .connect_with(pool.connect_options().as_ref().clone())
            .await
            .unwrap();
        let (auth_state, _producer) = common::create_test_auth_state(server_pool.clone());
        let tenant = Tenant {
            id: 1,
            domain: "localhost".to_string(),
            name: "Test Tenant".to_string(),
            settings: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        };
        auth_state
            .state
            .tenant_cache
            .insert("localhost".to_string(), Arc::new(tenant))
            .await;
        KEYCAST_STATE
            .set(auth_state.state.clone())
            .unwrap_or_else(|_| panic!("one test per process sets the state"));

        let keys = Keys::generate();
        let secret = auth_state
            .state
            .key_manager
            .encrypt(&keys.secret_key().secret_bytes())
            .await
            .unwrap();
        let pubkey = keys.public_key().to_hex();
        sqlx::query(
            "INSERT INTO users (pubkey, tenant_id, created_at, updated_at)
             VALUES ($1, 1, NOW(), NOW())",
        )
        .bind(&pubkey)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO personal_keys (user_pubkey, encrypted_secret_key, tenant_id)
             VALUES ($1, $2, 1)",
        )
        .bind(&pubkey)
        .bind(secret)
        .execute(&pool)
        .await
        .unwrap();
        let app = api_routes(
            server_pool,
            auth_state.state,
            EmailDeliveryService::unrestricted_for_tests(Arc::new(DevEmailSender::new())),
            CorsLayer::permissive(),
            CorsLayer::permissive(),
            None,
        );
        Self {
            app,
            pool,
            keys,
            policy_id,
        }
    }

    /// A grant made in `org`, as its access token.
    async fn grant(&self, org: Option<&str>) -> String {
        let origin = format!("https://inbox-{}.example.com", Uuid::new_v4());
        let bunker = Keys::generate().public_key().to_hex();
        sqlx::query(
            "INSERT INTO oauth_authorizations
             (user_pubkey, redirect_origin, bunker_public_key, secret_hash, relays, policy_id,
              tenant_id, authorization_handle, handle_expires_at, org, created_at, updated_at)
             VALUES ($1, $2, $3, 'hash', '[]', $4, 1, $5, NOW() + INTERVAL '30 days', $6, NOW(), NOW())",
        )
        .bind(self.keys.public_key().to_hex())
        .bind(&origin)
        .bind(&bunker)
        .bind(self.policy_id)
        .bind(hex::encode(rand::random::<[u8; 32]>()))
        .bind(org)
        .execute(&self.pool)
        .await
        .unwrap();
        UcanBuilder::default()
            .issued_by(&NostrKeyMaterial::from_keys(self.keys.clone()))
            .for_audience(&nostr_pubkey_to_did(&self.keys.public_key()))
            .with_lifetime(3600)
            .with_fact(json!({
                "tenant_id": 1,
                "email": "inbox@example.com",
                "redirect_origin": origin,
                "bunker_pubkey": bunker,
            }))
            .build()
            .unwrap()
            .sign()
            .await
            .unwrap()
            .encode()
            .unwrap()
    }

    async fn call(&self, method: &str, path: &str, bearer: &str, body: Value) -> (u16, Value) {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("host", "localhost")
            .header("authorization", format!("Bearer {bearer}"))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status().as_u16();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
        (status, body)
    }

    fn event(&self, kind: u16, tags: &[&[&str]]) -> UnsignedEvent {
        EventBuilder::new(Kind::from(kind), "")
            .tags(tags.iter().map(|tag| Tag::parse(tag.to_vec()).unwrap()))
            .build(self.keys.public_key())
    }

    /// `None` when signed, else the refusal's words after the uniform prefix.
    async fn refusal(&self, grant: &str, kind: u16, tags: &[&[&str]]) -> Option<String> {
        let event = serde_json::to_string(&self.event(kind, tags)).unwrap();
        let body = json!({ "method": "sign_event", "params": [event] });
        let (status, answer) = self.call("POST", "/nostr", grant, body).await;
        if status == 200 {
            let signed: Event = serde_json::from_value(answer["result"].clone()).unwrap();
            signed.verify().unwrap();
            return None;
        }
        assert_eq!(status, 403, "{answer}");
        let words = answer["error"].as_str().unwrap();
        Some(
            words
                .strip_prefix("Operation denied by policy: ")
                .unwrap_or(words)
                .to_string(),
        )
    }

    async fn user_sign(&self, grant: &str, kind: u16, tags: &[&[&str]]) -> u16 {
        let body = json!({ "event": self.event(kind, tags) });
        self.call("POST", "/user/sign", grant, body).await.0
    }

    async fn set_channels(&self, org: &str, revision: i64, channels: Value) -> (u16, Value) {
        let pubkey = self.keys.public_key().to_hex();
        self.call(
            "PUT",
            &format!("/admin/users/{pubkey}/orgs/{org}/channels"),
            SERVICE_TOKEN,
            json!({ "revision": revision, "channels": channels }),
        )
        .await
    }

    async fn encrypt_status(&self, grant: &str, recipient: &PublicKey) -> u16 {
        let body =
            json!({ "method": "nip44_encrypt", "params": [recipient.to_hex(), "read marks"] });
        self.call("POST", "/nostr", grant, body).await.0
    }
}

const NOT_LISTED: &str = "tag h value not allowed";

// One test: the routes read process-wide state, which can be set only once.
#[tokio::test]
async fn a_grant_signs_only_in_the_channels_of_its_person_and_organization() {
    let inbox = Inbox::start().await;
    let (one, two, none) = (
        inbox.grant(Some("org-1")).await,
        inbox.grant(Some("org-2")).await,
        inbox.grant(None).await,
    );
    let refused = |words: &str| Some(words.to_string());

    // Relay sign-in: the grant's own organization's relay, or the shared address.
    assert_eq!(
        inbox.refusal(&one, 22242, &[&["relay", RELAY_1]]).await,
        None
    );
    assert_eq!(
        inbox.refusal(&two, 22242, &[&["relay", RELAY_2]]).await,
        None
    );
    assert_eq!(
        inbox.refusal(&none, 22242, &[&["relay", IDENTITY]]).await,
        None
    );
    for (grant, relay) in [(&one, RELAY_2), (&two, RELAY_1), (&none, RELAY_1)] {
        assert_eq!(
            inbox.refusal(grant, 22242, &[&["relay", relay]]).await,
            refused("tag relay value not allowed")
        );
    }

    // No list yet: no channel.
    assert_eq!(
        inbox.refusal(&one, 9, &[&["h", "room-a"]]).await,
        refused(NOT_LISTED)
    );

    // A list applies to the grant that was already in use, for its organization only.
    assert_eq!(
        inbox
            .set_channels("org-1", 5, json!(["room-a", "room-b"]))
            .await,
        (200, json!({ "applied": true, "revision": 5 }))
    );
    assert_eq!(
        inbox.set_channels("org-2", 1, json!(["room-z"])).await,
        (200, json!({ "applied": true, "revision": 1 }))
    );
    for kind in [9, 11, 1111, 7, 5] {
        assert_eq!(inbox.refusal(&one, kind, &[&["h", "room-a"]]).await, None);
        for tags in [
            &[][..],
            &[&["h", "room-z"][..]],
            &[&["h", "room-a"], &["h", "room-z"]],
        ] {
            assert_eq!(
                inbox.refusal(&one, kind, tags).await,
                refused(NOT_LISTED),
                "kind {kind} {tags:?}"
            );
        }
    }
    assert_eq!(inbox.refusal(&two, 9, &[&["h", "room-z"]]).await, None);
    for grant in [&two, &none] {
        assert_eq!(
            inbox.refusal(grant, 9, &[&["h", "room-a"]]).await,
            refused(NOT_LISTED)
        );
    }

    // The older signing route holds to the same rules.
    assert_eq!(inbox.user_sign(&one, 9, &[&["h", "room-a"]]).await, 200);
    assert_ne!(inbox.user_sign(&two, 9, &[&["h", "room-a"]]).await, 200);
    assert_eq!(
        inbox.user_sign(&one, 22242, &[&["relay", RELAY_1]]).await,
        200
    );
    assert_ne!(
        inbox.user_sign(&one, 22242, &[&["relay", RELAY_2]]).await,
        200
    );

    // Read state, and no other application data.
    let slot = format!("read-state:{}", "0f".repeat(16));
    let (d, t) = (&["d", slot.as_str()][..], &["t", "read-state"][..]);
    assert_eq!(inbox.refusal(&one, 30078, &[d, t]).await, None);
    assert_eq!(
        inbox.refusal(&one, 30078, &[&["d", "settings"], t]).await,
        refused("tag d value not allowed")
    );
    assert_eq!(
        inbox.refusal(&one, 30078, &[d, t, &["h", "room-z"]]).await,
        refused(NOT_LISTED)
    );
    let own = inbox.keys.public_key();
    assert_eq!(inbox.encrypt_status(&one, &own).await, 200);
    let other = Keys::generate().public_key();
    assert_eq!(inbox.encrypt_status(&one, &other).await, 403);

    // Nothing else, even in a listed channel.
    for kind in [0, 1, 3, 13, 9000] {
        assert_eq!(
            inbox.refusal(&one, kind, &[&["h", "room-a"]]).await,
            refused(&format!("kind {kind} not allowed"))
        );
    }

    // A late list changes nothing; the same revision again and an empty list both apply.
    assert_eq!(
        inbox.set_channels("org-1", 4, json!(["room-old"])).await,
        (200, json!({ "applied": false, "revision": 5 }))
    );
    assert_eq!(inbox.refusal(&one, 9, &[&["h", "room-a"]]).await, None);
    assert_eq!(
        inbox.set_channels("org-1", 5, json!(["room-b"])).await.0,
        200
    );
    assert_eq!(
        inbox.refusal(&one, 9, &[&["h", "room-a"]]).await,
        refused(NOT_LISTED)
    );
    assert_eq!(inbox.refusal(&one, 9, &[&["h", "room-b"]]).await, None);
    assert_eq!(
        inbox.set_channels("org-1", 6, json!([])).await,
        (200, json!({ "applied": true, "revision": 6 }))
    );
    assert_eq!(
        inbox.refusal(&one, 9, &[&["h", "room-b"]]).await,
        refused(NOT_LISTED)
    );
    assert_eq!(inbox.refusal(&two, 9, &[&["h", "room-z"]]).await, None);

    // The route: the longest list fits, an organization id may need escaping, and bad calls
    // are refused.
    let longest: Vec<String> = (0..5_000).map(|i| format!("{i:0>512}")).collect();
    assert_eq!(
        inbox.set_channels("org%2F3", 1, json!(longest)).await.0,
        200
    );
    let stored: i32 = sqlx::query_scalar(
        "SELECT cardinality(channels) FROM member_channels WHERE user_pubkey = $1 AND org = 'org/3'",
    )
    .bind(own.to_hex())
    .fetch_one(&inbox.pool)
    .await
    .unwrap();
    assert_eq!(stored, 5_000);
    assert_eq!(inbox.set_channels("org-1", 7, json!([" "])).await.0, 400);
    assert_eq!(inbox.set_channels("%20", 7, json!([])).await.0, 400);
    let path = format!("/admin/users/{}/orgs/org-1/channels", own.to_hex());
    let body = json!({ "revision": 9, "channels": ["room-a"] });
    assert_eq!(inbox.call("PUT", &path, "wrong", body.clone()).await.0, 401);
    // The bearer is checked before the body.
    let bad = json!({ "revision": "9" });
    assert_eq!(inbox.call("PUT", &path, "wrong", bad.clone()).await.0, 401);
    assert_eq!(inbox.call("PUT", &path, SERVICE_TOKEN, bad).await.0, 400);
    // An account that does not exist yet can have a list.
    let path = format!("/admin/users/{}/orgs/org-1/channels", other.to_hex());
    assert_eq!(inbox.call("PUT", &path, SERVICE_TOKEN, body).await.0, 200);

    // Leaving the first organization ends its grant; the second one still signs.
    let path = format!("/admin/users/{}/grants/revoke", own.to_hex());
    let (status, _) = inbox
        .call("POST", &path, SERVICE_TOKEN, json!({ "org": "org-1" }))
        .await;
    assert_eq!(status, 200);
    assert_ne!(
        inbox.user_sign(&one, 22242, &[&["relay", RELAY_1]]).await,
        200
    );
    assert_eq!(inbox.refusal(&two, 9, &[&["h", "room-z"]]).await, None);

    // Deleting the account deletes its lists, and nobody else's.
    keycast_core::repositories::UserRepository::new(inbox.pool.clone())
        .delete_account(&own.to_hex(), 1)
        .await
        .unwrap();
    let left: Vec<String> =
        sqlx::query_scalar("SELECT user_pubkey FROM member_channels WHERE user_pubkey = ANY($1)")
            .bind(vec![own.to_hex(), other.to_hex()])
            .fetch_all(&inbox.pool)
            .await
            .unwrap();
    assert_eq!(left, vec![other.to_hex()]);
}
