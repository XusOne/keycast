#![cfg(feature = "integration-tests")]

// ABOUTME: Integration tests for OAUTH_DPOP at the token endpoint (RFC 9449 §5).
// ABOUTME: Which key a grant's access and refresh tokens are bound to, and what is refused.

mod common;

use axum::{extract::State, http::StatusCode, response::IntoResponse};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{Duration, Utc};
use keycast_api::{
    api::http::oauth,
    ucan_auth::{dpop::jwk_thumbprint, TokenProof},
};
use keycast_core::{oauth_dpop::DpopBinding, types::refresh_token::hash_refresh_token};
use nostr_sdk::Keys;
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

const CLIENT_ID: &str = "dpop-test-client";
const REDIRECT_URI: &str = "https://dpop.test.example/callback";
const TOKEN_URL: &str = "https://keycast.test.example/api/oauth/token";

/// A client's DPoP key.
struct ClientKey(SigningKey);

impl ClientKey {
    fn new() -> Self {
        Self(SigningKey::random(&mut rand::rngs::OsRng))
    }

    fn jwk(&self) -> Value {
        let point = self.0.verifying_key().to_encoded_point(false);
        json!({
            "kty": "EC",
            "crv": "P-256",
            "x": URL_SAFE_NO_PAD.encode(point.x().expect("x")),
            "y": URL_SAFE_NO_PAD.encode(point.y().expect("y")),
        })
    }

    fn thumbprint(&self) -> String {
        jwk_thumbprint(self.jwk().as_object().expect("object")).expect("thumbprint")
    }

    fn proof(&self, url: &str) -> String {
        let part = |value: Value| URL_SAFE_NO_PAD.encode(value.to_string());
        let input = format!(
            "{}.{}",
            part(json!({ "typ": "dpop+jwt", "alg": "ES256", "jwk": self.jwk() })),
            part(json!({
                "htm": "POST",
                "htu": url,
                "iat": Utc::now().timestamp(),
                "jti": Uuid::new_v4().to_string(),
            })),
        );
        let signature: Signature = self.0.sign(input.as_bytes());
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
    }
}

/// A token request's proof under a setting; `None` sends none.
fn proof(setting: DpopBinding, value: Option<String>) -> TokenProof {
    let mut proof = TokenProof {
        setting,
        url: TOKEN_URL.to_string(),
        ..TokenProof::default()
    };
    if let Some(value) = value {
        proof
            .headers
            .insert("DPoP", value.parse().expect("header value"));
    }
    proof
}

async fn setup_pool() -> PgPool {
    common::assert_test_database_url();
    std::env::set_var("BUNKER_RELAYS", "wss://relay.test.example");
    // No Redis here: used proofs are remembered in this process.
    std::env::set_var("DPOP_REPLAY_FAIL_OPEN", "true");
    common::setup_test_db().await
}

/// A person with a key, and an authorization code for the test client.
async fn issue_code(pool: &PgPool) -> String {
    let keys = Keys::generate();
    let pubkey = keys.public_key().to_hex();
    sqlx::query(
        "INSERT INTO users (pubkey, tenant_id, created_at, updated_at) VALUES ($1, 1, NOW(), NOW())",
    )
    .bind(&pubkey)
    .execute(pool)
    .await
    .expect("user");
    sqlx::query(
        "INSERT INTO personal_keys (user_pubkey, encrypted_secret_key, tenant_id, created_at, updated_at)
         VALUES ($1, $2, 1, NOW(), NOW())",
    )
    .bind(&pubkey)
    .bind(keys.secret_key().to_secret_bytes().as_ref())
    .execute(pool)
    .await
    .expect("personal key");
    let code = format!("code-{}", Uuid::new_v4());
    sqlx::query(
        "INSERT INTO oauth_codes (code, user_pubkey, client_id, redirect_uri, scope, expires_at, tenant_id, created_at)
         VALUES ($1, $2, $3, $4, 'policy:social', $5, 1, NOW())",
    )
    .bind(&code)
    .bind(&pubkey)
    .bind(CLIENT_ID)
    .bind(REDIRECT_URI)
    .bind(Utc::now() + Duration::minutes(10))
    .execute(pool)
    .await
    .expect("code");
    code
}

/// One request at the token endpoint: its status and body.
async fn token(
    pool: &PgPool,
    proof: TokenProof,
    code: Option<&str>,
    refresh_token: Option<&str>,
) -> (StatusCode, Value) {
    let (auth_state, producer) = common::create_test_auth_state(pool.clone());
    let grant = if code.is_some() {
        "authorization_code"
    } else {
        "refresh_token"
    };
    let response = oauth::token(
        common::test_tenant(),
        State(auth_state),
        axum::Extension(common::test_email_sender()),
        proof,
        oauth::TokenRequestBody(oauth::TokenRequest {
            grant_type: Some(grant.to_string()),
            code: code.map(str::to_string),
            client_id: CLIENT_ID.to_string(),
            redirect_uri: code.map(|_| REDIRECT_URI.to_string()),
            code_verifier: None,
            refresh_token: refresh_token.map(str::to_string),
            device_code: None,
        }),
    )
    .await
    .unwrap_or_else(IntoResponse::into_response);
    producer.abort();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    (status, serde_json::from_slice(&body).expect("JSON"))
}

async fn exchange(pool: &PgPool, proof: TokenProof, code: &str) -> (StatusCode, Value) {
    token(pool, proof, Some(code), None).await
}

async fn refresh(pool: &PgPool, proof: TokenProof, refresh_token: &str) -> (StatusCode, Value) {
    token(pool, proof, None, Some(refresh_token)).await
}

/// The access token's `cnf.jkt`.
fn bound_key(body: &Value) -> Option<String> {
    let token = body["access_token"].as_str().expect("access token");
    let ucan = ucan::Ucan::try_from_token_string(token).expect("UCAN");
    keycast_api::ucan_auth::extract_cnf_jkt_from_ucan(&ucan)
}

fn refresh_token(body: &Value) -> &str {
    body["refresh_token"].as_str().expect("refresh token")
}

async fn consumed(pool: &PgPool, refresh_token: &str) -> bool {
    sqlx::query_scalar(
        "SELECT consumed_at IS NOT NULL FROM oauth_refresh_tokens WHERE token_hash = $1",
    )
    .bind(hash_refresh_token(refresh_token))
    .fetch_one(pool)
    .await
    .expect("refresh token row")
}

#[tokio::test]
async fn off_ignores_a_proof_and_issues_bearer_tokens() {
    let pool = setup_pool().await;
    let code = issue_code(&pool).await;
    let sent = proof(DpopBinding::Off, Some("not a proof".to_string()));
    let (status, body) = exchange(&pool, sent, &code).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["token_type"], "Bearer");
    assert_eq!(bound_key(&body), None);
}

#[tokio::test]
async fn on_binds_both_tokens_to_the_proofs_key_through_a_refresh() {
    let pool = setup_pool().await;
    let key = ClientKey::new();
    let code = issue_code(&pool).await;
    let sent = proof(DpopBinding::On, Some(key.proof(TOKEN_URL)));
    let (status, body) = exchange(&pool, sent, &code).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["token_type"], "DPoP");
    assert_eq!(bound_key(&body), Some(key.thumbprint()));

    let first = refresh_token(&body);
    let sent = proof(DpopBinding::On, Some(key.proof(TOKEN_URL)));
    let (status, body) = refresh(&pool, sent, first).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["token_type"], "DPoP");
    assert_eq!(bound_key(&body), Some(key.thumbprint()));
}

#[tokio::test]
async fn on_issues_bearer_tokens_to_a_client_without_a_proof() {
    let pool = setup_pool().await;
    let code = issue_code(&pool).await;
    let (status, body) = exchange(&pool, proof(DpopBinding::On, None), &code).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["token_type"], "Bearer");
    let (status, body) = refresh(&pool, proof(DpopBinding::On, None), refresh_token(&body)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(bound_key(&body), None);
}

/// A bound refresh token needs its own key under every setting, and a refusal does not spend it.
#[tokio::test]
async fn a_bound_refresh_token_works_with_its_own_key_only() {
    let pool = setup_pool().await;
    let (key, other) = (ClientKey::new(), ClientKey::new());
    let code = issue_code(&pool).await;
    let sent = proof(DpopBinding::Required, Some(key.proof(TOKEN_URL)));
    let (_, body) = exchange(&pool, sent, &code).await;
    let bound = refresh_token(&body);

    for setting in [DpopBinding::Off, DpopBinding::On, DpopBinding::Required] {
        let (status, body) = refresh(&pool, proof(setting, None), bound).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid_dpop_proof", "{setting:?}");

        let sent = proof(setting, Some(other.proof(TOKEN_URL)));
        let (status, body) = refresh(&pool, sent, bound).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid_grant", "{setting:?}");
    }
    assert!(!consumed(&pool, bound).await);

    let sent = proof(DpopBinding::Off, Some(key.proof(TOKEN_URL)));
    let (status, body) = refresh(&pool, sent, bound).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(bound_key(&body), Some(key.thumbprint()));
}

/// No proof, one for another URL and a used one are refused; the code is still good afterwards.
#[tokio::test]
async fn required_refuses_a_request_without_a_valid_proof_and_keeps_the_code() {
    let pool = setup_pool().await;
    let key = ClientKey::new();
    let code = issue_code(&pool).await;
    let used = key.proof(TOKEN_URL);
    let sent = proof(DpopBinding::Required, Some(used.clone()));
    let other_code = issue_code(&pool).await;
    assert_eq!(exchange(&pool, sent, &other_code).await.0, StatusCode::OK);

    let elsewhere = key.proof("https://keycast.test.example/api/nostr");
    for refused in [None, Some(elsewhere), Some(used), Some("x".to_string())] {
        let (status, body) = exchange(&pool, proof(DpopBinding::Required, refused), &code).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid_dpop_proof");
    }
    let mut twice = proof(DpopBinding::Required, Some(key.proof(TOKEN_URL)));
    let second = key.proof(TOKEN_URL).parse().expect("header value");
    twice.headers.append("DPoP", second);
    let (_, body) = exchange(&pool, twice, &code).await;
    assert_eq!(body["error"], "invalid_dpop_proof");

    let sent = proof(DpopBinding::Required, Some(key.proof(TOKEN_URL)));
    let (status, body) = exchange(&pool, sent, &code).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// Under `required`, a refresh token from before the setting cannot be bound to a new key.
#[tokio::test]
async fn required_refuses_an_unbound_refresh_token() {
    let pool = setup_pool().await;
    let code = issue_code(&pool).await;
    let (_, body) = exchange(&pool, proof(DpopBinding::Off, None), &code).await;
    let unbound = refresh_token(&body);
    let sent = proof(
        DpopBinding::Required,
        Some(ClientKey::new().proof(TOKEN_URL)),
    );
    let (status, body) = refresh(&pool, sent, unbound).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_grant");
    assert!(!consumed(&pool, unbound).await);
}
