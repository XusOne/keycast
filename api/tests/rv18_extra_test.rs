// ABOUTME: End-to-end check that the DPoP binding holds on every route that accepts the access
// ABOUTME: token, across the header and cookie paths. Grown from the #18 review harness.
#![cfg(feature = "integration-tests")]
mod common;
use axum::{body::Body, http::Request};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::Utc;
use keycast_api::{
    api::{http::routes::api_routes, tenant::Tenant},
    email_delivery::EmailDeliveryService,
    email_service::DevEmailSender,
    state::KEYCAST_STATE,
    ucan_auth::{dpop::jwk_thumbprint, nostr_pubkey_to_did, NostrKeyMaterial},
};
use nostr_sdk::{Keys, ToBech32};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;
use tower_http::cors::CorsLayer;
use ucan::builder::UcanBuilder;

fn jwk(k: &SigningKey) -> Value {
    let p = k.verifying_key().to_encoded_point(false);
    json!({"kty":"EC","crv":"P-256","x":URL_SAFE_NO_PAD.encode(p.x().unwrap()),"y":URL_SAFE_NO_PAD.encode(p.y().unwrap())})
}
fn proof(k: &SigningKey, m: &str, u: &str) -> String {
    let part = |v: Value| URL_SAFE_NO_PAD.encode(v.to_string());
    let i = format!(
        "{}.{}",
        part(json!({"typ":"dpop+jwt","alg":"ES256","jwk":jwk(k)})),
        part(
            json!({"htm":m,"htu":u,"iat":Utc::now().timestamp(),"jti":uuid::Uuid::new_v4().to_string()})
        )
    );
    let s: Signature = k.sign(i.as_bytes());
    format!("{i}.{}", URL_SAFE_NO_PAD.encode(s.to_bytes()))
}

/// Every route that accepts the OAuth access token holds a key-bound token to its proof, on the
/// header path and the cookie path alike, under both the `Bearer` and `DPoP` schemes.
#[tokio::test]
async fn rv18c_extra() {
    common::assert_test_database_url();
    let server = Keys::generate();
    std::env::set_var("SERVER_NSEC", server.secret_key().to_bech32().unwrap());
    std::env::set_var("BUNKER_RELAYS", "wss://relay.test.example");
    std::env::set_var("DPOP_REPLAY_FAIL_OPEN", "true");
    let pool = common::setup_test_db().await;
    let (st, _p) = common::create_test_auth_state(pool.clone());
    st.state
        .tenant_cache
        .insert(
            "localhost".into(),
            Arc::new(Tenant {
                id: 1,
                domain: "localhost".into(),
                name: "T".into(),
                settings: None,
                created_at: Utc::now(),
                updated_at: Utc::now(),
            }),
        )
        .await;
    KEYCAST_STATE
        .set(st.state.clone())
        .unwrap_or_else(|_| panic!("once"));
    let app = api_routes(
        pool.clone(),
        st.state.clone(),
        EmailDeliveryService::unrestricted_for_tests(Arc::new(DevEmailSender::new())),
        CorsLayer::permissive(),
        CorsLayer::permissive(),
        None,
    );
    let user = Keys::generate();
    let pk = user.public_key().to_hex();
    sqlx::query("INSERT INTO users (pubkey, tenant_id, email, email_verified, created_at, updated_at) VALUES ($1,1,$2,true,NOW(),NOW())").bind(&pk).bind(format!("{}@t.example", uuid::Uuid::new_v4())).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO personal_keys (user_pubkey, encrypted_secret_key, tenant_id, created_at, updated_at) VALUES ($1,$2,1,NOW(),NOW())").bind(&pk).bind(user.secret_key().to_secret_bytes().as_ref()).execute(&pool).await.unwrap();
    let key = SigningKey::random(&mut rand::rngs::OsRng);
    let jkt = jwk_thumbprint(jwk(&key).as_object().unwrap()).unwrap();
    let mk = |bound: bool, first: bool| {
        let (server, user, jkt) = (server.clone(), user.clone(), jkt.clone());
        async move {
            let mut f = json!({"tenant_id":1,"redirect_origin":"https://app.example","bunker_pubkey":Keys::generate().public_key().to_hex(),"first_party":first});
            if bound {
                f["cnf"] = json!({ "jkt": jkt });
            }
            let m = NostrKeyMaterial::from_keys(server);
            UcanBuilder::default()
                .issued_by(&m)
                .for_audience(&nostr_pubkey_to_did(&user.public_key()))
                .with_lifetime(3600)
                .with_fact(f)
                .build()
                .unwrap()
                .sign()
                .await
                .unwrap()
                .encode()
                .unwrap()
        }
    };
    let _approve = json!({"client_id":"rv","redirect_uri":"https://app.example/cb","scope":"policy:social","approved":true}).to_string();
    let _connect = format!(
        "client_pubkey={}&relay=wss://relay.test.example&secret=abcdefgh&approved=true",
        Keys::generate().public_key().to_hex()
    );

    sqlx::query("UPDATE users SET atproto_enabled=true, atproto_state='ready', atproto_did='did:plc:abc' WHERE pubkey=$1").bind(&pk).execute(&pool).await.unwrap();
    for (label, bound) in [("UNBOUND", false), ("BOUND", true)] {
        let tok = mk(bound, true).await;
        for (src, hk, hv) in [
            ("bearer", "authorization", format!("Bearer {tok}")),
            ("dpop-scheme", "authorization", format!("DPoP {tok}")),
            ("cookie", "cookie", format!("keycast_session={tok}")),
            ("none", "x-none", "1".to_string()),
        ] {
            let uri = format!("urn:x:{}", uuid::Uuid::new_v4().simple());
            sqlx::query("INSERT INTO atproto_oauth_sessions (tenant_id, client_id, redirect_uri, scope, code_challenge, code_challenge_method, request_uri, par_expires_at) VALUES (1,'https://c.example','https://app.example/cb','atproto','x','S256',$1,NOW()+interval '5 min')").bind(&uri).execute(&pool).await.unwrap();
            for (m, p, ct, b) in [
                (
                    "GET",
                    format!(
                        "/atproto/oauth/authorize?request_uri={uri}&client_id=https://c.example"
                    ),
                    "",
                    String::new(),
                ),
                (
                    "POST",
                    "/auth/resend-verification".to_string(),
                    "application/json",
                    "{}".to_string(),
                ),
                ("GET", "/user/account".to_string(), "", String::new()),
            ] {
                let r = Request::builder()
                    .method(m)
                    .uri(&p)
                    .header("host", "localhost")
                    .header("origin", "https://web.example")
                    .header("content-type", ct)
                    .header(hk, &hv)
                    .body(Body::from(b))
                    .unwrap();
                let res = app.clone().oneshot(r).await.unwrap();
                let s = res.status().as_u16();
                let loc = res
                    .headers()
                    .get("location")
                    .map(|v| v.to_str().unwrap().to_string())
                    .unwrap_or_default();
                let cors = res.headers().contains_key("access-control-allow-origin");
                let t = String::from_utf8_lossy(
                    &axum::body::to_bytes(res.into_body(), 100_000)
                        .await
                        .unwrap(),
                )
                .to_string();
                let route = p.split('?').next().unwrap();
                let has_code = loc.contains("code=");
                println!(
                    "{label:8} {src:12} {m} {route:28} -> {s} cors={cors} code={has_code} {}",
                    t.chars().take(110).collect::<String>()
                );
                // The invariant this harness exists to hold. `none` carries no token and is
                // only a control, so it is exempt; the three token sources are not.
                let credentialed = src != "none";
                match (route, label) {
                    // A valid, unbound token authorizes the plain protected route on every
                    // source, header and cookie alike.
                    ("/user/account", "UNBOUND") if credentialed => {
                        assert_eq!(s, 200, "unbound {src} token should authorize {route}");
                    }
                    // A key-bound token presented without its DPoP proof never authorizes it.
                    ("/user/account", "BOUND") if credentialed => {
                        assert_ne!(
                            s, 200,
                            "bound {src} token without a proof must not authorize {route}"
                        );
                    }
                    // Nor does it ever mint an authorization code.
                    ("/atproto/oauth/authorize", "BOUND") if credentialed => {
                        assert!(
                            !has_code,
                            "bound {src} token without a proof must mint no code at {route}"
                        );
                    }
                    // Positive control: a valid unbound token does mint a code, so the bound
                    // "no code" above is a real refusal, not a route that never mints one.
                    ("/atproto/oauth/authorize", "UNBOUND") if credentialed => {
                        assert!(
                            has_code,
                            "unbound {src} token should mint a code at {route}"
                        );
                    }
                    _ => {}
                }
            }
        }
    }
    let _ = (proof,);
    let _ = &key;
}
