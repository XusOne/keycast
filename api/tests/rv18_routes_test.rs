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
async fn rv18_binding_holds_on_every_token_route() {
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
    let approve = json!({"client_id":"rv","redirect_uri":"https://app.example/cb","scope":"policy:social","approved":true}).to_string();
    let connect = format!(
        "client_pubkey={}&relay=wss://relay.test.example&secret=abcdefgh&approved=true",
        Keys::generate().public_key().to_hex()
    );
    // (method, path, content-type, body)
    let reqs: Vec<(&str, &str, &str, String)> = vec![
        ("GET", "/user/account", "", String::new()),
        ("GET", "/user/pubkey", "", String::new()),
        ("GET", "/user/sessions", "", String::new()),
        ("GET", "/teams", "", String::new()),
        ("GET", "/oauth/auth-status", "", String::new()),
        ("POST", "/oauth/authorize", "application/json", approve),
        (
            "POST",
            "/oauth/connect",
            "application/x-www-form-urlencoded",
            connect,
        ),
    ];

    for (label, bound) in [("UNBOUND control", false), ("BOUND no proof", true)] {
        let tok = mk(bound, true).await;
        for (m, p, ct, b) in &reqs {
            for (src, hs) in [
                ("bearer", vec![("authorization", format!("Bearer {tok}"))]),
                ("cookie", vec![("cookie", format!("keycast_session={tok}"))]),
                (
                    "cookie+other-scheme",
                    vec![
                        ("authorization", "Basic eDp5".to_string()),
                        ("cookie", format!("keycast_session={tok}")),
                    ],
                ),
            ] {
                let mut r = Request::builder()
                    .method(*m)
                    .uri(*p)
                    .header("host", "localhost")
                    .header("content-type", *ct);
                for (k, v) in hs {
                    r = r.header(k, v);
                }
                let res = app
                    .clone()
                    .oneshot(r.body(Body::from(b.clone())).unwrap())
                    .await
                    .unwrap();
                let s = res.status().as_u16();
                let bd = axum::body::to_bytes(res.into_body(), 100_000)
                    .await
                    .unwrap();
                let t = String::from_utf8_lossy(&bd).to_string();
                let at = format!("{label} {m} {p} via {src} -> {s} {t}");

                if bound {
                    // A key-bound token with no proof must never authenticate, by any route or
                    // source. This is the whole point of the binding.
                    match *p {
                        "/oauth/auth-status" => assert!(
                            !t.contains("\"authenticated\":true"),
                            "bound token authenticated at auth-status: {at}"
                        ),
                        "/oauth/authorize" => assert!(
                            !t.contains("\"code\""),
                            "bound token minted an authorization code: {at}"
                        ),
                        _ => assert!((400..500).contains(&s), "bound token was not refused: {at}"),
                    }
                } else if src == "bearer"
                    && matches!(*p, "/user/account" | "/user/pubkey" | "/user/sessions")
                {
                    // The control: a valid unbound token still works (OAUTH_DPOP is off), so the
                    // refusals above are the binding at work, not the routes being broken.
                    assert_eq!(s, 200, "unbound control did not authenticate: {at}");
                }
            }
        }
    }

    // The proof itself: another key's proof and a replayed proof are refused; the right one works.
    // Covers the shared-helper routes (via the layer) and the UcanAuth route (/teams), under both
    // the Bearer and DPoP schemes.
    let tok = mk(true, true).await;
    for (m, p) in [
        ("GET", "/user/account"),
        ("GET", "/user/sessions"),
        ("GET", "/teams"),
    ] {
        for scheme in ["Bearer", "DPoP"] {
            let url = format!("http://localhost{p}");
            let pr = proof(&key, m, &url);
            let other = proof(&SigningKey::random(&mut rand::rngs::OsRng), m, &url);
            let send = |dpop: String| {
                let app = app.clone();
                let tok = tok.clone();
                async move {
                    let r = Request::builder()
                        .method(m)
                        .uri(p)
                        .header("host", "localhost")
                        .header("authorization", format!("{scheme} {tok}"))
                        .header("dpop", dpop)
                        .body(Body::empty())
                        .unwrap();
                    app.oneshot(r).await.unwrap().status().as_u16()
                }
            };
            let other_status = send(other).await;
            let right_status = send(pr.clone()).await;
            let replay_status = send(pr).await;
            assert_eq!(
                other_status, 401,
                "another key's proof accepted: {scheme} {m} {p}"
            );
            assert_eq!(
                right_status, 200,
                "the right proof was not accepted: {scheme} {m} {p}"
            );
            assert!(
                (400..500).contains(&replay_status),
                "a replayed proof was accepted: {scheme} {m} {p} -> {replay_status}"
            );
        }
    }
}
