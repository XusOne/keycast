#![cfg(feature = "integration-tests")]

// ABOUTME: Permissions that depend on the grant's organization, on the NIP-46 signer
// ABOUTME: A person's channel list and an organization's relays apply to that grant only

use keycast_core::repositories::MemberChannelsRepository;
use keycast_core::signing_handler::SigningHandler;
use keycast_signer::Nip46Handler;
use nostr_sdk::prelude::*;
use sqlx::PgPool;
use uuid::Uuid;

/// A policy with a channel rule for kind 9 and relay rules per organization.
async fn policy(pool: &PgPool) -> i32 {
    sqlx::query_scalar(
        "WITH policy AS (INSERT INTO policies (name) VALUES ($1) RETURNING id),
         permission AS (INSERT INTO permissions (identifier, config) VALUES
             ('member_channels', '{\"kinds\":[9]}'),
             ('tag_constraints', '{\"rules\":[{\"kinds\":[22242],\"tag\":\"relay\",
               \"allowed_by_org\":{\"org-1\":[\"wss://one.example.org\"]}}]}')
             RETURNING id),
         linked AS (INSERT INTO policy_permissions (policy_id, permission_id)
             SELECT policy.id, permission.id FROM policy, permission)
         SELECT id FROM policy",
    )
    .bind(format!("Grant scope {}", Uuid::new_v4()))
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn grant(pool: &PgPool, user: &Keys, policy_id: i32, org: &str) -> Nip46Handler {
    let bunker = Keys::generate();
    let id: i32 = sqlx::query_scalar(
        "INSERT INTO oauth_authorizations
         (user_pubkey, redirect_origin, client_id, bunker_public_key, secret_hash, relays,
          policy_id, tenant_id, org, handle_expires_at, created_at, updated_at)
         VALUES ($1, $2, 'Grant scope test', $3, 'hash', '[]', $4, 1, $5,
                 NOW() + INTERVAL '30 days', NOW(), NOW())
         RETURNING id",
    )
    .bind(user.public_key().to_hex())
    .bind(format!("https://scope-{}.example.com", Uuid::new_v4()))
    .bind(bunker.public_key().to_hex())
    .bind(policy_id)
    .bind(org)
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

#[tokio::test]
async fn a_grant_signs_for_its_own_organizations_channels_and_relays() {
    let pool = PgPool::connect(&std::env::var("DATABASE_URL").expect("DATABASE_URL"))
        .await
        .unwrap();
    let user = Keys::generate();
    let pubkey = user.public_key();
    sqlx::query(
        "INSERT INTO users (pubkey, tenant_id, created_at, updated_at) VALUES ($1, 1, NOW(), NOW())",
    )
    .bind(pubkey.to_hex())
    .execute(&pool)
    .await
    .unwrap();
    let policy_id = policy(&pool).await;
    let one = grant(&pool, &user, policy_id, "org-1").await;
    let two = grant(&pool, &user, policy_id, "org-2").await;
    let event = |kind: u16, name: &str, value: &str| {
        EventBuilder::new(Kind::from(kind), "")
            .tag(Tag::parse([name, value]).unwrap())
            .build(pubkey)
    };
    let refusal = |handler: Nip46Handler, event: UnsignedEvent| async move {
        handler
            .sign_event_direct(event)
            .await
            .err()
            .map(|error| error.to_string())
    };
    let by = |permission: &str| {
        Some(format!(
            "Permission denied: Blocked by '{permission}' policy"
        ))
    };

    let room = event(9, "h", "room-a");
    assert_eq!(
        refusal(one.clone(), room.clone()).await,
        by("member_channels")
    );
    MemberChannelsRepository::new(pool.clone())
        .replace(1, &pubkey.to_hex(), "org-1", 1, &["room-a".to_string()])
        .await
        .unwrap();
    assert_eq!(refusal(one.clone(), room.clone()).await, None);
    assert_eq!(refusal(two.clone(), room).await, by("member_channels"));

    let sign_in = event(22242, "relay", "wss://one.example.org");
    assert_eq!(refusal(one, sign_in.clone()).await, None);
    assert_eq!(refusal(two, sign_in).await, by("tag_constraints"));
}
