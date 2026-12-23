#![cfg(feature = "integration-tests")]
// ABOUTME: An OpenID Connect subject maps to one account: created with a fresh key on first
// ABOUTME: sign-in, signed in to after, never merged with another subject or provider.

mod common;

use keycast_core::encryption::file_key_manager::FileKeyManager;
use keycast_core::oidc_login::{resolve_oidc_account, OidcIdentity};
use sqlx::PgPool;

fn identity(subject: &str, org: &str) -> OidcIdentity {
    OidcIdentity {
        subject: subject.to_string(),
        claims: serde_json::json!({ "org": org }),
        org: Some(org.to_string()),
    }
}

#[sqlx::test(migrations = "../database/migrations")]
async fn first_sign_in_creates_an_account_and_later_ones_reuse_it(pool: PgPool) {
    let keys = FileKeyManager::new().expect("master key");
    let (pubkey, created) = resolve_oidc_account(
        &pool,
        &keys,
        common::TENANT_ID,
        "oidc:corp",
        &identity("m-1", "o-1"),
    )
    .await
    .unwrap();
    assert!(created);
    assert_eq!(pubkey.len(), 64);

    let (again, created) = resolve_oidc_account(
        &pool,
        &keys,
        common::TENANT_ID,
        "oidc:corp",
        &identity("m-1", "o-2"),
    )
    .await
    .unwrap();
    assert!(!created);
    assert_eq!(again, pubkey);

    // The last sign-in's recorded claims are kept; no email was set.
    let (claims, email): (serde_json::Value, Option<String>) = sqlx::query_as(
        "SELECT i.claims, u.email FROM user_identities i
         JOIN users u ON u.pubkey = i.user_pubkey AND u.tenant_id = i.tenant_id
         WHERE i.provider = 'oidc:corp' AND i.subject = 'm-1'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(claims, serde_json::json!({ "org": "o-2" }));
    assert_eq!(email, None);

    // The key is stored encrypted and opens to the account's pubkey.
    let encrypted: Vec<u8> =
        sqlx::query_scalar("SELECT encrypted_secret_key FROM personal_keys WHERE user_pubkey = $1")
            .bind(&pubkey)
            .fetch_one(&pool)
            .await
            .unwrap();
    use keycast_core::encryption::KeyManager;
    let secret = keys.decrypt(&encrypted).await.unwrap();
    let opened = nostr_sdk::Keys::new(nostr_sdk::SecretKey::from_slice(&secret).unwrap());
    assert_eq!(opened.public_key().to_hex(), pubkey);
}

#[sqlx::test(migrations = "../database/migrations")]
async fn other_subjects_and_providers_get_their_own_accounts(pool: PgPool) {
    let keys = FileKeyManager::new().expect("master key");
    let resolve = |provider: &'static str, subject: &'static str| {
        let pool = pool.clone();
        let keys = &keys;
        async move {
            resolve_oidc_account(
                &pool,
                keys,
                common::TENANT_ID,
                provider,
                &identity(subject, "o"),
            )
            .await
            .unwrap()
            .0
        }
    };
    let a = resolve("oidc:corp", "m-1").await;
    let b = resolve("oidc:corp", "m-2").await;
    let c = resolve("oidc:other", "m-1").await;
    assert_ne!(a, b);
    assert_ne!(a, c);
    assert_ne!(b, c);
}

#[sqlx::test(migrations = "../database/migrations")]
async fn the_provider_name_is_constrained(pool: PgPool) {
    let user = common::unique_pubkey();
    common::insert_bare_user(&pool, &user).await;
    for bad in ["oidc:", "oidc:Corp", "saml:corp", "oidc:has space"] {
        let inserted = sqlx::query(
            "INSERT INTO user_identities (tenant_id, user_pubkey, provider, subject)
             VALUES ($1, $2, $3, 's')",
        )
        .bind(common::TENANT_ID)
        .bind(&user)
        .bind(bad)
        .execute(&pool)
        .await;
        assert!(inserted.is_err(), "{bad}");
    }
}
