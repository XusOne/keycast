#![cfg(feature = "integration-tests")]
// ABOUTME: Revoking every grant of one account: its authorizations and refresh tokens,
// ABOUTME: and nobody else's, once; or one organization's grants only.

mod common;

use keycast_core::repositories::{OAuthAuthorizationRepository, UserIdentityRepository};
use sqlx::PgPool;

async fn grant(pool: &PgPool, user_pubkey: &str) -> (i32, String) {
    grant_in(pool, user_pubkey, None).await
}

async fn grant_in(pool: &PgPool, user_pubkey: &str, org: Option<&str>) -> (i32, String) {
    let bunker = common::unique_pubkey();
    let id: i32 = sqlx::query_scalar(
        "INSERT INTO oauth_authorizations
         (tenant_id, user_pubkey, redirect_origin, client_id, bunker_public_key, secret_hash,
          relays, handle_expires_at, org)
         VALUES ($1, $2, 'https://app.example.com', 'App', $3, 'unused-secret-hash', '[]',
                 NOW() + INTERVAL '30 days', $4)
         RETURNING id",
    )
    .bind(common::TENANT_ID)
    .bind(user_pubkey)
    .bind(&bunker)
    .bind(org)
    .fetch_one(pool)
    .await
    .expect("insert authorization");
    sqlx::query(
        "INSERT INTO oauth_refresh_tokens (token_hash, authorization_id, tenant_id, expires_at)
         VALUES ($1, $2, $3, NOW() + INTERVAL '30 days')",
    )
    .bind(common::unique_pubkey())
    .bind(id)
    .bind(common::TENANT_ID)
    .execute(pool)
    .await
    .expect("insert refresh token");
    (id, bunker)
}

async fn active(pool: &PgPool, user_pubkey: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM oauth_authorizations WHERE user_pubkey = $1 AND revoked_at IS NULL",
    )
    .bind(user_pubkey)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn live_refresh_tokens(pool: &PgPool, user_pubkey: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM oauth_refresh_tokens t
         JOIN oauth_authorizations a ON a.id = t.authorization_id
         WHERE a.user_pubkey = $1 AND t.consumed_at IS NULL",
    )
    .bind(user_pubkey)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[sqlx::test(migrations = "../database/migrations")]
async fn revokes_every_grant_of_the_account_and_no_one_else(pool: PgPool) {
    let leaving = common::unique_pubkey();
    let staying = common::unique_pubkey();
    common::insert_bare_user(&pool, &leaving).await;
    common::insert_bare_user(&pool, &staying).await;
    let (first, first_bunker) = grant(&pool, &leaving).await;
    let (second, second_bunker) = grant(&pool, &leaving).await;
    grant(&pool, &staying).await;

    let repo = OAuthAuthorizationRepository::new(pool.clone());
    let mut revoked = repo
        .revoke_for_user(&leaving, common::TENANT_ID, None)
        .await
        .expect("revoke");
    revoked.sort_by_key(|grant| grant.id);
    assert_eq!(
        revoked
            .iter()
            .map(|g| (g.id, g.bunker_pubkey.trim().to_string()))
            .collect::<Vec<_>>(),
        vec![(first, first_bunker), (second, second_bunker)]
    );
    assert_eq!(active(&pool, &leaving).await, 0);
    assert_eq!(live_refresh_tokens(&pool, &leaving).await, 0);
    assert_eq!(active(&pool, &staying).await, 1);
    assert_eq!(live_refresh_tokens(&pool, &staying).await, 1);

    // Idempotent: nothing left to revoke.
    assert!(repo
        .revoke_for_user(&leaving, common::TENANT_ID, None)
        .await
        .unwrap()
        .is_empty());
    // Another tenant's id revokes nothing.
    assert!(repo
        .revoke_for_user(&staying, common::TENANT_ID + 1_000_000, None)
        .await
        .unwrap()
        .is_empty());
}

#[sqlx::test(migrations = "../database/migrations")]
async fn an_identity_resolves_to_its_account_by_provider_name(pool: PgPool) {
    let user = common::unique_pubkey();
    common::insert_bare_user(&pool, &user).await;
    sqlx::query(
        "INSERT INTO user_identities (tenant_id, user_pubkey, provider, subject)
         VALUES ($1, $2, 'google', 'subject-1')",
    )
    .bind(common::TENANT_ID)
    .bind(&user)
    .execute(&pool)
    .await
    .expect("link identity");
    let repo = UserIdentityRepository::new(pool.clone());
    assert_eq!(
        repo.find_pubkey_by_provider_name(common::TENANT_ID, "google", "subject-1")
            .await
            .unwrap()
            .map(|p| p.trim().to_string()),
        Some(user)
    );
    assert_eq!(
        repo.find_pubkey_by_provider_name(common::TENANT_ID, "apple", "subject-1")
            .await
            .unwrap(),
        None
    );
}

#[sqlx::test(migrations = "../database/migrations")]
async fn an_org_ends_its_own_grants_and_unlabelled_ones_only(pool: PgPool) {
    let user = common::unique_pubkey();
    common::insert_bare_user(&pool, &user).await;
    let (in_a, _) = grant_in(&pool, &user, Some("org-a")).await;
    let (in_b, _) = grant_in(&pool, &user, Some("org-b")).await;
    // Made before grants recorded an organization: it may be org-a's, so it must not survive.
    let (unlabelled, _) = grant_in(&pool, &user, None).await;

    let repo = OAuthAuthorizationRepository::new(pool.clone());
    let mut ids: Vec<i32> = repo
        .revoke_for_user(&user, common::TENANT_ID, Some("org-a"))
        .await
        .expect("revoke org-a")
        .iter()
        .map(|grant| grant.id)
        .collect();
    ids.sort_unstable();
    assert_eq!(ids, vec![in_a, unlabelled]);
    assert_eq!(active(&pool, &user).await, 1);
    assert_eq!(live_refresh_tokens(&pool, &user).await, 1);

    // An unknown organization ends nothing that another one holds.
    assert!(repo
        .revoke_for_user(&user, common::TENANT_ID, Some("org-c"))
        .await
        .unwrap()
        .is_empty());
    let rest = repo
        .revoke_for_user(&user, common::TENANT_ID, None)
        .await
        .unwrap();
    assert_eq!(rest.iter().map(|g| g.id).collect::<Vec<_>>(), vec![in_b]);
    assert_eq!(active(&pool, &user).await, 0);
}
