#![cfg(feature = "integration-tests")]
// ABOUTME: With registered clients only, an unregistered client id is refused and a
// ABOUTME: registered one must use a redirect it lists.

mod common;

use keycast_core::repositories::RegisteredClientRepository;
use sqlx::PgPool;

#[sqlx::test(migrations = "../database/migrations")]
async fn only_registered_clients_with_their_redirects_pass(pool: PgPool) {
    let repo = RegisteredClientRepository::new(pool.clone());
    let client = format!("inbox-{}", uuid::Uuid::new_v4().simple());
    repo.create(
        common::TENANT_ID,
        &client,
        "Inbox",
        &["https://inbox.example.org/callback".to_string()],
    )
    .await
    .expect("register");

    repo.validate_registered_client(
        &client,
        "https://inbox.example.org/callback",
        common::TENANT_ID,
    )
    .await
    .expect("registered client, listed redirect");
    assert!(repo
        .validate_registered_client(
            &client,
            "https://evil.example.com/callback",
            common::TENANT_ID
        )
        .await
        .is_err());
    assert!(repo
        .validate_registered_client(
            "any-site",
            "https://evil.example.com/callback",
            common::TENANT_ID
        )
        .await
        .is_err());
    // The open default is unchanged.
    repo.validate_redirect_uri(
        "any-site",
        "https://evil.example.com/callback",
        common::TENANT_ID,
    )
    .await
    .expect("open OAuth still accepts an unregistered client");
}
