// ABOUTME: Per-person signing rate limit, on when SIGNING_RATE_PER_MIN is set
// ABOUTME: One budget per person across HTTP and NIP-46, held by a shared store the server installs

use async_trait::async_trait;
use std::num::NonZeroU32;
use std::sync::{Arc, OnceLock};
use thiserror::Error;

/// Signatures a person's key may make in any 60 seconds. Unset leaves signing unlimited.
pub const SIGNING_RATE_ENV: &str = "SIGNING_RATE_PER_MIN";

/// Largest accepted limit; the store keeps one entry per signature in the window.
pub const MAX_SIGNING_RATE_PER_MIN: u32 = 10_000;

/// Read the limit from the environment.
///
/// # Errors
///
/// A set value that is not a whole number from 1 to [`MAX_SIGNING_RATE_PER_MIN`], so a typo
/// stops the start instead of leaving signing unlimited.
pub fn limit_from_env() -> Result<Option<NonZeroU32>, String> {
    match std::env::var(SIGNING_RATE_ENV) {
        Ok(value) => parse_limit(Some(&value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(invalid_limit()),
    }
}

fn invalid_limit() -> String {
    format!("{SIGNING_RATE_ENV} must be a whole number from 1 to {MAX_SIGNING_RATE_PER_MIN}, or unset for no limit")
}

fn parse_limit(value: Option<&str>) -> Result<Option<NonZeroU32>, String> {
    let Some(value) = value.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    value
        .parse::<NonZeroU32>()
        .ok()
        .filter(|limit| limit.get() <= MAX_SIGNING_RATE_PER_MIN)
        .map(Some)
        .ok_or_else(invalid_limit)
}

/// Whether one more signature fits the person's budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// It fits, and has been counted.
    Admitted,
    /// It does not fit, and was not counted.
    Exhausted {
        /// Whole seconds until the next signature fits.
        retry_after: u32,
    },
}

/// The store that counts signatures, shared by every instance of the server.
#[async_trait]
pub trait SigningBudget: Send + Sync {
    /// Count one signature by `user_pubkey` if fewer than `limit` were counted in the last
    /// 60 seconds. The error is for the log.
    async fn take(
        &self,
        tenant_id: i64,
        user_pubkey: &str,
        limit: NonZeroU32,
    ) -> Result<Admission, String>;
}

/// Why a signature was refused before signing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SigningRateError {
    /// The person's budget is spent. The words are the stable refusal code.
    #[error("rate_limited")]
    Limited { retry_after: u32 },
    /// The store could not answer. Nothing is signed: an unlimited key is what the limit
    /// exists to prevent.
    #[error("signing rate limit unavailable")]
    Unavailable,
}

struct SigningRateLimit {
    limit: NonZeroU32,
    budget: Arc<dyn SigningBudget>,
}

static INSTALLED: OnceLock<SigningRateLimit> = OnceLock::new();

/// Turn the limit on for this process. Call once at start, before any signing is served.
///
/// # Errors
///
/// The limit is already installed.
pub fn install(limit: NonZeroU32, budget: Arc<dyn SigningBudget>) -> Result<(), &'static str> {
    INSTALLED
        .set(SigningRateLimit { limit, budget })
        .map_err(|_| "signing rate limit already installed")
}

/// Count one signature about to be made with a person's key, or refuse it. Call after the
/// authorization and policy checks, so only requests that would sign spend the budget.
///
/// # Errors
///
/// The budget is spent, or the store could not answer.
pub async fn check(tenant_id: i64, user_pubkey: &str) -> Result<(), SigningRateError> {
    match INSTALLED.get() {
        Some(installed) => installed.check(tenant_id, user_pubkey).await,
        None => Ok(()),
    }
}

impl SigningRateLimit {
    async fn check(&self, tenant_id: i64, user_pubkey: &str) -> Result<(), SigningRateError> {
        match self.budget.take(tenant_id, user_pubkey, self.limit).await {
            Ok(Admission::Admitted) => Ok(()),
            Ok(Admission::Exhausted { retry_after }) => {
                tracing::warn!(
                    event = "signing_rate.limited",
                    tenant_id,
                    user_pubkey,
                    limit = self.limit.get(),
                    retry_after,
                    "signature refused: the person's signing rate is spent"
                );
                Err(SigningRateError::Limited { retry_after })
            }
            Err(error) => {
                tracing::error!(
                    event = "signing_rate.unavailable",
                    error = %error,
                    "signature refused: the signing rate store did not answer"
                );
                Err(SigningRateError::Unavailable)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed(Result<Admission, String>);

    #[async_trait]
    impl SigningBudget for Fixed {
        async fn take(&self, _: i64, _: &str, _: NonZeroU32) -> Result<Admission, String> {
            self.0.clone()
        }
    }

    async fn check_with(answer: Result<Admission, String>) -> Result<(), SigningRateError> {
        SigningRateLimit {
            limit: NonZeroU32::new(60).unwrap(),
            budget: Arc::new(Fixed(answer)),
        }
        .check(1, "p")
        .await
    }

    #[test]
    fn unset_or_empty_is_no_limit_and_a_bad_value_is_an_error() {
        assert_eq!(parse_limit(None), Ok(None));
        assert_eq!(parse_limit(Some("  ")), Ok(None));
        assert_eq!(parse_limit(Some(" 60 ")), Ok(NonZeroU32::new(60)));
        assert_eq!(parse_limit(Some("10000")), Ok(NonZeroU32::new(10_000)));
        for bad in ["0", "-1", "10001", "sixty", "1.5", "on"] {
            assert!(parse_limit(Some(bad)).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn a_spent_budget_and_a_silent_store_both_refuse() {
        assert_eq!(check_with(Ok(Admission::Admitted)).await, Ok(()));
        let limited = check_with(Ok(Admission::Exhausted { retry_after: 9 }))
            .await
            .unwrap_err();
        assert_eq!(limited, SigningRateError::Limited { retry_after: 9 });
        assert_eq!(limited.to_string(), "rate_limited");
        assert_eq!(
            check_with(Err("down".to_string())).await,
            Err(SigningRateError::Unavailable)
        );
    }

    #[tokio::test]
    async fn nothing_installed_means_no_limit() {
        assert_eq!(check(1, "p").await, Ok(()));
    }
}
