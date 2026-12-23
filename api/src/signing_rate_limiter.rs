//! Redis store for the per-person signing rate limit (`SIGNING_RATE_PER_MIN`).

use crate::PrefixedRedis;
use async_trait::async_trait;
use keycast_core::signing_rate::{Admission, SigningBudget};
use std::{num::NonZeroU32, time::Duration};
use uuid::Uuid;

const WINDOW: Duration = Duration::from_secs(60);

/// How long a signature waits for Redis before it is refused.
const STORE_TIMEOUT: Duration = Duration::from_secs(2);

/// Sliding window over the server's clock. A refused signature is not counted, so a client
/// that keeps retrying gets its budget back as the counted ones age out.
const TAKE_SCRIPT: &str = r#"
local key = KEYS[1]
local id = ARGV[1]
local limit = tonumber(ARGV[2])
local window_ms = tonumber(ARGV[3])

local server_time = redis.call('TIME')
local now_ms = (tonumber(server_time[1]) * 1000)
    + math.floor(tonumber(server_time[2]) / 1000)

redis.call('ZREMRANGEBYSCORE', key, '-inf', now_ms - window_ms)
local count = redis.call('ZCARD', key)
if count >= limit then
    -- The next signature fits once the count has fallen below the limit, which after the
    -- limit was lowered takes more than the oldest entry ageing out.
    local freeing = redis.call('ZRANGE', key, count - limit, count - limit, 'WITHSCORES')
    local retry_ms = math.max(1, tonumber(freeing[2]) + window_ms - now_ms)
    return {0, math.floor((retry_ms + 999) / 1000)}
end

redis.call('ZADD', key, now_ms, id)
redis.call('PEXPIRE', key, window_ms)
return {1, 0}
"#;

/// Counts signatures in the application's Redis, so the budget is one across instances and
/// across HTTP and NIP-46.
#[derive(Clone, Debug)]
pub struct RedisSigningBudget {
    redis: PrefixedRedis,
}

impl RedisSigningBudget {
    /// Create the store over the application's shared Redis connection.
    #[must_use]
    pub fn new(redis: PrefixedRedis) -> Self {
        Self { redis }
    }
}

fn budget_key(tenant_id: i64, user_pubkey: &str) -> String {
    format!("signing_rate:{{{tenant_id}:{user_pubkey}}}")
}

#[async_trait]
impl SigningBudget for RedisSigningBudget {
    async fn take(
        &self,
        tenant_id: i64,
        user_pubkey: &str,
        limit: NonZeroU32,
    ) -> Result<Admission, String> {
        let keys = [budget_key(tenant_id, user_pubkey)];
        let arguments = [
            Uuid::new_v4().to_string(),
            limit.to_string(),
            WINDOW.as_millis().to_string(),
        ];
        let (admitted, retry_after): (i64, i64) = tokio::time::timeout(
            STORE_TIMEOUT,
            self.redis.invoke_script(TAKE_SCRIPT, &keys, &arguments),
        )
        .await
        .map_err(|_| "timed out".to_string())?
        .map_err(|error| error.to_string())?;
        Ok(if admitted == 1 {
            Admission::Admitted
        } else {
            Admission::Exhausted {
                retry_after: retry_after.clamp(1, WINDOW.as_secs() as i64) as u32,
            }
        })
    }
}

#[cfg(all(test, feature = "integration-tests"))]
mod tests {
    use super::*;
    use redis::{aio::ConnectionManager, AsyncCommands};

    async fn test_connection() -> ConnectionManager {
        let url = std::env::var("TEST_REDIS_URL")
            .expect("TEST_REDIS_URL must name the dedicated test Redis");
        ConnectionManager::new(redis::Client::open(url).expect("valid Redis URL"))
            .await
            .expect("connect to Redis")
    }

    fn limit(value: u32) -> NonZeroU32 {
        NonZeroU32::new(value).unwrap()
    }

    #[tokio::test]
    async fn concurrent_signatures_never_exceed_the_limit() {
        let budget = RedisSigningBudget::new(PrefixedRedis::new(test_connection().await, None));
        let person = Uuid::new_v4().to_string();
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..20 {
            let (budget, person) = (budget.clone(), person.clone());
            tasks.spawn(async move { budget.take(1, &person, limit(5)).await.unwrap() });
        }
        let answers = tasks.join_all().await;
        let admitted = answers
            .iter()
            .filter(|answer| **answer == Admission::Admitted)
            .count();
        assert_eq!(admitted, 5);
        assert!(answers.iter().all(|answer| match answer {
            Admission::Admitted => true,
            Admission::Exhausted { retry_after } => (1..=60).contains(retry_after),
        }));

        // Another person, and the same key in another tenant, have their own budget.
        for (tenant, other) in [(1, Uuid::new_v4().to_string()), (2, person.clone())] {
            assert_eq!(
                budget.take(tenant, &other, limit(5)).await,
                Ok(Admission::Admitted)
            );
        }
    }

    #[tokio::test]
    async fn signatures_older_than_a_minute_free_the_budget_and_the_key_expires() {
        let mut connection = test_connection().await;
        let budget = RedisSigningBudget::new(PrefixedRedis::new(connection.clone(), None));
        let person = Uuid::new_v4().to_string();
        let key = budget_key(1, &person);
        let (seconds, _): (i64, i64) = redis::cmd("TIME")
            .query_async(&mut connection)
            .await
            .unwrap();
        let now_ms = seconds * 1_000;
        for (member, age_ms) in [("old", 61_000), ("mid", 40_000), ("new", 10_000)] {
            let _: () = connection
                .zadd(&key, member, now_ms - age_ms)
                .await
                .unwrap();
        }

        // Two of the three count. With the limit lowered to 1, both must age out first.
        let Ok(Admission::Exhausted { retry_after }) = budget.take(1, &person, limit(1)).await
        else {
            panic!("two signatures are over a limit of one");
        };
        assert!((48..=51).contains(&retry_after), "{retry_after}");
        let Ok(Admission::Exhausted { retry_after }) = budget.take(1, &person, limit(2)).await
        else {
            panic!("two signatures fill a limit of two");
        };
        assert!((18..=21).contains(&retry_after), "{retry_after}");
        assert_eq!(
            budget.take(1, &person, limit(3)).await,
            Ok(Admission::Admitted)
        );
        let ttl: i64 = connection.pttl(&key).await.unwrap();
        assert!((1..=60_000).contains(&ttl), "{ttl}");
    }

    #[tokio::test]
    async fn a_failing_store_is_an_error_and_never_an_admission() {
        let redis = PrefixedRedis::new_failing_scripts(test_connection().await, None);
        assert!(RedisSigningBudget::new(redis)
            .take(1, "person", limit(5))
            .await
            .is_err());
    }
}
