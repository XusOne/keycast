// ABOUTME: Environment parsing helpers shared by runtime crates
// ABOUTME: Keeps defaulted configuration parsing consistent across modules

pub fn configured_positive_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|value| *value > 0)
        .unwrap_or(default)
}

/// Environment variable bounding how long a signer with a decrypted key stays cached.
pub const SIGNING_KEY_CACHE_TTL_ENV: &str = "SIGNING_KEY_CACHE_TTL_SECS";

/// The longest a cached signer may live, from `SIGNING_KEY_CACHE_TTL_SECS` (seconds, at
/// least 1). Unset, empty or not a positive number: `None`, no bound, as before.
pub fn signing_key_cache_ttl() -> Option<std::time::Duration> {
    signing_key_cache_ttl_from(std::env::var(SIGNING_KEY_CACHE_TTL_ENV).ok().as_deref())
}

fn signing_key_cache_ttl_from(value: Option<&str>) -> Option<std::time::Duration> {
    value
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|secs| *secs > 0)
        .map(std::time::Duration::from_secs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn signing_key_cache_ttl_is_unbounded_unless_set_to_positive_seconds() {
        for value in [None, Some(""), Some("0"), Some("-5"), Some("soon")] {
            assert_eq!(signing_key_cache_ttl_from(value), None, "{value:?}");
        }
        assert_eq!(
            signing_key_cache_ttl_from(Some(" 900 ")),
            Some(Duration::from_secs(900))
        );
    }
}
