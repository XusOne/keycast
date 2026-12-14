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

/// Default bound: a day. A cached signer holds a decrypted secret key; past this it is
/// dropped and the next request loads (and decrypts) the key again.
pub const DEFAULT_SIGNING_KEY_CACHE_TTL_SECS: u64 = 24 * 60 * 60;

/// The longest a cached signer may live, from `SIGNING_KEY_CACHE_TTL_SECS` (seconds, at
/// least 1). Unset, empty or not a positive number: the default.
pub fn signing_key_cache_ttl() -> std::time::Duration {
    signing_key_cache_ttl_from(std::env::var(SIGNING_KEY_CACHE_TTL_ENV).ok().as_deref())
}

fn signing_key_cache_ttl_from(value: Option<&str>) -> std::time::Duration {
    let secs = value
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|secs| *secs > 0)
        .unwrap_or(DEFAULT_SIGNING_KEY_CACHE_TTL_SECS);
    std::time::Duration::from_secs(secs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn signing_key_cache_ttl_defaults_to_a_day_and_takes_positive_seconds() {
        let day = Duration::from_secs(DEFAULT_SIGNING_KEY_CACHE_TTL_SECS);
        assert_eq!(signing_key_cache_ttl_from(None), day);
        assert_eq!(signing_key_cache_ttl_from(Some("")), day);
        assert_eq!(signing_key_cache_ttl_from(Some("0")), day);
        assert_eq!(signing_key_cache_ttl_from(Some("-5")), day);
        assert_eq!(signing_key_cache_ttl_from(Some("soon")), day);
        assert_eq!(
            signing_key_cache_ttl_from(Some(" 900 ")),
            Duration::from_secs(900)
        );
    }
}
