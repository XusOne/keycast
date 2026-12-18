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

/// Environment variable: `on` makes a grant without a policy (or with a policy that has no
/// permissions) allow nothing, and refuses to create such a grant where the request can name
/// a policy. Unset or anything else keeps the permissive default (no policy = allow all).
pub const REQUIRE_AUTHORIZATION_POLICY_ENV: &str = "REQUIRE_AUTHORIZATION_POLICY";

/// Whether every grant must carry a policy, read once from `REQUIRE_AUTHORIZATION_POLICY`.
pub fn authorization_policy_required() -> bool {
    static REQUIRED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *REQUIRED.get_or_init(|| {
        policy_required_from(
            std::env::var(REQUIRE_AUTHORIZATION_POLICY_ENV)
                .ok()
                .as_deref(),
        )
    })
}

fn policy_required_from(value: Option<&str>) -> bool {
    value.is_some_and(|value| value.trim().eq_ignore_ascii_case("on"))
}

/// What an authorization with no permissions may do: everything (the historical default),
/// or nothing when `REQUIRE_AUTHORIZATION_POLICY=on`.
pub fn empty_permissions_allow_all() -> bool {
    empty_permissions_allow_all_when(authorization_policy_required())
}

/// [`empty_permissions_allow_all`] for a given setting.
pub const fn empty_permissions_allow_all_when(policy_required: bool) -> bool {
    !policy_required
}

#[cfg(test)]
mod policy_required_tests {
    use super::*;

    #[test]
    fn policy_is_required_only_when_set_to_on() {
        assert!(!policy_required_from(None));
        assert!(!policy_required_from(Some("")));
        assert!(!policy_required_from(Some("true")));
        assert!(policy_required_from(Some("on")));
        assert!(policy_required_from(Some(" ON ")));
        assert!(empty_permissions_allow_all_when(false));
        assert!(!empty_permissions_allow_all_when(true));
    }
}
