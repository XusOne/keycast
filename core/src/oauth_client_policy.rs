// ABOUTME: Optional limits on who may ask for an OAuth grant, and for which policies
// ABOUTME: OAUTH_REGISTERED_CLIENTS_ONLY=on and OAUTH_ALLOWED_POLICIES=slug,slug

use std::collections::BTreeSet;
use std::sync::OnceLock;

/// `on`: `/api/oauth/authorize` accepts only client ids registered for the tenant.
pub const REGISTERED_CLIENTS_ONLY_ENV: &str = "OAUTH_REGISTERED_CLIENTS_ONLY";
/// Comma-separated policy slugs a grant may name; unset or empty: every policy.
pub const ALLOWED_POLICIES_ENV: &str = "OAUTH_ALLOWED_POLICIES";

/// The deployment's limits, read once from the environment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientPolicyLimits {
    pub registered_clients_only: bool,
    /// `None`: every policy may be granted.
    pub allowed_policies: Option<BTreeSet<String>>,
}

impl ClientPolicyLimits {
    pub fn parse(registered_only: Option<&str>, allowed: Option<&str>) -> Self {
        let allowed: BTreeSet<String> = allowed
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|slug| !slug.is_empty())
            .map(str::to_string)
            .collect();
        Self {
            registered_clients_only: registered_only
                .is_some_and(|value| value.trim().eq_ignore_ascii_case("on")),
            allowed_policies: (!allowed.is_empty()).then_some(allowed),
        }
    }

    pub fn from_env() -> &'static Self {
        static LIMITS: OnceLock<ClientPolicyLimits> = OnceLock::new();
        LIMITS.get_or_init(|| {
            Self::parse(
                std::env::var(REGISTERED_CLIENTS_ONLY_ENV).ok().as_deref(),
                std::env::var(ALLOWED_POLICIES_ENV).ok().as_deref(),
            )
        })
    }

    /// Whether a route that creates a grant without naming a registered client (bunker
    /// creation, nostr-login) may do so with this policy slug (`None`: no policy).
    /// Under registered-clients-only such routes are closed; under a policy list the slug
    /// must be listed (no policy is refused).
    pub fn clientless_grant_allowed(&self, slug: Option<&str>) -> Result<(), &'static str> {
        if self.registered_clients_only {
            return Err("only registered clients may be granted access on this server");
        }
        match (&self.allowed_policies, slug) {
            (None, _) => Ok(()),
            (Some(_), None) => Err("a grant must name a policy this server offers"),
            (Some(_), Some(slug)) if self.policy_allowed(slug) => Ok(()),
            (Some(_), Some(_)) => Err("this policy is not offered by this server"),
        }
    }

    /// Whether a grant may name this policy slug.
    pub fn policy_allowed(&self, slug: &str) -> bool {
        self.allowed_policies
            .as_ref()
            .is_none_or(|allowed| allowed.contains(slug))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unset_limits_nothing() {
        let limits = ClientPolicyLimits::parse(None, None);
        assert!(!limits.registered_clients_only);
        assert!(limits.policy_allowed("full"));
        assert_eq!(limits, ClientPolicyLimits::parse(Some("true"), Some(" , ")));
    }

    #[test]
    fn routes_without_a_registered_client_follow_both_limits() {
        let open = ClientPolicyLimits::parse(None, None);
        assert!(open.clientless_grant_allowed(None).is_ok());
        assert!(open.clientless_grant_allowed(Some("full")).is_ok());
        let listed = ClientPolicyLimits::parse(None, Some("relay-auth"));
        assert!(listed.clientless_grant_allowed(Some("relay-auth")).is_ok());
        assert!(listed.clientless_grant_allowed(Some("full")).is_err());
        assert!(listed.clientless_grant_allowed(None).is_err());
        let registered = ClientPolicyLimits::parse(Some("on"), None);
        assert!(registered
            .clientless_grant_allowed(Some("relay-auth"))
            .is_err());
        assert!(registered.clientless_grant_allowed(None).is_err());
    }

    #[test]
    fn listed_policies_only() {
        let limits = ClientPolicyLimits::parse(Some("ON"), Some("relay-auth, readonly"));
        assert!(limits.registered_clients_only);
        assert!(limits.policy_allowed("relay-auth"));
        assert!(limits.policy_allowed("readonly"));
        assert!(!limits.policy_allowed("full"));
        assert!(!limits.policy_allowed("social"));
        assert!(!limits.policy_allowed(""));
    }
}
