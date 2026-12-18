// ABOUTME: The policy scope an OAuth request gets when it names none
// ABOUTME: `OAUTH_DEFAULT_SCOPE` picks a policy, or `none` to require every request to name one

use std::sync::OnceLock;

/// Environment variable that sets the scope used when an OAuth request has no `scope`.
pub const OAUTH_DEFAULT_SCOPE_ENV: &str = "OAUTH_DEFAULT_SCOPE";

/// The scope used when the variable is not set: the historical default.
pub const BUILT_IN_DEFAULT_SCOPE: &str = "policy:full";

/// What a request without a `scope` gets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DefaultScope {
    /// This `policy:<slug>` scope.
    Policy(String),
    /// Nothing: the request is refused and must name a policy.
    Required,
}

/// A request named no scope and the deployment has no default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("scope is required: name a policy, e.g. 'policy:social'. See GET /api/policies")]
pub struct ScopeRequired;

/// `OAUTH_DEFAULT_SCOPE` holds something other than `none` or `policy:<slug>`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("OAUTH_DEFAULT_SCOPE must be 'none' or 'policy:<slug>', got '{0}'")]
pub struct InvalidDefaultScope(pub String);

impl DefaultScope {
    /// Parse the variable's value. Unset or empty keeps the built-in default.
    pub fn parse(value: Option<&str>) -> Result<Self, InvalidDefaultScope> {
        match value.map(str::trim) {
            None | Some("") => Ok(Self::Policy(BUILT_IN_DEFAULT_SCOPE.to_string())),
            Some("none") => Ok(Self::Required),
            Some(scope) => match scope.strip_prefix("policy:") {
                Some(slug) if is_policy_slug(slug) => Ok(Self::Policy(scope.to_string())),
                _ => Err(InvalidDefaultScope(scope.to_string())),
            },
        }
    }

    /// The process-wide setting, read once from the environment. An invalid value is refused
    /// at start by the server's configuration check; here it falls back to [`Self::Required`],
    /// which grants nothing.
    pub fn from_env() -> &'static Self {
        static SETTING: OnceLock<DefaultScope> = OnceLock::new();
        SETTING.get_or_init(|| {
            Self::parse(std::env::var(OAUTH_DEFAULT_SCOPE_ENV).ok().as_deref())
                .unwrap_or(Self::Required)
        })
    }

    /// The scope a request gets: its own when it names one, else this default.
    ///
    /// A scope that is present but blank is passed through as it came (it fails later, at
    /// the token exchange, as before), except under [`Self::Required`], which refuses it.
    pub fn resolve(&self, requested: Option<&str>) -> Result<String, ScopeRequired> {
        match (requested, self) {
            (Some(scope), Self::Required) if scope.trim().is_empty() => Err(ScopeRequired),
            (Some(scope), _) => Ok(scope.to_string()),
            (None, Self::Policy(scope)) => Ok(scope.clone()),
            (None, Self::Required) => Err(ScopeRequired),
        }
    }
}

/// The scope a request gets under the process-wide setting.
pub fn requested_scope(requested: Option<&str>) -> Result<String, ScopeRequired> {
    DefaultScope::from_env().resolve(requested)
}

fn is_policy_slug(slug: &str) -> bool {
    !slug.is_empty()
        && slug.len() <= 64
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unset_or_empty_keeps_the_built_in_default() {
        for value in [None, Some(""), Some("  ")] {
            assert_eq!(
                DefaultScope::parse(value).unwrap(),
                DefaultScope::Policy("policy:full".to_string())
            );
        }
    }

    #[test]
    fn none_requires_every_request_to_name_a_scope() {
        let setting = DefaultScope::parse(Some("none")).unwrap();
        assert_eq!(setting, DefaultScope::Required);
        assert_eq!(setting.resolve(None), Err(ScopeRequired));
        assert_eq!(setting.resolve(Some("")), Err(ScopeRequired));
        assert_eq!(setting.resolve(Some("   ")), Err(ScopeRequired));
        assert_eq!(
            setting.resolve(Some("policy:social")).unwrap(),
            "policy:social"
        );
    }

    #[test]
    fn a_blank_scope_passes_through_unless_a_scope_is_required() {
        let unset = DefaultScope::parse(None).unwrap();
        assert_eq!(unset.resolve(Some("")).unwrap(), "");
        assert_eq!(unset.resolve(Some("  ")).unwrap(), "  ");
        assert_eq!(unset.resolve(None).unwrap(), "policy:full");
    }

    #[test]
    fn a_policy_default_applies_only_when_the_request_names_none() {
        let setting = DefaultScope::parse(Some("policy:readonly")).unwrap();
        assert_eq!(setting.resolve(None).unwrap(), "policy:readonly");
        assert_eq!(
            setting.resolve(Some("policy:social")).unwrap(),
            "policy:social"
        );
    }

    #[test]
    fn malformed_values_are_refused() {
        for value in ["full", "policy:", "policy:Full", "policy:a b", "sign:*"] {
            assert_eq!(
                DefaultScope::parse(Some(value)),
                Err(InvalidDefaultScope(value.to_string()))
            );
        }
    }
}
