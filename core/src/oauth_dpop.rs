// ABOUTME: Whether the OAuth token endpoint binds a grant's tokens to the client's DPoP key
// ABOUTME: `OAUTH_DPOP`: `off` (default), `on` (bound when a proof is sent) or `required`

use std::sync::OnceLock;

/// Environment variable that sets how `POST /api/oauth/token` treats a DPoP proof (RFC 9449).
pub const OAUTH_DPOP_ENV: &str = "OAUTH_DPOP";

/// What the token endpoint does with a DPoP proof.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DpopBinding {
    /// A proof is ignored and tokens are plain bearer tokens. A refresh token that is already
    /// bound still needs its key.
    #[default]
    Off,
    /// Tokens are bound to the proof's key when the request carries one.
    On,
    /// A token request without a proof is refused, and so is a grant's token that is not bound.
    Required,
}

/// `OAUTH_DPOP` holds something else.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("OAUTH_DPOP must be 'off', 'on' or 'required', got '{0}'")]
pub struct InvalidDpopBinding(pub String);

impl DpopBinding {
    /// Parse the variable's value. Unset or empty is [`Self::Off`].
    pub fn parse(value: Option<&str>) -> Result<Self, InvalidDpopBinding> {
        match value.map(str::trim) {
            None | Some("" | "off") => Ok(Self::Off),
            Some("on") => Ok(Self::On),
            Some("required") => Ok(Self::Required),
            Some(other) => Err(InvalidDpopBinding(other.to_string())),
        }
    }

    /// The process-wide setting, read once from the environment. An invalid value is refused
    /// at start by the server's configuration check; here it falls back to [`Self::Required`],
    /// the strictest.
    pub fn from_env() -> Self {
        static SETTING: OnceLock<DpopBinding> = OnceLock::new();
        *SETTING.get_or_init(|| {
            Self::parse(std::env::var(OAUTH_DPOP_ENV).ok().as_deref()).unwrap_or(Self::Required)
        })
    }

    /// Whether a grant's token is refused because it is bound to no DPoP key.
    ///
    /// A grant token is one that acts for an OAuth authorization (`is_grant`). Under
    /// [`Self::Required`] every grant token must be bound, so one that carries no `cnf.jkt` is
    /// refused — this catches tokens issued before the setting was turned on. Under `off` and
    /// `on` an unbound grant token is still accepted, and a token that is not a grant (a
    /// preloaded account's, for instance) is never refused here.
    pub fn unbound_grant_refused(self, is_grant: bool, cnf_jkt: Option<&str>) -> bool {
        self == Self::Required && is_grant && cnf_jkt.is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unset_empty_or_off_leaves_tokens_unbound() {
        for value in [None, Some(""), Some("  "), Some("off")] {
            assert_eq!(DpopBinding::parse(value), Ok(DpopBinding::Off));
        }
    }

    #[test]
    fn on_and_required_are_named() {
        assert_eq!(DpopBinding::parse(Some("on")), Ok(DpopBinding::On));
        assert_eq!(
            DpopBinding::parse(Some(" required ")),
            Ok(DpopBinding::Required)
        );
    }

    #[test]
    fn anything_else_is_refused() {
        for value in ["true", "1", "REQUIRED", "optional"] {
            assert_eq!(
                DpopBinding::parse(Some(value)),
                Err(InvalidDpopBinding(value.to_string()))
            );
        }
    }
}
