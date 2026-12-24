// ABOUTME: The DPoP proof sent to the OAuth token endpoint (RFC 9449 §5)
// ABOUTME: Decides, with `OAUTH_DPOP`, which key a grant's new tokens are bound to

use axum::{
    async_trait,
    extract::{FromRequestParts, OriginalUri},
    http::{request::Parts, HeaderMap},
};
use keycast_core::oauth_dpop::DpopBinding;
use std::convert::Infallible;

use super::dpop::{is_replay_cache_unavailable_error, request_url, verify_dpop_proof};

/// Why the token endpoint cannot tell which key to bind to.
#[derive(Debug, thiserror::Error)]
pub enum TokenProofError {
    /// The proof is missing, malformed, for another request, or already used.
    #[error("{0}")]
    Invalid(String),
    /// The replay store does not answer, so the proof cannot be judged.
    #[error("DPoP replay protection unavailable")]
    Unavailable,
}

/// A token request's headers and URL, and the deployment's setting.
#[derive(Debug, Default)]
pub struct TokenProof {
    pub setting: DpopBinding,
    pub headers: HeaderMap,
    /// The URL the proof must name.
    pub url: String,
}

#[async_trait]
impl<S: Send + Sync> FromRequestParts<S> for TokenProof {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let path = parts
            .extensions
            .get::<OriginalUri>()
            .map_or(parts.uri.path(), |original| original.0.path());
        Ok(Self {
            setting: DpopBinding::from_env(),
            url: request_url(&parts.headers, path),
            headers: parts.headers.clone(),
        })
    }
}

impl TokenProof {
    /// The thumbprint new tokens are bound to, or `None` for plain bearer tokens. A proof that is
    /// present and not valid is refused, never ignored. It can be used once, so call this once.
    pub async fn key(&self) -> Result<Option<String>, TokenProofError> {
        if self.setting == DpopBinding::Off {
            return Ok(None);
        }
        let key = self.verified().await?;
        if key.is_none() && self.setting == DpopBinding::Required {
            return Err(TokenProofError::Invalid("a DPoP proof is required".into()));
        }
        Ok(key)
    }

    /// The key for a refresh token's successors. A bound token needs a proof of its own key, also
    /// when the setting is off by now; one that is not bound cannot be used under `required`,
    /// where a proof would bind it to the key of whoever holds it.
    ///
    /// The outer error is the proof's; the inner one says the token is not usable with this key.
    pub async fn refresh_key(
        &self,
        bound_to: Option<&str>,
    ) -> Result<Result<Option<String>, &'static str>, TokenProofError> {
        let Some(bound_to) = bound_to else {
            let key = self.key().await?;
            return Ok(if self.setting == DpopBinding::Required {
                Err("Refresh token is not bound to a DPoP key")
            } else {
                Ok(key)
            });
        };
        match self.verified().await? {
            Some(key) if key == bound_to => Ok(Ok(Some(key))),
            Some(_) => Ok(Err("Refresh token is bound to another DPoP key")),
            None => Err(TokenProofError::Invalid(
                "the refresh token is bound to a DPoP key, whose proof is required".into(),
            )),
        }
    }

    async fn verified(&self) -> Result<Option<String>, TokenProofError> {
        if self.headers.get_all("DPoP").iter().count() > 1 {
            return Err(TokenProofError::Invalid(
                "more than one DPoP proof was sent".into(),
            ));
        }
        match verify_dpop_proof(&self.headers, "POST", &self.url, None).await {
            Ok(proof) => Ok(proof.map(|verified| verified.thumbprint)),
            Err(error) if is_replay_cache_unavailable_error(&error) => {
                tracing::error!("Token endpoint: DPoP proof not judged: {error}");
                Err(TokenProofError::Unavailable)
            }
            Err(error) => Err(TokenProofError::Invalid(error.to_string())),
        }
    }
}
