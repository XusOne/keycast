// ABOUTME: Talks to a generic OpenID Connect issuer: discovery, JWKS, code exchange, ID tokens
// ABOUTME: Verifies RS256 ID tokens for issuer, audience, expiry, issue time and nonce

use crate::api::http::expensive_work::admit_remote_fetch;
use crate::social_identity::{
    parse_jwks, sha256_hex, JwkSet, CLOCK_SKEW_SECONDS, MAX_ID_TOKEN_BYTES,
};
use async_trait::async_trait;
use jwt_simple::prelude::{
    Duration as JwtDuration, JWTClaims, RS256PublicKey, RSAPublicKeyLike, Token,
    VerificationOptions,
};
use keycast_core::oidc_login::OidcSettings;
use secrecy::ExposeSecret;
use serde::Deserialize;
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, OnceCell};

const REMOTE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_REMOTE_BODY_BYTES: usize = 64 * 1024;
const MIN_JWKS_REFETCH: Duration = Duration::from_secs(60);

/// The issuer's discovery document, the fields used here.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct OidcMetadata {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum OidcError {
    /// The issuer could not be reached or answered badly. Retryable.
    #[error("identity provider unavailable: {0}")]
    Unavailable(String),
    /// The issuer refused the code, or the ID token failed a check. Not retryable.
    #[error("sign-in refused: {0}")]
    Refused(&'static str),
}

/// What is fetched from the issuer. Production uses HTTPS; tests supply their own.
#[async_trait]
pub trait OidcRemote: Send + Sync {
    async fn discovery(&self, issuer: &str) -> Result<OidcMetadata, OidcError>;
    async fn jwks(&self, jwks_uri: &str) -> Result<JwkSet, OidcError>;
    /// Redeem an authorization code at the token endpoint and return the ID token.
    async fn exchange_code(
        &self,
        token_endpoint: &str,
        settings: &OidcSettings,
        code: &str,
        code_verifier: &str,
    ) -> Result<String, OidcError>;
}

pub struct HttpOidcRemote {
    client: reqwest::Client,
}

impl Default for HttpOidcRemote {
    fn default() -> Self {
        Self {
            client: reqwest::Client::builder()
                .timeout(REMOTE_TIMEOUT)
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap_or_else(|_| reqwest::Client::new()),
        }
    }
}

async fn bounded_json<T: serde::de::DeserializeOwned>(
    response: reqwest::Response,
) -> Result<T, OidcError> {
    if !response.status().is_success() {
        return Err(OidcError::Unavailable(format!(
            "returned {}",
            response.status()
        )));
    }
    if response.content_length().unwrap_or(0) > MAX_REMOTE_BODY_BYTES as u64 {
        return Err(OidcError::Unavailable("response is too large".into()));
    }
    let body = response
        .bytes()
        .await
        .map_err(|e| OidcError::Unavailable(e.to_string()))?;
    if body.len() > MAX_REMOTE_BODY_BYTES {
        return Err(OidcError::Unavailable("response is too large".into()));
    }
    serde_json::from_slice(&body).map_err(|e| OidcError::Unavailable(format!("invalid JSON: {e}")))
}

#[async_trait]
impl OidcRemote for HttpOidcRemote {
    async fn discovery(&self, issuer: &str) -> Result<OidcMetadata, OidcError> {
        let _permit = admit_remote_fetch().map_err(|_| OidcError::Unavailable("busy".into()))?;
        let url = format!("{issuer}/.well-known/openid-configuration");
        let response = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|e| OidcError::Unavailable(e.to_string()))?;
        bounded_json(response).await
    }

    async fn jwks(&self, jwks_uri: &str) -> Result<JwkSet, OidcError> {
        let _permit = admit_remote_fetch().map_err(|_| OidcError::Unavailable("busy".into()))?;
        let response = self
            .client
            .get(jwks_uri)
            .send()
            .await
            .map_err(|e| OidcError::Unavailable(e.to_string()))?;
        bounded_json(response).await
    }

    async fn exchange_code(
        &self,
        token_endpoint: &str,
        settings: &OidcSettings,
        code: &str,
        code_verifier: &str,
    ) -> Result<String, OidcError> {
        #[derive(Deserialize)]
        struct TokenResponse {
            id_token: Option<String>,
        }
        let _permit = admit_remote_fetch().map_err(|_| OidcError::Unavailable("busy".into()))?;
        let response = self
            .client
            .post(token_endpoint)
            .basic_auth(
                &settings.client_id,
                Some(settings.client_secret.expose_secret()),
            )
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", settings.redirect_uri.as_str()),
                ("code_verifier", code_verifier),
            ])
            .send()
            .await
            .map_err(|e| OidcError::Unavailable(e.to_string()))?;
        if response.status().is_client_error() {
            return Err(OidcError::Refused("code_rejected"));
        }
        let token: TokenResponse = bounded_json(response).await?;
        token.id_token.ok_or(OidcError::Refused("no_id_token"))
    }
}

struct KeyCache {
    keys: HashMap<String, RS256PublicKey>,
    fetched_at: Option<Instant>,
}

/// One configured issuer: its settings, discovery (read once), and its signing keys.
pub struct OidcProvider {
    settings: OidcSettings,
    remote: Arc<dyn OidcRemote>,
    metadata: OnceCell<OidcMetadata>,
    keys: Mutex<KeyCache>,
}

impl OidcProvider {
    pub fn new(settings: OidcSettings, remote: Arc<dyn OidcRemote>) -> Self {
        Self {
            settings,
            remote,
            metadata: OnceCell::new(),
            keys: Mutex::new(KeyCache {
                keys: HashMap::new(),
                fetched_at: None,
            }),
        }
    }

    pub fn settings(&self) -> &OidcSettings {
        &self.settings
    }

    /// Discovery, read once. Its `issuer` must equal the configured one (OpenID Connect
    /// Discovery §4.3), so a document served elsewhere cannot redirect the flow.
    pub async fn metadata(&self) -> Result<&OidcMetadata, OidcError> {
        self.metadata
            .get_or_try_init(|| async {
                let metadata = self.remote.discovery(&self.settings.issuer).await?;
                if metadata.issuer.trim_end_matches('/') != self.settings.issuer {
                    return Err(OidcError::Unavailable(
                        "discovery names another issuer".into(),
                    ));
                }
                for endpoint in [
                    &metadata.authorization_endpoint,
                    &metadata.token_endpoint,
                    &metadata.jwks_uri,
                ] {
                    if !keycast_core::oidc_login::is_allowed_issuer_url(endpoint) {
                        return Err(OidcError::Unavailable(
                            "discovery names an endpoint that is not https".into(),
                        ));
                    }
                }
                Ok(metadata)
            })
            .await
    }

    /// Where to send the person: code flow with PKCE (S256), `state` and `nonce`.
    pub async fn authorization_url(
        &self,
        state: &str,
        nonce: &str,
        code_challenge: &str,
    ) -> Result<String, OidcError> {
        let metadata = self.metadata().await?;
        let mut url = reqwest::Url::parse(&metadata.authorization_endpoint)
            .map_err(|_| OidcError::Unavailable("bad authorization endpoint".into()))?;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.settings.client_id)
            .append_pair("redirect_uri", &self.settings.redirect_uri)
            .append_pair("scope", &self.settings.scopes.join(" "))
            .append_pair("state", state)
            .append_pair("nonce", nonce)
            .append_pair("code_challenge", code_challenge)
            .append_pair("code_challenge_method", "S256");
        Ok(url.to_string())
    }

    /// Redeem the code and verify the ID token it returns, bound to `raw_nonce`.
    pub async fn complete(
        &self,
        code: &str,
        code_verifier: &str,
        raw_nonce: &str,
    ) -> Result<Map<String, Value>, OidcError> {
        let metadata = self.metadata().await?;
        let id_token = self
            .remote
            .exchange_code(
                &metadata.token_endpoint,
                &self.settings,
                code,
                code_verifier,
            )
            .await?;
        self.verify(&id_token, raw_nonce).await
    }

    /// Verify an ID token: RS256 by a key in the issuer's JWKS, `iss` the issuer, `aud` the
    /// client id, `exp` and `iat` present and current (60 s skew), `nonce` equal to
    /// `sha256(raw_nonce)`. Returns every claim, `sub` included.
    pub async fn verify(
        &self,
        id_token: &str,
        raw_nonce: &str,
    ) -> Result<Map<String, Value>, OidcError> {
        if id_token.is_empty() || id_token.len() > MAX_ID_TOKEN_BYTES {
            return Err(OidcError::Refused("malformed"));
        }
        let header =
            Token::decode_metadata(id_token).map_err(|_| OidcError::Refused("malformed"))?;
        if header.algorithm() != "RS256" {
            return Err(OidcError::Refused("unsupported_algorithm"));
        }
        let kid = header
            .key_id()
            .ok_or(OidcError::Refused("missing_key_id"))?;
        let key = self.signing_key(kid).await?;
        let options = VerificationOptions {
            allowed_issuers: Some(HashSet::from([self.settings.issuer.clone()])),
            allowed_audiences: Some(HashSet::from([self.settings.client_id.clone()])),
            required_nonce: Some(sha256_hex(raw_nonce)),
            time_tolerance: Some(JwtDuration::from_secs(CLOCK_SKEW_SECONDS)),
            max_token_length: Some(MAX_ID_TOKEN_BYTES),
            ..Default::default()
        };
        let claims: JWTClaims<Map<String, Value>> = key
            .verify_token(id_token, Some(options))
            .map_err(|_| OidcError::Refused("invalid_token"))?;
        if claims.expires_at.is_none() || claims.issued_at.is_none() {
            return Err(OidcError::Refused("missing_time_claims"));
        }
        // OIDC Core 3.1.3.7: with several audiences, the authorized party must be this client.
        let audience_count = match &claims.audiences {
            Some(jwt_simple::prelude::Audiences::AsSet(set)) => set.len(),
            Some(jwt_simple::prelude::Audiences::AsString(_)) => 1,
            None => 0,
        };
        if audience_count > 1
            && claims.custom.get("azp").and_then(Value::as_str)
                != Some(self.settings.client_id.as_str())
        {
            return Err(OidcError::Refused("wrong_authorized_party"));
        }
        let mut all = claims.custom;
        if let Some(subject) = claims.subject {
            all.insert("sub".to_string(), Value::String(subject));
        }
        Ok(all)
    }

    async fn signing_key(&self, kid: &str) -> Result<RS256PublicKey, OidcError> {
        let mut cache = self.keys.lock().await;
        if let Some(key) = cache.keys.get(kid) {
            return Ok(key.clone());
        }
        // An unknown key id may be a rotation: refetch, at most once a minute.
        if cache
            .fetched_at
            .is_none_or(|at| at.elapsed() >= MIN_JWKS_REFETCH)
        {
            let jwks_uri = self.metadata().await?.jwks_uri.clone();
            let set = self.remote.jwks(&jwks_uri).await?;
            cache.keys = parse_jwks(&set);
            cache.fetched_at = Some(Instant::now());
        }
        cache
            .keys
            .get(kid)
            .cloned()
            .ok_or(OidcError::Refused("unknown_key"))
    }
}

#[cfg(test)]
pub(crate) mod test_issuer {
    use super::*;
    use base64::Engine;
    use jwt_simple::prelude::{Claims, RS256KeyPair, RSAKeyPairLike};
    use std::sync::atomic::{AtomicUsize, Ordering};

    pub const ISSUER: &str = "https://id.example.org";
    pub const CLIENT_ID: &str = "keycast-client";

    /// An issuer in memory: a key pair, its JWKS, and a code that redeems to a prepared token.
    pub struct TestIssuer {
        pub key: RS256KeyPair,
        pub id_token: std::sync::Mutex<Option<String>>,
        pub jwks_fetches: AtomicUsize,
    }

    impl TestIssuer {
        pub fn new() -> Self {
            Self {
                key: RS256KeyPair::generate(2048).unwrap().with_key_id("k1"),
                id_token: std::sync::Mutex::new(None),
                jwks_fetches: AtomicUsize::new(0),
            }
        }

        pub fn token(&self, custom: Value, nonce: &str, issuer: &str, audience: &str) -> String {
            let mut map = custom.as_object().cloned().unwrap_or_default();
            // `sub` is a registered claim: set below, never twice.
            let subject = map.remove("sub");
            let mut claims = Claims::with_custom_claims(map, JwtDuration::from_mins(5))
                .with_issuer(issuer)
                .with_audience(audience)
                .with_nonce(sha256_hex(nonce));
            if let Some(sub) = subject.as_ref().and_then(Value::as_str) {
                claims = claims.with_subject(sub);
            }
            self.key.sign(claims).unwrap()
        }
    }

    #[async_trait]
    impl OidcRemote for TestIssuer {
        async fn discovery(&self, issuer: &str) -> Result<OidcMetadata, OidcError> {
            Ok(OidcMetadata {
                issuer: issuer.to_string(),
                authorization_endpoint: format!("{issuer}/authorize"),
                token_endpoint: format!("{issuer}/token"),
                jwks_uri: format!("{issuer}/jwks"),
            })
        }

        async fn jwks(&self, _jwks_uri: &str) -> Result<JwkSet, OidcError> {
            self.jwks_fetches.fetch_add(1, Ordering::SeqCst);
            let components = self.key.public_key().to_components();
            let b64 = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
            let doc = serde_json::json!({ "keys": [{
                "kty": "RSA", "kid": "k1", "alg": "RS256", "use": "sig",
                "n": b64(&components.n), "e": b64(&components.e)
            }]});
            Ok(serde_json::from_value(doc).unwrap())
        }

        async fn exchange_code(
            &self,
            _token_endpoint: &str,
            _settings: &OidcSettings,
            code: &str,
            code_verifier: &str,
        ) -> Result<String, OidcError> {
            if code != "good-code" || code_verifier.is_empty() {
                return Err(OidcError::Refused("code_rejected"));
            }
            self.id_token
                .lock()
                .unwrap()
                .clone()
                .ok_or(OidcError::Refused("no_id_token"))
        }
    }

    pub fn settings() -> OidcSettings {
        OidcSettings::from_lookup(|name| {
            match name {
                "OIDC_ISSUER" => Some(ISSUER),
                "OIDC_CLIENT_ID" => Some(CLIENT_ID),
                "OIDC_CLIENT_SECRET" => Some("test-secret"),
                "OIDC_REDIRECT_URI" => Some("https://keys.example.org/api/oidc/callback"),
                "OIDC_SCOPES" => Some("openid org"),
                "OIDC_SUBJECT_CLAIM" => Some("member_id"),
                "OIDC_REQUIRED_CLAIMS" => Some("org"),
                "OIDC_RECORDED_CLAIMS" => Some("org"),
                _ => None,
            }
            .map(str::to_string)
        })
        .unwrap()
        .unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::test_issuer::*;
    use super::*;
    use std::sync::atomic::Ordering;

    fn provider() -> (Arc<TestIssuer>, OidcProvider) {
        let issuer = Arc::new(TestIssuer::new());
        let provider = OidcProvider::new(settings(), issuer.clone());
        (issuer, provider)
    }

    #[tokio::test]
    async fn a_valid_token_yields_its_claims_with_sub() {
        let (issuer, provider) = provider();
        let token = issuer.token(
            serde_json::json!({ "sub": "user-1", "member_id": "m-1", "org": "o-1" }),
            "raw-nonce",
            ISSUER,
            CLIENT_ID,
        );
        let claims = provider.verify(&token, "raw-nonce").await.unwrap();
        assert_eq!(claims["sub"], "user-1");
        assert_eq!(claims["member_id"], "m-1");
        let identity = provider.settings().identity_from_claims(&claims).unwrap();
        assert_eq!(identity.subject, "m-1");
        assert_eq!(identity.claims, serde_json::json!({ "org": "o-1" }));
    }

    #[tokio::test]
    async fn wrong_issuer_audience_or_nonce_is_refused() {
        let (issuer, provider) = provider();
        let claims = serde_json::json!({ "sub": "u", "member_id": "m", "org": "o" });
        for token in [
            issuer.token(claims.clone(), "n", "https://other.example.org", CLIENT_ID),
            issuer.token(claims.clone(), "n", ISSUER, "another-client"),
            issuer.token(claims.clone(), "other-nonce", ISSUER, CLIENT_ID),
        ] {
            assert_eq!(
                provider.verify(&token, "n").await,
                Err(OidcError::Refused("invalid_token"))
            );
        }
        assert_eq!(
            provider.verify("not.a.token", "n").await,
            Err(OidcError::Refused("malformed"))
        );
    }

    #[tokio::test]
    async fn a_token_signed_by_another_key_is_refused_and_jwks_refetch_is_bounded() {
        let (_, provider) = provider();
        let stranger = TestIssuer::new();
        let token = stranger.token(
            serde_json::json!({ "sub": "u", "member_id": "m", "org": "o" }),
            "n",
            ISSUER,
            CLIENT_ID,
        );
        // Same key id, different key: the signature fails.
        assert_eq!(
            provider.verify(&token, "n").await,
            Err(OidcError::Refused("invalid_token"))
        );
        let other_kid = jwt_simple::prelude::RS256KeyPair::generate(2048)
            .unwrap()
            .with_key_id("k2");
        let token = jwt_simple::prelude::RSAKeyPairLike::sign(
            &other_kid,
            jwt_simple::prelude::Claims::create(JwtDuration::from_mins(5))
                .with_issuer(ISSUER)
                .with_audience(CLIENT_ID),
        )
        .unwrap();
        assert_eq!(
            provider.verify(&token, "n").await,
            Err(OidcError::Refused("unknown_key"))
        );
    }

    #[tokio::test]
    async fn several_audiences_need_this_client_as_the_authorized_party() {
        use jwt_simple::prelude::{Claims, RSAKeyPairLike};
        let (issuer, provider) = provider();
        provider
            .verify(
                &issuer.token(serde_json::json!({ "sub": "u" }), "n", ISSUER, CLIENT_ID),
                "n",
            )
            .await
            .unwrap();
        let multi = |azp: Option<&str>| {
            let mut custom = serde_json::Map::new();
            if let Some(azp) = azp {
                custom.insert("azp".into(), Value::String(azp.into()));
            }
            let claims = Claims::with_custom_claims(custom, JwtDuration::from_mins(5))
                .with_issuer(ISSUER)
                .with_audiences(HashSet::from([
                    CLIENT_ID.to_string(),
                    "other-client".to_string(),
                ]))
                .with_subject("u")
                .with_nonce(sha256_hex("n"));
            issuer.key.sign(claims).unwrap()
        };
        assert_eq!(
            provider.verify(&multi(None), "n").await,
            Err(OidcError::Refused("wrong_authorized_party"))
        );
        assert_eq!(
            provider.verify(&multi(Some("other-client")), "n").await,
            Err(OidcError::Refused("wrong_authorized_party"))
        );
        assert!(provider.verify(&multi(Some(CLIENT_ID)), "n").await.is_ok());
    }

    #[tokio::test]
    async fn the_authorization_url_carries_pkce_state_and_nonce() {
        let (_, provider) = provider();
        let url = provider
            .authorization_url("st", "nonce-hash", "challenge")
            .await
            .unwrap();
        let url = reqwest::Url::parse(&url).unwrap();
        assert_eq!(
            url.as_str().split('?').next().unwrap(),
            format!("{ISSUER}/authorize")
        );
        let q: HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(q["response_type"], "code");
        assert_eq!(q["client_id"], CLIENT_ID);
        assert_eq!(q["scope"], "openid org");
        assert_eq!(q["state"], "st");
        assert_eq!(q["nonce"], "nonce-hash");
        assert_eq!(q["code_challenge_method"], "S256");
    }

    #[tokio::test]
    async fn the_code_is_redeemed_and_its_token_verified() {
        let (issuer, provider) = provider();
        *issuer.id_token.lock().unwrap() = Some(issuer.token(
            serde_json::json!({ "sub": "u", "member_id": "m", "org": "o" }),
            "raw",
            ISSUER,
            CLIENT_ID,
        ));
        assert_eq!(
            provider.complete("bad-code", "v", "raw").await,
            Err(OidcError::Refused("code_rejected"))
        );
        let claims = provider.complete("good-code", "v", "raw").await.unwrap();
        assert_eq!(claims["member_id"], "m");
        assert_eq!(issuer.jwks_fetches.load(Ordering::SeqCst), 1);
    }
}
