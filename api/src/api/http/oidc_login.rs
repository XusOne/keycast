// ABOUTME: Browser sign-in through the configured OpenID Connect issuer
// ABOUTME: GET /api/oidc/login redirects to the issuer; GET /api/oidc/callback signs the person in

use axum::{
    extract::{Query, State},
    http::{header::SET_COOKIE, HeaderMap, StatusCode},
    response::{AppendHeaders, Html, IntoResponse, Redirect, Response},
    Extension,
};
use base64::Engine;
use keycast_core::oidc_login::{resolve_oidc_account, OidcAccountError};
use rand::Rng;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use subtle::ConstantTimeEq;

use super::routes::AuthState;
use super::social_login::{session_cookie, SocialLoginHttpError};
use crate::oidc_identity::{OidcError, OidcProvider};

/// Holds the sign-in in flight: state, nonce, PKCE verifier and where to return.
pub const OIDC_FLOW_COOKIE: &str = "keycast_oidc";
const OIDC_FLOW_PATH: &str = "/api/oidc";
const OIDC_FLOW_MAX_AGE_SECONDS: u32 = 600;
const MAX_RETURN_PATH_BYTES: usize = 1024;

fn random_token() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill(&mut bytes);
    hex::encode(bytes)
}

fn pkce_challenge(verifier: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// A same-site path to return to after sign-in: begins with one `/`, no scheme or host, no
/// backslash or control character. Anything else returns to `/`.
pub fn safe_return_path(value: Option<&str>) -> String {
    match value {
        Some(path)
            if path.starts_with('/')
                && !path.starts_with("//")
                && path.len() <= MAX_RETURN_PATH_BYTES
                && !path.contains('\\')
                && !path.chars().any(char::is_control) =>
        {
            path.to_string()
        }
        _ => "/".to_string(),
    }
}

/// The flow cookie's content: `state.nonce.verifier.return` (return base64url-encoded).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowState {
    pub state: String,
    pub nonce: String,
    pub verifier: String,
    pub return_to: String,
}

impl FlowState {
    fn new(return_to: String) -> Self {
        Self {
            state: random_token(),
            nonce: random_token(),
            verifier: random_token(),
            return_to,
        }
    }

    fn cookie(&self) -> String {
        let ret = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&self.return_to);
        format!(
            "{OIDC_FLOW_COOKIE}={}.{}.{}.{ret}; HttpOnly; Secure; SameSite=Lax; \
             Path={OIDC_FLOW_PATH}; Max-Age={OIDC_FLOW_MAX_AGE_SECONDS}",
            self.state, self.nonce, self.verifier
        )
    }

    fn parse(value: &str) -> Option<Self> {
        let mut parts = value.split('.');
        let (state, nonce, verifier, ret) =
            (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
        if parts.next().is_some() {
            return None;
        }
        let hex64 = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
        if !(hex64(state) && hex64(nonce) && hex64(verifier)) {
            return None;
        }
        let ret = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(ret)
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())?;
        Some(Self {
            state: state.to_string(),
            nonce: nonce.to_string(),
            verifier: verifier.to_string(),
            return_to: safe_return_path(Some(&ret)),
        })
    }

    pub fn from_headers(headers: &HeaderMap) -> Option<Self> {
        headers
            .get_all(axum::http::header::COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(';'))
            .filter_map(|c| c.trim().split_once('='))
            .find(|(name, _)| *name == OIDC_FLOW_COOKIE)
            .and_then(|(_, value)| Self::parse(value))
    }
}

fn clear_flow_cookie() -> String {
    format!("{OIDC_FLOW_COOKIE}=; HttpOnly; Secure; SameSite=Lax; Path={OIDC_FLOW_PATH}; Max-Age=0")
}

fn failure(status: StatusCode, message: &'static str) -> Response {
    (
        status,
        AppendHeaders([(SET_COOKIE, clear_flow_cookie())]),
        message,
    )
        .into_response()
}

/// The 403 page shown when the token names an organization this deployment does not accept and
/// `OIDC_ORG_SELECT_URL` is configured: it offers a link to that page so the person can pick an
/// accepted organization and return. Sign-in stays refused (403) until they do.
fn refused_with_org_select(link: &str) -> Response {
    let href = super::html_safety::escape_attr(link);
    let body = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <title>Sign-in was refused</title></head><body>\
         <p>Sign-in was refused: your account is not in an organization this app accepts.</p>\
         <p><a href=\"{href}\">Choose an organization</a></p></body></html>"
    );
    (
        StatusCode::FORBIDDEN,
        AppendHeaders([(SET_COOKIE, clear_flow_cookie())]),
        Html(body),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
pub struct LoginQuery {
    pub return_to: Option<String>,
}

/// `GET /api/oidc/login`: start the code flow with PKCE, state and nonce.
pub async fn oidc_login(
    Extension(provider): Extension<Arc<OidcProvider>>,
    Query(query): Query<LoginQuery>,
) -> Response {
    let flow = FlowState::new(safe_return_path(query.return_to.as_deref()));
    let nonce_hash = crate::social_identity::sha256_hex(&flow.nonce);
    match provider
        .authorization_url(&flow.state, &nonce_hash, &pkce_challenge(&flow.verifier))
        .await
    {
        Ok(url) => (
            AppendHeaders([(SET_COOKIE, flow.cookie())]),
            Redirect::to(&url),
        )
            .into_response(),
        Err(error) => {
            tracing::warn!(error = %error, "OIDC sign-in could not start");
            failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "Sign-in is unavailable. Try again.",
            )
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct CallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
}

/// `GET /api/oidc/callback`: the issuer's return. Checks `state` against the flow cookie,
/// redeems the code, verifies the ID token, maps the subject to an account (created on first
/// sign-in), sets the session cookie and returns to the saved path.
pub async fn oidc_callback(
    tenant: crate::api::tenant::TenantExtractor,
    State(auth_state): State<AuthState>,
    Extension(provider): Extension<Arc<OidcProvider>>,
    headers: HeaderMap,
    Query(query): Query<CallbackQuery>,
) -> Response {
    let Some(flow) = FlowState::from_headers(&headers) else {
        return failure(StatusCode::BAD_REQUEST, "Sign-in expired. Start again.");
    };
    if query.error.is_some() {
        return failure(StatusCode::FORBIDDEN, "Sign-in was not completed.");
    }
    let (Some(code), Some(state)) = (query.code.as_deref(), query.state.as_deref()) else {
        return failure(StatusCode::BAD_REQUEST, "Sign-in response is incomplete.");
    };
    if !bool::from(state.as_bytes().ct_eq(flow.state.as_bytes())) {
        return failure(StatusCode::BAD_REQUEST, "Sign-in expired. Start again.");
    }

    let claims = match provider.complete(code, &flow.verifier, &flow.nonce).await {
        Ok(claims) => claims,
        Err(OidcError::Unavailable(reason)) => {
            tracing::warn!(%reason, "OIDC issuer unavailable at callback");
            return failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "Sign-in is unavailable. Try again.",
            );
        }
        Err(OidcError::Refused(reason)) => {
            tracing::info!(reason, "OIDC sign-in refused");
            return failure(StatusCode::FORBIDDEN, "Sign-in was refused.");
        }
    };
    let identity = match provider.settings().identity_from_claims(&claims) {
        Ok(identity) => identity,
        Err(error) => {
            tracing::info!(error = %error, "OIDC sign-in refused by claims");
            if matches!(
                &error,
                keycast_core::oidc_login::OidcClaimsError::OrgNotAllowed { .. }
            ) {
                if let Some(link) = provider.settings().org_select_link() {
                    return refused_with_org_select(&link);
                }
            }
            return failure(StatusCode::FORBIDDEN, "Sign-in was refused.");
        }
    };

    let tenant_id = tenant.0.id;
    let state = &auth_state.state;
    let (pubkey, created) = match resolve_oidc_account(
        &state.db,
        state.key_manager.as_ref().as_ref(),
        tenant_id,
        &provider.settings().provider_name(),
        &identity,
    )
    .await
    {
        Ok(found) => found,
        Err(OidcAccountError::Encryption(error)) => {
            tracing::error!(%error, "OIDC account key encryption failed");
            return failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "Sign-in is unavailable. Try again.",
            );
        }
        Err(OidcAccountError::Repository(error)) => {
            tracing::error!(%error, "OIDC account resolution failed");
            return failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "Sign-in is unavailable. Try again.",
            );
        }
    };

    let origin = reqwest::Url::parse(&provider.settings().redirect_uri)
        .map(|url| url.origin().ascii_serialization())
        .unwrap_or_default();
    let session = match session_cookie(
        &auth_state,
        tenant_id,
        &pubkey,
        &origin,
        identity.org.as_deref(),
    )
    .await
    {
        Ok(cookie) => cookie,
        Err((detail, error)) => {
            let status = match error {
                SocialLoginHttpError::InvalidRequest(_) => StatusCode::BAD_REQUEST,
                _ => StatusCode::SERVICE_UNAVAILABLE,
            };
            tracing::error!(detail, "OIDC session setup failed");
            return failure(status, "Sign-in is unavailable. Try again.");
        }
    };
    tracing::info!(
        event = "oidc_login",
        tenant_id,
        provider = %provider.settings().provider_name(),
        created,
        "OIDC sign-in"
    );
    (
        AppendHeaders([(SET_COOKIE, session), (SET_COOKIE, clear_flow_cookie())]),
        Redirect::to(&flow.return_to),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn refused_org_page_is_403_and_links_to_the_configured_page() {
        let link = "https://accounts.example/orgs?org=org+3&client_id=kc\
                    &redirect_uri=https%3A%2F%2Fkc.example%2Fcb";
        let res = refused_with_org_select(link);
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        // The in-flight sign-in cookie is cleared.
        assert!(res
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .any(|v| v.to_str().unwrap().contains("Max-Age=0")));
        let body = axum::body::to_bytes(res.into_body(), 10_000).await.unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        // The link is carried in the href with `&` escaped for the attribute context.
        assert!(
            body.contains(
                "href=\"https://accounts.example/orgs?org=org+3&amp;client_id=kc\
                 &amp;redirect_uri=https%3A%2F%2Fkc.example%2Fcb\""
            ),
            "{body}"
        );
        assert!(body.contains("Choose an organization"));
    }

    #[test]
    fn return_paths_stay_on_this_site() {
        assert_eq!(safe_return_path(Some("/approve?x=1")), "/approve?x=1");
        for bad in [
            None,
            Some(""),
            Some("https://evil.example.com"),
            Some("//evil.example.com"),
            Some("/\\evil.example.com"),
            Some("relative"),
            Some("/a\nb"),
        ] {
            assert_eq!(safe_return_path(bad), "/", "{bad:?}");
        }
    }

    #[test]
    fn the_flow_cookie_round_trips_and_rejects_tampering() {
        let flow = FlowState::new("/after".to_string());
        let cookie = flow.cookie();
        assert!(cookie.contains("HttpOnly; Secure; SameSite=Lax; Path=/api/oidc"));
        let value = cookie.split(';').next().unwrap().split_once('=').unwrap().1;
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            format!("other=1; {OIDC_FLOW_COOKIE}={value}")
                .parse()
                .unwrap(),
        );
        assert_eq!(FlowState::from_headers(&headers), Some(flow.clone()));

        for bad in [
            "x.y.z.w".to_string(),
            format!("{}.{}.{}", flow.state, flow.nonce, flow.verifier),
            format!("{}.{}.{}.AA.extra", flow.state, flow.nonce, flow.verifier),
        ] {
            assert_eq!(FlowState::parse(&bad), None, "{bad}");
        }
        // A return path smuggled into the cookie is still made safe.
        let ret = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("//evil.example.com");
        let parsed = FlowState::parse(&format!(
            "{}.{}.{}.{ret}",
            flow.state, flow.nonce, flow.verifier
        ))
        .unwrap();
        assert_eq!(parsed.return_to, "/");
    }

    #[test]
    fn the_pkce_challenge_is_s256() {
        // RFC 7636 appendix B.
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }
}
