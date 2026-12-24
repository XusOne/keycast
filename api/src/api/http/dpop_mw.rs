// ABOUTME: One request layer that holds every access-token route to its DPoP key (RFC 9449).
// ABOUTME: Applied only to the sub-routers that read the token through the shared helpers.

//! DPoP binding enforcement as a route layer.
//!
//! The token endpoint, the refresh chain and `POST /api/nostr` enforce a token's `cnf.jkt`
//! binding where they verify the token, and the `UcanAuth` extractor does the same for the
//! routes that use it. Every other route reads the access token through the shared helpers in
//! [`crate::api::http::auth`] (`extract_user_from_token` and friends), which only validate the
//! token. This layer is attached to exactly those sub-routers so that the binding is held in one
//! place and a new handler added to them cannot leave it out.
//!
//! It is deliberately **not** attached to `/api/nostr` or the `UcanAuth` routes: those already
//! enforce, and a DPoP proof may be verified — and spent against the replay cache — only once per
//! request. A new sub-router of token routes should add this layer.
//!
//! This layer covers the **`Authorization` header** path only. The cookie path is held in one
//! place too, but a different one: [`crate::api::http::auth::extract_ucan_from_cookie`] drops a
//! key-bound token, so no cookie reader — these routes, the `UcanAuth` extractor or the OAuth
//! session routes — ever accepts a bound token as a session, and this layer does not need to look
//! at the cookie.
//!
//! While `OAUTH_DPOP` is off no token carries `cnf.jkt`, so nothing here fires and behaviour is
//! unchanged.

use axum::{
    extract::{OriginalUri, Request},
    http::{header::AUTHORIZATION, request::Parts, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use keycast_core::oauth_dpop::DpopBinding;

fn refused(status: StatusCode, message: &str) -> Response {
    (status, Json(serde_json::json!({ "error": message }))).into_response()
}

/// Enforce the access token's `cnf.jkt` binding before the handler runs.
///
/// The request is split so the binding check borrows only [`Parts`] across its `.await`: a
/// borrow of the whole request would capture the body, which is not `Sync`, and the resulting
/// future would not be `Send`.
pub async fn enforce_access_token_binding(request: Request, next: Next) -> Response {
    let (parts, body) = request.into_parts();
    if let Err(response) = enforce(&parts).await {
        return response;
    }
    next.run(Request::from_parts(parts, body)).await
}

async fn enforce(parts: &Parts) -> Result<(), Response> {
    let headers = &parts.headers;

    // The access token in the `Authorization` header, under `Bearer` or `DPoP` (RFC 9449 §7.1).
    // A request with no such header, or one whose scheme is neither (a service token, say), has
    // no header token to bind here; its cookie, if any, is handled by the cookie reader.
    let token = match headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(crate::ucan_auth::token_from_authorization)
    {
        Some(token) => token.to_string(),
        None => return Ok(()),
    };

    // Decode the UCAN without verifying its signature; the handler verifies it. A token that does
    // not parse cannot carry a `cnf.jkt`, so let the handler reject it with its usual error.
    let ucan = match ucan::Ucan::try_from_token_string(&token) {
        Ok(ucan) => ucan,
        Err(_) => return Ok(()),
    };

    let cnf_jkt = crate::ucan_auth::extract_cnf_jkt_from_ucan(&ucan);

    // Under `required`, a grant token must be bound; one issued before the setting was turned on
    // carries no key and is refused, as it is at `/api/nostr`.
    let is_grant = crate::ucan_auth::ucan_has_bunker_pubkey(&ucan);
    if DpopBinding::from_env().unbound_grant_refused(is_grant, cnf_jkt.as_deref()) {
        tracing::warn!("Refused an unbound grant token (OAUTH_DPOP=required)");
        return Err(refused(
            StatusCode::UNAUTHORIZED,
            "this token must be bound to a DPoP key",
        ));
    }

    // If the token names a key, the request must prove possession of it for this method and URL.
    if cnf_jkt.is_some() {
        let method = parts.method.as_str();
        // The path the client asked for; a nested router sees only its own part otherwise.
        let path = parts
            .extensions
            .get::<OriginalUri>()
            .map_or(parts.uri.path(), |original| original.0.path());
        let htu = crate::ucan_auth::request_url(headers, path);

        if let Err(error) =
            crate::ucan_auth::enforce_dpop_binding(headers, &ucan, method, &htu).await
        {
            if crate::ucan_auth::is_replay_cache_unavailable_error(&error) {
                tracing::error!("DPoP replay cache unavailable (path: {}): {}", path, error);
                return Err(refused(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "DPoP replay protection temporarily unavailable. Please retry.",
                ));
            }
            tracing::warn!(
                "DPoP binding enforcement failed (path: {}): {}",
                path,
                error
            );
            return Err(refused(
                StatusCode::UNAUTHORIZED,
                "a valid DPoP proof is required for this token",
            ));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request as HttpRequest, routing::post, Router};
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use p256::ecdsa::{signature::Signer, Signature as P256Signature, SigningKey};
    use rand::rngs::OsRng;
    use tower::ServiceExt;

    const HTU: &str = "http://localhost/user/sign";

    fn app() -> Router {
        Router::new()
            .route("/user/sign", post(|| async { StatusCode::OK }))
            .layer(axum::middleware::from_fn(enforce_access_token_binding))
    }

    async fn status(request: HttpRequest<Body>) -> StatusCode {
        app().oneshot(request).await.unwrap().status()
    }

    /// Encode a UCAN carrying `fact` (none for an unbound token). The middleware reads only the
    /// facts, so the signing identity does not matter here.
    async fn ucan_token(fact: Option<serde_json::Value>) -> String {
        use crate::ucan_auth::{nostr_pubkey_to_did, NostrKeyMaterial};
        use nostr_sdk::Keys;
        use ucan::builder::UcanBuilder;

        let keys = Keys::generate();
        let did = nostr_pubkey_to_did(&keys.public_key());
        let material = NostrKeyMaterial::from_keys(keys);
        let mut builder = UcanBuilder::default()
            .issued_by(&material)
            .for_audience(&did)
            .with_lifetime(3600);
        if let Some(fact) = fact {
            builder = builder.with_fact(fact);
        }
        builder
            .build()
            .unwrap()
            .sign()
            .await
            .unwrap()
            .encode()
            .unwrap()
    }

    async fn bound_token(jkt: &str) -> String {
        ucan_token(Some(serde_json::json!({ "cnf": { "jkt": jkt } }))).await
    }

    fn thumbprint(key: &SigningKey) -> String {
        let point = key.verifying_key().to_encoded_point(false);
        let jwk: serde_json::Map<String, serde_json::Value> =
            serde_json::from_value(serde_json::json!({
                "kty": "EC",
                "crv": "P-256",
                "x": URL_SAFE_NO_PAD.encode(point.x().unwrap()),
                "y": URL_SAFE_NO_PAD.encode(point.y().unwrap()),
            }))
            .unwrap();
        crate::ucan_auth::dpop::jwk_thumbprint(&jwk).unwrap()
    }

    fn proof(key: &SigningKey, jti: &str) -> String {
        let point = key.verifying_key().to_encoded_point(false);
        let header = serde_json::json!({
            "typ": "dpop+jwt",
            "alg": "ES256",
            "jwk": {
                "kty": "EC",
                "crv": "P-256",
                "x": URL_SAFE_NO_PAD.encode(point.x().unwrap()),
                "y": URL_SAFE_NO_PAD.encode(point.y().unwrap()),
            }
        });
        let payload = serde_json::json!({
            "htm": "POST",
            "htu": HTU,
            "iat": chrono::Utc::now().timestamp(),
            "jti": jti,
        });
        let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        let signature: P256Signature = key.sign(format!("{header_b64}.{payload_b64}").as_bytes());
        let (r, s) = signature.split_bytes();
        let mut raw = Vec::with_capacity(64);
        raw.extend_from_slice(&r);
        raw.extend_from_slice(&s);
        format!(
            "{header_b64}.{payload_b64}.{}",
            URL_SAFE_NO_PAD.encode(&raw)
        )
    }

    fn jti() -> String {
        format!("mw-{}", uuid::Uuid::new_v4())
    }

    fn post_sign() -> axum::http::request::Builder {
        HttpRequest::builder().method("POST").uri("/user/sign")
    }

    // --- The route families the review named: no proof, another key's proof, a used proof, the
    // right proof. ---

    #[tokio::test]
    async fn a_bound_token_without_a_proof_is_refused() {
        let token = bound_token(&thumbprint(&SigningKey::random(&mut OsRng))).await;
        let request = post_sign()
            .header("Authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        assert_eq!(status(request).await, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_bound_token_with_another_keys_proof_is_refused() {
        let key = SigningKey::random(&mut OsRng);
        let other = SigningKey::random(&mut OsRng);
        let token = bound_token(&thumbprint(&key)).await;
        let request = post_sign()
            .header("Authorization", format!("Bearer {token}"))
            .header("DPoP", proof(&other, &jti()))
            .body(Body::empty())
            .unwrap();
        assert_eq!(status(request).await, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_bound_token_with_the_right_proof_passes() {
        let key = SigningKey::random(&mut OsRng);
        let token = bound_token(&thumbprint(&key)).await;
        let request = post_sign()
            .header("Authorization", format!("Bearer {token}"))
            .header("DPoP", proof(&key, &jti()))
            .body(Body::empty())
            .unwrap();
        assert_eq!(status(request).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn a_used_proof_is_refused_on_reuse() {
        let key = SigningKey::random(&mut OsRng);
        let token = bound_token(&thumbprint(&key)).await;
        let one_proof = proof(&key, &jti());

        let first = post_sign()
            .header("Authorization", format!("Bearer {token}"))
            .header("DPoP", one_proof.clone())
            .body(Body::empty())
            .unwrap();
        assert_eq!(status(first).await, StatusCode::OK);

        let second = post_sign()
            .header("Authorization", format!("Bearer {token}"))
            .header("DPoP", one_proof)
            .body(Body::empty())
            .unwrap();
        assert_eq!(status(second).await, StatusCode::UNAUTHORIZED);
    }

    // --- The DPoP scheme, the cookie rule, and the pass-through cases. ---

    #[tokio::test]
    async fn the_dpop_authorization_scheme_is_accepted() {
        let key = SigningKey::random(&mut OsRng);
        let token = bound_token(&thumbprint(&key)).await;
        let request = post_sign()
            .header("Authorization", format!("DPoP {token}"))
            .header("DPoP", proof(&key, &jti()))
            .body(Body::empty())
            .unwrap();
        assert_eq!(status(request).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn an_unbound_token_passes_without_a_proof() {
        let token = ucan_token(None).await;
        let request = post_sign()
            .header("Authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        assert_eq!(status(request).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn a_request_with_no_token_passes() {
        let request = post_sign().body(Body::empty()).unwrap();
        assert_eq!(status(request).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn a_service_token_that_is_not_a_ucan_passes() {
        let request = post_sign()
            .header("Authorization", "Bearer not-a-ucan-token")
            .body(Body::empty())
            .unwrap();
        assert_eq!(status(request).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn a_non_token_authorization_scheme_is_left_to_the_handler() {
        // The cookie path (including a bound token in the cookie) is the cookie reader's job,
        // not this layer's: a scheme that is neither Bearer nor DPoP carries nothing to bind here.
        let request = post_sign()
            .header("Authorization", "Basic dXNlcjpwYXNz")
            .header(
                "Cookie",
                format!(
                    "keycast_session={}",
                    bound_token(&thumbprint(&SigningKey::random(&mut OsRng))).await
                ),
            )
            .body(Body::empty())
            .unwrap();
        assert_eq!(status(request).await, StatusCode::OK);
    }
}
