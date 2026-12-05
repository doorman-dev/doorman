//! MIG-062: API JWTs signed by an external IdP (`JWT_OIDC_ISSUERS`).
//!
//! Data plane only, and only from the `Authorization` header: console
//! sessions (the `access_token_cookie`) and local tokens keep the existing
//! verifier. A bearer token with an asymmetric algorithm whose `iss` is not
//! Doorman's own is resolved here before the policy runs:
//! - a configured issuer is checked against its JWKS (allowed algorithms,
//!   `aud` in its audiences, `exp`), and `username_claim` names the local user,
//!   who must exist and be active (the policy checks that as for local tokens);
//! - any other issuer is refused with 401 `GTW016`.
//!
//! Errors match the Python parity tests: 401 `GTW016` unknown issuer, 401
//! `GTW017` audience mismatch, 503 `GTW015` issuer keys unavailable.

use base64::Engine;
use http::{HeaderMap, StatusCode, header};
use jsonwebtoken::{Algorithm, decode_header};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::{
    config,
    oidc::{self, VerifyError},
};
use crate::{
    error_codes::ErrorCode,
    policy::{PolicyFailure, PolicyStage, auth::AuthClaims},
};

fn failure(status: StatusCode, code: &str, message: &str) -> PolicyFailure {
    PolicyFailure::new(PolicyStage::Authentication, status, code, message)
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    let (scheme, token) = value.split_once(char::is_whitespace)?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then(|| token.trim())
        .filter(|token| !token.is_empty())
}

/// The token's `iss` before verification (used only to pick the verifier).
fn unverified_issuer(token: &str) -> Option<String> {
    let payload = token.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload.trim_end_matches('='))
        .ok()?;
    let claims: Value = serde_json::from_slice(&bytes).ok()?;
    claims.get("iss")?.as_str().map(str::to_owned)
}

fn audiences(claims: &serde_json::Map<String, Value>) -> Option<Vec<String>> {
    match claims.get("aud")? {
        Value::String(aud) => Some(vec![aud.clone()]),
        Value::Array(items) => Some(
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect(),
        ),
        _ => None,
    }
}

/// `None` when the request is not for this verifier (no bearer token, a
/// console cookie, an HS token, or Doorman's own issuer); otherwise the
/// verified claims or the failure to return.
pub async fn resolve(
    headers: &HeaderMap,
    local_issuer: &str,
) -> Option<Result<AuthClaims, PolicyFailure>> {
    if crate::policy::auth::extract_token(headers).as_deref() != bearer(headers) {
        // A console session cookie takes precedence; leave it to the local path.
        return None;
    }
    let token = bearer(headers)?;
    let algorithm = decode_header(token).ok()?.alg;
    if matches!(
        algorithm,
        Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512
    ) {
        return None;
    }
    let issuer = unverified_issuer(token)?;
    if issuer == local_issuer {
        return None;
    }
    Some(verify(token, &issuer).await)
}

async fn verify(token: &str, issuer: &str) -> Result<AuthClaims, PolicyFailure> {
    let unauthorized = |code: &str, message: &str| failure(StatusCode::UNAUTHORIZED, code, message);
    let unavailable = |reason: String| {
        tracing::warn!(target: "doorman::sso", "JWKS for {issuer} unavailable: {reason}");
        failure(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::GTW_JWKS_UNAVAILABLE,
            "Token issuer keys are unavailable",
        )
    };
    let Some(entry) = config()
        .jwt_issuers
        .iter()
        .find(|entry| entry.issuer == issuer)
    else {
        return Err(unauthorized(
            ErrorCode::GTW_UNKNOWN_ISSUER,
            "Token issuer is not trusted",
        ));
    };
    let jwks_uri = match &entry.jwks_uri {
        Some(uri) => uri.clone(),
        None => {
            oidc::discover(&entry.issuer)
                .await
                .map_err(unavailable)?
                .jwks_uri
        }
    };
    let claims = oidc::verify(
        token,
        &oidc::Expectations {
            issuer: &entry.issuer,
            jwks_uri: &jwks_uri,
            audiences: &entry.audiences,
            algorithms: &entry.algorithms,
        },
    )
    .await
    .map_err(|err| match err {
        VerifyError::Unavailable(reason) => unavailable(reason),
        VerifyError::Audience(_) => unauthorized(
            ErrorCode::GTW_AUDIENCE_MISMATCH,
            "Token audience is not accepted",
        ),
        VerifyError::Invalid(reason) => {
            tracing::debug!(target: "doorman::sso", "API JWT from {issuer} rejected: {reason}");
            crate::policy::auth::unauthorized("Unauthorized")
        }
    })?;
    let Some(username) = claims
        .get(&entry.username_claim)
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
    else {
        return Err(crate::policy::auth::unauthorized("Invalid token"));
    };
    // Revocation is keyed by jti; tokens without one get a stable digest.
    let jti = match claims.get("jti").and_then(Value::as_str) {
        Some(jti) if !jti.is_empty() => format!("ext:{jti}"),
        _ => format!(
            "ext:{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(&Sha256::digest(token.as_bytes())[..16])
        ),
    };
    let number = |name: &str| {
        claims
            .get(name)
            .and_then(Value::as_u64)
            .and_then(|n| usize::try_from(n).ok())
    };
    Ok(AuthClaims {
        sub: Some(username.to_owned()),
        jti: Some(jti),
        role: None,
        exp: number("exp"),
        iss: Some(entry.issuer.clone()),
        iat: number("iat"),
        aud: audiences(&claims),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    #[test]
    fn only_bearer_headers_are_considered() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer a.b.c"),
        );
        assert_eq!(bearer(&headers), Some("a.b.c"));
        headers.insert(header::AUTHORIZATION, HeaderValue::from_static("a.b.c"));
        assert_eq!(bearer(&headers), None);
    }

    #[test]
    fn reads_issuer_without_verifying() {
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"iss":"https://idp.example.com"}"#);
        assert_eq!(
            unverified_issuer(&format!("x.{payload}.y")).as_deref(),
            Some("https://idp.example.com")
        );
        assert_eq!(unverified_issuer("garbage"), None);
    }
}
