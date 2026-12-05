//! Browser-facing SSO routes: `/sso/oidc/login` and `/sso/oidc/callback`
//! (SAML is in `saml.rs`). Success sets the normal console session cookies
//! and returns to the console through a same-site page (see `complete`); failure returns to `/login?sso_error=<code>`.
//!
//! Each flow's state (OIDC `state`, SAML request ID) is also set in a
//! short-lived `doorman_sso_flow` cookie and must come back with the callback,
//! so a flow started by someone else cannot sign this browser in (login CSRF).

use axum::{
    extract::{Query, State},
    response::{IntoResponse, Response},
};
use base64::Engine;
use http::{HeaderMap, HeaderValue, StatusCode, header};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tracing::warn;

use crate::{error_codes::ErrorCode, state::AppState};

use super::{
    config,
    identity::{Identity, Refusal, sign_in},
    oidc,
};

const STATE_TTL_SECONDS: u64 = 600;
const FLOW_COOKIE: &str = "doorman_sso_flow";

/// The flow cookie for `value` (Path=/sso). The SAML ACS is a cross-site
/// POST, so over https the cookie is SameSite=None; Secure; plain-http
/// development (same site) uses Lax.
pub(crate) fn flow_cookie(value: &str) -> HeaderValue {
    let secure = config()
        .public_url
        .as_deref()
        .is_some_and(|url| url.starts_with("https://"));
    let attributes = if secure {
        "SameSite=None; Secure"
    } else {
        "SameSite=Lax"
    };
    HeaderValue::from_str(&format!(
        "{FLOW_COOKIE}={value}; Path=/sso; Max-Age={STATE_TTL_SECONDS}; HttpOnly; {attributes}"
    ))
    .unwrap_or_else(|_| HeaderValue::from_static("doorman_sso_flow=; Path=/sso; Max-Age=0"))
}

fn clear_flow_cookie() -> HeaderValue {
    HeaderValue::from_static("doorman_sso_flow=; Path=/sso; Max-Age=0; HttpOnly")
}

/// Did this browser start the flow `value`?
pub(crate) fn flow_cookie_matches(headers: &HeaderMap, value: &str) -> bool {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|header| header.to_str().ok())
        .flat_map(|header| header.split(';'))
        .filter_map(|cookie| cookie.trim().split_once('='))
        .any(|(name, cookie)| name == FLOW_COOKIE && cookie == value)
}

fn console_base() -> String {
    crate::oauth::config()
        .console_url
        .clone()
        .or_else(|| config().public_url.clone())
        .unwrap_or_default()
}

/// A console path to come back to: must start with one `/`; else `/`.
pub fn safe_return_to(value: Option<&str>) -> String {
    match value {
        Some(path)
            if path.starts_with('/')
                && !path.starts_with("//")
                && !path.starts_with("/\\")
                && !path.chars().any(|c| c.is_control()) =>
        {
            path.to_owned()
        }
        _ => "/".to_owned(),
    }
}

pub(crate) fn redirect(location: &str, cookies: Vec<HeaderValue>) -> Response {
    let mut response = StatusCode::FOUND.into_response();
    let headers = response.headers_mut();
    if let Ok(location) = HeaderValue::from_str(location) {
        headers.insert(header::LOCATION, location);
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    for cookie in cookies {
        headers.append(header::SET_COOKIE, cookie);
    }
    response
}

/// Success: a 200 page that sets the session cookies and then navigates to
/// the console. A 302 would continue the IdP's cross-site redirect chain, so
/// browsers would leave out the `SameSite=Strict` session cookie on the first
/// console request; a navigation started by this page is same-site.
fn complete(location: &str, cookies: Vec<HeaderValue>) -> Response {
    let escaped = location
        .replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    let body = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\">\
         <meta http-equiv=\"refresh\" content=\"0;url={escaped}\">\
         <title>Signing in…</title></head><body>\
         <p>Signed in. <a href=\"{escaped}\">Continue</a></p></body></html>"
    );
    let mut response = (StatusCode::OK, axum::response::Html(body)).into_response();
    let headers = response.headers_mut();
    if let Ok(refresh) = HeaderValue::from_str(&format!("0;url={location}")) {
        headers.insert(header::REFRESH, refresh);
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    for cookie in cookies {
        headers.append(header::SET_COOKIE, cookie);
    }
    response
}

pub(crate) fn fail(code: &str) -> Response {
    redirect(
        &format!("{}/login?sso_error={code}", console_base()),
        Vec::new(),
    )
}

pub(crate) fn reject(reason: impl std::fmt::Display) -> Response {
    warn!(target: "doorman::sso", "SSO sign-in rejected: {reason}");
    fail(ErrorCode::SSO_RESPONSE_REJECTED)
}

pub(crate) fn random() -> String {
    format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

fn challenge(verifier: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

#[derive(Deserialize)]
pub struct LoginQuery {
    return_to: Option<String>,
}

/// `GET /sso/oidc/login?return_to=`: start an Authorization Code + PKCE flow.
pub async fn oidc_login(
    State(state): State<AppState>,
    Query(query): Query<LoginQuery>,
) -> Response {
    let config = config();
    let (Some(oidc_config), Some(public)) = (&config.oidc, &config.public_url) else {
        return fail(ErrorCode::SSO_NOT_CONFIGURED);
    };
    let Some(storage) = state.storage.as_deref() else {
        return reject("no state store");
    };
    let discovery = match oidc::discover(&oidc_config.issuer).await {
        Ok(discovery) => discovery,
        Err(err) => return reject(err),
    };
    let flow_state = random();
    let nonce = random();
    let verifier = random();
    let saved = json!({
        "nonce": nonce,
        "verifier": verifier,
        "return_to": safe_return_to(query.return_to.as_deref()),
    });
    if let Err(err) = storage
        .set_ephemeral(
            &format!("sso_oidc_state:{flow_state}"),
            saved,
            STATE_TTL_SECONDS,
        )
        .await
    {
        return reject(err);
    }
    let mut url = match url::Url::parse(&discovery.authorization_endpoint) {
        Ok(url) => url,
        Err(err) => return reject(err),
    };
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &oidc_config.client_id)
        .append_pair("redirect_uri", &format!("{public}/sso/oidc/callback"))
        .append_pair("scope", &oidc_config.scopes)
        .append_pair("state", &flow_state)
        .append_pair("nonce", &nonce)
        .append_pair("code_challenge", &challenge(&verifier))
        .append_pair("code_challenge_method", "S256");
    redirect(url.as_str(), vec![flow_cookie(&flow_state)])
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

/// Entra replaces a too-long groups claim with `_claim_names` (overage), and
/// the true membership is then unknown.
fn groups_overage(claims: &serde_json::Map<String, Value>, name: &str) -> bool {
    claims.get(name).is_none()
        && claims
            .get("_claim_names")
            .and_then(|names| names.get(name))
            .is_some()
}

fn claim_groups(claims: &serde_json::Map<String, Value>, name: &str) -> Vec<String> {
    match claims.get(name) {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        Some(Value::String(group)) => vec![group.clone()],
        _ => Vec::new(),
    }
}

/// `GET /sso/oidc/callback`: exchange the code, check the ID token, sign in.
pub async fn oidc_callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<CallbackQuery>,
) -> Response {
    let config = config();
    let (Some(oidc_config), Some(public)) = (&config.oidc, &config.public_url) else {
        return fail(ErrorCode::SSO_NOT_CONFIGURED);
    };
    let Some(storage) = state.storage.as_deref() else {
        return reject("no state store");
    };
    let Some(flow_state) = query.state.as_deref().filter(|value| !value.is_empty()) else {
        return reject("callback without state");
    };
    if !flow_cookie_matches(&headers, flow_state) {
        return reject("OIDC flow was not started by this browser");
    }
    let key = format!("sso_oidc_state:{flow_state}");
    let saved = storage.get_ephemeral(&key).await.ok().flatten();
    let Some(saved) = saved.filter(|saved| !saved.is_null()) else {
        return reject("unknown, expired or reused state");
    };
    // Single use: a replayed callback finds nothing.
    let _ = storage.set_ephemeral(&key, Value::Null, 1).await;
    if let Some(error) = &query.error {
        return reject(format!("IdP returned error={error}"));
    }
    let Some(code) = &query.code else {
        return reject("callback without code");
    };
    let discovery = match oidc::discover(&oidc_config.issuer).await {
        Ok(discovery) => discovery,
        Err(err) => return reject(err),
    };
    let redirect_uri = format!("{public}/sso/oidc/callback");
    let verifier = saved["verifier"].as_str().unwrap_or_default();
    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", redirect_uri.as_str()),
        ("code_verifier", verifier),
    ];
    let basic = oidc_config
        .client_secret
        .as_deref()
        .map(|secret| (oidc_config.client_id.as_str(), secret));
    if basic.is_none() {
        form.push(("client_id", oidc_config.client_id.as_str()));
    }
    let tokens = match oidc::post_form_json(&discovery.token_endpoint, &form, basic).await {
        Ok(tokens) => tokens,
        Err(err) => return reject(err),
    };
    let Some(id_token) = tokens.get("id_token").and_then(Value::as_str) else {
        return reject("token response has no id_token");
    };
    let audiences = [oidc_config.client_id.clone()];
    let algorithms: Vec<String> = super::JWKS_ALGORITHMS
        .iter()
        .map(|alg| (*alg).to_owned())
        .collect();
    let claims = match oidc::verify(
        id_token,
        &oidc::Expectations {
            issuer: &oidc_config.issuer,
            jwks_uri: &discovery.jwks_uri,
            audiences: &audiences,
            algorithms: &algorithms,
        },
    )
    .await
    {
        Ok(claims) => claims,
        Err(err) => return reject(err),
    };
    if claims.get("nonce").and_then(Value::as_str) != saved["nonce"].as_str() {
        return reject("ID token nonce does not match");
    }
    if groups_overage(&claims, &oidc_config.groups_claim)
        && (!config.group_map.is_empty() || !config.role_map.is_empty())
    {
        return reject(
            "the IdP sent a group overage instead of groups; emit app-assigned groups or app roles",
        );
    }
    let Some(subject) = claims
        .get("sub")
        .and_then(Value::as_str)
        .filter(|sub| !sub.is_empty())
    else {
        return reject("ID token has no sub");
    };
    let identity = Identity {
        provider: "oidc",
        issuer: oidc_config.issuer.clone(),
        subject: subject.to_owned(),
        email: claims
            .get("email")
            .and_then(Value::as_str)
            .map(str::to_owned),
        email_trusted: claims.get("email_verified").and_then(Value::as_bool) == Some(true),
        preferred_username: claims
            .get("preferred_username")
            .and_then(Value::as_str)
            .map(str::to_owned),
        groups: claim_groups(&claims, &oidc_config.groups_claim),
    };
    let return_to = safe_return_to(saved["return_to"].as_str());
    finish(&state, &headers, storage, &identity, &return_to).await
}

/// Map the identity to a user and start a console session (OIDC and SAML).
pub async fn finish(
    state: &AppState,
    headers: &HeaderMap,
    storage: &crate::storage::runtime::SharedStorage,
    identity: &Identity,
    return_to: &str,
) -> Response {
    let user = match sign_in(storage, config(), identity).await {
        Ok(user) => user,
        Err(Refusal::Rejected(reason)) => return reject(reason),
        Err(refusal) => return fail(refusal.code()),
    };
    let username = user["username"].as_str().unwrap_or_default().to_owned();
    crate::observability::audit::management_mutation(
        &username,
        "user.login.sso",
        &username,
        "success",
    );
    match crate::routes::platform::console_session_cookies(state, headers, &user, &username, "sso")
        .await
    {
        Ok((_, mut cookies)) => {
            cookies.push(clear_flow_cookie());
            complete(&format!("{}{return_to}", console_base()), cookies)
        }
        Err(_) => reject("could not create the console session"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn return_to_must_be_a_console_path() {
        assert_eq!(
            safe_return_to(Some("/oauth/consent?request=1")),
            "/oauth/consent?request=1"
        );
        for bad in [
            "https://evil.example.com",
            "//evil.example.com",
            "/\\evil",
            "evil",
            "/a\nb",
        ] {
            assert_eq!(safe_return_to(Some(bad)), "/", "{bad}");
        }
        assert_eq!(safe_return_to(None), "/");
    }
}
