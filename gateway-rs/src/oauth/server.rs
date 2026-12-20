//! OAuth 2.1 authorization server for MCP clients (step 8, 8b-contract).
//!
//! Public endpoints: metadata (RFC 8414, RFC 9728), dynamic client
//! registration (RFC 7591, public clients), authorize (PKCE S256, RFC 8707
//! resource, RFC 9207 `iss`), token (code and rotating refresh), revoke.
//! The consent decision itself is made in the console (`console.rs`).
//!
//! Tokens are opaque: `dko_` access tokens (1 h) and `dkr_` refresh tokens
//! (30 d), stored only as `hash_key` digests, bound to one user, client and
//! MCP server (resource). A connection groups a token family; revoking it,
//! reusing a rotated refresh token, or deleting the user ends it.

use axum::{
    Form, Json,
    extract::{Path, Query, State, rejection::JsonRejection},
    response::{IntoResponse, Redirect, Response},
};
use base64::Engine;
use http::{HeaderMap, HeaderValue, StatusCode, header};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    ai::keys::{AiPrincipal, generate_key, hash_key},
    error_codes::ErrorCode,
    policy::{PolicyFailure, PolicyStage},
    state::AppState,
    storage::{models::PolicyDocuments, runtime::SharedStorage},
};

use super::config;

pub const ACCESS_PREFIX: &str = "dko_";
pub const REFRESH_PREFIX: &str = "dkr_";
pub const ACCESS_TTL_SECONDS: u64 = 3600;
pub const REFRESH_TTL_SECONDS: u64 = 30 * 24 * 3600;
pub const REQUEST_TTL_SECONDS: u64 = 600;
pub const CODE_TTL_SECONDS: u64 = 300;
pub const SCOPE: &str = "mcp";
const MAX_REDIRECT_URIS: usize = 10;
pub(crate) const MAX_REGISTRATION_BODY_BYTES: usize = 64 * 1024;

pub(crate) fn now() -> u64 {
    time::OffsetDateTime::now_utc().unix_timestamp().max(0) as u64
}

fn rfc3339(seconds: u64) -> String {
    time::OffsetDateTime::from_unix_timestamp(seconds as i64)
        .ok()
        .and_then(|at| {
            at.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_default()
}

fn new_secret(prefix: &str) -> String {
    let key = generate_key();
    format!("{prefix}{}", &key[crate::ai::keys::KEY_PREFIX.len()..])
}

pub fn resource_url(issuer: &str, name: &str, version: &str) -> String {
    format!("{issuer}/api/mcp/{name}/{version}")
}

pub fn resource_metadata_url(issuer: &str, name: &str, version: &str) -> String {
    format!("{issuer}/.well-known/oauth-protected-resource/api/mcp/{name}/{version}")
}

/// `WWW-Authenticate` for a 401 on an MCP route, when OAuth is on.
pub fn challenge(name: &str, version: &str) -> Option<HeaderValue> {
    let issuer = config().issuer()?;
    HeaderValue::from_str(&format!(
        "Bearer resource_metadata=\"{}\", scope=\"{SCOPE}\"",
        resource_metadata_url(issuer, name, version)
    ))
    .ok()
}

/// The active MCP server a resource URL names.
pub(crate) fn mcp_api_for_resource<'a>(
    documents: &'a PolicyDocuments,
    issuer: &str,
    resource: &str,
) -> Option<&'a Value> {
    let rest = resource.strip_prefix(&format!("{issuer}/api/mcp/"))?;
    let (name, version) = rest.split_once('/')?;
    if version.contains('/') || name.is_empty() || version.is_empty() {
        return None;
    }
    documents.apis.iter().find(|api| {
        api.get("api_name").and_then(Value::as_str) == Some(name)
            && api.get("api_version").and_then(Value::as_str) == Some(version)
            && crate::platform_contract::is_mcp_api(api)
            && api.get("active").and_then(Value::as_bool) != Some(false)
    })
}

pub(crate) fn user_active(documents: &PolicyDocuments, username: &str) -> bool {
    documents.users.iter().any(|user| {
        user.get("username").and_then(Value::as_str) == Some(username)
            && user.get("active").and_then(Value::as_bool) != Some(false)
    })
}

fn cors(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("content-type, mcp-protocol-version"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, OPTIONS"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn not_enabled() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({"error": "not_found", "error_description": "OAuth is not enabled on this gateway"})),
    )
        .into_response()
}

fn oauth_error(status: StatusCode, error: &str, description: &str) -> Response {
    cors(
        (
            status,
            Json(json!({"error": error, "error_description": description})),
        )
            .into_response(),
    )
}

fn unavailable(description: &str) -> Response {
    oauth_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
        description,
    )
}

pub async fn preflight() -> Response {
    cors(StatusCode::NO_CONTENT.into_response())
}

// ── Metadata ────────────────────────────────────────────────────────────────

pub async fn authorization_server_metadata() -> Response {
    let Some(issuer) = config().issuer() else {
        return not_enabled();
    };
    cors(
        Json(json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/oauth/authorize"),
            "token_endpoint": format!("{issuer}/oauth/token"),
            "registration_endpoint": format!("{issuer}/oauth/register"),
            "revocation_endpoint": format!("{issuer}/oauth/revoke"),
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none"],
            "revocation_endpoint_auth_methods_supported": ["none"],
            "scopes_supported": [SCOPE],
            "authorization_response_iss_parameter_supported": true,
        }))
        .into_response(),
    )
}

pub async fn protected_resource_metadata(
    State(state): State<AppState>,
    Path((name, version)): Path<(String, String)>,
) -> Response {
    let Some(issuer) = config().issuer() else {
        return not_enabled();
    };
    let resource = resource_url(issuer, &name, &version);
    let described = match state.storage.as_deref() {
        Some(storage) => storage
            .load_policy_documents()
            .await
            .ok()
            .and_then(|documents| {
                mcp_api_for_resource(&documents, issuer, &resource).map(|api| {
                    api.get("api_description")
                        .and_then(Value::as_str)
                        .filter(|text| !text.is_empty())
                        .map(str::to_owned)
                        .unwrap_or_else(|| format!("{name} {version}"))
                })
            }),
        None => None,
    };
    let Some(resource_name) = described else {
        return oauth_error(StatusCode::NOT_FOUND, "not_found", "Unknown MCP server");
    };
    cors(
        Json(json!({
            "resource": resource,
            "authorization_servers": [issuer],
            "bearer_methods_supported": ["header"],
            "scopes_supported": [SCOPE],
            "resource_name": resource_name,
        }))
        .into_response(),
    )
}

// ── Registration ────────────────────────────────────────────────────────────

/// https, http on loopback, or a private-use scheme (`cursor://…`); no fragment.
pub fn redirect_uri_allowed(uri: &str) -> bool {
    let Ok(url) = url::Url::parse(uri) else {
        return false;
    };
    if url.fragment().is_some() || !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    match url.scheme() {
        "https" => url.host_str().is_some(),
        "http" => matches!(
            url.host(),
            Some(url::Host::Domain("localhost"))
                | Some(url::Host::Ipv4(std::net::Ipv4Addr::LOCALHOST))
                | Some(url::Host::Ipv6(std::net::Ipv6Addr::LOCALHOST))
        ),
        // Private-use URI schemes (RFC 8252 §7.1) contain a dot or are
        // app names; refuse schemes browsers treat as active content.
        scheme => !matches!(
            scheme,
            "javascript" | "data" | "file" | "blob" | "about" | "vbscript"
        ),
    }
}

// An untagged struct variant requires a JSON object and ignores extension metadata.
#[derive(Deserialize)]
#[serde(untagged)]
pub(crate) enum RegistrationRequest {
    Metadata {
        client_name: Option<String>,
        #[serde(default)]
        redirect_uris: Vec<String>,
        token_endpoint_auth_method: Option<String>,
    },
}

pub(crate) async fn register(
    State(state): State<AppState>,
    request: Result<Json<RegistrationRequest>, JsonRejection>,
) -> Response {
    if config().issuer().is_none() {
        return not_enabled();
    }
    let Some(storage) = state.storage.as_deref() else {
        return unavailable("Gateway state store unavailable");
    };
    let (client_name, redirect_uris, token_endpoint_auth_method) = match request {
        Ok(Json(RegistrationRequest::Metadata {
            client_name,
            redirect_uris,
            token_endpoint_auth_method,
        })) => (client_name, redirect_uris, token_endpoint_auth_method),
        Err(rejection) => {
            let (status, description) = if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
                (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "Registration metadata exceeds 64 KiB",
                )
            } else {
                (
                    StatusCode::BAD_REQUEST,
                    "Body must be a JSON object with valid client metadata",
                )
            };
            return oauth_error(status, "invalid_client_metadata", description);
        }
    };
    if redirect_uris.is_empty() || redirect_uris.len() > MAX_REDIRECT_URIS {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "Give 1 to 10 redirect_uris",
        );
    }
    if let Some(bad) = redirect_uris.iter().find(|uri| !redirect_uri_allowed(uri)) {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            &format!("Redirect URI not allowed: {bad}"),
        );
    }
    if token_endpoint_auth_method.is_some_and(|method| method != "none") {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "Only public clients (token_endpoint_auth_method \"none\") are supported",
        );
    }
    let client_name: String = client_name
        .as_deref()
        .unwrap_or("MCP client")
        .chars()
        .filter(|c| !c.is_control())
        .take(100)
        .collect();
    let client_id = format!("dkc_{}", uuid::Uuid::new_v4().simple());
    let issued_at = now();
    let record = json!({
        "client_id": client_id,
        "client_name": client_name,
        "redirect_uris": redirect_uris,
        "client_id_issued_at": issued_at,
    });
    if storage.insert_one("oauth_clients", record).await.is_err() {
        return oauth_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            "Could not register the client",
        );
    }
    cors(
        (
            StatusCode::CREATED,
            Json(json!({
                "client_id": client_id,
                "client_name": client_name,
                "redirect_uris": redirect_uris,
                "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "client_id_issued_at": issued_at,
            })),
        )
            .into_response(),
    )
}

// ── Authorize ───────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct AuthorizeQuery {
    response_type: Option<String>,
    client_id: Option<String>,
    redirect_uri: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    resource: Option<String>,
    state: Option<String>,
    scope: Option<String>,
}

fn error_page(message: &str) -> Response {
    let message = message
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    (
        StatusCode::BAD_REQUEST,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        format!(
            "<!doctype html><title>Sign-in request refused</title><h1>Sign-in request refused</h1><p>{message}</p>"
        ),
    )
        .into_response()
}

/// Redirect back to the client with `params` plus `state` and `iss`.
pub(crate) fn client_redirect(
    redirect_uri: &str,
    params: &[(&str, &str)],
    state: Option<&str>,
) -> String {
    let issuer = config().issuer().unwrap_or_default();
    let mut url = match url::Url::parse(redirect_uri) {
        Ok(url) => url,
        Err(_) => return redirect_uri.to_owned(),
    };
    {
        let mut query = url.query_pairs_mut();
        for (name, value) in params {
            query.append_pair(name, value);
        }
        if let Some(state) = state {
            query.append_pair("state", state);
        }
        query.append_pair("iss", issuer);
    }
    url.to_string()
}

pub async fn authorize(
    State(state): State<AppState>,
    Query(query): Query<AuthorizeQuery>,
) -> Response {
    let (Some(issuer), Some(console)) = (config().issuer(), config().console_url.as_deref()) else {
        return not_enabled();
    };
    let Some(storage) = state.storage.as_deref() else {
        return error_page("The gateway state store is unavailable. Try again shortly.");
    };
    // Without a known client and an exactly registered redirect URI nothing
    // may be sent back to the redirect URI.
    let (Some(client_id), Some(redirect_uri)) = (&query.client_id, &query.redirect_uri) else {
        return error_page("client_id and redirect_uri are required.");
    };
    let client = storage
        .find_one("oauth_clients", &json!({"client_id": client_id}))
        .await
        .ok()
        .flatten();
    let Some(client) = client else {
        return error_page("Unknown client. Register the client first.");
    };
    let registered = client
        .get("redirect_uris")
        .and_then(Value::as_array)
        .is_some_and(|uris| uris.iter().any(|uri| uri.as_str() == Some(redirect_uri)));
    if !registered {
        return error_page("This redirect URI is not registered for the client.");
    }
    let client_state = query.state.as_deref();
    let refuse = |error: &str, description: &str| {
        Redirect::to(&client_redirect(
            redirect_uri,
            &[("error", error), ("error_description", description)],
            client_state,
        ))
        .into_response()
    };
    if query.response_type.as_deref() != Some("code") {
        return refuse("unsupported_response_type", "response_type must be code");
    }
    let Some(challenge) = query
        .code_challenge
        .as_deref()
        .filter(|challenge| (43..=128).contains(&challenge.len()))
    else {
        return refuse("invalid_request", "code_challenge is required (PKCE)");
    };
    if query.code_challenge_method.as_deref() != Some("S256") {
        return refuse("invalid_request", "code_challenge_method must be S256");
    }
    if let Some(scope) = &query.scope
        && scope.split_whitespace().any(|item| item != SCOPE)
    {
        return refuse("invalid_scope", "The only scope is mcp");
    }
    let Some(resource) = query.resource.as_deref() else {
        return refuse("invalid_target", "resource is required (RFC 8707)");
    };
    let documents = match storage.load_policy_documents().await {
        Ok(documents) => documents,
        Err(_) => return refuse("temporarily_unavailable", "Gateway state store unavailable"),
    };
    let Some(api) = mcp_api_for_resource(&documents, issuer, resource) else {
        return refuse(
            "invalid_target",
            "resource is not an MCP server on this gateway",
        );
    };
    let request_id = uuid::Uuid::new_v4().simple().to_string();
    let record = json!({
        "request_id": request_id,
        "client_id": client_id,
        "client_name": client.get("client_name"),
        "redirect_uri": redirect_uri,
        "code_challenge": challenge,
        "state": client_state,
        "resource": resource,
        "api_id": api.get("api_id"),
        "scope": SCOPE,
        "expires_at": now() + REQUEST_TTL_SECONDS,
    });
    if storage.insert_one("oauth_requests", record).await.is_err() {
        return refuse("temporarily_unavailable", "Could not start the sign-in");
    }
    Redirect::to(&format!("{console}/oauth/consent?request={request_id}")).into_response()
}

// ── Token ───────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct TokenForm {
    grant_type: Option<String>,
    code: Option<String>,
    redirect_uri: Option<String>,
    client_id: Option<String>,
    code_verifier: Option<String>,
    refresh_token: Option<String>,
    resource: Option<String>,
}

pub fn pkce_matches(verifier: &str, challenge: &str) -> bool {
    if !(43..=128).contains(&verifier.len())
        || !verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
    {
        return false;
    }
    let digest = Sha256::digest(verifier.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest) == challenge
}

/// Issues an access + refresh token pair for a connection.
async fn issue(storage: &SharedStorage, connection: &Value) -> Option<Value> {
    let access = new_secret(ACCESS_PREFIX);
    let refresh = new_secret(REFRESH_PREFIX);
    let issued = now();
    let base = |kind: &str, ttl: u64, token: &str| {
        json!({
            "token_hash": hash_key(token),
            "kind": kind,
            "connection_id": connection["connection_id"],
            "username": connection["username"],
            "client_id": connection["client_id"],
            "resource": connection["resource"],
            "issued_at": issued,
            "expires_at": issued + ttl,
            "used": false,
        })
    };
    for record in [
        base("access", ACCESS_TTL_SECONDS, &access),
        base("refresh", REFRESH_TTL_SECONDS, &refresh),
    ] {
        if storage.insert_one("oauth_tokens", record).await.is_err() {
            return None;
        }
    }
    let _ = storage
        .update_one(
            "oauth_connections",
            &json!({"connection_id": connection["connection_id"]}),
            &json!({"expires_at": issued + REFRESH_TTL_SECONDS}),
        )
        .await;
    Some(json!({
        "access_token": access,
        "token_type": "Bearer",
        "expires_in": ACCESS_TTL_SECONDS,
        "refresh_token": refresh,
        "scope": SCOPE,
    }))
}

pub async fn token(State(state): State<AppState>, Form(form): Form<TokenForm>) -> Response {
    if config().issuer().is_none() {
        return not_enabled();
    }
    let Some(storage) = state.storage.as_deref() else {
        return unavailable("Gateway state store unavailable");
    };
    let invalid_grant =
        |description: &str| oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", description);
    let Some(client_id) = form.client_id.as_deref() else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "client_id is required",
        );
    };
    let documents = match storage.load_policy_documents().await {
        Ok(documents) => documents,
        Err(_) => {
            return oauth_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                "Gateway state store unavailable",
            );
        }
    };
    let connection = match form.grant_type.as_deref() {
        Some("authorization_code") => {
            let (Some(code), Some(verifier)) = (&form.code, &form.code_verifier) else {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "code and code_verifier are required",
                );
            };
            let filter = json!({"code_hash": hash_key(code)});
            let Some(record) = storage
                .find_one("oauth_codes", &filter)
                .await
                .ok()
                .flatten()
            else {
                return invalid_grant("Unknown or expired code");
            };
            // Single use: the code is gone whatever happens next.
            let _ = storage.delete_one("oauth_codes", &filter).await;
            if record["expires_at"].as_u64().unwrap_or(0) <= now()
                || record["client_id"].as_str() != Some(client_id)
                || form.redirect_uri.as_deref() != record["redirect_uri"].as_str()
            {
                return invalid_grant("Code does not match this client, redirect URI or time");
            }
            if form
                .resource
                .as_deref()
                .is_some_and(|resource| Some(resource) != record["resource"].as_str())
            {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_target",
                    "resource does not match the authorization",
                );
            }
            if !pkce_matches(
                verifier,
                record["code_challenge"].as_str().unwrap_or_default(),
            ) {
                return invalid_grant("code_verifier does not match the code_challenge");
            }
            let username = record["username"].as_str().unwrap_or_default();
            if !user_active(&documents, username) {
                return invalid_grant("The user is no longer active");
            }
            let issued = now();
            let connection = json!({
                "connection_id": uuid::Uuid::new_v4().simple().to_string(),
                "username": username,
                "client_id": client_id,
                "client_name": record["client_name"],
                "resource": record["resource"],
                "api_id": record["api_id"],
                "server": record["server"],
                "created_at": issued,
                "last_used_at": issued,
                "expires_at": issued + REFRESH_TTL_SECONDS,
                "revoked": false,
            });
            if storage
                .insert_one("oauth_connections", connection.clone())
                .await
                .is_err()
            {
                return oauth_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "temporarily_unavailable",
                    "Could not record the connection",
                );
            }
            connection
        }
        Some("refresh_token") => {
            let Some(refresh) = &form.refresh_token else {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "refresh_token is required",
                );
            };
            let filter = json!({"token_hash": hash_key(refresh), "kind": "refresh"});
            let Some(record) = storage
                .find_one("oauth_tokens", &filter)
                .await
                .ok()
                .flatten()
            else {
                return invalid_grant("Unknown refresh token");
            };
            let connection_filter = json!({"connection_id": record["connection_id"]});
            if record["used"].as_bool() == Some(true) {
                // A rotated refresh token came back: assume it leaked.
                let revoked = storage
                    .update_one(
                        "oauth_connections",
                        &connection_filter,
                        &json!({"revoked": true}),
                    )
                    .await;
                if revoked.is_err() {
                    tracing::error!(
                        client_id,
                        "OAuth refresh token reused; connection revocation failed"
                    );
                    return invalid_grant("Refresh token already used");
                }
                tracing::warn!(client_id, "OAuth refresh token reused; connection revoked");
                return invalid_grant("Refresh token already used; the connection was revoked");
            }
            if record["client_id"].as_str() != Some(client_id)
                || record["expires_at"].as_u64().unwrap_or(0) <= now()
            {
                return invalid_grant("Refresh token does not match this client or has expired");
            }
            if form
                .resource
                .as_deref()
                .is_some_and(|resource| Some(resource) != record["resource"].as_str())
            {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_target",
                    "resource does not match the connection",
                );
            }
            let Some(connection) = storage
                .find_one("oauth_connections", &connection_filter)
                .await
                .ok()
                .flatten()
                .filter(|connection| connection["revoked"].as_bool() != Some(true))
            else {
                return invalid_grant("The connection was revoked");
            };
            if !user_active(
                &documents,
                connection["username"].as_str().unwrap_or_default(),
            ) {
                return invalid_grant("The user is no longer active");
            }
            let _ = storage
                .update_one("oauth_tokens", &filter, &json!({"used": true}))
                .await;
            connection
        }
        _ => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "unsupported_grant_type",
                "grant_type must be authorization_code or refresh_token",
            );
        }
    };
    match issue(storage, &connection).await {
        Some(body) => cors(Json(body).into_response()),
        None => unavailable("Could not issue tokens"),
    }
}

#[derive(Deserialize)]
pub struct RevokeForm {
    token: Option<String>,
}

/// RFC 7009: always 200; revoking either token ends the whole connection.
pub async fn revoke(State(state): State<AppState>, Form(form): Form<RevokeForm>) -> Response {
    if config().issuer().is_none() {
        return not_enabled();
    }
    if let (Some(storage), Some(token)) = (state.storage.as_deref(), form.token.as_deref()) {
        // Unknown tokens stay an opaque 200; an infrastructure failure is a 503
        // (RFC 7009 section 2.2.1) so the client does not assume revocation.
        let record = match storage
            .find_one("oauth_tokens", &json!({"token_hash": hash_key(token)}))
            .await
        {
            Ok(record) => record,
            Err(_) => return cors(StatusCode::SERVICE_UNAVAILABLE.into_response()),
        };
        if let Some(record) = record
            && storage
                .update_one(
                    "oauth_connections",
                    &json!({"connection_id": record["connection_id"]}),
                    &json!({"revoked": true}),
                )
                .await
                .is_err()
        {
            return cors(StatusCode::SERVICE_UNAVAILABLE.into_response());
        }
    }
    cors(StatusCode::OK.into_response())
}

// ── Resource side: resolving `dko_` tokens on MCP routes ────────────────────

fn token_failure(message: &str) -> PolicyFailure {
    PolicyFailure::new(
        PolicyStage::Authentication,
        StatusCode::UNAUTHORIZED,
        ErrorCode::AI_ACCESS_KEY_INVALID,
        message,
    )
}

/// The `dko_` bearer token on an MCP request, if any.
pub fn bearer_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| {
            value
                .strip_prefix("Bearer ")
                .or_else(|| value.strip_prefix("bearer "))
        })
        .map(str::trim)
        .filter(|token| token.starts_with(ACCESS_PREFIX))
        .map(str::to_owned)
}

/// Resolves a Doorman OAuth access token for `/api/mcp/{name}/{version}`.
/// None: the request carries no `dko_` token (use the normal key/JWT path).
pub async fn resolve_access_token(
    storage: Option<&SharedStorage>,
    headers: &HeaderMap,
    documents: &PolicyDocuments,
    name: &str,
    version: &str,
) -> Option<Result<AiPrincipal, PolicyFailure>> {
    let token = bearer_token(headers)?;
    let result = async {
        let issuer = config()
            .issuer()
            .ok_or_else(|| token_failure("OAuth is not enabled on this gateway"))?;
        let storage = storage.ok_or_else(|| token_failure("Gateway state store unavailable"))?;
        let record = storage
            .find_one(
                "oauth_tokens",
                &json!({"token_hash": hash_key(&token), "kind": "access"}),
            )
            .await
            .ok()
            .flatten()
            .ok_or_else(|| token_failure("Invalid access token"))?;
        if record["expires_at"].as_u64().unwrap_or(0) <= now() {
            return Err(token_failure("Access token has expired"));
        }
        if record["resource"].as_str() != Some(resource_url(issuer, name, version).as_str()) {
            return Err(token_failure(
                "Access token was issued for a different MCP server",
            ));
        }
        let connection_filter = json!({"connection_id": record["connection_id"]});
        let connection = storage
            .find_one("oauth_connections", &connection_filter)
            .await
            .ok()
            .flatten()
            .filter(|connection| connection["revoked"].as_bool() != Some(true))
            .ok_or_else(|| token_failure("Access token has been revoked"))?;
        let username = connection["username"].as_str().unwrap_or_default();
        if !user_active(documents, username) {
            return Err(token_failure("Invalid access token"));
        }
        // Coarse last-used tracking (at most once a minute per connection).
        if connection["last_used_at"].as_u64().unwrap_or(0) + 60 < now() {
            let _ = storage
                .update_one(
                    "oauth_connections",
                    &connection_filter,
                    &json!({"last_used_at": now()}),
                )
                .await;
        }
        Ok(AiPrincipal {
            username: username.to_owned(),
            key_id: format!(
                "oauth:{}",
                connection["connection_id"].as_str().unwrap_or_default()
            ),
        })
    }
    .await;
    Some(result)
}

/// Ends every connection a user has (user deleted, or an admin request).
/// `Ok(n)` counts confirmed updates; `Err(())` means at least one live
/// connection could not be confirmed revoked (lookup or write failure).
pub async fn revoke_user(storage: Option<&SharedStorage>, username: &str) -> Result<u64, ()> {
    let Some(storage) = storage else {
        return Ok(0);
    };
    let Ok(connections) = storage
        .find_many(
            "oauth_connections",
            &json!({"username": username, "revoked": false}),
        )
        .await
    else {
        tracing::error!("could not load OAuth connections to revoke");
        return Err(());
    };
    let mut revoked = 0;
    let mut failed = false;
    for connection in connections {
        match storage
            .update_one(
                "oauth_connections",
                &json!({"connection_id": connection["connection_id"]}),
                &json!({"revoked": true}),
            )
            .await
        {
            Ok(Some(_)) => revoked += 1,
            // Removed concurrently: nothing left to revoke.
            Ok(None) => {}
            Err(_) => failed = true,
        }
    }
    if failed {
        tracing::error!("could not revoke every OAuth connection for a user");
        return Err(());
    }
    Ok(revoked)
}

pub(crate) fn connection_summary(connection: &Value) -> Value {
    json!({
        "connection_id": connection["connection_id"],
        "client_name": connection["client_name"],
        "client_id": connection["client_id"],
        "server": connection["server"],
        "resource": connection["resource"],
        "created_at": rfc3339(connection["created_at"].as_u64().unwrap_or(0)),
        "last_used_at": rfc3339(connection["last_used_at"].as_u64().unwrap_or(0)),
        "expires_at": rfc3339(connection["expires_at"].as_u64().unwrap_or(0)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_and_redirect_rules() {
        // RFC 7636 appendix B.
        assert!(pkce_matches(
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        ));
        assert!(!pkce_matches(
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXx",
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        ));
        assert!(!pkce_matches(
            "short",
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        ));
        assert!(redirect_uri_allowed("https://app.example.com/callback"));
        assert!(redirect_uri_allowed("http://localhost:33418/callback"));
        assert!(redirect_uri_allowed("http://127.0.0.1:5000/cb"));
        assert!(redirect_uri_allowed(
            "cursor://anysphere.cursor-mcp/oauth/callback"
        ));
        assert!(!redirect_uri_allowed("http://app.example.com/callback"));
        assert!(!redirect_uri_allowed("https://app.example.com/cb#frag"));
        assert!(!redirect_uri_allowed("javascript:alert(1)"));
        assert!(!redirect_uri_allowed("not a url"));
    }

    #[test]
    fn secrets_are_prefixed_and_not_dk_keys() {
        let access = new_secret(ACCESS_PREFIX);
        assert!(access.starts_with("dko_"));
        assert!(!access.starts_with(crate::ai::keys::KEY_PREFIX));
        assert!(access.len() > 30);
    }
}
