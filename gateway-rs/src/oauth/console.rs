//! `/platform/oauth/*`: the console consent decision and Connected apps
//! (8b-contract). Runs behind the normal console session (cookie + CSRF).

use std::collections::HashMap;

use axum::response::Response;
use http::{Method, StatusCode};
use serde_json::{Value, json};

use crate::{
    ai::keys::hash_key,
    routes::platform::{error, has_permission, success, unexpected},
    state::AppState,
};

use super::{
    config,
    server::{CODE_TTL_SECONDS, client_redirect, connection_summary, now, revoke_user},
};

const REQUEST_NOT_FOUND: &str = "OAUTH001";
const OAUTH_DISABLED: &str = "OAUTH002";

fn not_found(request_id: &str) -> Response {
    error(
        StatusCode::NOT_FOUND,
        REQUEST_NOT_FOUND,
        "This sign-in request has expired or does not exist. Start again from your MCP client.",
        request_id,
    )
}

pub(crate) async fn dispatch(
    state: &AppState,
    method: &Method,
    path: &str,
    _query: &HashMap<String, String>,
    payload: Value,
    username: &str,
    request_id: &str,
) -> Response {
    if config().issuer().is_none() {
        return error(
            StatusCode::NOT_FOUND,
            OAUTH_DISABLED,
            "OAuth is not enabled on this gateway (DOORMAN_PUBLIC_URL is not set)",
            request_id,
        );
    }
    let Some(storage) = state.storage.as_deref() else {
        return unexpected(request_id);
    };
    let segments: Vec<&str> = path.trim_matches('/').split('/').collect();
    match (method.clone(), segments.as_slice()) {
        (Method::GET, ["oauth", "requests", id]) => {
            let Some((request, api)) = pending(state, id).await else {
                return not_found(request_id);
            };
            let documents = storage.load_policy_documents().await.ok();
            let user_has_access = documents
                .as_ref()
                .is_some_and(|documents| has_access(documents, &api, username));
            let redirect_host = request["redirect_uri"]
                .as_str()
                .and_then(|uri| url::Url::parse(uri).ok())
                .map(|url| match url.host_str() {
                    Some(host) => host.to_owned(),
                    None => format!("{}:", url.scheme()),
                });
            success(
                StatusCode::OK,
                json!({
                    "request_id": id,
                    "client_name": request["client_name"],
                    "client_id": request["client_id"],
                    "redirect_host": redirect_host,
                    "resource": request["resource"],
                    "server": {
                        "name": api["api_name"],
                        "version": api["api_version"],
                        "description": api["api_description"],
                    },
                    "scopes": [super::server::SCOPE],
                    "expires_at": request["expires_at"],
                    "user_has_access": user_has_access,
                }),
                request_id,
            )
        }
        (Method::POST, ["oauth", "consent"]) => {
            let Some(id) = payload.get("request_id").and_then(Value::as_str) else {
                return not_found(request_id);
            };
            let Some((request, api)) = pending(state, id).await else {
                return not_found(request_id);
            };
            // Single use, approved or not.
            let _ = storage
                .delete_one("oauth_requests", &json!({"request_id": id}))
                .await;
            let redirect_uri = request["redirect_uri"].as_str().unwrap_or_default();
            let client_state = request["state"].as_str();
            let approve = payload.get("approve").and_then(Value::as_bool) == Some(true);
            let allowed = storage
                .load_policy_documents()
                .await
                .is_ok_and(|documents| has_access(&documents, &api, username));
            let redirect_url = if !approve || !allowed {
                client_redirect(
                    redirect_uri,
                    &[
                        ("error", "access_denied"),
                        (
                            "error_description",
                            if approve {
                                "You do not have access to this MCP server"
                            } else {
                                "The request was declined"
                            },
                        ),
                    ],
                    client_state,
                )
            } else {
                let code = format!("dka_{}", uuid::Uuid::new_v4().simple());
                let record = json!({
                    "code_hash": hash_key(&code),
                    "client_id": request["client_id"],
                    "client_name": request["client_name"],
                    "redirect_uri": redirect_uri,
                    "code_challenge": request["code_challenge"],
                    "resource": request["resource"],
                    "api_id": request["api_id"],
                    "server": format!(
                        "{}/{}",
                        api["api_name"].as_str().unwrap_or_default(),
                        api["api_version"].as_str().unwrap_or_default()
                    ),
                    "username": username,
                    "expires_at": now() + CODE_TTL_SECONDS,
                });
                if storage.insert_one("oauth_codes", record).await.is_err() {
                    return unexpected(request_id);
                }
                crate::observability::audit::management_mutation(
                    username,
                    "oauth.consent",
                    request["client_id"].as_str().unwrap_or_default(),
                    "success",
                );
                client_redirect(redirect_uri, &[("code", &code)], client_state)
            };
            success(
                StatusCode::OK,
                json!({"redirect_url": redirect_url}),
                request_id,
            )
        }
        (Method::GET, ["oauth", "connections"]) => connections(state, username, request_id).await,
        (Method::DELETE, ["oauth", "connections", connection_id]) => {
            let filter = json!({"connection_id": connection_id, "username": username});
            match storage.find_one("oauth_connections", &filter).await {
                Ok(Some(_)) => {
                    if storage
                        .update_one("oauth_connections", &filter, &json!({"revoked": true}))
                        .await
                        .is_err()
                    {
                        crate::observability::audit::management_mutation(
                            username,
                            "oauth.connection.revoke",
                            connection_id,
                            "failure",
                        );
                        return unexpected(request_id);
                    }
                    crate::observability::audit::management_mutation(
                        username,
                        "oauth.connection.revoke",
                        connection_id,
                        "success",
                    );
                    success(StatusCode::OK, json!({"revoked": 1}), request_id)
                }
                Ok(None) => error(
                    StatusCode::NOT_FOUND,
                    REQUEST_NOT_FOUND,
                    "Connected app not found",
                    request_id,
                ),
                Err(_) => unexpected(request_id),
            }
        }
        (Method::GET, ["oauth", "users", target, "connections"]) => {
            if !has_permission(state, username, "manage_users").await {
                return forbidden(request_id);
            }
            connections(state, target, request_id).await
        }
        (Method::DELETE, ["oauth", "users", target, "connections"]) => {
            if !has_permission(state, username, "manage_users").await {
                return forbidden(request_id);
            }
            let Ok(revoked) = revoke_user(Some(storage), target).await else {
                crate::observability::audit::management_mutation(
                    username,
                    "oauth.connections.revoke_all",
                    target,
                    "failure",
                );
                return unexpected(request_id);
            };
            crate::observability::audit::management_mutation(
                username,
                "oauth.connections.revoke_all",
                target,
                "success",
            );
            success(StatusCode::OK, json!({"revoked": revoked}), request_id)
        }
        _ => error(StatusCode::NOT_FOUND, "GTW002", "Not found", request_id),
    }
}

fn forbidden(request_id: &str) -> Response {
    error(
        StatusCode::FORBIDDEN,
        "PLAT403",
        "You do not have permission to manage other users' connected apps",
        request_id,
    )
}

/// An unexpired authorization request and the MCP server it names.
async fn pending(state: &AppState, id: &str) -> Option<(Value, Value)> {
    let storage = state.storage.as_deref()?;
    let request = storage
        .find_one("oauth_requests", &json!({"request_id": id}))
        .await
        .ok()
        .flatten()
        .filter(|request| request["expires_at"].as_u64().unwrap_or(0) > now())?;
    let documents = storage.load_policy_documents().await.ok()?;
    let api = documents
        .apis
        .iter()
        .find(|api| api.get("api_id") == request.get("api_id"))
        .cloned()?;
    Some((request, api))
}

fn has_access(
    documents: &crate::storage::models::PolicyDocuments,
    api: &Value,
    username: &str,
) -> bool {
    let Some(user) = crate::ai::access::find_user(documents, username) else {
        return false;
    };
    crate::ai::mcp::usable_servers(documents, user)
        .iter()
        .any(|server| {
            api.get("api_name").and_then(Value::as_str) == Some(server.name.as_str())
                && api.get("api_version").and_then(Value::as_str) == Some(server.version.as_str())
        })
}

async fn connections(state: &AppState, username: &str, request_id: &str) -> Response {
    let Some(storage) = state.storage.as_deref() else {
        return unexpected(request_id);
    };
    match storage
        .find_many(
            "oauth_connections",
            &json!({"username": username, "revoked": false}),
        )
        .await
    {
        Ok(mut list) => {
            let now = now();
            list.retain(|connection| connection["expires_at"].as_u64().unwrap_or(0) > now);
            list.sort_by_key(|connection| {
                std::cmp::Reverse(connection["last_used_at"].as_u64().unwrap_or(0))
            });
            let list: Vec<Value> = list.iter().map(connection_summary).collect();
            success(StatusCode::OK, json!({"connections": list}), request_id)
        }
        Err(_) => unexpected(request_id),
    }
}
