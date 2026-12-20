//! SCIM 2.0 provisioning (RFC 7643/7644) at `/scim/v2`, on when `SCIM_TOKEN`
//! is set. Users and Groups support list (`eq` filters, 1-based paging), get,
//! create, replace, PATCH and delete, in the shapes Okta and Entra send.
//!
//! - A SCIM user is a Doorman user with `managed_by: "scim"` and a stable
//!   opaque `scim_id`. The SCIM `userName` is kept as `scim_user_name`, so it
//!   can change without renaming the Doorman account.
//! - SCIM groups are IdP groups (`scim_groups`). Their display names feed the
//!   same `SSO_GROUP_MAP` / `SSO_ROLE_MAP` as SSO sign-in, so admin is still
//!   only granted through an explicit mapping.
//! - `active: false` disables the account, revokes its console sessions and
//!   OAuth connections; the policy path already refuses inactive users' API
//!   keys and tokens. DELETE disables the account and detaches it from SCIM.

// Helpers return the finished SCIM error response as their `Err`.
#![allow(clippy::result_large_err)]

use std::collections::{HashMap, HashSet};

use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    response::{IntoResponse, Response},
};
use http::{HeaderMap, HeaderValue, StatusCode, header};
use serde_json::{Map, Value, json};
use tracing::warn;

use crate::{
    observability::audit,
    sso::{
        self,
        identity::{
            clean_username, free_username, mapped_groups, next_role, role_is_admin_level,
            string_list,
        },
    },
    state::AppState,
    storage::runtime::SharedStorage,
};

const USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const GROUP_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
const LIST_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
const ERROR_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:Error";
const GROUPS: &str = "scim_groups";
const DEFAULT_COUNT: usize = 100;
const MAX_COUNT: usize = 200;
const ACTOR: &str = "scim";

type Params = Query<HashMap<String, String>>;

// ---------------------------------------------------------------- responses

fn scim(status: StatusCode, body: &Value) -> Response {
    let mut response = (status, body.to_string()).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/scim+json"),
    );
    response
}

fn error(status: StatusCode, scim_type: Option<&str>, detail: impl Into<String>) -> Response {
    let mut body = json!({"schemas": [ERROR_SCHEMA], "status": status.as_u16().to_string(),
        "detail": detail.into()});
    if let Some(scim_type) = scim_type {
        body["scimType"] = json!(scim_type);
    }
    scim(status, &body)
}

fn bad(scim_type: &str, detail: impl Into<String>) -> Response {
    error(StatusCode::BAD_REQUEST, Some(scim_type), detail)
}

fn conflict(detail: impl Into<String>) -> Response {
    error(StatusCode::CONFLICT, Some("uniqueness"), detail)
}

fn not_found(kind: &str, id: &str) -> Response {
    error(
        StatusCode::NOT_FOUND,
        None,
        format!("{kind} {id} not found"),
    )
}

fn failed(err: impl std::fmt::Display) -> Response {
    warn!(target: "doorman::scim", "SCIM storage error: {err}");
    error(StatusCode::INTERNAL_SERVER_ERROR, None, "Storage error")
}

fn created(location: Option<String>, body: &Value) -> Response {
    let mut response = scim(StatusCode::CREATED, body);
    if let Some(location) = location.and_then(|url| HeaderValue::from_str(&url).ok()) {
        response.headers_mut().insert(header::LOCATION, location);
    }
    response
}

fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}

fn location(kind: &str, id: &str) -> Option<String> {
    sso::config().url(&format!("/scim/v2/{kind}/{id}"))
}

// ------------------------------------------------------------------- access

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Bearer `SCIM_TOKEN`; 404 when SCIM is off.
fn authorize<'a>(state: &'a AppState, headers: &HeaderMap) -> Result<&'a SharedStorage, Response> {
    let Some(expected) = sso::config().scim_token_hash.as_deref() else {
        return Err(error(StatusCode::NOT_FOUND, None, "SCIM is not enabled"));
    };
    let presented = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().split_once(char::is_whitespace))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, token)| token.trim())
        .unwrap_or_default();
    if presented.is_empty()
        || !constant_time_eq(
            crate::ai::keys::hash_key(presented).as_bytes(),
            expected.as_bytes(),
        )
    {
        let mut response = error(StatusCode::UNAUTHORIZED, None, "Invalid SCIM token");
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        return Err(response);
    }
    state
        .storage
        .as_deref()
        .ok_or_else(|| error(StatusCode::SERVICE_UNAVAILABLE, None, "Storage unavailable"))
}

fn parse_body(body: &Bytes) -> Result<Map<String, Value>, Response> {
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(object)) => Ok(object),
        _ => Err(bad("invalidSyntax", "Request body must be a JSON object")),
    }
}

/// Attribute names are case-insensitive (RFC 7643 §2.1).
fn field<'a>(object: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    object
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value)
}

fn text(value: Option<&Value>) -> Option<String> {
    value
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

/// Entra has sent booleans as `"True"`/`"False"` strings.
fn boolean(value: &Value) -> Option<bool> {
    match value {
        Value::Bool(value) => Some(*value),
        Value::String(value) if value.eq_ignore_ascii_case("true") => Some(true),
        Value::String(value) if value.eq_ignore_ascii_case("false") => Some(false),
        _ => None,
    }
}

// ------------------------------------------------------------------ filters

/// `attr eq "value"`; the only operator the IdPs need.
fn parse_filter(filter: &str) -> Result<(String, String), Response> {
    let invalid = || bad("invalidFilter", format!("Unsupported filter: {filter}"));
    let filter = filter.trim();
    let (attribute, rest) = filter.split_once(char::is_whitespace).ok_or_else(invalid)?;
    let (operator, value) = rest
        .trim_start()
        .split_once(char::is_whitespace)
        .ok_or_else(invalid)?;
    if !operator.eq_ignore_ascii_case("eq") {
        return Err(invalid());
    }
    let value = value.trim();
    let value = if let Some(inner) = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
        inner.replace("\\\"", "\"").replace("\\\\", "\\")
    } else if value.eq_ignore_ascii_case("true") || value.eq_ignore_ascii_case("false") {
        value.to_ascii_lowercase()
    } else {
        return Err(invalid());
    };
    Ok((attribute.to_ascii_lowercase(), value))
}

fn page<T>(items: Vec<T>, params: &HashMap<String, String>, render: impl Fn(&T) -> Value) -> Value {
    let number = |name: &str| {
        params
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .and_then(|(_, value)| value.trim().parse::<usize>().ok())
    };
    let start = number("startIndex").unwrap_or(1).max(1);
    let count = number("count").unwrap_or(DEFAULT_COUNT).min(MAX_COUNT);
    let total = items.len();
    let resources: Vec<Value> = items
        .iter()
        .skip(start - 1)
        .take(count)
        .map(render)
        .collect();
    json!({"schemas": [LIST_SCHEMA], "totalResults": total, "startIndex": start,
        "itemsPerPage": resources.len(), "Resources": resources})
}

fn param<'a>(params: &'a HashMap<String, String>, name: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn excludes_members(params: &HashMap<String, String>) -> bool {
    param(params, "excludedAttributes").is_some_and(|value| {
        value
            .split(',')
            .any(|name| name.trim().eq_ignore_ascii_case("members"))
    })
}

// -------------------------------------------------------------------- users

#[derive(Clone, Debug, Default)]
struct UserInput {
    user_name: String,
    external_id: Option<String>,
    email: Option<String>,
    active: bool,
    name: Option<Value>,
    display_name: Option<String>,
}

fn email_from(emails: &Value) -> Option<String> {
    let emails = emails.as_array()?;
    let pick = |test: &dyn Fn(&Value) -> bool| emails.iter().find(|email| test(email)).cloned();
    let chosen = pick(&|email| email.get("primary").and_then(boolean) == Some(true))
        .or_else(|| pick(&|email| email.get("type").and_then(Value::as_str) == Some("work")))
        .or_else(|| emails.first().cloned())?;
    text(chosen.get("value")).or_else(|| text(Some(&chosen)))
}

impl UserInput {
    fn from_body(body: &Map<String, Value>) -> Result<Self, Response> {
        let mut input = Self {
            active: true,
            ..Self::default()
        };
        for (key, value) in body {
            input.set(key, value)?;
        }
        if input.user_name.is_empty() {
            return Err(bad("invalidValue", "userName is required"));
        }
        Ok(input)
    }

    fn from_user(user: &Value) -> Self {
        Self {
            user_name: user["scim_user_name"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            external_id: text(user.get("scim_external_id")),
            email: text(user.get("email")),
            active: user.get("active").and_then(Value::as_bool) != Some(false),
            name: user
                .get("scim_name")
                .filter(|name| name.is_object())
                .cloned(),
            display_name: text(user.get("scim_display_name")),
        }
    }

    /// The email Doorman stores: `emails`, else an email-shaped `userName`.
    fn email(&self) -> Option<String> {
        self.email
            .clone()
            .or_else(|| self.user_name.contains('@').then(|| self.user_name.clone()))
    }

    /// Set one attribute by (case-insensitive) path; unknown attributes such
    /// as `title` or the enterprise extension are accepted and not stored.
    fn set(&mut self, path: &str, value: &Value) -> Result<(), Response> {
        let lower = path.to_ascii_lowercase();
        let lower = lower
            .strip_prefix("urn:ietf:params:scim:schemas:core:2.0:user:")
            .unwrap_or(&lower);
        match lower {
            "username" => {
                self.user_name = text(Some(value))
                    .ok_or_else(|| bad("invalidValue", "userName must be a string"))?;
            }
            "active" => {
                self.active = boolean(value)
                    .ok_or_else(|| bad("invalidValue", "active must be a boolean"))?;
            }
            "externalid" => self.external_id = text(Some(value)),
            "displayname" => self.display_name = text(Some(value)),
            "emails" => {
                if let Some(email) = email_from(value) {
                    self.email = Some(email);
                }
            }
            "name" if value.is_object() => self.name = Some(value.clone()),
            _ if lower.starts_with("name.") => {
                let part = &path["name.".len()..];
                let name = self.name.get_or_insert_with(|| json!({}));
                name[part] = value.clone();
            }
            _ if lower.starts_with("emails[") && lower.ends_with("].value") => {
                if let Some(email) = text(Some(value)) {
                    self.email = Some(email);
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn remove(&mut self, path: &str) -> Result<(), Response> {
        match path.to_ascii_lowercase().as_str() {
            "username" | "active" => Err(bad("mutability", format!("{path} cannot be removed"))),
            "externalid" => {
                self.external_id = None;
                Ok(())
            }
            "displayname" => {
                self.display_name = None;
                Ok(())
            }
            "name" => {
                self.name = None;
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

async fn scim_users(storage: &SharedStorage) -> Result<Vec<Value>, Response> {
    let mut users: Vec<Value> = storage
        .find_many("users", &json!({"managed_by": "scim"}))
        .await
        .map_err(failed)?
        .into_iter()
        .filter(|user| user.get("scim_id").and_then(Value::as_str).is_some())
        .collect();
    users.sort_by(|a, b| {
        (a["scim_created"].as_str(), a["scim_id"].as_str())
            .cmp(&(b["scim_created"].as_str(), b["scim_id"].as_str()))
    });
    Ok(users)
}

async fn user_by_id(storage: &SharedStorage, id: &str) -> Result<Value, Response> {
    storage
        .find_one("users", &json!({"scim_id": id}))
        .await
        .map_err(failed)?
        .ok_or_else(|| not_found("User", id))
}

async fn all_groups(storage: &SharedStorage) -> Result<Vec<Value>, Response> {
    let mut groups = storage
        .find_many(GROUPS, &json!({}))
        .await
        .map_err(failed)?;
    groups.sort_by(|a, b| {
        (a["created"].as_str(), a["scim_id"].as_str())
            .cmp(&(b["created"].as_str(), b["scim_id"].as_str()))
    });
    Ok(groups)
}

fn user_resource(user: &Value, groups: &[Value]) -> Value {
    let id = user["scim_id"].as_str().unwrap_or_default();
    let member_of: Vec<Value> = groups
        .iter()
        .filter(|group| string_list(group.get("members")).iter().any(|m| m == id))
        .map(|group| json!({"value": group["scim_id"], "display": group["display_name"], "type": "direct"}))
        .collect();
    let mut resource = json!({
        "schemas": [USER_SCHEMA],
        "id": id,
        "userName": user["scim_user_name"],
        "active": user.get("active").and_then(Value::as_bool) != Some(false),
        "emails": user.get("email").and_then(Value::as_str)
            .map(|email| vec![json!({"value": email, "type": "work", "primary": true})])
            .unwrap_or_default(),
        "groups": member_of,
        "meta": {"resourceType": "User", "created": user["scim_created"],
            "lastModified": user["scim_modified"], "location": location("Users", id)},
    });
    for (field, key) in [
        ("scim_external_id", "externalId"),
        ("scim_name", "name"),
        ("scim_display_name", "displayName"),
    ] {
        if let Some(value) = user.get(field).filter(|value| !value.is_null()) {
            resource[key] = value.clone();
        }
    }
    resource
}

async fn set_revoked(
    storage: &SharedStorage,
    username: &str,
    revoked: bool,
) -> Result<(), Response> {
    let filter = json!({"type": "revoke_all", "username": username});
    storage
        .delete_one("revocations", &filter)
        .await
        .map_err(failed)?;
    if revoked {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if let Err(err) = storage
            .insert_one(
                "revocations",
                json!({"type": "revoke_all", "username": username, "revoke_all": true, "revoked_at": now}),
            )
            .await
            && !err.is_duplicate_key()
        {
            return Err(failed(err));
        }
        let _ = crate::oauth::server::revoke_user(Some(storage), username).await;
    }
    Ok(())
}

/// Store the input on the user; `before` is the stored user (None = new).
async fn save_user(
    storage: &SharedStorage,
    username: &str,
    before: Option<&Value>,
    input: &UserInput,
) -> Result<Value, Response> {
    let was_active =
        before.is_none_or(|user| user.get("active").and_then(Value::as_bool) != Some(false));
    let update = json!({
        "email": input.email(),
        "active": input.active,
        "managed_by": "scim",
        "scim_user_name": input.user_name,
        "scim_external_id": input.external_id,
        "scim_name": input.name,
        "scim_display_name": input.display_name,
        "scim_modified": now(),
    });
    let user = storage
        .update_one("users", &json!({"username": username}), &update)
        .await
        .map_err(failed)?
        .ok_or_else(|| error(StatusCode::NOT_FOUND, None, "User vanished"))?;
    if was_active != input.active || before.is_none() {
        set_revoked(storage, username, !input.active).await?;
        audit::management_mutation(
            ACTOR,
            if input.active {
                "scim.user.activate"
            } else {
                "scim.user.deactivate"
            },
            username,
            "success",
        );
    }
    Ok(user)
}

/// userName is unique (case-insensitive) among SCIM users.
async fn check_user_name(
    storage: &SharedStorage,
    input: &UserInput,
    own_username: Option<&str>,
) -> Result<(), Response> {
    let taken = scim_users(storage).await?.into_iter().any(|user| {
        user["username"].as_str() != own_username
            && user["scim_user_name"]
                .as_str()
                .is_some_and(|name| name.eq_ignore_ascii_case(&input.user_name))
    });
    if taken {
        return Err(conflict(format!(
            "userName {} is already in use",
            input.user_name
        )));
    }
    Ok(())
}

/// userName and email must not belong to another account.
async fn check_unique(
    storage: &SharedStorage,
    input: &UserInput,
    own_username: &str,
) -> Result<(), Response> {
    let own_username = Some(own_username);
    check_user_name(storage, input, own_username).await?;
    if let Some(email) = input.email()
        && let Some(other) = storage
            .find_one("users", &json!({"email": email}))
            .await
            .map_err(failed)?
        && other["username"].as_str() != own_username
    {
        return Err(conflict(format!(
            "email {email} belongs to another account"
        )));
    }
    Ok(())
}

pub async fn list_users(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Params,
) -> Response {
    let storage = match authorize(&state, &headers) {
        Ok(storage) => storage,
        Err(response) => return response,
    };
    let result = async {
        let mut users = scim_users(storage).await?;
        if let Some(filter) = param(&params, "filter") {
            let (attribute, value) = parse_filter(filter)?;
            let key = match attribute.as_str() {
                "username" => "scim_user_name",
                "externalid" => "scim_external_id",
                "id" => "scim_id",
                "emails.value" | "emails" => "email",
                "displayname" => "scim_display_name",
                _ => {
                    return Err(bad(
                        "invalidFilter",
                        format!("Unsupported filter attribute {attribute}"),
                    ));
                }
            };
            // userName and emails are case-insensitive; ids are exact.
            let exact = matches!(key, "scim_external_id" | "scim_id");
            users.retain(|user| {
                user[key].as_str().is_some_and(|stored| {
                    if exact {
                        stored == value
                    } else {
                        stored.eq_ignore_ascii_case(&value)
                    }
                })
            });
        }
        let groups = all_groups(storage).await?;
        Ok(page(users, &params, |user| user_resource(user, &groups)))
    }
    .await;
    match result {
        Ok(body) => scim(StatusCode::OK, &body),
        Err(response) => response,
    }
}

pub async fn get_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let storage = match authorize(&state, &headers) {
        Ok(storage) => storage,
        Err(response) => return response,
    };
    let result = async {
        let user = user_by_id(storage, &id).await?;
        Ok(user_resource(&user, &all_groups(storage).await?))
    }
    .await;
    match result {
        Ok(body) => scim(StatusCode::OK, &body),
        Err(response) => response,
    }
}

pub async fn create_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let storage = match authorize(&state, &headers) {
        Ok(storage) => storage,
        Err(response) => return response,
    };
    let result = async {
        let input = UserInput::from_body(&parse_body(&body)?)?;
        let Some(email) = input.email() else {
            return Err(bad(
                "invalidValue",
                "An email is required (emails, or an email userName)",
            ));
        };
        check_user_name(storage, &input, None).await?;
        let existing = storage
            .find_one("users", &json!({"email": email}))
            .await
            .map_err(failed)?;
        let id = sso::web::random();
        let username = match existing {
            Some(user)
                if user.get("scim_id").and_then(Value::as_str).is_none()
                    && matches!(
                        user.get("managed_by").and_then(Value::as_str),
                        Some("sso" | "scim")
                    ) =>
            {
                user["username"].as_str().unwrap_or_default().to_owned()
            }
            Some(_) => {
                return Err(conflict(format!(
                    "email {email} belongs to an account the IdP does not manage"
                )));
            }
            None => {
                let base = input.user_name.split('@').next().unwrap_or("user");
                let username = free_username(storage, &clean_username(base))
                    .await
                    .map_err(|refusal| failed(format!("{refusal:?}")))?;
                let role = sso::config().default_role.clone();
                if role_is_admin_level(storage, &role)
                    .await
                    .map_err(|refusal| failed(format!("{refusal:?}")))?
                {
                    return Err(error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        None,
                        "SSO_DEFAULT_ROLE has manage permissions; map it through SSO_ROLE_MAP",
                    ));
                }
                storage
                    .insert_one(
                        "users",
                        json!({"username": username, "email": email, "role": role, "groups": [],
                            "active": true, "ui_access": true, "managed_by": "scim"}),
                    )
                    .await
                    .map_err(failed)?;
                crate::ai::cache::forget_user(Some(storage), &username).await;
                let _ = crate::oauth::server::revoke_user(Some(storage), &username).await;
                username
            }
        };
        storage
            .update_one(
                "users",
                &json!({"username": username}),
                &json!({"scim_id": id, "scim_created": now()}),
            )
            .await
            .map_err(failed)?;
        let user = save_user(storage, &username, None, &input).await?;
        audit::management_mutation(ACTOR, "scim.user.create", &username, "success");
        Ok(user_resource(&user, &all_groups(storage).await?))
    }
    .await;
    match result {
        Ok(body) => created(
            location("Users", body["id"].as_str().unwrap_or_default()),
            &body,
        ),
        Err(response) => response,
    }
}

async fn update_user(
    storage: &SharedStorage,
    id: &str,
    change: impl FnOnce(&Value) -> Result<UserInput, Response>,
) -> Result<Value, Response> {
    let user = user_by_id(storage, id).await?;
    let username = user["username"].as_str().unwrap_or_default().to_owned();
    let input = change(&user)?;
    if input.user_name.is_empty() {
        return Err(bad("invalidValue", "userName is required"));
    }
    check_unique(storage, &input, &username).await?;
    let user = save_user(storage, &username, Some(&user), &input).await?;
    audit::management_mutation(ACTOR, "scim.user.update", &username, "success");
    Ok(user_resource(&user, &all_groups(storage).await?))
}

pub async fn replace_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let storage = match authorize(&state, &headers) {
        Ok(storage) => storage,
        Err(response) => return response,
    };
    let result = async {
        let body = parse_body(&body)?;
        update_user(storage, &id, |current| {
            let mut input = UserInput::from_body(&body)?;
            // PUT without emails keeps the stored email (Doorman needs one).
            if input.email().is_none() {
                input.email = text(current.get("email"));
            }
            Ok(input)
        })
        .await
    }
    .await;
    match result {
        Ok(body) => scim(StatusCode::OK, &body),
        Err(response) => response,
    }
}

/// `Operations` with case-insensitive `op` (Entra sends `Replace`).
fn operations(body: &Map<String, Value>) -> Result<Vec<(String, Option<String>, Value)>, Response> {
    let Some(Value::Array(operations)) = field(body, "Operations") else {
        return Err(bad("invalidSyntax", "PATCH needs an Operations array"));
    };
    operations
        .iter()
        .map(|operation| {
            let operation = operation
                .as_object()
                .ok_or_else(|| bad("invalidSyntax", "Each operation must be an object"))?;
            let op = text(field(operation, "op"))
                .map(|op| op.to_ascii_lowercase())
                .filter(|op| matches!(op.as_str(), "add" | "replace" | "remove"))
                .ok_or_else(|| bad("invalidSyntax", "op must be add, replace or remove"))?;
            Ok((
                op,
                text(field(operation, "path")),
                field(operation, "value").cloned().unwrap_or(Value::Null),
            ))
        })
        .collect()
}

pub async fn patch_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let storage = match authorize(&state, &headers) {
        Ok(storage) => storage,
        Err(response) => return response,
    };
    let result = async {
        let operations = operations(&parse_body(&body)?)?;
        update_user(storage, &id, |current| {
            // All operations apply to a copy; nothing is stored unless all succeed.
            let mut input = UserInput::from_user(current);
            for (op, path, value) in &operations {
                match (op.as_str(), path) {
                    ("remove", Some(path)) => input.remove(path)?,
                    ("remove", None) => return Err(bad("noTarget", "remove needs a path")),
                    (_, Some(path)) => input.set(path, value)?,
                    (_, None) => {
                        let object = value.as_object().ok_or_else(|| {
                            bad("invalidValue", "A pathless operation needs an object value")
                        })?;
                        for (key, value) in object {
                            input.set(key, value)?;
                        }
                    }
                }
            }
            Ok(input)
        })
        .await
    }
    .await;
    match result {
        Ok(body) => scim(StatusCode::OK, &body),
        Err(response) => response,
    }
}

pub async fn delete_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let storage = match authorize(&state, &headers) {
        Ok(storage) => storage,
        Err(response) => return response,
    };
    let result = async {
        let user = user_by_id(storage, &id).await?;
        let username = user["username"].as_str().unwrap_or_default().to_owned();
        for group in all_groups(storage).await? {
            let members = string_list(group.get("members"));
            if members.contains(&id) {
                let members: Vec<String> = members.into_iter().filter(|m| *m != id).collect();
                storage
                    .update_one(
                        GROUPS,
                        &json!({"scim_id": group["scim_id"]}),
                        &json!({"members": members}),
                    )
                    .await
                    .map_err(failed)?;
            }
        }
        apply_mapping(storage, &[id.clone()]).await?;
        // Detach from SCIM but keep the (disabled) account and its history;
        // a later create with the same email adopts it again.
        storage
            .update_one(
                "users",
                &json!({"username": username}),
                &json!({"active": false, "scim_id": null, "scim_user_name": null,
                    "scim_external_id": null, "scim_modified": now()}),
            )
            .await
            .map_err(failed)?;
        set_revoked(storage, &username, true).await?;
        audit::management_mutation(ACTOR, "scim.user.delete", &username, "success");
        Ok(())
    }
    .await;
    match result {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(response) => response,
    }
}

// ------------------------------------------------------------------- groups

/// Re-apply `SSO_GROUP_MAP` / `SSO_ROLE_MAP` to these SCIM users from the
/// SCIM groups they are in (by display name).
async fn apply_mapping(storage: &SharedStorage, user_ids: &[String]) -> Result<(), Response> {
    if user_ids.is_empty() {
        return Ok(());
    }
    let config = sso::config();
    let groups = all_groups(storage).await?;
    for id in user_ids {
        let Some(user) = storage
            .find_one("users", &json!({"scim_id": id}))
            .await
            .map_err(failed)?
        else {
            continue;
        };
        let idp_groups: Vec<String> = groups
            .iter()
            .filter(|group| string_list(group.get("members")).contains(id))
            .filter_map(|group| group["display_name"].as_str().map(str::to_owned))
            .collect();
        let current = string_list(user.get("groups"));
        let next_groups = mapped_groups(config, &current, &idp_groups);
        let current_role = user.get("role").and_then(Value::as_str);
        let role = next_role(config, current_role, &idp_groups);
        if next_groups != current || current_role != Some(role.as_str()) {
            let username = user["username"].as_str().unwrap_or_default();
            storage
                .update_one(
                    "users",
                    &json!({"username": username}),
                    &json!({"groups": next_groups, "role": role}),
                )
                .await
                .map_err(failed)?;
            audit::management_mutation(ACTOR, "scim.user.groups", username, "success");
        }
    }
    Ok(())
}

fn group_resource(group: &Value, users: &HashMap<String, String>, members: bool) -> Value {
    let id = group["scim_id"].as_str().unwrap_or_default();
    let mut resource = json!({
        "schemas": [GROUP_SCHEMA],
        "id": id,
        "displayName": group["display_name"],
        "meta": {"resourceType": "Group", "created": group["created"],
            "lastModified": group["modified"], "location": location("Groups", id)},
    });
    if let Some(external_id) = group.get("external_id").filter(|value| !value.is_null()) {
        resource["externalId"] = external_id.clone();
    }
    if members {
        resource["members"] = string_list(group.get("members"))
            .iter()
            .map(|member| json!({"value": member, "display": users.get(member), "type": "User"}))
            .collect();
    }
    resource
}

async fn user_names(storage: &SharedStorage) -> Result<HashMap<String, String>, Response> {
    Ok(scim_users(storage)
        .await?
        .into_iter()
        .filter_map(|user| {
            Some((
                user["scim_id"].as_str()?.to_owned(),
                user["scim_user_name"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
            ))
        })
        .collect())
}

async fn group_by_id(storage: &SharedStorage, id: &str) -> Result<Value, Response> {
    storage
        .find_one(GROUPS, &json!({"scim_id": id}))
        .await
        .map_err(failed)?
        .ok_or_else(|| not_found("Group", id))
}

/// `[{"value": id}, ...]` → user ids, which must be SCIM users.
fn member_ids(value: &Value, users: &HashMap<String, String>) -> Result<Vec<String>, Response> {
    let items = match value {
        Value::Array(items) => items.clone(),
        Value::Null => Vec::new(),
        other => vec![other.clone()],
    };
    items
        .iter()
        .map(|item| {
            let id = text(item.get("value"))
                .or_else(|| text(Some(item)))
                .ok_or_else(|| bad("invalidValue", "members need a value"))?;
            if users.contains_key(&id) {
                Ok(id)
            } else {
                Err(bad(
                    "invalidValue",
                    format!("member {id} is not a SCIM user"),
                ))
            }
        })
        .collect()
}

#[derive(Debug)]
struct GroupInput {
    display_name: String,
    external_id: Option<String>,
    members: Vec<String>,
}

impl GroupInput {
    fn from_group(group: &Value) -> Self {
        Self {
            display_name: group["display_name"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            external_id: text(group.get("external_id")),
            members: string_list(group.get("members")),
        }
    }

    fn add_members(&mut self, ids: Vec<String>) {
        for id in ids {
            if !self.members.contains(&id) {
                self.members.push(id);
            }
        }
    }

    /// `op` on one attribute; `path` may be `members[value eq "id"]`.
    fn apply(
        &mut self,
        op: &str,
        path: &str,
        value: &Value,
        users: &HashMap<String, String>,
    ) -> Result<(), Response> {
        let lower = path.to_ascii_lowercase();
        if let Some(filter) = lower
            .strip_prefix("members[")
            .and_then(|rest| rest.strip_suffix(']'))
        {
            if op != "remove" {
                return Err(bad("invalidPath", "Only remove supports a members filter"));
            }
            let (attribute, id) = parse_filter(&path["members[".len()..path.len() - 1])?;
            if attribute != "value" {
                return Err(bad(
                    "invalidFilter",
                    format!("Unsupported members filter {filter}"),
                ));
            }
            self.members.retain(|member| *member != id);
            return Ok(());
        }
        match (lower.as_str(), op) {
            ("members", "add") => self.add_members(member_ids(value, users)?),
            ("members", "replace") => self.members = member_ids(value, users)?,
            ("members", "remove") if value.is_null() => self.members.clear(),
            ("members", "remove") => {
                // Entra: remove with an array of member objects (unknown ids are ignored).
                let remove: HashSet<String> = match value {
                    Value::Array(items) => items
                        .iter()
                        .filter_map(|item| text(item.get("value")))
                        .collect(),
                    _ => HashSet::new(),
                };
                self.members.retain(|member| !remove.contains(member));
            }
            ("displayname", "remove") => {
                return Err(bad("mutability", "displayName cannot be removed"));
            }
            ("displayname", _) => {
                self.display_name = text(Some(value))
                    .ok_or_else(|| bad("invalidValue", "displayName must be a string"))?;
            }
            ("externalid", "remove") => self.external_id = None,
            ("externalid", _) => self.external_id = text(Some(value)),
            _ => {}
        }
        Ok(())
    }
}

async fn save_group(
    storage: &SharedStorage,
    id: &str,
    before: Option<&Value>,
    input: &GroupInput,
) -> Result<Value, Response> {
    if input.display_name.is_empty() {
        return Err(bad("invalidValue", "displayName is required"));
    }
    let taken = all_groups(storage).await?.iter().any(|group| {
        group["scim_id"].as_str() != Some(id)
            && group["display_name"]
                .as_str()
                .is_some_and(|name| name.eq_ignore_ascii_case(&input.display_name))
    });
    if taken {
        return Err(conflict(format!(
            "Group {} already exists",
            input.display_name
        )));
    }
    let document = json!({"display_name": input.display_name, "external_id": input.external_id,
        "members": input.members, "modified": now()});
    let group = if before.is_some() {
        storage
            .update_one(GROUPS, &json!({"scim_id": id}), &document)
            .await
            .map_err(failed)?
            .ok_or_else(|| not_found("Group", id))?
    } else {
        let mut document = document;
        document["scim_id"] = json!(id);
        document["created"] = document["modified"].clone();
        storage.insert_one(GROUPS, document).await.map_err(failed)?
    };
    let mut affected: Vec<String> = input.members.clone();
    if let Some(before) = before {
        for member in string_list(before.get("members")) {
            if !affected.contains(&member) {
                affected.push(member);
            }
        }
    }
    apply_mapping(storage, &affected).await?;
    audit::management_mutation(ACTOR, "scim.group.save", &input.display_name, "success");
    Ok(group)
}

fn group_input(
    body: &Map<String, Value>,
    users: &HashMap<String, String>,
) -> Result<GroupInput, Response> {
    Ok(GroupInput {
        display_name: text(field(body, "displayName"))
            .ok_or_else(|| bad("invalidValue", "displayName is required"))?,
        external_id: text(field(body, "externalId")),
        members: member_ids(field(body, "members").unwrap_or(&Value::Null), users)?,
    })
}

pub async fn list_groups(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Params,
) -> Response {
    let storage = match authorize(&state, &headers) {
        Ok(storage) => storage,
        Err(response) => return response,
    };
    let result = async {
        let mut groups = all_groups(storage).await?;
        if let Some(filter) = param(&params, "filter") {
            let (attribute, value) = parse_filter(filter)?;
            let (key, exact) = match attribute.as_str() {
                "displayname" => ("display_name", false),
                "externalid" => ("external_id", true),
                "id" => ("scim_id", true),
                _ => {
                    return Err(bad(
                        "invalidFilter",
                        format!("Unsupported filter attribute {attribute}"),
                    ));
                }
            };
            groups.retain(|group| {
                group[key].as_str().is_some_and(|stored| {
                    if exact {
                        stored == value
                    } else {
                        stored.eq_ignore_ascii_case(&value)
                    }
                })
            });
        }
        let users = user_names(storage).await?;
        let members = !excludes_members(&params);
        Ok(page(groups, &params, |group| {
            group_resource(group, &users, members)
        }))
    }
    .await;
    match result {
        Ok(body) => scim(StatusCode::OK, &body),
        Err(response) => response,
    }
}

pub async fn get_group(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(params): Params,
) -> Response {
    let storage = match authorize(&state, &headers) {
        Ok(storage) => storage,
        Err(response) => return response,
    };
    let result = async {
        let group = group_by_id(storage, &id).await?;
        Ok(group_resource(
            &group,
            &user_names(storage).await?,
            !excludes_members(&params),
        ))
    }
    .await;
    match result {
        Ok(body) => scim(StatusCode::OK, &body),
        Err(response) => response,
    }
}

pub async fn create_group(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let storage = match authorize(&state, &headers) {
        Ok(storage) => storage,
        Err(response) => return response,
    };
    let result = async {
        let users = user_names(storage).await?;
        let input = group_input(&parse_body(&body)?, &users)?;
        let group = save_group(storage, &sso::web::random(), None, &input).await?;
        Ok(group_resource(&group, &users, true))
    }
    .await;
    match result {
        Ok(body) => created(
            location("Groups", body["id"].as_str().unwrap_or_default()),
            &body,
        ),
        Err(response) => response,
    }
}

pub async fn replace_group(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let storage = match authorize(&state, &headers) {
        Ok(storage) => storage,
        Err(response) => return response,
    };
    let result = async {
        let before = group_by_id(storage, &id).await?;
        let users = user_names(storage).await?;
        let input = group_input(&parse_body(&body)?, &users)?;
        let group = save_group(storage, &id, Some(&before), &input).await?;
        Ok(group_resource(&group, &users, true))
    }
    .await;
    match result {
        Ok(body) => scim(StatusCode::OK, &body),
        Err(response) => response,
    }
}

pub async fn patch_group(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let storage = match authorize(&state, &headers) {
        Ok(storage) => storage,
        Err(response) => return response,
    };
    let result = async {
        let operations = operations(&parse_body(&body)?)?;
        let before = group_by_id(storage, &id).await?;
        let users = user_names(storage).await?;
        let mut input = GroupInput::from_group(&before);
        for (op, path, value) in &operations {
            match path {
                Some(path) => input.apply(op, path, value, &users)?,
                None if op == "remove" => return Err(bad("noTarget", "remove needs a path")),
                None => {
                    let object = value.as_object().ok_or_else(|| {
                        bad("invalidValue", "A pathless operation needs an object value")
                    })?;
                    for (key, value) in object {
                        if !key.eq_ignore_ascii_case("id") && !key.eq_ignore_ascii_case("schemas") {
                            input.apply(op, key, value, &users)?;
                        }
                    }
                }
            }
        }
        let group = save_group(storage, &id, Some(&before), &input).await?;
        Ok(group_resource(&group, &users, true))
    }
    .await;
    match result {
        // Okta and Entra accept 200 with the resource or 204; send the resource.
        Ok(body) => scim(StatusCode::OK, &body),
        Err(response) => response,
    }
}

pub async fn delete_group(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let storage = match authorize(&state, &headers) {
        Ok(storage) => storage,
        Err(response) => return response,
    };
    let result = async {
        let group = group_by_id(storage, &id).await?;
        storage
            .delete_one(GROUPS, &json!({"scim_id": id}))
            .await
            .map_err(failed)?;
        apply_mapping(storage, &string_list(group.get("members"))).await?;
        audit::management_mutation(
            ACTOR,
            "scim.group.delete",
            group["display_name"].as_str().unwrap_or_default(),
            "success",
        );
        Ok(())
    }
    .await;
    match result {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(response) => response,
    }
}

// ---------------------------------------------------------------- discovery

fn attribute(
    name: &str,
    kind: &str,
    multi: bool,
    required: bool,
    case_exact: bool,
    mutability: &str,
    uniqueness: &str,
) -> Value {
    json!({"name": name, "type": kind, "multiValued": multi, "required": required,
        "caseExact": case_exact, "mutability": mutability, "returned": "default", "uniqueness": uniqueness})
}

fn schemas_list() -> Vec<Value> {
    vec![
        json!({"schemas": ["urn:ietf:params:scim:schemas:core:2.0:Schema"], "id": USER_SCHEMA,
            "name": "User", "description": "Doorman user",
            "attributes": [
                attribute("userName", "string", false, true, false, "readWrite", "server"),
                attribute("externalId", "string", false, false, true, "readWrite", "none"),
                attribute("displayName", "string", false, false, false, "readWrite", "none"),
                attribute("name", "complex", false, false, false, "readWrite", "none"),
                attribute("emails", "complex", true, false, false, "readWrite", "server"),
                attribute("active", "boolean", false, false, false, "readWrite", "none"),
                attribute("groups", "complex", true, false, false, "readOnly", "none"),
            ],
            "meta": {"resourceType": "Schema", "location": sso::config().url(&format!("/scim/v2/Schemas/{USER_SCHEMA}"))}}),
        json!({"schemas": ["urn:ietf:params:scim:schemas:core:2.0:Schema"], "id": GROUP_SCHEMA,
            "name": "Group", "description": "IdP group (mapped through SSO_GROUP_MAP / SSO_ROLE_MAP)",
            "attributes": [
                attribute("displayName", "string", false, true, false, "readWrite", "server"),
                attribute("externalId", "string", false, false, true, "readWrite", "none"),
                attribute("members", "complex", true, false, false, "readWrite", "none"),
            ],
            "meta": {"resourceType": "Schema", "location": sso::config().url(&format!("/scim/v2/Schemas/{GROUP_SCHEMA}"))}}),
    ]
}

pub async fn service_provider_config(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    if let Err(response) = authorize(&state, &headers) {
        return response;
    }
    scim(
        StatusCode::OK,
        &json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
            "patch": {"supported": true},
            "bulk": {"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
            "filter": {"supported": true, "maxResults": MAX_COUNT},
            "changePassword": {"supported": false},
            "sort": {"supported": false},
            "etag": {"supported": false},
            "authenticationSchemes": [{"type": "oauthbearertoken", "name": "OAuth Bearer Token",
                "description": "The SCIM_TOKEN configured on the gateway", "primary": true}],
            "meta": {"resourceType": "ServiceProviderConfig",
                "location": sso::config().url("/scim/v2/ServiceProviderConfig")},
        }),
    )
}

pub async fn resource_types(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(response) = authorize(&state, &headers) {
        return response;
    }
    let types = vec![
        json!({"schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"], "id": "User",
            "name": "User", "endpoint": "/Users", "schema": USER_SCHEMA,
            "meta": {"resourceType": "ResourceType", "location": sso::config().url("/scim/v2/ResourceTypes/User")}}),
        json!({"schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"], "id": "Group",
            "name": "Group", "endpoint": "/Groups", "schema": GROUP_SCHEMA,
            "meta": {"resourceType": "ResourceType", "location": sso::config().url("/scim/v2/ResourceTypes/Group")}}),
    ];
    scim(StatusCode::OK, &page(types, &HashMap::new(), Value::clone))
}

pub async fn schemas(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(response) = authorize(&state, &headers) {
        return response;
    }
    scim(
        StatusCode::OK,
        &page(schemas_list(), &HashMap::new(), Value::clone),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters() {
        assert_eq!(
            parse_filter(r#"userName eq "Dana@Example.com""#).unwrap(),
            ("username".to_owned(), "Dana@Example.com".to_owned())
        );
        assert_eq!(
            parse_filter(r#"displayName EQ "a \"b\"""#).unwrap(),
            ("displayname".to_owned(), "a \"b\"".to_owned())
        );
        assert!(parse_filter(r#"userName co "x""#).is_err());
        assert!(parse_filter("userName eq x").is_err());
    }

    #[test]
    fn user_patch_paths() {
        let mut input = UserInput {
            user_name: "dana@example.com".to_owned(),
            active: true,
            ..UserInput::default()
        };
        input.set("active", &json!("False")).unwrap();
        assert!(!input.active);
        input
            .set(r#"emails[type eq "work"].value"#, &json!("d@example.com"))
            .unwrap();
        assert_eq!(input.email().as_deref(), Some("d@example.com"));
        input.set("name.givenName", &json!("Dana")).unwrap();
        assert_eq!(input.name.as_ref().unwrap()["givenName"], "Dana");
        input.set("title", &json!("ignored")).unwrap();
        assert!(input.set("active", &json!("maybe")).is_err());
        assert!(input.remove("userName").is_err());
    }
}
