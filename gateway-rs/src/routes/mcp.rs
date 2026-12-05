//! MCP gateway data plane (step 8): `/api/mcp/{name}/{version}[/path]`.
//!
//! Streamable HTTP pass-through. Doorman authenticates the caller (the same
//! `dk_` keys and JWTs as AI APIs), refuses tools and methods the caller's
//! group may not use, filters list replies, binds each MCP session to the user
//! who opened it, and forwards only the upstream credential the client sent
//! for the server. Doorman's own credential never leaves the gateway.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    Json,
    body::{Body, to_bytes},
    extract::{OriginalUri, Request, State},
    response::{IntoResponse, Response},
};
use futures_util::StreamExt;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use serde_json::{Value, json};

use crate::{
    ai::{
        adapter::INBOUND_CREDENTIAL_QUERY,
        guardrails::{CompiledGuardrails, Direction, redact_text},
        mcp::{self, CallOutcome, McpApiConfig, Policy, SseRewriter, ToolCall, Tracked, Verdict},
    },
    error::GatewayError,
    error_codes::ErrorCode,
    middleware::body_limit::{BodyLimits, NoCompression},
    policy::PolicyDecision,
    routes::{
        ai::AiRoute,
        rest::{DataPlaneProtocol, PolicyPath, rest_policy_then_proxy},
    },
    state::AppState,
    storage::{models::PolicyDocuments, runtime::SharedStorage},
};

const SESSION_HEADER: &str = "mcp-session-id";

/// Client headers forwarded as-is (besides the configured upstream credential).
const FORWARDED: &[&str] = &[
    "content-type",
    "accept",
    "mcp-session-id",
    "mcp-protocol-version",
    "last-event-id",
];

/// Upstream reply headers returned to the client.
const RETURNED: &[&str] = &[
    "content-type",
    "mcp-session-id",
    "mcp-protocol-version",
    "cache-control",
    "retry-after",
];

pub async fn mcp_policy_then_proxy(
    State(state): State<AppState>,
    mut request: Request,
) -> Result<Response, GatewayError> {
    if !matches!(
        *request.method(),
        Method::GET | Method::POST | Method::DELETE | Method::OPTIONS
    ) {
        return Ok(StatusCode::METHOD_NOT_ALLOWED.into_response());
    }
    let path = request
        .extensions()
        .get::<OriginalUri>()
        .map(|uri| uri.0.path().to_owned())
        .unwrap_or_else(|| request.uri().path().to_owned());
    let tail = path.strip_prefix("/api/mcp/").unwrap_or_default();
    let mut segments = tail.splitn(3, '/');
    let name = segments.next().unwrap_or_default().to_owned();
    let version = segments.next().unwrap_or_default().to_owned();
    let rest_path = segments.next().unwrap_or_default().to_owned();
    if name.is_empty() || version.is_empty() {
        return Ok(error(
            StatusCode::NOT_FOUND,
            ErrorCode::MCP_INVALID_CONFIG,
            "MCP route must be /api/mcp/{server_name}/{server_version}",
        ));
    }
    request.extensions_mut().insert(PolicyPath(format!(
        "/api/rest/{name}/{version}/{rest_path}"
    )));
    request.extensions_mut().insert(DataPlaneProtocol::Mcp);
    request.extensions_mut().insert(AiRoute {
        name,
        version,
        rest_path,
    });
    rest_policy_then_proxy(State(state), request).await
}

fn error(status: StatusCode, code: &str, message: &str) -> Response {
    (
        status,
        Json(json!({"error_code": code, "error_message": message})),
    )
        .into_response()
}

fn json_reply(value: &Value) -> Response {
    let mut response = Json(value).into_response();
    response.extensions_mut().insert(NoCompression);
    response
}

/// The caller's groups from the user record.
fn user_groups(documents: &PolicyDocuments, username: Option<&str>) -> Vec<String> {
    username
        .and_then(|username| {
            documents
                .users
                .iter()
                .find(|user| user.get("username").and_then(Value::as_str) == Some(username))
        })
        .and_then(|user| user.get("groups"))
        .and_then(Value::as_array)
        .map(|groups| {
            groups
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Protocol headers (`Mcp-*`, e.g. `MCP-Protocol-Version`, `Mcp-Session-Id`
/// and the 2026-07-28 request headers) pass in both directions.
fn is_protocol_header(name: &HeaderName) -> bool {
    name.as_str().starts_with("mcp-")
}

fn upstream_headers(inbound: &HeaderMap, config: &McpApiConfig) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for name in FORWARDED {
        for value in inbound.get_all(*name) {
            headers.append(HeaderName::from_static(name), value.clone());
        }
    }
    for (name, value) in inbound {
        if is_protocol_header(name) && !FORWARDED.contains(&name.as_str()) {
            headers.append(name.clone(), value.clone());
        }
    }
    let auth = &config.upstream_auth;
    if let Some(source) = &auth.authorization_header
        && let Some(value) = inbound.get(source.as_str())
    {
        headers.insert(header::AUTHORIZATION, value.clone());
    }
    for name in &auth.forward_headers {
        if let Ok(header_name) = HeaderName::from_bytes(name.as_bytes()) {
            for value in inbound.get_all(&header_name) {
                headers.append(header_name.clone(), value.clone());
            }
        }
    }
    headers
}

fn upstream_url(server: &str, rest_path: &str, query: Option<&str>) -> String {
    let mut url = server.trim_end_matches('/').to_owned();
    if !rest_path.is_empty() {
        url.push('/');
        url.push_str(rest_path);
    }
    let kept: Vec<(String, String)> = query
        .map(|query| {
            url::form_urlencoded::parse(query.as_bytes())
                .filter(|(name, _)| !INBOUND_CREDENTIAL_QUERY.contains(&name.as_ref()))
                .map(|(name, value)| (name.into_owned(), value.into_owned()))
                .collect()
        })
        .unwrap_or_default();
    if !kept.is_empty() {
        url.push('?');
        url.push_str(
            &url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs(kept)
                .finish(),
        );
    }
    url
}

pub(crate) async fn execute_mcp(
    state: &AppState,
    request: Request,
    decision: PolicyDecision,
    documents: Option<&PolicyDocuments>,
) -> Result<Response, GatewayError> {
    let started = Instant::now();
    let Some(route) = request.extensions().get::<AiRoute>().cloned() else {
        return Ok(error(
            StatusCode::NOT_FOUND,
            ErrorCode::MCP_INVALID_CONFIG,
            "Not an MCP route",
        ));
    };
    let Some(documents) = documents else {
        return Ok(error(
            StatusCode::SERVICE_UNAVAILABLE,
            "GTW006",
            "Gateway state store unavailable",
        ));
    };
    let api = documents
        .apis
        .iter()
        .find(|api| {
            decision.api_id.is_some()
                && api.get("api_id").and_then(Value::as_str) == decision.api_id.as_deref()
        })
        .cloned()
        .unwrap_or(Value::Null);
    let config = match api.get("api_mcp_config") {
        None | Some(Value::Null) => Some(McpApiConfig::default()),
        Some(value) => McpApiConfig::from_value(value).ok(),
    };
    let (Some(config), true, Some(api_id)) = (
        config,
        crate::platform_contract::is_mcp_api(&api),
        decision.api_id.clone(),
    ) else {
        return Ok(error(
            StatusCode::BAD_REQUEST,
            ErrorCode::MCP_INVALID_CONFIG,
            "This API is not a valid MCP server",
        ));
    };
    let Some(server) = decision.upstream.clone() else {
        return Ok(error(
            StatusCode::NOT_FOUND,
            "GTW001",
            "No upstream servers configured",
        ));
    };
    // DNS-rebinding guard (MCP transport spec): a browser Origin must be one
    // the API's CORS settings name explicitly; desktop clients send none.
    if let Some(origin) = request
        .headers()
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        && !decision
            .cors_allow_origins
            .as_deref()
            .is_some_and(|allowed| crate::middleware::cors::origin_allowed(origin, allowed))
    {
        return Ok(error(
            StatusCode::FORBIDDEN,
            ErrorCode::MCP_ORIGIN_NOT_ALLOWED,
            "This Origin is not allowed for this MCP server",
        ));
    }
    if let Some(delay_ms) = decision.throttle_delay_ms.filter(|delay| *delay > 0) {
        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
    }
    let username = decision
        .username
        .clone()
        .or_else(|| decision.tier_username.clone())
        .unwrap_or_default();
    let groups = user_groups(documents, Some(&username));
    let policy = Policy {
        tools: config.tools_for(&groups),
        allow_resources: config.allow_resources,
        allow_prompts: config.allow_prompts,
    };
    let storage = state.storage.as_deref();
    let api_label = format!("{}/{}", route.name, route.version);
    let settings = crate::storage::ai_settings::from_documents(&documents.settings);
    let level = crate::storage::ai_settings::effective_log_level(
        settings["log_level"].as_str().unwrap_or("metadata"),
        config.log_level.as_deref(),
    )
    .to_owned();

    // A session belongs to the user who opened it; anyone else gets the
    // spec's "session not found" so their client starts its own.
    let session = request
        .headers()
        .get(SESSION_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    if let Some(session) = &session {
        match mcp::session_owner(storage, &api_id, session).await {
            Ok(Some(owner)) if owner == username => {}
            Ok(_) => {
                return Ok(error(
                    StatusCode::NOT_FOUND,
                    ErrorCode::MCP_SESSION_NOT_FOUND,
                    "MCP session not found; start a new session",
                ));
            }
            Err(error_message) => {
                tracing::error!(error = %error_message, "MCP session lookup failed");
                return Ok(error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "GTW006",
                    "Gateway state store unavailable",
                ));
            }
        }
    }

    let method = request.method().clone();
    let query = request.uri().query().map(str::to_owned);
    let (parts, body) = request.into_parts();
    let body_limit = BodyLimits::from_env().ai;
    let raw_body = match to_bytes(body, body_limit).await {
        Ok(body) => body,
        Err(_) => {
            return Ok(error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "REQ001",
                &format!("Request entity too large (max: {body_limit} bytes)"),
            ));
        }
    };
    let mut logger = ToolLogger {
        storage: state.storage.clone(),
        request_id: parts
            .headers
            .get("x-request-id")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string()),
        username: username.clone(),
        api: api_label.clone(),
        api_id: api_id.clone(),
        session_hash: session.as_deref().map(|session| {
            use sha2::{Digest, Sha256};
            crate::ai::keys::hex(&Sha256::digest(session.as_bytes()))[..16].to_owned()
        }),
        rails: (level == "full")
            .then(|| Arc::new(CompiledGuardrails::compile(&documents.ai_guardrails).0)),
        level,
        retention_days: settings["retention_days"].as_u64().unwrap_or(30),
        groups: groups.clone(),
        request_bytes: raw_body.len(),
        started,
        pending: Vec::new(),
    };
    let mut tracked = Tracked::default();
    if method == Method::POST {
        let Ok(message) = serde_json::from_slice::<Value>(&raw_body) else {
            return Ok((
                StatusCode::BAD_REQUEST,
                Json(json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": "Parse error"}})),
            )
                .into_response());
        };
        // Streamable HTTP carries one JSON-RPC message per POST.
        if message.is_array() {
            return Ok((
                StatusCode::BAD_REQUEST,
                Json(json!({"jsonrpc": "2.0", "id": null, "error": {
                    "code": -32600,
                    "message": "JSON-RPC batches are not supported; send one message per request"
                }})),
            )
                .into_response());
        }
        match mcp::inspect(&message, &policy) {
            Verdict::Answer(reply, denied) => {
                for tool in &denied {
                    tracing::info!(api = %api_label, user = %username, tool = %tool, "MCP tool call refused");
                    logger.refused(tool);
                }
                return Ok(match reply {
                    Some(reply) => json_reply(&reply),
                    None => StatusCode::ACCEPTED.into_response(),
                });
            }
            Verdict::Forward(found) => {
                logger.start(&found.calls);
                tracked = found;
            }
        }
    }

    let Some(client) = state.proxy_client_for(decision.upstream_tls_profile_id.as_deref()) else {
        return Ok(error(
            StatusCode::SERVICE_UNAVAILABLE,
            "TLS004",
            "Upstream TLS profile is unavailable",
        ));
    };
    let url = upstream_url(&server, &route.rest_path, query.as_deref());
    let mut outbound = client
        .request(method.clone(), url)
        .headers(upstream_headers(&parts.headers, &config));
    if method == Method::POST {
        outbound = outbound.body(raw_body.clone());
    }
    let timeout = Duration::from_millis(config.request_timeout_ms);
    let upstream = match tokio::time::timeout(timeout, outbound.send()).await {
        Err(_) => {
            logger.finish("upstream_error", Some(504));
            return Ok(error(
                StatusCode::GATEWAY_TIMEOUT,
                ErrorCode::MCP_UPSTREAM_TIMEOUT,
                "The MCP server did not answer in time",
            ));
        }
        Ok(Err(send_error)) => {
            tracing::warn!(error = %send_error, "MCP upstream request failed");
            logger.finish("upstream_error", Some(502));
            return Ok(error(
                StatusCode::BAD_GATEWAY,
                ErrorCode::MCP_UPSTREAM_UNAVAILABLE,
                "The MCP server could not be reached",
            ));
        }
        Ok(Ok(upstream)) => upstream,
    };
    let status = upstream.status();
    // A 401 here is about the upstream credential, not Doorman's: passing it
    // on would send the client into an OAuth flow against Doorman.
    if status == StatusCode::UNAUTHORIZED {
        logger.finish("upstream_error", Some(401));
        return Ok(error(
            StatusCode::BAD_GATEWAY,
            ErrorCode::MCP_UPSTREAM_AUTH,
            "The MCP server rejected the upstream credential",
        ));
    }
    let mut headers = HeaderMap::new();
    for name in RETURNED {
        for value in upstream.headers().get_all(*name) {
            headers.append(HeaderName::from_static(name), value.clone());
        }
    }
    for (name, value) in upstream.headers() {
        if is_protocol_header(name) && !RETURNED.contains(&name.as_str()) {
            headers.append(name.clone(), value.clone());
        }
    }
    if status.is_success() {
        let new_session = headers
            .get(SESSION_HEADER)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        if method == Method::DELETE {
            if let Some(session) = &session {
                mcp::end_session(storage, &api_id, session).await;
            }
        } else if let Some(bound) = new_session.as_ref().or(session.as_ref())
            && let Err(error_message) = mcp::bind_session(
                storage,
                &api_id,
                bound,
                &username,
                config.session_ttl_seconds,
            )
            .await
        {
            tracing::error!(error = %error_message, "MCP session binding failed");
            return Ok(error(
                StatusCode::SERVICE_UNAVAILABLE,
                "GTW006",
                "Gateway state store unavailable",
            ));
        }
    }
    let is_sse = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("text/event-stream"));
    if !status.is_success() {
        logger.finish("upstream_error", Some(status.as_u16()));
    }
    let body = if tracked.is_empty() {
        Body::from_stream(upstream.bytes_stream())
    } else if is_sse {
        let filter = SseFilter {
            chunks: upstream.bytes_stream().boxed(),
            rewriter: SseRewriter::default(),
            tracked,
            logger,
            tools: policy.tools.to_vec(),
            allow_resources: policy.allow_resources,
            allow_prompts: policy.allow_prompts,
            done: false,
        };
        Body::from_stream(futures_util::stream::unfold(filter, SseFilter::next))
    } else {
        let bytes = match upstream.bytes().await {
            Ok(bytes) => bytes,
            Err(_) => {
                logger.finish("upstream_error", Some(502));
                return Ok(error(
                    StatusCode::BAD_GATEWAY,
                    ErrorCode::MCP_UPSTREAM_UNAVAILABLE,
                    "The MCP server reply was cut off",
                ));
            }
        };
        let (rewritten, outcomes) = mcp::rewrite_json(&bytes, &tracked, &policy);
        logger.outcomes(outcomes);
        logger.finish("no_reply", None);
        if rewritten.is_some() {
            headers.remove(header::CONTENT_LENGTH);
        }
        Body::from(rewritten.unwrap_or_else(|| bytes.to_vec()))
    };
    let mut response = Response::new(body);
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    response.extensions_mut().insert(NoCompression);
    if let Ok(value) = HeaderValue::from_str(&format!("{}/{}", route.name, route.version)) {
        response
            .headers_mut()
            .insert(HeaderName::from_static("x-doorman-mcp-server"), value);
    }
    Ok(response)
}

// ── Tool-call log (`mcp_tool_logs`) ─────────────────────────────────────────

/// Writes one record per tool call and closes its OTel span. Metadata is
/// always kept (unless the log level is `none`); arguments and results only at
/// `full`, redacted with the caller's guardrails and encrypted.
struct ToolLogger {
    storage: Option<Arc<SharedStorage>>,
    request_id: String,
    username: String,
    api: String,
    api_id: String,
    session_hash: Option<String>,
    level: String,
    retention_days: u64,
    rails: Option<Arc<CompiledGuardrails>>,
    groups: Vec<String>,
    request_bytes: usize,
    started: Instant,
    pending: Vec<(ToolCall, Option<tracing::Span>)>,
}

impl ToolLogger {
    fn start(&mut self, calls: &[ToolCall]) {
        for call in calls {
            let span = crate::ai::telemetry::tool_span(&self.api, &call.tool);
            self.pending.push((call.clone(), span));
        }
    }

    fn redacted(&self, value: &Value) -> String {
        let text = value.to_string();
        match &self.rails {
            Some(rails) => {
                let mut applicable = rails.applicable(&self.api, &self.groups, Direction::Input);
                for rail in rails.applicable(&self.api, &self.groups, Direction::Output) {
                    if !applicable.iter().any(|existing| existing.id == rail.id) {
                        applicable.push(rail);
                    }
                }
                redact_text(&text, &applicable)
            }
            None => text,
        }
    }

    /// Records a finished call; `status` as in `telemetry::tool_done`.
    fn record(
        &self,
        tool: &str,
        arguments: &Value,
        status: &str,
        error_code: Option<i64>,
        response_bytes: usize,
        result: Option<&Value>,
    ) {
        let error_type = match status {
            "ok" => None,
            "tool_error" => Some("tool_error".to_owned()),
            _ => Some(error_code.map_or_else(|| status.to_owned(), |code| code.to_string())),
        };
        if self.level == "none" {
            return;
        }
        let Some(storage) = self.storage.clone() else {
            return;
        };
        let now = time::OffsetDateTime::now_utc();
        let mut document = json!({
            "log_id": uuid::Uuid::new_v4().to_string(),
            "request_id": self.request_id,
            "at": now.format(&time::format_description::well_known::Rfc3339).unwrap_or_default(),
            "username": self.username,
            "api": self.api,
            "api_id": self.api_id,
            "tool": tool,
            "status": status,
            "error_code": error_code,
            "error_type": error_type,
            "duration_ms": self.started.elapsed().as_millis() as u64,
            "request_bytes": self.request_bytes,
            "response_bytes": response_bytes,
            "session_hash": self.session_hash,
            "has_content": false,
            "expires_at": (now.unix_timestamp().max(0) as u64)
                .saturating_add(self.retention_days.saturating_mul(86_400)),
        });
        if self.level == "full" {
            use crate::storage::field_encryption::{encrypt_value, key_material};
            if key_material().is_some() {
                document["arguments_enc"] = json!(encrypt_value(Some(&self.redacted(arguments))));
                document["result_enc"] = json!(encrypt_value(
                    result.map(|result| self.redacted(result)).as_deref()
                ));
                document["has_content"] = json!(true);
            } else {
                tracing::error!(
                    "MCP tool logging is `full` but no TOKEN_ENCRYPTION_KEY/MEM_ENCRYPTION_KEY is set; arguments not stored"
                );
            }
        }
        tokio::spawn(async move {
            if let Err(error) = storage.insert_one("mcp_tool_logs", document).await {
                tracing::error!(%error, "failed to write MCP tool log");
            }
        });
    }

    fn refused(&self, tool: &str) {
        crate::ai::telemetry::tool_done(None, &self.api, tool, "denied", Some("denied"));
        self.record(
            tool,
            &Value::Null,
            "denied",
            Some(mcp::DENIED_CODE),
            0,
            None,
        );
    }

    fn outcomes(&mut self, outcomes: Vec<CallOutcome>) {
        for outcome in outcomes {
            let Some(index) = self
                .pending
                .iter()
                .position(|(call, _)| call.id == outcome.id)
            else {
                continue;
            };
            let (call, span) = self.pending.remove(index);
            let status = if outcome.error_code.is_some() {
                "error"
            } else if outcome.tool_error {
                "tool_error"
            } else {
                "ok"
            };
            let error_type = outcome
                .error_code
                .map(|code| code.to_string())
                .or_else(|| outcome.tool_error.then(|| "tool_error".to_owned()));
            crate::ai::telemetry::tool_done(
                span,
                &self.api,
                &call.tool,
                status,
                error_type.as_deref(),
            );
            self.record(
                &call.tool,
                &call.arguments,
                status,
                outcome.error_code,
                outcome.bytes,
                Some(&outcome.result),
            );
        }
    }

    /// Calls still waiting when the reply ended (or failed).
    fn finish(&mut self, status: &str, http_status: Option<u16>) {
        for (call, span) in std::mem::take(&mut self.pending) {
            let error_type = http_status.map_or_else(|| status.to_owned(), |code| code.to_string());
            crate::ai::telemetry::tool_done(span, &self.api, &call.tool, status, Some(&error_type));
            self.record(&call.tool, &call.arguments, status, None, 0, None);
        }
    }
}

/// Streams an SSE reply through the rewriter (list filtering, call outcomes).
struct SseFilter {
    chunks: futures_util::stream::BoxStream<'static, reqwest::Result<bytes::Bytes>>,
    rewriter: SseRewriter,
    tracked: Tracked,
    logger: ToolLogger,
    tools: Vec<String>,
    allow_resources: bool,
    allow_prompts: bool,
    done: bool,
}

impl SseFilter {
    async fn next(mut self) -> Option<(std::io::Result<bytes::Bytes>, Self)> {
        loop {
            if self.done {
                return None;
            }
            let policy = Policy {
                tools: &self.tools,
                allow_resources: self.allow_resources,
                allow_prompts: self.allow_prompts,
            };
            match self.chunks.next().await {
                Some(Ok(chunk)) => {
                    let (output, outcomes) = self.rewriter.push(&chunk, &self.tracked, &policy);
                    self.logger.outcomes(outcomes);
                    if self.rewriter.overflowed {
                        self.done = true;
                        self.logger.finish("upstream_error", None);
                        return Some((
                            Err(std::io::Error::other("MCP event too large to filter")),
                            self,
                        ));
                    }
                    if !output.is_empty() {
                        return Some((Ok(bytes::Bytes::from(output)), self));
                    }
                }
                Some(Err(error)) => {
                    self.done = true;
                    self.logger.finish("upstream_error", None);
                    return Some((Err(std::io::Error::other(error)), self));
                }
                None => {
                    self.done = true;
                    self.logger.finish("no_reply", None);
                    let rest = self.rewriter.finish();
                    if rest.is_empty() {
                        return None;
                    }
                    return Some((Ok(bytes::Bytes::from(rest)), self));
                }
            }
        }
    }
}

// ── Admin tools preview ─────────────────────────────────────────────────────

const PREVIEW_MAX_PAGES: usize = 5;
const PREVIEW_MAX_TOOLS: usize = 500;

/// The JSON-RPC reply with `id` from a JSON or SSE body.
fn reply_with_id(body: &[u8], content_type: &str, id: i64) -> Option<Value> {
    let matches = |message: &Value| message.get("id").and_then(Value::as_i64) == Some(id);
    if content_type.starts_with("text/event-stream") {
        let text = String::from_utf8_lossy(body);
        return text
            .split("\n\n")
            .filter_map(|event| {
                let data: Vec<&str> = event
                    .lines()
                    .filter_map(|line| line.strip_prefix("data:"))
                    .map(str::trim_start)
                    .collect();
                serde_json::from_str::<Value>(&data.join("\n")).ok()
            })
            .find(matches);
    }
    serde_json::from_slice::<Value>(body).ok().filter(matches)
}

pub(crate) struct PreviewError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
}

/// `POST /platform/ai/mcp/{name}/{ver}/preview`: initialize + tools/list
/// against a saved MCP server, as Doorman (not as any user), with optional
/// upstream credential headers the server's `upstream_auth` allows. Header
/// values are used once and never stored or logged.
pub(crate) async fn preview_tools(
    state: &AppState,
    api: &Value,
    supplied: &Value,
) -> Result<Value, PreviewError> {
    let fail = |status, code, message: &str| PreviewError {
        status,
        code,
        message: message.to_owned(),
    };
    let config = match api.get("api_mcp_config") {
        None | Some(Value::Null) => McpApiConfig::default(),
        Some(value) => McpApiConfig::from_value(value).map_err(|_| {
            fail(
                StatusCode::BAD_REQUEST,
                ErrorCode::MCP_INVALID_CONFIG,
                "This API is not a valid MCP server",
            )
        })?,
    };
    let Some(server) = api
        .get("api_servers")
        .and_then(Value::as_array)
        .and_then(|servers| {
            servers
                .iter()
                .filter_map(Value::as_str)
                .find(|s| !s.trim().is_empty())
        })
    else {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            "GTW001",
            "No upstream servers configured",
        ));
    };
    let mut inbound = HeaderMap::new();
    if let Some(headers) = supplied.as_object() {
        for (name, value) in headers {
            if let (Ok(name), Some(Ok(value))) = (
                HeaderName::from_bytes(name.as_bytes()),
                value.as_str().map(HeaderValue::from_str),
            ) {
                inbound.insert(name, value);
            }
        }
    }
    let mut base = HeaderMap::new();
    base.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    base.insert(
        header::ACCEPT,
        HeaderValue::from_static("application/json, text/event-stream"),
    );
    base.insert(
        HeaderName::from_static("mcp-protocol-version"),
        HeaderValue::from_static("2025-11-25"),
    );
    // Only the credential headers this server is configured to receive.
    for (name, value) in upstream_headers(&inbound, &config) {
        if let Some(name) = name
            && !FORWARDED.contains(&name.as_str())
            && !is_protocol_header(&name)
        {
            base.insert(name, value);
        }
    }
    let profile = api.get("api_upstream_tls_profile").and_then(Value::as_str);
    let Some(client) = state.proxy_client_for(profile) else {
        return Err(fail(
            StatusCode::SERVICE_UNAVAILABLE,
            "TLS004",
            "Upstream TLS profile is unavailable",
        ));
    };
    let timeout = Duration::from_millis(config.request_timeout_ms.min(30_000));
    let mut session: Option<HeaderValue> = None;
    let send = |id: Option<i64>,
                method: &'static str,
                params: Value,
                session: Option<HeaderValue>| {
        let mut headers = base.clone();
        if let Some(session) = session {
            headers.insert(HeaderName::from_static(SESSION_HEADER), session);
        }
        let mut message = json!({"jsonrpc": "2.0", "method": method, "params": params});
        if let Some(id) = id {
            message["id"] = json!(id);
        }
        let request = client
            .post(server)
            .headers(headers)
            .body(message.to_string());
        async move {
            let response = tokio::time::timeout(timeout, request.send())
                .await
                .map_err(|_| {
                    fail(
                        StatusCode::GATEWAY_TIMEOUT,
                        ErrorCode::MCP_UPSTREAM_TIMEOUT,
                        "The MCP server did not answer in time",
                    )
                })?
                .map_err(|_| {
                    fail(
                        StatusCode::BAD_GATEWAY,
                        ErrorCode::MCP_UPSTREAM_UNAVAILABLE,
                        "The MCP server could not be reached",
                    )
                })?;
            if response.status() == StatusCode::UNAUTHORIZED {
                return Err(fail(
                    StatusCode::BAD_GATEWAY,
                    ErrorCode::MCP_UPSTREAM_AUTH,
                    "The MCP server rejected the upstream credential (send it in the preview headers)",
                ));
            }
            if !response.status().is_success() {
                return Err(fail(
                    StatusCode::BAD_GATEWAY,
                    ErrorCode::MCP_UPSTREAM_UNAVAILABLE,
                    &format!("The MCP server answered {}", response.status().as_u16()),
                ));
            }
            let session = response.headers().get(SESSION_HEADER).cloned();
            let content_type = response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default()
                .to_owned();
            let body = tokio::time::timeout(timeout, response.bytes())
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or_default();
            let reply = id.and_then(|id| reply_with_id(&body, &content_type, id));
            Ok::<_, PreviewError>((reply, session))
        }
    };
    let (init, new_session) = send(
        Some(1),
        "initialize",
        json!({"protocolVersion": "2025-11-25", "capabilities": {},
            "clientInfo": {"name": "doorman-preview", "version": "1"}}),
        None,
    )
    .await?;
    session = new_session.or(session);
    let protocol_version = init
        .as_ref()
        .and_then(|reply| reply.pointer("/result/protocolVersion").cloned())
        .unwrap_or(Value::Null);
    let _ = send(
        None,
        "notifications/initialized",
        json!({}),
        session.clone(),
    )
    .await;
    let mut tools = Vec::new();
    let mut cursor: Option<Value> = None;
    let mut truncated = false;
    for page in 0..PREVIEW_MAX_PAGES {
        let params = cursor
            .take()
            .map_or_else(|| json!({}), |cursor| json!({"cursor": cursor}));
        let (reply, _) = send(Some(2 + page as i64), "tools/list", params, session.clone()).await?;
        let Some(reply) = reply else {
            return Err(fail(
                StatusCode::BAD_GATEWAY,
                ErrorCode::MCP_UPSTREAM_UNAVAILABLE,
                "The MCP server did not return a tool list",
            ));
        };
        if let Some(message) = reply.pointer("/error/message").and_then(Value::as_str) {
            return Err(fail(
                StatusCode::BAD_GATEWAY,
                ErrorCode::MCP_UPSTREAM_UNAVAILABLE,
                &format!("The MCP server refused tools/list: {message}"),
            ));
        }
        for tool in reply
            .pointer("/result/tools")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let name = tool.get("name").and_then(Value::as_str).unwrap_or_default();
            tools.push(json!({
                "name": name,
                "title": tool.get("title"),
                "description": tool.get("description"),
                "allowed_by_default": crate::ai::mcp::tool_allowed(&config.allowed_tools, name),
                "allowed_groups": config
                    .group_tools
                    .iter()
                    .filter(|rule| crate::ai::mcp::tool_allowed(&rule.allowed_tools, name))
                    .map(|rule| rule.group.clone())
                    .collect::<Vec<_>>(),
            }));
        }
        cursor = reply
            .pointer("/result/nextCursor")
            .filter(|c| !c.is_null())
            .cloned();
        if tools.len() >= PREVIEW_MAX_TOOLS {
            tools.truncate(PREVIEW_MAX_TOOLS);
            truncated = true;
            break;
        }
        if cursor.is_none() {
            break;
        }
        if page + 1 == PREVIEW_MAX_PAGES {
            truncated = true;
        }
    }
    if let Some(session) = session {
        let mut headers = base.clone();
        headers.insert(HeaderName::from_static(SESSION_HEADER), session);
        let _ = tokio::time::timeout(timeout, client.delete(server).headers(headers).send()).await;
    }
    Ok(json!({
        "tools": tools,
        "truncated": truncated,
        "protocol_version": protocol_version,
    }))
}
