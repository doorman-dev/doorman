//! AI data plane: `/api/ai/{api_name}/{api_version}/{provider path}`.
//!
//! Requests run through the shared REST policy pipeline (as SOAP and GraphQL
//! do) with `DataPlaneProtocol::Ai`, then branch here to `execute_ai`, which
//! streams provider responses without buffering, envelopes or transforms.

use std::{
    hash::{Hash, Hasher},
    sync::{Arc, Mutex, OnceLock},
    time::Instant,
};

use axum::{
    Json,
    body::{Body, to_bytes},
    extract::{OriginalUri, Request, State},
    response::{IntoResponse, Response},
};
use futures_util::StreamExt;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use serde_json::Value;

use crate::{
    ai::{
        adapter::{
            AiProvider, INBOUND_CREDENTIAL_HEADERS, INBOUND_CREDENTIAL_QUERY, StreamFraming,
            UpstreamCtx,
        },
        budgets,
        cache::{self, CacheMode, CachedReply},
        config::{AiApiConfig, model_allowed},
        credentials::{self, OutboundRequest},
        failover,
        guardrails::{self, CompiledGuardrails, Direction},
        keys::{InboundAuth, record_last_used, resolve_inbound},
        pricing::CostResult,
        providers::adapter_for,
        usage::{
            AiUsage, FinalizeCtx, PromptLog, StreamCache, UsageTap, activity_block, cost_for,
            estimate_usage, record_usage,
        },
    },
    error::GatewayError,
    error_codes::ErrorCode,
    gateway::circuit_breaker::{check as circuit_allows, record_failure, record_success},
    middleware::body_limit::{BodyLimits, NoCompression},
    policy::{
        PolicyDecision, PolicyErrorBody, PolicyFailure, credits::credit_header_values,
        evaluator::PolicyRequest,
    },
    routes::rest::{
        DataPlaneProtocol, PolicyPath, is_hop_by_hop, rest_policy_then_proxy, retry_backoff,
    },
    state::AppState,
    storage::models::PolicyDocuments,
};

/// The `/api/ai/{name}/{version}/{rest}` parts of the request path.
#[derive(Clone, Debug)]
pub(crate) struct AiRoute {
    pub name: String,
    pub version: String,
    pub rest_path: String,
}

/// The AI operation, recorded as the activity-log endpoint.
#[derive(Clone, Debug)]
pub(crate) struct AiOperation(pub &'static str);

/// Set by the unified endpoint (`/api/ai/v1`) on the native sub-request it
/// sends through the pipeline; the reply is translated back by `ai_unified`.
#[derive(Clone, Debug)]
pub(crate) struct UnifiedCtx {
    /// The `model` the client sent (a route name or a model ID); recorded in the activity log.
    pub requested_model: String,
}

/// The `ai` block for a non-stream request's activity-log line.
#[derive(Clone, Debug)]
pub(crate) struct AiActivity(pub Value);

/// Upstream rate-limit and request-id headers always reach the client (§5.5).
/// One place an AI request can be sent: the primary or a backup.
struct UpstreamTarget {
    /// Position in config: 0 = primary, 1.. = `fallback_targets`.
    index: usize,
    credential: Option<(String, String)>,
    server: String,
    weight: u32,
}

fn is_passthrough_response_header(name: &str) -> bool {
    matches!(
        name,
        "retry-after" | "request-id" | "x-request-id" | "x-amzn-requestid" | "x-amzn-errortype"
    ) || name.starts_with("x-ratelimit-")
        || name.starts_with("x-amzn-bedrock-")
        || name.starts_with("anthropic-ratelimit-")
}

pub async fn ai_policy_then_proxy(
    State(state): State<AppState>,
    mut request: Request,
) -> Result<Response, GatewayError> {
    if !matches!(
        *request.method(),
        Method::GET | Method::POST | Method::OPTIONS
    ) {
        return Ok(StatusCode::METHOD_NOT_ALLOWED.into_response());
    }
    let path = request
        .extensions()
        .get::<OriginalUri>()
        .map(|uri| uri.0.path().to_owned())
        .unwrap_or_else(|| request.uri().path().to_owned());
    let tail = path.strip_prefix("/api/ai/").unwrap_or_default();
    if let Some(rest) = tail.strip_prefix("v1/") {
        let rest = rest.to_owned();
        return crate::routes::ai_unified::handle(state, request, &rest).await;
    }
    let mut segments = tail.splitn(3, '/');
    let name = segments.next().unwrap_or_default().to_owned();
    let version = segments.next().unwrap_or_default().to_owned();
    let rest_path = segments.next().unwrap_or_default().to_owned();
    if name.is_empty() || version.is_empty() {
        return Ok(ai_error(
            StatusCode::NOT_FOUND,
            ErrorCode::AI_OPERATION_NOT_ALLOWED,
            "AI route must be /api/ai/{api_name}/{api_version}/{provider path}",
        ));
    }
    request.extensions_mut().insert(PolicyPath(format!(
        "/api/rest/{name}/{version}/{rest_path}"
    )));
    request.extensions_mut().insert(DataPlaneProtocol::Ai);
    request.extensions_mut().insert(AiRoute {
        name,
        version,
        rest_path,
    });
    rest_policy_then_proxy(State(state), request).await
}

/// Resolves the AI caller before policy evaluation: a `dk_` key becomes the
/// request principal, anything else is normalised for JWT verification.
pub(crate) fn authenticate(
    state: &AppState,
    policy_request: &mut PolicyRequest,
    documents: &PolicyDocuments,
    route: Option<&AiRoute>,
    query: Option<&str>,
) -> Result<(), PolicyFailure> {
    let api = route
        .map(|route| format!("{}/{}", route.name, route.version))
        .unwrap_or_default();
    let query = parse_query(query);
    match resolve_inbound(&mut policy_request.headers, &query, documents, &api)? {
        InboundAuth::Key(principal) => {
            if let Some(storage) = &state.storage {
                record_last_used(storage.clone(), &principal.key_id);
            }
            policy_request.ai_principal = Some(principal);
        }
        InboundAuth::Jwt => {}
    }
    Ok(())
}

fn parse_query(query: Option<&str>) -> Vec<(String, String)> {
    query
        .map(|query| {
            url::form_urlencoded::parse(query.as_bytes())
                .map(|(name, value)| (name.into_owned(), value.into_owned()))
                .collect()
        })
        .unwrap_or_default()
}

fn ai_error(status: StatusCode, code: &str, message: &str) -> Response {
    (
        status,
        Json(PolicyErrorBody {
            error_code: code.to_owned(),
            error_message: message.to_owned(),
        }),
    )
        .into_response()
}

type GuardrailCache = Mutex<Option<(u64, Arc<CompiledGuardrails>)>>;

/// Guardrails compiled once per distinct `ai_guardrails` document set.
fn compiled_guardrails(docs: &[Value]) -> Arc<CompiledGuardrails> {
    static CACHE: OnceLock<GuardrailCache> = OnceLock::new();
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    serde_json::to_string(docs)
        .unwrap_or_default()
        .hash(&mut hasher);
    let fingerprint = hasher.finish();
    let cache = CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(cache) = cache.lock()
        && let Some((cached, compiled)) = cache.as_ref()
        && *cached == fingerprint
    {
        return compiled.clone();
    }
    let (compiled, errors) = CompiledGuardrails::compile(docs);
    for error in errors {
        tracing::warn!(%error, "skipping invalid AI guardrail");
    }
    let compiled = Arc::new(compiled);
    if let Ok(mut cache) = cache.lock() {
        *cache = Some((fingerprint, compiled.clone()));
    }
    compiled
}

/// Logs detector IDs and counts only, never matched text.
fn log_guardrail_hits(api: &str, direction: &str, outcome: &guardrails::GuardrailOutcome) {
    for (kind, hits) in [
        ("redacted", &outcome.redactions),
        ("dry_run", &outcome.dry_run_hits),
        ("log_only", &outcome.log_only_hits),
    ] {
        for (detector, count) in hits {
            tracing::info!(api, direction, kind, detector = %detector, count, "AI guardrail hit");
        }
    }
    if let Some(guardrail) = &outcome.blocked_by {
        tracing::info!(api, direction, guardrail = %guardrail, "AI guardrail blocked request");
    }
}

/// 400 `AI005` naming the guardrail, never the matched text.
fn guardrail_block_response(guardrail: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({
            "error_code": ErrorCode::AI_GUARDRAIL_BLOCKED,
            "error_message": "Blocked by guardrail",
            "guardrail": guardrail,
        })),
    )
        .into_response()
}

/// 429 `AI004` with the budget name, reset time and `Retry-After` (plan P3.1).
fn budget_block_response(block: budgets::BudgetBlock) -> Response {
    let resets_at = block
        .resets_at
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default();
    let mut response = (
        StatusCode::TOO_MANY_REQUESTS,
        Json(serde_json::json!({
            "error_code": ErrorCode::AI_BUDGET_EXCEEDED,
            "error_message": "AI budget exceeded",
            "budget": block.budget,
            "period_resets_at": resets_at,
        })),
    )
        .into_response();
    if let Ok(value) = HeaderValue::from_str(&block.retry_after_seconds.to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

fn now_rfc3339() -> time::OffsetDateTime {
    time::OffsetDateTime::now_utc()
}

/// Replays a stored reply. Usage is recorded as a free request with what it
/// saved. The current output guardrails run again on non-stream replies (as
/// on a miss), and bandwidth and request allowances are charged as usual.
async fn cache_hit_response(
    hit: CachedReply,
    mut ctx: FinalizeCtx,
    info: &crate::ai::adapter::AiRequestInfo,
    adapter: &'static dyn crate::ai::adapter::ProviderAdapter,
    rails: &CompiledGuardrails,
) -> Response {
    let mut body = hit.body;
    if !hit.stream {
        let output_rails = rails.applicable(&ctx.api, &ctx.groups, Direction::Output);
        if !output_rails.is_empty()
            && let Ok(mut json) = serde_json::from_slice::<Value>(&body)
        {
            let outcome =
                guardrails::apply(info.dialect, Direction::Output, &mut json, &output_rails);
            log_guardrail_hits(&ctx.api, "output", &outcome);
            if let Some(guardrail) = outcome.blocked_by {
                ctx.prompt_log = None;
                ctx.cache_saved = None;
                ctx.status = StatusCode::BAD_REQUEST.as_u16();
                crate::ai::usage::spawn_usage_write(record_usage(
                    ctx,
                    AiUsage::default(),
                    Some(CostResult::default()),
                ));
                return guardrail_block_response(&guardrail);
            }
            if !outcome.redactions.is_empty() {
                ctx.redactions += outcome
                    .redactions
                    .iter()
                    .map(|(_, count)| *count)
                    .sum::<u32>();
                body = serde_json::to_vec(&json).unwrap_or(body);
            }
        }
        ctx.response_bytes = body.len() as u64;
        // Streams are charged in `record_usage`; non-stream replies here, as on a miss.
        if let (Some(storage), Some((key, ttl))) = (ctx.storage.as_ref(), ctx.bandwidth.as_ref()) {
            let accounted = ctx.request_bytes.saturating_add(ctx.response_bytes);
            if let Err(error) = storage.add_bandwidth(key, accounted, *ttl).await {
                tracing::error!(error = %error, "AI bandwidth accounting failed");
            }
        }
    }
    if let Some(log) = ctx.prompt_log.as_mut() {
        log.completion = if hit.stream {
            let framing = if hit
                .content_type
                .starts_with("application/vnd.amazon.eventstream")
            {
                StreamFraming::AwsEventStream
            } else {
                StreamFraming::Sse
            };
            crate::ai::usage::stream_completion_text(&body, framing, adapter.stream_usage(info))
        } else {
            serde_json::from_slice::<Value>(&body)
                .ok()
                .and_then(|json| adapter.response_text(info, &json))
        };
    }

    let mut headers = HeaderMap::new();
    for (name, value) in &hit.headers {
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            headers.append(name, value);
        }
    }
    if let Ok(value) = HeaderValue::from_str(&hit.model) {
        headers.insert(HeaderName::from_static("x-doorman-ai-model"), value);
    }
    headers.insert(
        HeaderName::from_static("x-doorman-cache"),
        HeaderValue::from_static("hit"),
    );
    if ctx.redactions > 0 {
        headers.insert(
            HeaderName::from_static("x-doorman-ai-redactions"),
            HeaderValue::from(ctx.redactions),
        );
    }
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(&hit.content_type)
            .unwrap_or_else(|_| HeaderValue::from_static("application/json")),
    );
    if hit.stream {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    }
    let status = StatusCode::from_u16(hit.status).unwrap_or(StatusCode::OK);
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    response
        .extensions_mut()
        .insert(AiOperation(info.operation));
    if hit.stream {
        response.extensions_mut().insert(NoCompression);
    } else {
        response.extensions_mut().insert(AiActivity(activity_block(
            &ctx,
            &AiUsage::default(),
            CostResult::default(),
        )));
    }
    crate::ai::usage::spawn_usage_write(record_usage(
        ctx,
        AiUsage::default(),
        Some(CostResult::default()),
    ));
    response
}

/// Every AI response carries `x-doorman-cache`, including responses Doorman
/// makes itself (guardrail and allowance blocks, model lists, errors).
pub(crate) async fn execute_ai(
    state: &AppState,
    request: Request,
    decision: PolicyDecision,
    documents: Option<&PolicyDocuments>,
) -> Result<Response, GatewayError> {
    let mut cache_mode = CacheMode::Off;
    let mut meta = crate::ai::telemetry::RequestMeta::default();
    let server_span = request
        .extensions()
        .get::<crate::middleware::otel::ServerSpan>()
        .map(|span| span.0.clone());
    let result = execute_ai_inner(
        state,
        request,
        decision,
        documents,
        &mut cache_mode,
        &mut meta,
        server_span.clone(),
    )
    .await;
    let mut response = match result {
        Ok(response) => response,
        Err(error) => {
            crate::ai::telemetry::request_done(
                server_span.as_ref(),
                &meta,
                500,
                cache_mode.header(false),
            );
            return Err(error);
        }
    };
    if !response.headers().contains_key("x-doorman-cache") {
        response.headers_mut().insert(
            HeaderName::from_static("x-doorman-cache"),
            HeaderValue::from_static(cache_mode.header(false)),
        );
    }
    let cache = response
        .headers()
        .get("x-doorman-cache")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("off");
    crate::ai::telemetry::request_done(
        server_span.as_ref(),
        &meta,
        response.status().as_u16(),
        cache,
    );
    Ok(response)
}

/// Request headers forwarded upstream: the client's own, minus credentials,
/// hop-by-hop and Doorman's headers.
fn forwarded_request_headers(inbound: &HeaderMap) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for (name, value) in inbound {
        let lower = name.as_str();
        if is_hop_by_hop(name)
            || INBOUND_CREDENTIAL_HEADERS.contains(&lower)
            || matches!(
                lower,
                "host"
                    | "content-length"
                    | "accept-encoding"
                    | "proxy-authorization"
                    | "x-csrf-token"
                    | "csrf-token"
                    | "x-user-email"
                    // Trace context stays inside the organisation: AI
                    // providers are third parties.
                    | "traceparent"
                    | "tracestate"
                    | "baggage"
            )
            || lower.starts_with("x-doorman-")
        {
            continue;
        }
        headers.append(name.clone(), value.clone());
    }
    headers
}

async fn execute_ai_inner(
    state: &AppState,
    request: Request,
    decision: PolicyDecision,
    documents: Option<&PolicyDocuments>,
    cache_slot: &mut CacheMode,
    meta: &mut crate::ai::telemetry::RequestMeta,
    server_span: Option<tracing::Span>,
) -> Result<Response, GatewayError> {
    let started = Instant::now();
    let Some(route) = request.extensions().get::<AiRoute>().cloned() else {
        return Ok(ai_error(
            StatusCode::NOT_FOUND,
            ErrorCode::AI_OPERATION_NOT_ALLOWED,
            "Not an AI route",
        ));
    };
    let Some(documents) = documents else {
        return Ok(ai_error(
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
    let provider = api
        .get("api_ai_provider")
        .and_then(Value::as_str)
        .and_then(AiProvider::parse);
    let config = api
        .get("api_ai_config")
        .filter(|value| value.is_object())
        .and_then(|value| AiApiConfig::from_value(value).ok());
    let (Some(provider), Some(config), true) =
        (provider, config, crate::platform_contract::is_ai_api(&api))
    else {
        return Ok(ai_error(
            StatusCode::BAD_REQUEST,
            ErrorCode::AI_INVALID_CONFIG,
            "This API is not a valid AI API",
        ));
    };
    let adapter = adapter_for(provider);
    let api_label = format!("{}/{}", route.name, route.version);
    meta.provider = Some(provider);
    meta.api = Some(api_label.clone());

    if let Some(delay_ms) = decision.throttle_delay_ms.filter(|delay| *delay > 0) {
        tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
    }

    let request_id = request
        .headers()
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let method = request.method().clone();
    let query = parse_query(request.uri().query());
    let request_path = request.uri().path().to_owned();
    let unified_model = request
        .extensions()
        .get::<UnifiedCtx>()
        .map(|unified| unified.requested_model.clone());
    meta.unified_model = unified_model.clone();
    let (parts, body) = request.into_parts();
    let body_limit = BodyLimits::from_env().ai;
    let raw_body = match to_bytes(body, BodyLimits::for_path(&request_path, body_limit)).await {
        Ok(body) => body,
        Err(_) => {
            return Ok(ai_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "REQ001",
                &format!("Request entity too large (max: {body_limit} bytes)"),
            ));
        }
    };
    let mut body = if method == Method::POST {
        match serde_json::from_slice::<Value>(&raw_body) {
            Ok(body) if body.is_object() => body,
            _ => {
                return Ok(ai_error(
                    StatusCode::BAD_REQUEST,
                    ErrorCode::AI_INVALID_REQUEST,
                    "Request body must be a JSON object",
                ));
            }
        }
    } else {
        Value::Null
    };

    let Some(info) = adapter.classify(&method, &route.rest_path, &query, &body) else {
        return Ok(ai_error(
            StatusCode::NOT_FOUND,
            ErrorCode::AI_OPERATION_NOT_ALLOWED,
            "Operation not allowed for this AI API",
        ));
    };
    if config
        .allowed_operations
        .as_ref()
        .is_some_and(|operations| !operations.iter().any(|op| op == info.operation))
    {
        return Ok(ai_error(
            StatusCode::NOT_FOUND,
            ErrorCode::AI_OPERATION_NOT_ALLOWED,
            "Operation not allowed for this AI API",
        ));
    }

    let mut cache_mode = if !config.cache.enabled || !info.generation || !info.metered {
        CacheMode::Off
    } else if cache::client_opted_out(&parts.headers) {
        CacheMode::Bypass
    } else {
        CacheMode::Use
    };
    *cache_slot = cache_mode;

    if info.local {
        // Only concrete IDs are listed; `prefix*` patterns are not model names.
        let models: Vec<String> = config
            .allowed_models
            .iter()
            .filter(|model| !model.ends_with('*'))
            .cloned()
            .collect();
        let response = adapter.local_response(&info, &models);
        let Some((status, payload)) = response else {
            return Ok(ai_error(
                StatusCode::NOT_FOUND,
                ErrorCode::AI_OPERATION_NOT_ALLOWED,
                "Operation not allowed for this AI API",
            ));
        };
        let mut response = (status, Json(payload)).into_response();
        response
            .extensions_mut()
            .insert(AiOperation(info.operation));
        return Ok(response);
    }

    let requested = info
        .model
        .clone()
        .filter(|model| !model.trim().is_empty())
        .or_else(|| config.default_model.clone());
    let Some(requested) = requested else {
        return Ok(ai_error(
            StatusCode::BAD_REQUEST,
            ErrorCode::AI_INVALID_REQUEST,
            "Request has no model",
        ));
    };
    let mut model = config
        .model_aliases
        .get(&requested)
        .cloned()
        .unwrap_or_else(|| requested.clone());
    meta.operation = Some(info.operation);
    meta.model = Some(model.clone());
    if !model_allowed(&model, &config.allowed_models) {
        return Ok(ai_error(
            StatusCode::FORBIDDEN,
            ErrorCode::AI_MODEL_NOT_ALLOWED,
            "Model not allowed for this AI API",
        ));
    }
    if info.stream && !config.stream_allowed {
        return Ok(ai_error(
            StatusCode::BAD_REQUEST,
            ErrorCode::AI_STREAM_NOT_ALLOWED,
            "Streaming not allowed for this AI API",
        ));
    }

    let username = decision
        .username
        .clone()
        .or_else(|| decision.tier_username.clone());
    meta.username = username.clone();
    let user_groups: Vec<String> = username
        .as_deref()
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
        .unwrap_or_default();

    // Input guardrails (P4): redact in place or block; never rewrite otherwise (C5).
    let rails = compiled_guardrails(&documents.ai_guardrails);
    let mut redactions: Vec<(String, u32)> = Vec::new();
    if info.generation {
        let input_rails = rails.applicable(&api_label, &user_groups, Direction::Input);
        if !input_rails.is_empty() {
            let outcome =
                guardrails::apply(info.dialect, Direction::Input, &mut body, &input_rails);
            log_guardrail_hits(&api_label, "input", &outcome);
            if let Some(guardrail) = outcome.blocked_by {
                return Ok(guardrail_block_response(&guardrail));
            }
            redactions = outcome.redactions;
        }
    }
    let settings = crate::storage::ai_settings::from_documents(&documents.settings);
    let log_level = crate::storage::ai_settings::effective_log_level(
        settings["log_level"].as_str().unwrap_or("metadata"),
        config.log_level.as_deref(),
    );
    let prompt_log = (log_level == "full" && info.generation).then(|| PromptLog {
        prompt: adapter.prompt_text(&info, &body),
        completion: None,
        rails: rails.clone(),
        groups: user_groups.clone(),
        retention_days: settings["retention_days"].as_u64().unwrap_or(30),
        redactions: redactions.clone(),
    });

    let bandwidth = decision
        .bandwidth_key
        .clone()
        .zip(decision.bandwidth_ttl_seconds);
    let user_role = username.as_deref().and_then(|username| {
        documents
            .users
            .iter()
            .find(|user| user.get("username").and_then(Value::as_str) == Some(username))
            .and_then(|user| user.get("role"))
            .and_then(Value::as_str)
            .map(str::to_owned)
    });
    let user_tier = username.as_deref().and_then(|username| {
        crate::policy::tier::effective_tier_id(
            documents,
            username,
            time::OffsetDateTime::now_utc().unix_timestamp().max(0) as u64,
        )
    });

    // Provider credential (C1): the tenant's own credit definition, never a default.
    let credential_group = config
        .credential_overrides
        .iter()
        .find(|entry| user_groups.iter().any(|group| group == &entry.group))
        .map(|entry| entry.credential_group.clone())
        .unwrap_or_else(|| config.credential_group.clone());

    // Response cache (step 6): after input guardrails, before budgets, so a
    // blocked prompt stays blocked and a stored answer costs nothing. The key
    // covers everything that can change the answer (see `cache::KeyParts`).
    let mut cache_key = None;
    if cache_mode == CacheMode::Use {
        let storage = state.storage.as_deref();
        let api_id = api
            .get("api_id")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let api_ns = cache::api_namespace(api_id);
        let shared = config.cache.scope == "shared";
        let owner_name = username.as_deref().unwrap_or("anonymous");
        let generations = async {
            let api_generation = cache::generation(storage, &format!("api:{api_ns}")).await?;
            let owner = if shared {
                "*".to_owned()
            } else {
                let user_generation =
                    cache::generation(storage, &format!("user:{owner_name}")).await?;
                format!("{owner_name}#{user_generation}")
            };
            Ok::<_, String>((api_generation, owner))
        }
        .await;
        match generations {
            Ok((generation, owner)) => {
                let mut effective = body.clone();
                let mut effective_path = route.rest_path.clone();
                if info.model.as_deref() != Some(model.as_str())
                    || matches!(provider, AiProvider::Bedrock | AiProvider::Vertex)
                {
                    effective_path =
                        adapter.set_model(&info, &effective_path, &mut effective, &model);
                }
                if let Some(cap) = config.max_output_tokens {
                    adapter.clamp_max_output(&info, &mut effective, cap);
                }
                if info.stream && config.inject_stream_usage {
                    adapter.ensure_stream_usage(&info, &mut effective);
                }
                let upstream_query: Vec<(String, String)> = adapter
                    .upstream_query(&info, query.clone())
                    .into_iter()
                    .filter(|(name, _)| !INBOUND_CREDENTIAL_QUERY.contains(&name.as_str()))
                    .collect();
                let mut ai_config = api.get("api_ai_config").cloned().unwrap_or(Value::Null);
                if let Some(object) = ai_config.as_object_mut() {
                    object.remove("cache");
                }
                let forwarded: Vec<(String, String)> = forwarded_request_headers(&parts.headers)
                    .iter()
                    .filter(|(name, _)| !cache::header_ignored_in_key(name.as_str()))
                    .map(|(name, value)| {
                        (
                            name.as_str().to_owned(),
                            String::from_utf8_lossy(value.as_bytes()).into_owned(),
                        )
                    })
                    .collect();
                let output_policy: Vec<&str> = rails
                    .applicable(&api_label, &user_groups, Direction::Output)
                    .iter()
                    .map(|rail| rail.id.as_str())
                    .collect();
                let context = serde_json::json!({
                    "api_id": api_id,
                    "provider": provider.as_str(),
                    "config": ai_config,
                    "servers": api.get("api_servers"),
                    "tls_profile": decision.upstream_tls_profile_id,
                    "credential_group": credential_group,
                    "headers": forwarded,
                    "output_policy": output_policy,
                    "guardrails": cache::fingerprint(&documents.ai_guardrails),
                });
                cache_key = Some(cache::key(&cache::KeyParts {
                    api_ns: &api_ns,
                    generation,
                    operation: info.operation,
                    path: &effective_path,
                    query: &upstream_query,
                    model: &model,
                    stream: info.stream,
                    owner: &owner,
                    body: &effective,
                    context: &context,
                }));
            }
            Err(error) => {
                tracing::warn!(%error, "AI cache unavailable; request not cached");
                cache_mode = CacheMode::Bypass;
                *cache_slot = cache_mode;
            }
        }
    }
    if let Some(key) = cache_key.as_deref()
        && let Some(hit) = cache::get(state.storage.as_deref(), key).await
    {
        // Request-count allowances still count hits (decision 8, revised after
        // review); token and dollar allowances are never charged for a hit.
        let mut hit_charges = Vec::new();
        let mut serve = true;
        if let Some(storage) = &state.storage {
            let now = time::OffsetDateTime::now_utc();
            let specs: Vec<_> = budgets::applicable(
                documents,
                username.as_deref().unwrap_or_default(),
                &user_groups,
                Some(&api_label),
                Some(provider.as_str()),
                now,
            )
            .into_iter()
            .filter(|spec| {
                budgets::BudgetUnit::of(&spec.limit_type) == budgets::BudgetUnit::Requests
            })
            .collect();
            if !specs.is_empty() {
                match budgets::precheck(storage, &specs, &config.allowed_models, now).await {
                    Err(block) => return Ok(budget_block_response(block)),
                    // A downgrade means a different model answers: not this entry.
                    Ok(outcome)
                        if outcome
                            .downgrade
                            .as_ref()
                            .is_some_and(|(_, to)| to != &model) =>
                    {
                        serve = false;
                    }
                    Ok(outcome) => hit_charges = outcome.charges,
                }
            }
        }
        if serve {
            let redaction_count: u32 = redactions.iter().map(|(_, count)| *count).sum();
            let ctx = FinalizeCtx {
                storage: state.storage.clone(),
                request_id,
                provider,
                api: api_label,
                model: hit.model.clone(),
                username,
                operation: info.operation,
                metered: true,
                stream: hit.stream,
                status: hit.status,
                started,
                ttft_ms: Some(started.elapsed().as_millis() as u64),
                request_bytes: raw_body.len() as u64,
                response_bytes: hit.body.len() as u64,
                bandwidth,
                redactions: redaction_count,
                fallbacks: 0,
                prompt_log,
                unified_model: unified_model.clone(),
                groups: user_groups.clone(),
                role: user_role,
                tier: user_tier,
                budget_charges: hit_charges,
                log_dir: state
                    .config
                    .logs_enabled
                    .then(|| state.config.logs_dir.clone())
                    .flatten(),
                cache_saved: Some(hit.usage()),
                server_span: server_span.clone(),
                client_span: None,
                first_chunk_ms: None,
            };
            return Ok(cache_hit_response(hit, ctx, &info, adapter, &rails).await);
        }
    }

    // Budgets (P3): block, downgrade or warn before anything is sent upstream.
    let mut budget_charges = Vec::new();
    let mut budget_warning = None;
    let mut downgraded = None;
    if info.metered
        && let Some(storage) = &state.storage
    {
        let now = time::OffsetDateTime::now_utc();
        let specs = budgets::applicable(
            documents,
            username.as_deref().unwrap_or_default(),
            &user_groups,
            Some(&api_label),
            Some(provider.as_str()),
            now,
        );
        if !specs.is_empty() {
            match budgets::precheck(storage, &specs, &config.allowed_models, now).await {
                Err(block) => return Ok(budget_block_response(block)),
                Ok(outcome) => {
                    if let Some((_, to)) = outcome.downgrade
                        && to != model
                    {
                        downgraded = Some(format!("{model}->{to}"));
                        model = to;
                    }
                    budget_warning = outcome
                        .warning
                        .map(|(name, percent)| format!("{name};{percent}"));
                    budget_charges = outcome.charges;
                }
            }
        }
    }

    let mut rest_path = route.rest_path.clone();
    // Bedrock and Vertex adapters also default `anthropic_version` (and Vertex's
    // `stream`) in `set_model`, so it always runs for them.
    if info.model.as_deref() != Some(model.as_str())
        || matches!(provider, AiProvider::Bedrock | AiProvider::Vertex)
    {
        rest_path = adapter.set_model(&info, &rest_path, &mut body, &model);
    }
    if info.generation {
        if let Some(cap) = config.max_output_tokens {
            adapter.clamp_max_output(&info, &mut body, cap);
        }
        if config.forward_user_id
            && let Some(username) = username.as_deref()
        {
            adapter.inject_user_id(&info, &mut body, &crate::ai::hashed_user_id(username));
        }
    }
    if info.stream && config.inject_stream_usage {
        adapter.ensure_stream_usage(&info, &mut body);
    }

    // Some(None) = no key needed; None = configured key missing or undecryptable.
    let resolve_credential = |group: &str| -> Option<Option<(String, String)>> {
        if group == "none" && provider == AiProvider::OpenaiCompatible {
            return Some(None);
        }
        documents
            .credit_defs
            .iter()
            .find(|def| def.get("api_credit_group").and_then(Value::as_str) == Some(group))
            .and_then(|def| credit_header_values(def, now_rfc3339()))
            .and_then(|(header, mut values)| values.pop().map(|key| (header, key)))
            .filter(|(_, key)| !key.trim().is_empty() && !key.starts_with("enc:"))
            .map(Some)
    };
    let Some(primary_server) = decision.upstream.clone() else {
        return Ok(ai_error(
            StatusCode::NOT_FOUND,
            "GTW001",
            "No upstream servers configured",
        ));
    };
    // Index 0 is the primary; backups follow in configured order (failover).
    let mut targets: Vec<UpstreamTarget> = Vec::with_capacity(1 + config.fallback_targets.len());
    for (index, (group, server, weight)) in std::iter::once((credential_group.as_str(), None, 1))
        .chain(config.fallback_targets.iter().map(|target| {
            (
                if target.credential_group.trim().is_empty() {
                    credential_group.as_str()
                } else {
                    target.credential_group.as_str()
                },
                target.server.as_deref(),
                target.weight,
            )
        }))
        .enumerate()
    {
        match resolve_credential(group) {
            Some(credential) => targets.push(UpstreamTarget {
                index,
                credential,
                server: server.unwrap_or(&primary_server).to_owned(),
                weight,
            }),
            None => tracing::error!(
                api = %api_label,
                credential_group = %group,
                target = index,
                "AI credential not configured or undecryptable"
            ),
        }
    }
    if targets.is_empty() {
        return Ok(ai_error(
            StatusCode::BAD_GATEWAY,
            ErrorCode::AI_CREDENTIAL_UNAVAILABLE,
            "AI credential not configured",
        ));
    }

    let mut headers = forwarded_request_headers(&parts.headers);
    adapter.default_headers(&mut headers);
    if method == Method::POST {
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
    }
    if let Ok(value) = HeaderValue::from_str(&request_id) {
        headers.insert("x-request-id", value);
    }

    let query = adapter
        .upstream_query(&info, query)
        .into_iter()
        .filter(|(name, _)| !INBOUND_CREDENTIAL_QUERY.contains(&name.as_str()))
        .collect::<Vec<_>>();
    let query = if query.is_empty() {
        String::new()
    } else {
        format!(
            "?{}",
            url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs(&query)
                .finish()
        )
    };
    let outbound_body = if method == Method::POST {
        serde_json::to_vec(&body).unwrap_or_default()
    } else {
        Vec::new()
    };
    let request_bytes = outbound_body.len() as u64;

    let circuit_key = format!("ai:{api_label}");
    if !circuit_allows(&state.runtime.circuits, &circuit_key) {
        return Ok(ai_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "GTW999",
            "Upstream circuit open",
        ));
    }
    let Some(client) = state.proxy_client_for(decision.upstream_tls_profile_id.as_deref()) else {
        return Ok(ai_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "TLS004",
            "Upstream TLS profile is unavailable",
        ));
    };
    let first_byte_timeout = std::time::Duration::from_millis(config.first_byte_timeout_ms.max(1));
    let attempts = decision.retry_count.saturating_add(1);
    let weights: Vec<u32> = targets.iter().map(|target| target.weight).collect();
    let bench_keys: Vec<String> = targets
        .iter()
        .map(|target| failover::target_key(&api_label, target.index))
        .collect();
    let order = failover::attempt_order(
        &weights,
        config.load_balance,
        rand::random::<u64>(),
        |i| targets[i].server != primary_server,
        |i| failover::is_benched(&bench_keys[i]),
    );
    let mut fallbacks = 0_u32;
    let mut chosen = None;
    let mut chosen_span = None;
    // Per target, retries happen only before anything reaches the client, and
    // only for connection errors and 502/503/504; never 429 (C3) or 500 (costs
    // tokens). With backups configured, a timeout, a connection error or a
    // 502-504 after retries moves on to the next target; a 429 never does (C3).
    'targets: for (position, &slot) in order.iter().enumerate() {
        let target = &targets[slot];
        let has_next = position + 1 < order.len();
        // Sign-in happens only for targets actually tried (Vertex token exchange).
        let prepared = match &target.credential {
            Some((_, key)) => match credentials::prepare(provider, key, &client).await {
                Ok(prepared) => Some(prepared),
                Err(error) => {
                    tracing::error!(api = %api_label, target = target.index, %error, "AI provider sign-in failed");
                    if has_next {
                        failover::bench_target(&bench_keys[slot], failover::ERROR_COOL_DOWN);
                        fallbacks += 1;
                        continue 'targets;
                    }
                    return Ok(ai_error(
                        StatusCode::BAD_GATEWAY,
                        ErrorCode::AI_PROVIDER_SIGN_IN_FAILED,
                        &error.0,
                    ));
                }
            },
            None => None,
        };
        // Each target has its own region (and so its own path and signature).
        let region = credentials::region_for(provider, &target.server, config.region.as_deref());
        let project_id = config
            .project_id
            .clone()
            .filter(|project| !project.trim().is_empty())
            .or_else(|| {
                prepared
                    .as_ref()
                    .and_then(|prepared| prepared.project_id.clone())
            });
        let target_path = adapter.upstream_path(
            &info,
            &rest_path,
            &UpstreamCtx {
                region: region.as_deref(),
                project_id: project_id.as_deref(),
            },
        );
        let url = format!(
            "{}/{}{}",
            target.server.trim_end_matches('/'),
            target_path.trim_start_matches('/'),
            query
        );
        let mut target_headers = headers.clone();
        if let (Some(prepared), Some((header_name, _))) = (&prepared, &target.credential) {
            let header_override =
                (provider == AiProvider::OpenaiCompatible).then_some(header_name.as_str());
            let outbound = OutboundRequest {
                method: &method,
                url: &url,
                body: &outbound_body,
                region: region.as_deref(),
            };
            if let Err(error) = credentials::apply(
                &prepared.credential,
                adapter,
                header_override,
                &outbound,
                &mut target_headers,
            ) {
                tracing::error!(api = %api_label, target = target.index, %error, "AI request signing failed");
                if has_next {
                    failover::bench_target(&bench_keys[slot], failover::ERROR_COOL_DOWN);
                    fallbacks += 1;
                    continue 'targets;
                }
                return Ok(ai_error(
                    StatusCode::BAD_GATEWAY,
                    ErrorCode::AI_PROVIDER_SIGN_IN_FAILED,
                    &error.0,
                ));
            }
        }
        let mut attempt = 0_u32;
        loop {
            attempt += 1;
            let attempt_span = crate::ai::telemetry::client_span(
                provider,
                info.operation,
                &model,
                &url,
                info.stream,
            );
            let send = client
                .request(method.clone(), url.clone())
                .headers(target_headers.clone())
                .body(outbound_body.clone())
                .send();
            let move_on = |reason: &str, cool_down: std::time::Duration| {
                failover::bench_target(&bench_keys[slot], cool_down);
                tracing::warn!(api = %api_label, target = target.index, reason, "AI upstream failed; trying the next target");
            };
            let outcome = tokio::time::timeout(first_byte_timeout, send).await;
            match &outcome {
                Err(_) => crate::ai::telemetry::fail(&attempt_span, "timeout"),
                Ok(Err(error)) if error.is_connect() => {
                    crate::ai::telemetry::fail(&attempt_span, "connection_error")
                }
                Ok(Err(_)) => crate::ai::telemetry::fail(&attempt_span, "request_error"),
                Ok(Ok(response))
                    if response.status().is_server_error()
                        || response.status().is_client_error() =>
                {
                    crate::ai::telemetry::fail(&attempt_span, response.status().as_str())
                }
                Ok(Ok(_)) => {}
            }
            match outcome {
                Err(_) => {
                    record_failure(&state.runtime.circuits, &circuit_key);
                    state.runtime.note_upstream_timeout();
                    if has_next {
                        move_on("first-byte timeout", failover::ERROR_COOL_DOWN);
                        fallbacks += 1;
                        continue 'targets;
                    }
                    return Ok(ai_error(
                        StatusCode::GATEWAY_TIMEOUT,
                        ErrorCode::AI_FIRST_BYTE_TIMEOUT,
                        "Upstream first-byte timeout",
                    ));
                }
                Ok(Ok(response))
                    if matches!(response.status().as_u16(), 502..=504) && attempt < attempts =>
                {
                    record_failure(&state.runtime.circuits, &circuit_key);
                    state.runtime.note_retry();
                    retry_backoff(attempt).await;
                }
                Ok(Ok(response)) if has_next && matches!(response.status().as_u16(), 502..=504) => {
                    record_failure(&state.runtime.circuits, &circuit_key);
                    move_on("server error", failover::ERROR_COOL_DOWN);
                    fallbacks += 1;
                    continue 'targets;
                }
                Ok(Ok(response)) => {
                    chosen = Some(response);
                    chosen_span = attempt_span;
                    break 'targets;
                }
                Ok(Err(error)) if error.is_connect() && attempt < attempts => {
                    record_failure(&state.runtime.circuits, &circuit_key);
                    state.runtime.note_retry();
                    retry_backoff(attempt).await;
                }
                Ok(Err(_)) if has_next => {
                    record_failure(&state.runtime.circuits, &circuit_key);
                    move_on("connection error", failover::ERROR_COOL_DOWN);
                    fallbacks += 1;
                    continue 'targets;
                }
                Ok(Err(error)) => {
                    record_failure(&state.runtime.circuits, &circuit_key);
                    return Err(error.into());
                }
            }
        }
    }
    let Some(upstream) = chosen else {
        return Ok(ai_error(
            StatusCode::BAD_GATEWAY,
            "GTW999",
            "No AI upstream target responded",
        ));
    };
    let status = upstream.status();
    if status.is_server_error() {
        record_failure(&state.runtime.circuits, &circuit_key);
    } else {
        record_success(&state.runtime.circuits, &circuit_key);
    }
    let upstream_headers = upstream.headers().clone();
    let upstream_content_type = upstream_headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let is_event_stream = upstream_content_type.starts_with("application/vnd.amazon.eventstream");
    let is_stream = is_event_stream || upstream_content_type.starts_with("text/event-stream");

    let allowed = decision
        .allowed_headers
        .iter()
        .map(|value| value.to_ascii_lowercase())
        .collect::<Vec<_>>();
    let mut response_headers = HeaderMap::new();
    for (name, value) in &upstream_headers {
        let lower = name.as_str();
        if (is_passthrough_response_header(lower) || allowed.iter().any(|item| item == lower))
            && !is_hop_by_hop(name)
            && !matches!(lower, "set-cookie" | "content-length" | "content-encoding")
        {
            response_headers.append(name.clone(), value.clone());
        }
    }
    if let Ok(value) = HeaderValue::from_str(&model) {
        response_headers.insert(HeaderName::from_static("x-doorman-ai-model"), value);
    }
    let redaction_count: u32 = redactions.iter().map(|(_, count)| *count).sum();
    let redaction_header = (redaction_count > 0).then(|| redaction_count.to_string());
    let fallback_header = (fallbacks > 0).then(|| fallbacks.to_string());
    for (name, value) in [
        ("x-doorman-ai-model-downgraded", downgraded.as_deref()),
        ("x-doorman-ai-budget-warning", budget_warning.as_deref()),
        ("x-doorman-ai-redactions", redaction_header.as_deref()),
        ("x-doorman-ai-fallbacks", fallback_header.as_deref()),
        ("x-doorman-cache", Some(cache_mode.header(false))),
    ] {
        if let Some(value) = value.and_then(|value| HeaderValue::from_str(value).ok()) {
            response_headers.insert(HeaderName::from_static(name), value);
        }
    }
    let mut ctx = FinalizeCtx {
        storage: state.storage.clone(),
        request_id,
        provider,
        api: api_label,
        model,
        username,
        operation: info.operation,
        metered: info.metered,
        stream: is_stream,
        status: status.as_u16(),
        started,
        ttft_ms: None,
        request_bytes,
        response_bytes: 0,
        bandwidth,
        redactions: redaction_count,
        fallbacks,
        prompt_log,
        unified_model: unified_model.clone(),
        groups: user_groups.clone(),
        role: user_role,
        tier: user_tier,
        budget_charges,
        log_dir: state
            .config
            .logs_enabled
            .then(|| state.config.logs_dir.clone())
            .flatten(),
        cache_saved: None,
        server_span,
        client_span: chosen_span,
        first_chunk_ms: None,
    };

    // Stored replies keep the pass-through headers, never Doorman's own.
    let cache_store = cache_key
        .filter(|_| downgraded.is_none() && status.is_success())
        .map(|key| {
            let headers = response_headers
                .iter()
                .filter(|(name, _)| !name.as_str().starts_with("x-doorman-"))
                .filter_map(|(name, value)| {
                    Some((name.as_str().to_owned(), value.to_str().ok()?.to_owned()))
                })
                .collect();
            let template = CachedReply {
                status: status.as_u16(),
                content_type: upstream_content_type.clone(),
                headers,
                body: Vec::new(),
                stream: is_stream,
                model: ctx.model.clone(),
                input_tokens: 0,
                output_tokens: 0,
                cache_read_tokens: 0,
                cache_write_tokens: 0,
                reasoning_tokens: 0,
                estimated: false,
            };
            StreamCache {
                storage: state.storage.clone(),
                key,
                ttl_seconds: config.cache.ttl_seconds,
                template,
            }
        });

    if is_stream {
        let idle = std::time::Duration::from_millis(config.stream_idle_timeout_ms.max(1));
        let framing = if is_event_stream {
            StreamFraming::AwsEventStream
        } else {
            StreamFraming::Sse
        };
        let tap = UsageTap::with_framing(
            upstream.bytes_stream().boxed(),
            adapter.stream_usage(&info),
            ctx,
            idle,
            framing,
        )
        .with_cache(cache_store);
        let mut response = Response::new(Body::from_stream(tap));
        *response.status_mut() = status;
        *response.headers_mut() = response_headers;
        let headers = response.headers_mut();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(if is_event_stream {
                "application/vnd.amazon.eventstream"
            } else {
                "text/event-stream"
            }),
        );
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        headers.insert("x-accel-buffering", HeaderValue::from_static("no"));
        response.extensions_mut().insert(NoCompression);
        response
            .extensions_mut()
            .insert(AiOperation(info.operation));
        return Ok(response);
    }

    // Non-stream (including Gemini's chunked JSON array): buffer with the idle
    // timeout applied per chunk, never a whole-response timeout.
    let idle = std::time::Duration::from_millis(config.stream_idle_timeout_ms.max(1));
    let mut chunks = upstream.bytes_stream();
    let mut buffered: Vec<u8> = Vec::new();
    loop {
        match tokio::time::timeout(idle, chunks.next()).await {
            Ok(Some(Ok(chunk))) => {
                if ctx.ttft_ms.is_none() {
                    ctx.ttft_ms = Some(started.elapsed().as_millis() as u64);
                }
                buffered.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Ok(Some(Err(error))) => return Err(error.into()),
            Err(_) => {
                return Ok(ai_error(
                    StatusCode::GATEWAY_TIMEOUT,
                    ErrorCode::AI_FIRST_BYTE_TIMEOUT,
                    "Upstream stopped responding",
                ));
            }
        }
    }
    ctx.response_bytes = buffered.len() as u64;
    if let (Some(storage), Some((key, ttl))) = (state.storage.as_ref(), ctx.bandwidth.as_ref()) {
        let accounted = request_bytes.saturating_add(ctx.response_bytes);
        if let Err(error) = storage.add_bandwidth(key, accounted, *ttl).await {
            tracing::error!(error = %error, "AI bandwidth accounting failed");
        }
    }
    let mut parsed = serde_json::from_slice::<Value>(&buffered).ok();
    // Output guardrails apply to non-stream responses only (v1); streaming
    // output guardrails would need buffering, so streams are never altered.
    if info.generation
        && status.is_success()
        && let Some(json) = parsed.as_mut()
    {
        let output_rails = rails.applicable(&ctx.api, &user_groups, Direction::Output);
        if !output_rails.is_empty() {
            let outcome = guardrails::apply(info.dialect, Direction::Output, json, &output_rails);
            log_guardrail_hits(&ctx.api, "output", &outcome);
            if let Some(guardrail) = outcome.blocked_by {
                let usage = adapter
                    .extract_usage(&info, json)
                    .unwrap_or_else(|| estimate_usage(request_bytes, ctx.response_bytes));
                ctx.prompt_log = None;
                crate::ai::usage::spawn_usage_write(record_usage(ctx, usage, None));
                return Ok(guardrail_block_response(&guardrail));
            }
            if !outcome.redactions.is_empty() {
                ctx.redactions += outcome
                    .redactions
                    .iter()
                    .map(|(_, count)| *count)
                    .sum::<u32>();
                buffered = serde_json::to_vec(json).unwrap_or(buffered);
            }
        }
    }
    if let (Some(log), Some(json)) = (ctx.prompt_log.as_mut(), parsed.as_ref()) {
        log.completion = adapter.response_text(&info, json);
    }
    let usage: AiUsage = if status.is_success() {
        parsed
            .as_ref()
            .and_then(|json| adapter.extract_usage(&info, json))
            .unwrap_or_else(|| estimate_usage(request_bytes, ctx.response_bytes))
    } else {
        AiUsage::default()
    };
    if let Some(store) = cache_store
        && !parsed.as_ref().is_some_and(|json| adapter.is_refusal(json))
    {
        store.store(buffered.clone(), &usage);
    }
    let content_type = upstream_headers
        .get(header::CONTENT_TYPE)
        .cloned()
        .unwrap_or_else(|| HeaderValue::from_static("application/json"));
    let mut response = Response::new(Body::from(buffered));
    *response.status_mut() = status;
    *response.headers_mut() = response_headers;
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, content_type);
    response
        .extensions_mut()
        .insert(AiOperation(info.operation));
    if info.metered {
        let cost = if status.is_success() {
            let cost = cost_for(&ctx, &usage).await;
            response
                .extensions_mut()
                .insert(AiActivity(activity_block(&ctx, &usage, cost)));
            cost
        } else {
            Default::default()
        };
        crate::ai::usage::spawn_usage_write(record_usage(ctx, usage, Some(cost)));
    }
    Ok(response)
}
