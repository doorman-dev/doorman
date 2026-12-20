//! MCP gateway configuration and tool rules (step 8), stored in
//! `apis.api_mcp_config` on APIs with `api_type: "MCP"`.

use serde::{Deserialize, Serialize};

/// Client header whose value is sent upstream as `Authorization` by default.
pub const DEFAULT_UPSTREAM_AUTH_HEADER: &str = "x-upstream-authorization";

/// JSON-RPC error code Doorman answers with when a tool or method is refused.
pub const DENIED_CODE: i64 = -32602;
pub const DENIED_MESSAGE: &str = "Tool not allowed by Doorman policy";

/// Headers a client can never have forwarded by name: Doorman's own credential,
/// hop-by-hop and framing headers, and the MCP headers Doorman handles itself.
pub const RESERVED_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "host",
    "connection",
    "content-length",
    "transfer-encoding",
    "upgrade",
    "te",
    "trailer",
    "keep-alive",
    "x-api-key",
    "api-key",
    "x-goog-api-key",
    "mcp-session-id",
    "mcp-protocol-version",
    "accept",
    "content-type",
    "last-event-id",
    "traceparent",
    "tracestate",
    "baggage",
];

pub const MAX_TOOL_PATTERNS: usize = 200;
pub const MAX_GROUP_RULES: usize = 50;
pub const MAX_FORWARD_HEADERS: usize = 20;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamAuth {
    /// Client header sent upstream as `Authorization`. None = nothing is sent
    /// as `Authorization` (the server needs no credential, or uses another header).
    #[serde(default = "default_auth_header")]
    pub authorization_header: Option<String>,
    /// Other client headers forwarded unchanged (e.g. `X-GitHub-Token`).
    #[serde(default)]
    pub forward_headers: Vec<String>,
}

impl Default for UpstreamAuth {
    fn default() -> Self {
        Self {
            authorization_header: default_auth_header(),
            forward_headers: Vec::new(),
        }
    }
}

fn default_auth_header() -> Option<String> {
    Some(DEFAULT_UPSTREAM_AUTH_HEADER.to_owned())
}

/// Tool list that replaces the API default for members of `group`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupTools {
    #[serde(default)]
    pub group: String,
    #[serde(default)]
    pub allowed_tools: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpApiConfig {
    /// Tool name globs (`*` matches any run of characters). Empty = no tools.
    #[serde(default = "all_tools")]
    pub allowed_tools: Vec<String>,
    /// First rule whose group the caller belongs to wins.
    #[serde(default)]
    pub group_tools: Vec<GroupTools>,
    #[serde(default = "default_true")]
    pub allow_resources: bool,
    #[serde(default = "default_true")]
    pub allow_prompts: bool,
    #[serde(default)]
    pub upstream_auth: UpstreamAuth,
    /// false = members of `api_allowed_groups` can use the server without an
    /// individual subscription (as for AI APIs). Default true.
    #[serde(default = "default_true")]
    pub require_subscription: bool,
    /// None = global prompt-log setting; "none" | "metadata" | "full". Can only
    /// lower the global level.
    #[serde(default)]
    pub log_level: Option<String>,
    /// Upstream response timeout for JSON replies and the first SSE byte.
    #[serde(default = "default_request_timeout")]
    pub request_timeout_ms: u64,
    /// Idle session lifetime for the session-to-user binding.
    #[serde(default = "default_session_ttl")]
    pub session_ttl_seconds: u64,
}

impl Default for McpApiConfig {
    fn default() -> Self {
        Self {
            allowed_tools: all_tools(),
            group_tools: Vec::new(),
            allow_resources: true,
            allow_prompts: true,
            upstream_auth: UpstreamAuth::default(),
            require_subscription: true,
            log_level: None,
            request_timeout_ms: default_request_timeout(),
            session_ttl_seconds: default_session_ttl(),
        }
    }
}

fn all_tools() -> Vec<String> {
    vec!["*".to_owned()]
}

fn default_true() -> bool {
    true
}

fn default_request_timeout() -> u64 {
    120_000
}

fn default_session_ttl() -> u64 {
    24 * 3600
}

impl McpApiConfig {
    pub fn from_value(value: &serde_json::Value) -> Result<Self, serde_json::Error> {
        Self::deserialize(value)
    }

    /// Tool globs that apply to a caller with these groups.
    pub fn tools_for<'a>(&'a self, groups: &[String]) -> &'a [String] {
        self.group_tools
            .iter()
            .find(|rule| groups.iter().any(|group| group == &rule.group))
            .map_or(self.allowed_tools.as_slice(), |rule| {
                rule.allowed_tools.as_slice()
            })
    }

    /// Validation problems as `(field, message)`, empty when valid.
    pub fn problems(&self) -> Vec<(String, String)> {
        let mut problems = Vec::new();
        let mut fail =
            |field: &str, message: &str| problems.push((field.to_owned(), message.to_owned()));
        let patterns_ok = |patterns: &[String]| {
            patterns.len() <= MAX_TOOL_PATTERNS
                && patterns
                    .iter()
                    .all(|pattern| !pattern.trim().is_empty() && pattern.len() <= 128)
        };
        if !patterns_ok(&self.allowed_tools) {
            fail(
                "allowed_tools",
                "tool patterns must be non-empty, at most 128 characters, and at most 200 of them",
            );
        }
        if self.group_tools.len() > MAX_GROUP_RULES {
            fail("group_tools", "at most 50 group rules");
        }
        for rule in &self.group_tools {
            if rule.group.trim().is_empty() {
                fail("group_tools", "each rule needs a group");
            }
            if !patterns_ok(&rule.allowed_tools) {
                fail(
                    "group_tools",
                    "tool patterns must be non-empty, at most 128 characters, and at most 200 of them",
                );
            }
        }
        let auth = &self.upstream_auth;
        let mut names: Vec<&str> = auth.forward_headers.iter().map(String::as_str).collect();
        if let Some(header) = &auth.authorization_header {
            names.push(header);
        }
        if auth.forward_headers.len() > MAX_FORWARD_HEADERS {
            fail("upstream_auth.forward_headers", "at most 20 headers");
        }
        for name in names {
            if http::HeaderName::from_bytes(name.as_bytes()).is_err() {
                fail(
                    "upstream_auth",
                    &format!("{name:?} is not a valid header name"),
                );
            } else if RESERVED_HEADERS.contains(&name.to_ascii_lowercase().as_str()) {
                fail(
                    "upstream_auth",
                    &format!("{name} is handled by Doorman and cannot be forwarded"),
                );
            }
        }
        if self
            .log_level
            .as_deref()
            .is_some_and(|level| !matches!(level, "none" | "metadata" | "full"))
        {
            fail("log_level", "log level must be none, metadata or full");
        }
        if !(1_000..=600_000).contains(&self.request_timeout_ms) {
            fail(
                "request_timeout_ms",
                "timeout must be from 1 second to 10 minutes",
            );
        }
        if !(60..=7 * 24 * 3600).contains(&self.session_ttl_seconds) {
            fail(
                "session_ttl_seconds",
                "session lifetime must be from 60 seconds to 7 days",
            );
        }
        problems
    }
}

/// `*` matches any run of characters (including none); everything else is literal.
pub fn glob_match(pattern: &str, name: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == name;
    }
    let (first, last) = (parts[0], parts[parts.len() - 1]);
    if !name.starts_with(first) || name.len() < first.len() + last.len() || !name.ends_with(last) {
        return false;
    }
    let mut rest = &name[first.len()..name.len() - last.len()];
    for part in &parts[1..parts.len() - 1] {
        match rest.find(part) {
            Some(index) => rest = &rest[index + part.len()..],
            None => return false,
        }
    }
    true
}

pub fn tool_allowed(patterns: &[String], tool: &str) -> bool {
    patterns.iter().any(|pattern| glob_match(pattern, tool))
}

// ── Message inspection (client → server) ────────────────────────────────────

use std::collections::HashMap;

use serde_json::{Value, json};

/// What Doorman applies to one caller's messages.
pub struct Policy<'a> {
    pub tools: &'a [String],
    pub allow_resources: bool,
    pub allow_prompts: bool,
}

/// How a server reply to a tracked request is rewritten.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rewrite {
    /// `tools/list`: drop tools the caller may not use.
    Tools,
    /// `initialize`: drop capabilities that are switched off.
    Initialize,
}

/// A forwarded `tools/call`, for the tool-call log.
#[derive(Clone, Debug, PartialEq)]
pub struct ToolCall {
    pub id: String,
    pub tool: String,
    pub arguments: Value,
}

#[derive(Debug, Default)]
pub struct Tracked {
    /// Keyed by the canonical JSON of the request id.
    pub rewrites: HashMap<String, Rewrite>,
    pub calls: Vec<ToolCall>,
}

impl Tracked {
    pub fn is_empty(&self) -> bool {
        self.rewrites.is_empty() && self.calls.is_empty()
    }
}

#[derive(Debug)]
pub enum Verdict {
    Forward(Tracked),
    /// Doorman answers without contacting the server. `None` = nothing to
    /// send back (only notifications): HTTP 202.
    Answer(Option<Value>, Vec<String>),
}

fn id_key(id: &Value) -> String {
    serde_json::to_string(id).unwrap_or_default()
}

pub fn denied(id: &Value, tool: Option<&str>) -> Value {
    let mut error = json!({"code": DENIED_CODE, "message": DENIED_MESSAGE});
    if let Some(tool) = tool {
        error["data"] = json!({"tool": tool});
    }
    json!({"jsonrpc": "2.0", "id": id, "error": error})
}

enum One {
    Forward,
    Track(Rewrite),
    Call(ToolCall),
    /// Answer locally: the reply (None for notifications) and a denied tool name.
    Answer(Option<Value>, Option<String>),
}

fn inspect_one(message: &Value, policy: &Policy) -> One {
    let Some(method) = message.get("method").and_then(Value::as_str) else {
        return One::Forward; // a response to a server request, or not JSON-RPC
    };
    let id = message.get("id").filter(|id| !id.is_null());
    let reply = |result: Value| id.map(|id| json!({"jsonrpc": "2.0", "id": id, "result": result}));
    let refuse =
        |tool: Option<&str>| One::Answer(id.map(|id| denied(id, tool)), tool.map(str::to_owned));
    match method {
        "tools/call" => {
            let tool = message
                .pointer("/params/name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if !tool_allowed(policy.tools, tool) {
                return refuse(Some(tool));
            }
            match id {
                Some(id) => One::Call(ToolCall {
                    id: id_key(id),
                    tool: tool.to_owned(),
                    arguments: message
                        .pointer("/params/arguments")
                        .cloned()
                        .unwrap_or(Value::Null),
                }),
                None => One::Forward,
            }
        }
        "tools/list" if id.is_some() => One::Track(Rewrite::Tools),
        "initialize" | "server/discover"
            if id.is_some() && !(policy.allow_resources && policy.allow_prompts) =>
        {
            One::Track(Rewrite::Initialize)
        }
        "resources/list" if !policy.allow_resources => {
            One::Answer(reply(json!({"resources": []})), None)
        }
        "resources/templates/list" if !policy.allow_resources => {
            One::Answer(reply(json!({"resourceTemplates": []})), None)
        }
        "prompts/list" if !policy.allow_prompts => One::Answer(reply(json!({"prompts": []})), None),
        method
            if (!policy.allow_resources && method.starts_with("resources/"))
                || (!policy.allow_prompts && method.starts_with("prompts/")) =>
        {
            refuse(None)
        }
        _ => One::Forward,
    }
}

/// Decides whether a client message (or batch) goes upstream.
pub fn inspect(body: &Value, policy: &Policy) -> Verdict {
    let messages: Vec<&Value> = match body {
        Value::Array(items) => items.iter().collect(),
        other => vec![other],
    };
    let verdicts: Vec<One> = messages.iter().map(|m| inspect_one(m, policy)).collect();
    if verdicts.iter().any(|v| matches!(v, One::Answer(..))) {
        let mut denied_tools = Vec::new();
        let mut replies = Vec::new();
        for (message, verdict) in messages.iter().zip(verdicts) {
            match verdict {
                One::Answer(reply, tool) => {
                    replies.extend(reply);
                    denied_tools.extend(tool);
                }
                _ => {
                    if let Some(id) = message.get("id").filter(|id| !id.is_null()) {
                        replies.push(json!({"jsonrpc": "2.0", "id": id, "error": {
                            "code": -32600,
                            "message": "Batch refused: it contains a request Doorman does not allow"
                        }}));
                    }
                }
            }
        }
        let reply = match body {
            Value::Array(_) if !replies.is_empty() => Some(Value::Array(replies)),
            _ => replies.into_iter().next(),
        };
        return Verdict::Answer(reply, denied_tools);
    }
    let mut tracked = Tracked::default();
    for (message, verdict) in messages.iter().zip(verdicts) {
        match verdict {
            One::Track(rewrite) => {
                if let Some(id) = message.get("id") {
                    tracked.rewrites.insert(id_key(id), rewrite);
                }
            }
            One::Call(call) => tracked.calls.push(call),
            _ => {}
        }
    }
    Verdict::Forward(tracked)
}

// ── Reply handling (server → client) ────────────────────────────────────────

/// A server reply to a tracked `tools/call`.
#[derive(Clone, Debug, PartialEq)]
pub struct CallOutcome {
    pub id: String,
    /// JSON-RPC error code, or `isError: true` reported as None with `tool_error`.
    pub error_code: Option<i64>,
    pub tool_error: bool,
    pub bytes: usize,
    pub result: Value,
}

/// Rewrites one server message in place; returns the outcome when it answers
/// a tracked tool call.
pub fn rewrite_reply(
    message: &mut Value,
    tracked: &Tracked,
    policy: &Policy,
    raw_len: usize,
) -> (bool, Option<CallOutcome>) {
    let Some(id) = message
        .get("id")
        .filter(|_| message.get("method").is_none())
    else {
        return (false, None);
    };
    let key = id_key(id);
    let mut changed = false;
    match tracked.rewrites.get(&key) {
        Some(Rewrite::Tools) => {
            if let Some(tools) = message
                .pointer_mut("/result/tools")
                .and_then(Value::as_array_mut)
            {
                let before = tools.len();
                tools.retain(|tool| {
                    tool.get("name")
                        .and_then(Value::as_str)
                        .is_some_and(|name| tool_allowed(policy.tools, name))
                });
                changed = tools.len() != before;
            }
            // A list filtered per caller must not be cached for anyone else
            // (2026-07-28 list results carry `cacheScope`).
            let filtered = !policy.tools.iter().any(|pattern| pattern == "*");
            if filtered
                && let Some(result) = message.get_mut("result").and_then(Value::as_object_mut)
                && result.get("cacheScope").and_then(Value::as_str) != Some("private")
            {
                result.insert("cacheScope".to_owned(), json!("private"));
                changed = true;
            }
        }
        Some(Rewrite::Initialize) => {
            if let Some(capabilities) = message
                .pointer_mut("/result/capabilities")
                .and_then(Value::as_object_mut)
            {
                if !policy.allow_resources {
                    changed |= capabilities.remove("resources").is_some();
                }
                if !policy.allow_prompts {
                    changed |= capabilities.remove("prompts").is_some();
                }
            }
        }
        None => {}
    }
    let outcome = tracked
        .calls
        .iter()
        .any(|call| call.id == key)
        .then(|| CallOutcome {
            id: key,
            error_code: message.pointer("/error/code").and_then(Value::as_i64),
            tool_error: message.pointer("/result/isError").and_then(Value::as_bool) == Some(true),
            bytes: raw_len,
            result: message
                .get("result")
                .or_else(|| message.get("error"))
                .cloned()
                .unwrap_or(Value::Null),
        });
    (changed, outcome)
}

/// Rewrites a JSON reply body (one message or an array).
pub fn rewrite_json(
    body: &[u8],
    tracked: &Tracked,
    policy: &Policy,
) -> (Option<Vec<u8>>, Vec<CallOutcome>) {
    let Ok(mut value) = serde_json::from_slice::<Value>(body) else {
        return (None, Vec::new());
    };
    let mut changed = false;
    let mut outcomes = Vec::new();
    let mut visit = |message: &mut Value, len: usize| {
        let (c, outcome) = rewrite_reply(message, tracked, policy, len);
        changed |= c;
        outcomes.extend(outcome);
    };
    match &mut value {
        Value::Array(items) => items.iter_mut().for_each(|item| visit(item, 0)),
        message => visit(message, body.len()),
    }
    let body = changed.then(|| serde_json::to_vec(&value).unwrap_or_default());
    (body, outcomes)
}

/// Largest SSE event Doorman buffers while it may need rewriting.
pub const MAX_SSE_EVENT_BYTES: usize = 16 * 1024 * 1024;

/// Incremental SSE rewriter that keeps `id:`/`event:`/`retry:` lines and every
/// untouched event byte-for-byte.
#[derive(Default)]
pub struct SseRewriter {
    buffer: Vec<u8>,
    /// Buffer offset already searched for an event end (resume point).
    scanned: usize,
    pub overflowed: bool,
}

fn event_end(buffer: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0;
    while i + 1 < buffer.len() {
        if buffer[i] == b'\n' && buffer[i + 1] == b'\n' {
            return Some((i, 2));
        }
        if buffer[i] == b'\n' && buffer[i + 1] == b'\r' && buffer.get(i + 2) == Some(&b'\n') {
            return Some((i, 3));
        }
        if buffer[i] == b'\r' && buffer[i + 1] == b'\r' {
            return Some((i, 2));
        }
        i += 1;
    }
    None
}

impl SseRewriter {
    pub fn push(
        &mut self,
        chunk: &[u8],
        tracked: &Tracked,
        policy: &Policy,
    ) -> (Vec<u8>, Vec<CallOutcome>) {
        let mut output = Vec::with_capacity(chunk.len());
        let mut outcomes = Vec::new();
        if self.overflowed {
            return (output, outcomes);
        }
        self.buffer.extend_from_slice(chunk);
        // The limit applies to every event, complete or not, so the outcome
        // does not depend on where the network split the stream. Searching
        // resumes where the last push stopped (less a separator's length).
        let mut start = 0;
        let mut from = self.scanned;
        while let Some((relative_end, sep)) = event_end(&self.buffer[from..]) {
            let end = from + relative_end;
            if end - start > MAX_SSE_EVENT_BYTES {
                self.overflowed = true;
                self.buffer.clear();
                self.scanned = 0;
                return (output, outcomes);
            }
            let (body, separator) = (&self.buffer[start..end], &self.buffer[end..end + sep]);
            output.extend(rewrite_event(body, tracked, policy, &mut outcomes));
            output.extend_from_slice(separator);
            start = end + sep;
            from = start;
        }
        self.buffer.drain(..start);
        self.scanned = self.buffer.len().saturating_sub(2);
        if self.buffer.len() > MAX_SSE_EVENT_BYTES {
            self.overflowed = true;
            self.buffer.clear();
            self.scanned = 0;
        }
        (output, outcomes)
    }

    /// Bytes left at the end of the stream (an unterminated last event).
    pub fn finish(&mut self) -> Vec<u8> {
        self.scanned = 0;
        std::mem::take(&mut self.buffer)
    }
}

fn rewrite_event(
    event: &[u8],
    tracked: &Tracked,
    policy: &Policy,
    outcomes: &mut Vec<CallOutcome>,
) -> Vec<u8> {
    let Ok(text) = std::str::from_utf8(event) else {
        return event.to_vec();
    };
    let lines: Vec<&str> = text.split('\n').map(|l| l.trim_end_matches('\r')).collect();
    let data: Vec<&str> = lines
        .iter()
        .filter_map(|line| line.strip_prefix("data:"))
        .map(|d| d.strip_prefix(' ').unwrap_or(d))
        .collect();
    if data.is_empty() {
        return event.to_vec();
    }
    let joined = data.join("\n");
    let Ok(mut message) = serde_json::from_str::<Value>(&joined) else {
        return event.to_vec();
    };
    let (changed, outcome) = rewrite_reply(&mut message, tracked, policy, joined.len());
    outcomes.extend(outcome);
    if !changed {
        return event.to_vec();
    }
    let mut rebuilt = String::new();
    for line in lines.iter().filter(|line| !line.starts_with("data:")) {
        if !line.is_empty() {
            rebuilt.push_str(line);
            rebuilt.push('\n');
        }
    }
    rebuilt.push_str("data: ");
    rebuilt.push_str(&serde_json::to_string(&message).unwrap_or_default());
    rebuilt.into_bytes()
}

// ── Session binding ─────────────────────────────────────────────────────────

use std::{
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

use sha2::{Digest, Sha256};

use crate::storage::runtime::SharedStorage;

const REDIS_SESSION_PREFIX: &str = "doorman:mcp-session:";

type SessionMap = Mutex<HashMap<String, (String, Instant)>>;

fn sessions() -> &'static SessionMap {
    static SESSIONS: OnceLock<SessionMap> = OnceLock::new();
    SESSIONS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn session_key(storage: Option<&SharedStorage>, api_id: &str, session: &str) -> String {
    let digest = Sha256::digest(format!("{api_id}\n{session}").as_bytes());
    format!(
        "{}|{}",
        storage.map_or(0, SharedStorage::instance_id),
        crate::ai::keys::hex(&digest)
    )
}

fn redis(storage: Option<&SharedStorage>) -> Option<&SharedStorage> {
    storage.filter(|storage| storage.has_redis())
}

/// Records (or refreshes) which user owns an MCP session on this server.
pub async fn bind_session(
    storage: Option<&SharedStorage>,
    api_id: &str,
    session: &str,
    username: &str,
    ttl_seconds: u64,
) -> Result<(), String> {
    let key = session_key(storage, api_id, session);
    if let Some(redis) = redis(storage) {
        let hashed = key.split('|').nth(1).unwrap_or_default();
        return redis
            .kv_set_ex(
                &format!("{REDIS_SESSION_PREFIX}{hashed}"),
                username,
                ttl_seconds,
            )
            .await
            .map_err(|error| error.to_string());
    }
    if let Ok(mut map) = sessions().lock() {
        let now = Instant::now();
        map.retain(|_, (_, expires)| *expires > now);
        map.insert(
            key,
            (username.to_owned(), now + Duration::from_secs(ttl_seconds)),
        );
    }
    Ok(())
}

/// The user who opened the session, or None when it is unknown or expired.
pub async fn session_owner(
    storage: Option<&SharedStorage>,
    api_id: &str,
    session: &str,
) -> Result<Option<String>, String> {
    let key = session_key(storage, api_id, session);
    if let Some(redis) = redis(storage) {
        let hashed = key.split('|').nth(1).unwrap_or_default();
        return redis
            .kv_get(&format!("{REDIS_SESSION_PREFIX}{hashed}"))
            .await
            .map_err(|error| error.to_string());
    }
    Ok(sessions().lock().ok().and_then(|map| {
        map.get(&key)
            .filter(|(_, expires)| *expires > Instant::now())
            .map(|(user, _)| user.clone())
    }))
}

pub async fn end_session(storage: Option<&SharedStorage>, api_id: &str, session: &str) {
    let key = session_key(storage, api_id, session);
    if let Some(redis) = redis(storage) {
        let hashed = key.split('|').nth(1).unwrap_or_default();
        if let Err(error) = redis
            .kv_delete_prefix(&format!("{REDIS_SESSION_PREFIX}{hashed}"))
            .await
        {
            tracing::warn!(%error, "could not end MCP session binding");
        }
        return;
    }
    if let Ok(mut map) = sessions().lock() {
        map.remove(&key);
    }
}

// ── Who can use which server ────────────────────────────────────────────────

/// An active MCP server a user may call: group access, plus a subscription
/// when the server requires one (admins only when the data plane would also
/// demand it). Shared by consent, approval and the caller inventory.
#[derive(Clone, Debug)]
pub struct UsableServer {
    pub name: String,
    pub version: String,
    pub description: Option<String>,
    pub config: McpApiConfig,
}

pub fn usable_servers(
    documents: &crate::storage::models::PolicyDocuments,
    user: &Value,
) -> Vec<UsableServer> {
    if user.get("active").and_then(Value::as_bool) == Some(false) {
        return Vec::new();
    }
    let mut servers: Vec<UsableServer> = documents
        .apis
        .iter()
        .filter(|api| crate::platform_contract::is_mcp_api(api))
        .filter(|api| api.get("active").and_then(Value::as_bool) != Some(false))
        .filter(|api| crate::policy::groups::enforce_group_access(api, user).is_ok())
        .filter_map(|api| {
            let name = api.get("api_name").and_then(Value::as_str)?;
            let version = api.get("api_version").and_then(Value::as_str)?;
            let config = match api.get("api_mcp_config") {
                None | Some(Value::Null) => McpApiConfig::default(),
                Some(value) => McpApiConfig::from_value(value).ok()?,
            };
            let enforce_admin = std::env::var("ENFORCE_ADMIN_SUBSCRIPTION")
                .map(|value| value.eq_ignore_ascii_case("true"))
                .unwrap_or_else(|_| {
                    api.get("enforce_admin_subscription")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                });
            if config.require_subscription
                && crate::policy::subscription::enforce_subscription(
                    &format!("{name}/{version}"),
                    user,
                    &documents.roles,
                    &documents.subscriptions,
                    enforce_admin,
                )
                .is_err()
            {
                return None;
            }
            Some(UsableServer {
                name: name.to_owned(),
                version: version.to_owned(),
                description: api
                    .get("api_description")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                config,
            })
        })
        .collect();
    servers.sort_by(|a, b| (&a.name, &a.version).cmp(&(&b.name, &b.version)));
    servers
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn globs() {
        assert!(glob_match("*", ""));
        assert!(glob_match("issues_*", "issues_list"));
        assert!(!glob_match("issues_*", "pull_list"));
        assert!(glob_match("*_read", "file_read"));
        assert!(glob_match("a*b*c", "aXbYc"));
        assert!(!glob_match("a*b*c", "aXcYb"));
        assert!(!glob_match("ab*ba", "aba"));
        assert!(glob_match("exact", "exact"));
        assert!(!glob_match("exact", "exactly"));
    }

    #[test]
    fn defaults_and_group_rules() {
        let config = McpApiConfig::from_value(&json!({
            "group_tools": [
                {"group": "contractors", "allowed_tools": ["search"]},
                {"group": "engineering", "allowed_tools": ["*"]}
            ]
        }))
        .unwrap();
        assert_eq!(config.allowed_tools, ["*"]);
        assert_eq!(
            config.upstream_auth.authorization_header.as_deref(),
            Some(DEFAULT_UPSTREAM_AUTH_HEADER)
        );
        let groups = ["engineering".to_owned(), "contractors".to_owned()];
        assert_eq!(config.tools_for(&groups), ["search"]);
        assert_eq!(config.tools_for(&["sales".to_owned()]), ["*"]);
        assert!(config.problems().is_empty());
    }

    #[test]
    fn rejects_reserved_headers_and_bad_values() {
        let config = McpApiConfig::from_value(&json!({
            "allowed_tools": [""],
            "upstream_auth": {"authorization_header": "Authorization", "forward_headers": ["bad header"]},
            "log_level": "everything",
            "request_timeout_ms": 0
        }))
        .unwrap();
        let fields: Vec<String> = config
            .problems()
            .into_iter()
            .map(|(field, _)| field)
            .collect();
        assert_eq!(
            fields,
            [
                "allowed_tools",
                "upstream_auth",
                "upstream_auth",
                "log_level",
                "request_timeout_ms"
            ]
        );
    }
    fn policy(tools: &[String]) -> Policy<'_> {
        Policy {
            tools,
            allow_resources: false,
            allow_prompts: true,
        }
    }

    #[test]
    fn denied_calls_are_answered_and_lists_are_filtered() {
        let tools = vec!["search_*".to_owned()];
        let policy = policy(&tools);
        let call = json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "delete_all", "arguments": {}}});
        let Verdict::Answer(Some(reply), denied_tools) = inspect(&call, &policy) else {
            panic!("expected an answer");
        };
        assert_eq!(reply["error"]["code"], json!(DENIED_CODE));
        assert_eq!(reply["id"], json!(7));
        assert_eq!(denied_tools, ["delete_all"]);
        let list = json!({"jsonrpc": "2.0", "id": "r1", "method": "resources/list"});
        let Verdict::Answer(Some(reply), _) = inspect(&list, &policy) else {
            panic!("expected an answer");
        };
        assert_eq!(reply["result"], json!({"resources": []}));
        let batch = json!([
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "nope"}}
        ]);
        let Verdict::Answer(Some(Value::Array(replies)), _) = inspect(&batch, &policy) else {
            panic!("expected a batch answer");
        };
        assert_eq!(replies.len(), 2);

        let request = json!([
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "search_web", "arguments": {"q": "x"}}},
            {"jsonrpc": "2.0", "id": 3, "method": "initialize"}
        ]);
        let Verdict::Forward(tracked) = inspect(&request, &policy) else {
            panic!("expected forward");
        };
        assert_eq!(tracked.rewrites.len(), 2);
        assert_eq!(tracked.calls[0].tool, "search_web");

        let reply = json!([
            {"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "search_web"}, {"name": "delete_all"}]}},
            {"jsonrpc": "2.0", "id": 2, "result": {"content": [], "isError": true}},
            {"jsonrpc": "2.0", "id": 3, "result": {"capabilities": {"tools": {}, "resources": {}}}}
        ]);
        let (body, outcomes) =
            rewrite_json(&serde_json::to_vec(&reply).unwrap(), &tracked, &policy);
        let body: Value = serde_json::from_slice(&body.unwrap()).unwrap();
        assert_eq!(body[0]["result"]["tools"], json!([{"name": "search_web"}]));
        assert_eq!(body[2]["result"]["capabilities"], json!({"tools": {}}));
        assert!(outcomes[0].tool_error);
    }

    #[test]
    fn sse_rewrite_keeps_ids_and_untouched_events() {
        let tools = vec!["a".to_owned()];
        let policy = policy(&tools);
        let Verdict::Forward(tracked) = inspect(
            &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
            &policy,
        ) else {
            panic!("expected forward");
        };
        let stream = concat!(
            "id: e1\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n",
            "id: e2\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"a\"},{\"name\":\"b\"}]}}\n\n"
        );
        let mut rewriter = SseRewriter::default();
        let mut output = Vec::new();
        for chunk in stream.as_bytes().chunks(7) {
            output.extend(rewriter.push(chunk, &tracked, &policy).0);
        }
        output.extend(rewriter.finish());
        let output = String::from_utf8(output).unwrap();
        assert!(output.starts_with(
            "id: e1\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n"
        ));
        assert!(output.contains("id: e2\ndata: "));
        assert!(output.contains("\"tools\":[{\"name\":\"a\"}]"), "{output}");
        assert!(output.ends_with("\n\n"));
    }

    #[test]
    fn sse_event_limit_does_not_depend_on_chunk_boundaries() {
        let tools = vec!["a".to_owned()];
        let policy = policy(&tools);
        let Verdict::Forward(tracked) = inspect(
            &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
            &policy,
        ) else {
            panic!("expected forward");
        };
        let mut big = b"data: ".to_vec();
        big.resize(MAX_SSE_EVENT_BYTES + 16, b'x');
        big.extend_from_slice(b"\n\n");
        // Whole event in one chunk (terminator included) and split delivery.
        let mut whole = SseRewriter::default();
        whole.push(&big, &tracked, &policy);
        assert!(whole.overflowed);
        let mut split = SseRewriter::default();
        let (head, tail) = big.split_at(MAX_SSE_EVENT_BYTES / 2);
        split.push(head, &tracked, &policy);
        split.push(tail, &tracked, &policy);
        assert!(split.overflowed);
        // Separators split across pushes are still found.
        let mut rewriter = SseRewriter::default();
        let mut output = Vec::new();
        for chunk in [&b"data: 1\r"[..], b"\n\r", b"\ndata: 2\n", b"\n"] {
            output.extend(rewriter.push(chunk, &tracked, &policy).0);
        }
        assert_eq!(output, b"data: 1\r\n\r\ndata: 2\n\n");
        assert!(!rewriter.overflowed);
    }

    #[tokio::test]
    async fn sessions_bind_to_one_user() {
        bind_session(None, "api-1", "s-1", "alice", 60)
            .await
            .unwrap();
        assert_eq!(
            session_owner(None, "api-1", "s-1")
                .await
                .unwrap()
                .as_deref(),
            Some("alice")
        );
        assert_eq!(session_owner(None, "api-2", "s-1").await.unwrap(), None);
        end_session(None, "api-1", "s-1").await;
        assert_eq!(session_owner(None, "api-1", "s-1").await.unwrap(), None);
    }
}
