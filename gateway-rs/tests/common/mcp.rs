//! Shared MCP test harness: a fake Streamable HTTP MCP server and a gateway
//! with alice (eng), bob (contractors), carol (sales) and an admin.
#![allow(dead_code)]

pub use std::{
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

pub use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    extract::State,
    response::{IntoResponse, Response},
    routing::any,
};
use doorman_gateway::{AppState, Config, ai::keys, build_router, storage::runtime::SharedStorage};
use http::{HeaderMap, Method, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt;

#[derive(Clone, Default)]
pub struct Fake {
    pub seen: Arc<Mutex<Vec<(Method, HeaderMap, Value)>>>,
    pub sessions: Arc<AtomicUsize>,
}

pub const ADMIN_PASSWORD: &str = "Mcp-gateway-test-1!";

pub const TOOLS: &[&str] = &["search_web", "search_docs", "delete_everything"];

pub async fn fake_mcp(State(fake): State<Fake>, request: axum::extract::Request) -> Response {
    let (parts, body) = request.into_parts();
    let body: Value =
        serde_json::from_slice(&to_bytes(body, 1 << 20).await.unwrap()).unwrap_or(Value::Null);
    fake.seen
        .lock()
        .unwrap()
        .push((parts.method.clone(), parts.headers.clone(), body.clone()));
    if parts
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        == Some("Bearer bad")
    {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer realm=\"upstream\"")],
        )
            .into_response();
    }
    if parts.method == Method::DELETE {
        return StatusCode::OK.into_response();
    }
    let id = body.get("id").cloned().unwrap_or(Value::Null);
    match body.get("method").and_then(Value::as_str) {
        Some("initialize") => {
            let session = format!("sess-{}", fake.sessions.fetch_add(1, Ordering::SeqCst) + 1);
            (
                [
                    (header::CONTENT_TYPE, "application/json".to_owned()),
                    (header::HeaderName::from_static("mcp-session-id"), session),
                ],
                json!({"jsonrpc": "2.0", "id": id, "result": {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {"tools": {}, "resources": {}, "prompts": {}},
                    "serverInfo": {"name": "fake", "version": "1"}
                }})
                .to_string(),
            )
                .into_response()
        }
        // tools/list answers as an SSE stream with a progress event first.
        Some("tools/list") => {
            let tools: Vec<Value> = TOOLS.iter().map(|name| json!({"name": name})).collect();
            let stream = format!(
                "id: ev-1\nevent: message\ndata: {}\n\nid: ev-2\nevent: message\ndata: {}\n\n",
                json!({"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progress": 1}}),
                json!({"jsonrpc": "2.0", "id": id, "result": {"tools": tools}}),
            );
            ([(header::CONTENT_TYPE, "text/event-stream")], stream).into_response()
        }
        Some("tools/call") => (
            [(header::CONTENT_TYPE, "application/json")],
            json!({"jsonrpc": "2.0", "id": id, "result": {
                "content": [{"type": "text", "text": "done"}]
            }})
            .to_string(),
        )
            .into_response(),
        _ => StatusCode::ACCEPTED.into_response(),
    }
}

pub struct Setup {
    pub app: Router,
    pub storage: Arc<SharedStorage>,
    pub fake: Fake,
    pub alice: String,
    pub bob: String,
    pub carol: String,
}

pub async fn setup(mcp_config: Value) -> Setup {
    let fake = Fake::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = format!("http://{}/mcp", listener.local_addr().unwrap());
    let router = Router::new()
        .route("/mcp", any(fake_mcp))
        .with_state(fake.clone());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

    let config = Config::for_test("removed-internal-backend".to_owned());
    let storage = SharedStorage::connect(&config.shared_storage)
        .await
        .unwrap();
    let mut keys_by_user = Vec::new();
    for (user, groups) in [
        ("alice", json!(["eng"])),
        ("bob", json!(["contractors"])),
        ("carol", json!(["sales"])),
    ] {
        storage
            .insert_one(
                "users",
                json!({"username": user, "email": format!("{user}@example.com"),
                    "password": password_hash(), "role": "developer", "groups": groups,
                    "active": true, "ui_access": true}),
            )
            .await
            .unwrap();
        let key = keys::generate_key();
        storage
            .insert_one(
                "ai_access_keys",
                json!({"key_id": format!("key-{user}"), "username": user, "name": "test",
                    "key_prefix": keys::key_prefix(&key), "key_hash": keys::hash_key(&key),
                    "revoked": false}),
            )
            .await
            .unwrap();
        keys_by_user.push(key);
    }
    storage
        .insert_one(
            "apis",
            json!({
                "api_id": uuid::Uuid::new_v4().to_string(),
                "api_name": "tools",
                "api_version": "v1",
                "api_type": "MCP",
                "api_servers": [upstream],
                "api_public": false,
                "api_auth_required": true,
                "api_allowed_groups": ["eng", "contractors"],
                "api_allowed_roles": [],
                "api_allowed_retry_count": 0,
                "active": true,
                "api_mcp_config": mcp_config.clone(),
            }),
        )
        .await
        .unwrap();
    // A second server on the same upstream, for audience checks.
    storage
        .insert_one(
            "apis",
            json!({
                "api_id": uuid::Uuid::new_v4().to_string(),
                "api_name": "other",
                "api_version": "v1",
                "api_type": "MCP",
                "api_servers": [upstream.clone()],
                "api_public": false,
                "api_auth_required": true,
                "api_allowed_groups": ["eng", "contractors"],
                "api_allowed_roles": [],
                "api_allowed_retry_count": 0,
                "active": true,
                "api_mcp_config": mcp_config,
            }),
        )
        .await
        .unwrap();
    storage
        .insert_one(
            "users",
            json!({"username": "admin", "email": "admin@doorman.dev",
                "password": password_hash(),
                "role": "admin", "groups": ["ALL", "admin"], "active": true, "ui_access": true}),
        )
        .await
        .unwrap();
    storage.initialize_core().await.unwrap();
    let storage = Arc::new(storage);
    let mut state = AppState::new(config).unwrap();
    state.storage = Some(storage.clone());
    let mut keys_by_user = keys_by_user.into_iter();
    Setup {
        app: build_router(state),
        storage,
        fake,
        alice: keys_by_user.next().unwrap(),
        bob: keys_by_user.next().unwrap(),
        carol: keys_by_user.next().unwrap(),
    }
}

pub async fn post(
    app: &Router,
    key: Option<&str>,
    session: Option<&str>,
    extra: &[(&str, &str)],
    body: Value,
) -> Response {
    let mut builder = http::Request::builder()
        .method(Method::POST)
        .uri("/api/mcp/tools/v1")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .extension(axum::extract::ConnectInfo(SocketAddr::from((
            [127, 0, 0, 1],
            40000,
        ))));
    if let Some(key) = key {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {key}"));
    }
    if let Some(session) = session {
        builder = builder.header("mcp-session-id", session);
    }
    for (name, value) in extra {
        builder = builder.header(*name, *value);
    }
    app.clone()
        .oneshot(builder.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap()
}

pub async fn bytes(response: Response) -> Bytes {
    to_bytes(response.into_body(), 1 << 22).await.unwrap()
}

pub fn rpc(id: u64, method: &str, params: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
}

pub async fn initialize(app: &Router, key: &str) -> String {
    let response = post(
        app,
        Some(key),
        None,
        &[("x-upstream-authorization", "Bearer up-token")],
        rpc(0, "initialize", json!({})),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    response.headers()["mcp-session-id"]
        .to_str()
        .unwrap()
        .to_owned()
}

pub fn run_in_child(test: &str, env: &[(&str, &str)]) -> bool {
    if std::env::var_os("DOORMAN_MCP_TEST_CHILD").is_some() {
        return false;
    }
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", test, "--nocapture"])
        .env("DOORMAN_MCP_TEST_CHILD", "1");
    for (name, value) in env {
        command.env(name, value);
    }
    let output = command.output().unwrap();
    assert!(
        output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    true
}

pub async fn admin_session(app: &Router) -> (String, String) {
    let request = http::Request::builder()
        .method(Method::POST)
        .uri("/platform/authorization")
        .header(header::CONTENT_TYPE, "application/json")
        .extension(axum::extract::ConnectInfo(SocketAddr::from((
            [127, 0, 0, 1],
            40000,
        ))))
        .body(Body::from(
            json!({"email": "admin@doorman.dev", "password": ADMIN_PASSWORD}).to_string(),
        ))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let cookies: Vec<String> = response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|value| {
            value
                .to_str()
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .to_owned()
        })
        .collect();
    let csrf = cookies
        .iter()
        .find_map(|cookie| cookie.strip_prefix("csrf_token="))
        .unwrap()
        .to_owned();
    (cookies.join("; "), csrf)
}

pub fn password_hash() -> String {
    static HASH: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    HASH.get_or_init(|| bcrypt::hash(ADMIN_PASSWORD, 4).unwrap())
        .clone()
}

/// Console session `(cookie, csrf)` for any test user.
pub async fn console_session(app: &Router, email: &str) -> (String, String) {
    let request = http::Request::builder()
        .method(Method::POST)
        .uri("/platform/authorization")
        .header(header::CONTENT_TYPE, "application/json")
        .extension(axum::extract::ConnectInfo(SocketAddr::from((
            [127, 0, 0, 1],
            40000,
        ))))
        .body(Body::from(
            json!({"email": email, "password": ADMIN_PASSWORD}).to_string(),
        ))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK, "login {email}");
    let cookies: Vec<String> = response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|value| {
            value
                .to_str()
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .to_owned()
        })
        .collect();
    let csrf = cookies
        .iter()
        .find_map(|cookie| cookie.strip_prefix("csrf_token="))
        .unwrap()
        .to_owned();
    (cookies.join("; "), csrf)
}

/// A request with an optional console session and body (JSON or form).
pub async fn call(
    app: &Router,
    method: Method,
    uri: &str,
    session: Option<&(String, String)>,
    headers: &[(&str, &str)],
    body: Option<(&str, String)>,
) -> Response {
    let mut builder =
        http::Request::builder()
            .method(method)
            .uri(uri)
            .extension(axum::extract::ConnectInfo(SocketAddr::from((
                [127, 0, 0, 1],
                40000,
            ))));
    if let Some((cookie, csrf)) = session {
        builder = builder
            .header(header::COOKIE, cookie)
            .header("x-csrf-token", csrf);
    }
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let body = match body {
        Some((content_type, body)) => {
            builder = builder.header(header::CONTENT_TYPE, content_type);
            Body::from(body)
        }
        None => Body::empty(),
    };
    app.clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap()
}

pub async fn json_of(response: Response) -> Value {
    let bytes = to_bytes(response.into_body(), 1 << 22).await.unwrap();
    serde_json::from_slice(&bytes).unwrap_or(Value::Null)
}
