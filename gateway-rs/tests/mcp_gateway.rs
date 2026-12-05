//! MCP gateway (step 8): pass-through proxy, tool rules, sessions, logs.

#[path = "common/mcp.rs"]
mod mcp_common;

use doorman_gateway::storage::runtime::SharedStorage;
use http::{Method, StatusCode, header};
use mcp_common::*;
use serde_json::{Value, json};
use tower::ServiceExt;

#[tokio::test]
async fn mcp_proxy_passes_through_upstream_credentials_only() {
    let setup = setup(json!({
        "require_subscription": false,
        "upstream_auth": {"forward_headers": ["X-GitHub-Token"]}
    }))
    .await;
    let response = post(
        &setup.app,
        Some(&setup.alice),
        None,
        &[
            ("x-upstream-authorization", "Bearer up-token"),
            ("x-github-token", "ght-123"),
            ("x-random", "dropped"),
            (
                "traceparent",
                "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
            ),
            ("mcp-protocol-version", "2025-11-25"),
        ],
        rpc(1, "initialize", json!({})),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["mcp-session-id"], "sess-1");
    let (_, headers, _) = setup.fake.seen.lock().unwrap()[0].clone();
    assert_eq!(headers[header::AUTHORIZATION], "Bearer up-token");
    assert_eq!(headers["x-github-token"], "ght-123");
    assert_eq!(headers["mcp-protocol-version"], "2025-11-25");
    for absent in [
        "x-random",
        "traceparent",
        "x-upstream-authorization",
        "cookie",
    ] {
        assert!(headers.get(absent).is_none(), "{absent} was forwarded");
    }
    let all: String = headers
        .iter()
        .map(|(_, value)| value.to_str().unwrap_or_default())
        .collect();
    assert!(!all.contains(&setup.alice), "Doorman key leaked upstream");

    // A rejected upstream credential is not passed on as a 401 (that would
    // start an OAuth flow against Doorman).
    let response = post(
        &setup.app,
        Some(&setup.alice),
        None,
        &[("x-upstream-authorization", "Bearer bad")],
        rpc(2, "initialize", json!({})),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert!(response.headers().get(header::WWW_AUTHENTICATE).is_none());
    let body: Value = serde_json::from_slice(&bytes(response).await).unwrap();
    assert_eq!(body["error_code"], "MCP002");

    // No Doorman credential, or a group without access.
    let response = post(&setup.app, None, None, &[], rpc(3, "initialize", json!({}))).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let response = post(
        &setup.app,
        Some(&setup.carol),
        None,
        &[],
        rpc(4, "initialize", json!({})),
    )
    .await;
    // Gateway-wide (Python parity): a missing group is a 401 naming the group rule.
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let body = String::from_utf8(bytes(response).await.to_vec()).unwrap();
    assert!(body.contains("correct group"), "{body}");
}

#[tokio::test]
async fn mcp_tool_rules_filter_lists_and_refuse_calls() {
    let setup = setup(json!({
        "require_subscription": false,
        "group_tools": [{"group": "contractors", "allowed_tools": ["search_*"]}],
        "allow_prompts": false
    }))
    .await;
    let bob_session = initialize(&setup.app, &setup.bob).await;
    let alice_session = initialize(&setup.app, &setup.alice).await;

    let response = post(
        &setup.app,
        Some(&setup.bob),
        Some(&bob_session),
        &[],
        rpc(5, "tools/list", json!({})),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response.headers()[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/event-stream")
    );
    let stream = String::from_utf8(bytes(response).await.to_vec()).unwrap();
    assert!(stream.starts_with("id: ev-1\nevent: message\n"), "{stream}");
    assert!(
        stream.contains("id: ev-2\nevent: message\ndata: "),
        "{stream}"
    );
    assert!(stream.contains("search_web") && stream.contains("search_docs"));
    assert!(!stream.contains("delete_everything"), "{stream}");

    let response = post(
        &setup.app,
        Some(&setup.alice),
        Some(&alice_session),
        &[],
        rpc(6, "tools/list", json!({})),
    )
    .await;
    let stream = String::from_utf8(bytes(response).await.to_vec()).unwrap();
    assert!(stream.contains("delete_everything"), "{stream}");

    let before = setup.fake.seen.lock().unwrap().len();
    let response = post(
        &setup.app,
        Some(&setup.bob),
        Some(&bob_session),
        &[],
        rpc(
            7,
            "tools/call",
            json!({"name": "delete_everything", "arguments": {}}),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(&bytes(response).await).unwrap();
    assert_eq!(body["id"], 7);
    assert_eq!(body["error"]["code"], -32602);
    assert_eq!(body["error"]["data"]["tool"], "delete_everything");
    assert_eq!(
        setup.fake.seen.lock().unwrap().len(),
        before,
        "a refused tool call reached the server"
    );

    let response = post(
        &setup.app,
        Some(&setup.bob),
        Some(&bob_session),
        &[],
        rpc(
            8,
            "tools/call",
            json!({"name": "search_web", "arguments": {"q": "mcp"}}),
        ),
    )
    .await;
    let body: Value = serde_json::from_slice(&bytes(response).await).unwrap();
    assert_eq!(body["result"]["content"][0]["text"], "done");

    // Prompts are switched off: answered locally with an empty list.
    let response = post(
        &setup.app,
        Some(&setup.bob),
        Some(&bob_session),
        &[],
        rpc(9, "prompts/list", json!({})),
    )
    .await;
    let body: Value = serde_json::from_slice(&bytes(response).await).unwrap();
    assert_eq!(body["result"], json!({"prompts": []}));
    assert_eq!(setup.fake.seen.lock().unwrap().len(), before + 1);
}

#[tokio::test]
async fn mcp_sessions_belong_to_the_user_who_opened_them() {
    let setup = setup(json!({"require_subscription": false})).await;
    let alice_session = initialize(&setup.app, &setup.alice).await;
    let response = post(
        &setup.app,
        Some(&setup.bob),
        Some(&alice_session),
        &[],
        rpc(1, "tools/list", json!({})),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let body: Value = serde_json::from_slice(&bytes(response).await).unwrap();
    assert_eq!(body["error_code"], "MCP004");
    // A session id the gateway never issued is refused too.
    let response = post(
        &setup.app,
        Some(&setup.alice),
        Some("made-up"),
        &[],
        rpc(2, "tools/list", json!({})),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    let delete = http::Request::builder()
        .method(Method::DELETE)
        .uri("/api/mcp/tools/v1")
        .header(header::AUTHORIZATION, format!("Bearer {}", setup.alice))
        .header("mcp-session-id", &alice_session)
        .extension(axum::extract::ConnectInfo(SocketAddr::from((
            [127, 0, 0, 1],
            40000,
        ))))
        .body(Body::empty())
        .unwrap();
    let response = setup.app.clone().oneshot(delete).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let response = post(
        &setup.app,
        Some(&setup.alice),
        Some(&alice_session),
        &[],
        rpc(3, "tools/list", json!({})),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

async fn tool_logs(storage: &SharedStorage, expected: usize) -> Vec<Value> {
    // Log writes are spawned; wait briefly for them to land.
    for _ in 0..50 {
        let logs = storage
            .find_many("mcp_tool_logs", &json!({}))
            .await
            .unwrap();
        if logs.len() >= expected {
            return logs;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    storage
        .find_many("mcp_tool_logs", &json!({}))
        .await
        .unwrap()
}

async fn call_tools(setup: &Setup) {
    let session = initialize(&setup.app, &setup.bob).await;
    for (id, tool) in [(1, "search_web"), (2, "delete_everything")] {
        let response = post(
            &setup.app,
            Some(&setup.bob),
            Some(&session),
            &[],
            rpc(
                id,
                "tools/call",
                json!({"name": tool, "arguments": {"q": "secret-sentinel"}}),
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        bytes(response).await;
    }
}

#[tokio::test]
async fn mcp_tool_calls_are_logged_without_arguments_by_default() {
    let setup = setup(json!({
        "require_subscription": false,
        "group_tools": [{"group": "contractors", "allowed_tools": ["search_*"]}]
    }))
    .await;
    call_tools(&setup).await;
    let mut logs = tool_logs(&setup.storage, 2).await;
    logs.sort_by_key(|log| log["tool"].as_str().unwrap_or_default().to_owned());
    assert_eq!(logs.len(), 2);
    assert_eq!(logs[0]["tool"], "delete_everything");
    assert_eq!(logs[0]["status"], "denied");
    assert_eq!(logs[1]["tool"], "search_web");
    assert_eq!(logs[1]["status"], "ok");
    assert_eq!(logs[1]["username"], "bob");
    assert_eq!(logs[1]["api"], "tools/v1");
    assert!(logs[1]["response_bytes"].as_u64().unwrap() > 0);
    assert_eq!(logs[1]["has_content"], false);
    let all = serde_json::to_string(&logs).unwrap();
    assert!(
        !all.contains("secret-sentinel"),
        "arguments stored at metadata level"
    );
}

#[tokio::test]
async fn mcp_full_logging_encrypts_arguments() {
    if run_in_child(
        "mcp_full_logging_encrypts_arguments",
        &[(
            "TOKEN_ENCRYPTION_KEY",
            "mcp-gateway-test-encryption-key-0123456789",
        )],
    ) {
        return;
    }
    let setup = setup(json!({"require_subscription": false})).await;
    setup
        .storage
        .insert_one(
            "settings",
            json!({"type": "ai_settings", "log_level": "full", "retention_days": 7,
                "notice_text": "Tool calls are logged"}),
        )
        .await
        .unwrap();
    call_tools(&setup).await;
    let logs = tool_logs(&setup.storage, 2).await;
    assert_eq!(logs.len(), 2);
    let all = serde_json::to_string(&logs).unwrap();
    assert!(
        !all.contains("secret-sentinel"),
        "arguments stored in plaintext"
    );
    let log = logs.iter().find(|log| log["tool"] == "search_web").unwrap();
    assert_eq!(log["has_content"], true);
    let arguments =
        doorman_gateway::storage::field_encryption::decrypt_value(log["arguments_enc"].as_str())
            .unwrap();
    assert!(arguments.contains("secret-sentinel"));
    assert!(log["expires_at"].as_u64().unwrap() > 0);
}

#[tokio::test]
async fn mcp_transport_rules_batches_origin_and_protocol_headers() {
    let setup = setup(json!({
        "require_subscription": false,
        "group_tools": [{"group": "contractors", "allowed_tools": ["search_*"]}]
    }))
    .await;
    // One JSON-RPC message per POST: batches never reach the server.
    let response = post(
        &setup.app,
        Some(&setup.alice),
        None,
        &[],
        json!([rpc(1, "initialize", json!({}))]),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(setup.fake.seen.lock().unwrap().is_empty());

    // A browser Origin the API does not name is refused (DNS rebinding).
    let response = post(
        &setup.app,
        Some(&setup.alice),
        None,
        &[("origin", "https://evil.example")],
        rpc(2, "initialize", json!({})),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body: Value = serde_json::from_slice(&bytes(response).await).unwrap();
    assert_eq!(body["error_code"], "MCP007");
    assert!(setup.fake.seen.lock().unwrap().is_empty());

    // Newer protocol headers pass through; a filtered list is marked private.
    let session = initialize(&setup.app, &setup.bob).await;
    let response = post(
        &setup.app,
        Some(&setup.bob),
        Some(&session),
        &[("mcp-method", "tools/list")],
        rpc(3, "tools/list", json!({})),
    )
    .await;
    let stream = String::from_utf8(bytes(response).await.to_vec()).unwrap();
    assert!(stream.contains("\"cacheScope\":\"private\""), "{stream}");
    let seen = setup.fake.seen.lock().unwrap();
    let (_, headers, _) = seen.last().unwrap();
    assert_eq!(headers["mcp-method"], "tools/list");
}

#[tokio::test]
async fn mcp_tools_preview_lists_tools_with_rules() {
    let setup = setup(json!({
        "allowed_tools": ["search_*"],
        "group_tools": [{"group": "eng", "allowed_tools": ["*"]}]
    }))
    .await;
    let (cookie, csrf) = admin_session(&setup.app).await;
    let request = http::Request::builder()
        .method(Method::POST)
        .uri("/platform/ai/mcp/tools/v1/preview")
        .header(header::COOKIE, cookie)
        .header("x-csrf-token", csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .extension(axum::extract::ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))))
        .body(Body::from(
            json!({"headers": {"X-Upstream-Authorization": "Bearer preview-token", "X-Other": "no"}})
                .to_string(),
        ))
        .unwrap();
    let response = setup.app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(&bytes(response).await).unwrap();
    let body = if body.get("tools").is_some() {
        body
    } else {
        body["response"].clone()
    };
    let tools = body["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 3, "{body}");
    let delete = tools
        .iter()
        .find(|tool| tool["name"] == "delete_everything")
        .unwrap();
    assert_eq!(delete["allowed_by_default"], false);
    assert_eq!(delete["allowed_groups"], json!(["eng"]));
    assert_eq!(body["protocol_version"], "2025-11-25");
    let seen = setup.fake.seen.lock().unwrap();
    let (_, headers, _) = seen
        .iter()
        .find(|(_, _, body)| body["method"] == "tools/list")
        .unwrap();
    assert_eq!(headers[header::AUTHORIZATION], "Bearer preview-token");
    assert!(headers.get("x-other").is_none());
    assert_eq!(headers["mcp-session-id"], "sess-1");
    assert!(seen.iter().any(|(method, _, _)| method == Method::DELETE));
}

#[tokio::test]
async fn mcp_inventory_lists_servers_the_caller_can_use() {
    let setup = setup(json!({
        "upstream_auth": {"forward_headers": ["X-GitHub-Token"]}
    }))
    .await;
    let servers = |body: Value| {
        let body = if body.get("servers").is_some() {
            body
        } else {
            body["response"].clone()
        };
        body["servers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|server| server["path"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    let alice = console_session(&setup.app, "alice@example.com").await;
    // Subscription required (the default) and none yet.
    let body = json_of(
        call(
            &setup.app,
            Method::GET,
            "/platform/ai/mcp/me",
            Some(&alice),
            &[],
            None,
        )
        .await,
    )
    .await;
    assert!(servers(body).is_empty());
    setup
        .storage
        .insert_one(
            "subscriptions",
            json!({"username": "alice", "apis": ["tools/v1"]}),
        )
        .await
        .unwrap();
    let body = json_of(
        call(
            &setup.app,
            Method::GET,
            "/platform/ai/mcp/me",
            Some(&alice),
            &[],
            None,
        )
        .await,
    )
    .await;
    assert_eq!(servers(body.clone()), ["/api/mcp/tools/v1"]);
    let text = body.to_string();
    assert!(
        text.contains("X-GitHub-Token") && text.contains("x-upstream-authorization"),
        "{text}"
    );
    let carol = console_session(&setup.app, "carol@example.com").await;
    let body = json_of(
        call(
            &setup.app,
            Method::GET,
            "/platform/ai/mcp/me",
            Some(&carol),
            &[],
            None,
        )
        .await,
    )
    .await;
    assert!(servers(body).is_empty());
}
