//! Doorman as an OAuth 2.1 authorization server for MCP clients (step 8, 8b).
//! OAuth reads DOORMAN_PUBLIC_URL once per process, so the enabled flow runs
//! in a child process with it set.

#[path = "common/mcp.rs"]
mod mcp_common;

use base64::Engine;
use http::{Method, StatusCode, header};
use mcp_common::*;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const ISSUER: &str = "http://127.0.0.1:3001";
const CONSOLE: &str = "http://127.0.0.1:3000";
const REDIRECT: &str = "http://127.0.0.1:9999/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-doorman-test";

fn challenge(verifier: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

fn form(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

fn query_param(url: &str, name: &str) -> Option<String> {
    url::Url::parse(url)
        .ok()?
        .query_pairs()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

async fn register(app: &Router) -> String {
    let response = call(
        app,
        Method::POST,
        "/oauth/register",
        None,
        &[],
        Some((
            "application/json",
            json!({"client_name": "Test client", "redirect_uris": [REDIRECT], "client_uri": "https://example.test"}).to_string(),
        )),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    json_of(response).await["client_id"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// authorize → consent → redirect; returns the consent result's redirect URL.
async fn consent(
    app: &Router,
    client_id: &str,
    session: &(String, String),
    resource: &str,
    approve: bool,
) -> String {
    let uri = format!(
        "/oauth/authorize?{}",
        form(&[
            ("response_type", "code"),
            ("client_id", client_id),
            ("redirect_uri", REDIRECT),
            ("code_challenge", &challenge(VERIFIER)),
            ("code_challenge_method", "S256"),
            ("resource", resource),
            ("state", "xyz"),
        ])
    );
    let response = call(app, Method::GET, &uri, None, &[], None).await;
    assert!(response.status().is_redirection(), "{}", response.status());
    let location = response.headers()[header::LOCATION]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        location.starts_with(&format!("{CONSOLE}/oauth/consent?request=")),
        "{location}"
    );
    let request_id = query_param(&location, "request").unwrap();

    let response = call(
        app,
        Method::GET,
        &format!("/platform/oauth/requests/{request_id}"),
        Some(session),
        &[],
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let details = json_of(response).await;
    let details = if details.get("client_name").is_some() {
        details
    } else {
        details["response"].clone()
    };
    assert_eq!(details["client_name"], "Test client");
    assert_eq!(details["redirect_host"], "127.0.0.1");

    let response = call(
        app,
        Method::POST,
        "/platform/oauth/consent",
        Some(session),
        &[],
        Some((
            "application/json",
            json!({"request_id": request_id, "approve": approve}).to_string(),
        )),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_of(response).await;
    let body = if body.get("redirect_url").is_some() {
        body
    } else {
        body["response"].clone()
    };
    let redirect = body["redirect_url"].as_str().unwrap().to_owned();
    assert!(redirect.starts_with(REDIRECT), "{redirect}");
    assert_eq!(query_param(&redirect, "state").as_deref(), Some("xyz"));
    assert_eq!(query_param(&redirect, "iss").as_deref(), Some(ISSUER));
    redirect
}

async fn token(app: &Router, pairs: &[(&str, &str)]) -> (StatusCode, Value) {
    let response = call(
        app,
        Method::POST,
        "/oauth/token",
        None,
        &[],
        Some(("application/x-www-form-urlencoded", form(pairs))),
    )
    .await;
    let status = response.status();
    (status, json_of(response).await)
}

async fn exchange(app: &Router, client_id: &str, code: &str) -> (StatusCode, Value) {
    token(
        app,
        &[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", REDIRECT),
            ("client_id", client_id),
            ("code_verifier", VERIFIER),
            ("resource", &format!("{ISSUER}/api/mcp/tools/v1")),
        ],
    )
    .await
}

async fn mcp_status(app: &Router, server: &str, access: &str) -> StatusCode {
    call(
        app,
        Method::POST,
        &format!("/api/mcp/{server}/v1"),
        None,
        &[
            ("authorization", &format!("Bearer {access}")),
            ("accept", "application/json, text/event-stream"),
        ],
        Some((
            "application/json",
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}).to_string(),
        )),
    )
    .await
    .status()
}

#[tokio::test]
async fn mcp_oauth_flow_end_to_end() {
    if run_in_child(
        "mcp_oauth_flow_end_to_end",
        &[
            ("DOORMAN_PUBLIC_URL", ISSUER),
            ("DOORMAN_CONSOLE_URL", CONSOLE),
        ],
    ) {
        return;
    }
    let setup = setup(json!({"require_subscription": false})).await;
    let app = &setup.app;
    let resource = format!("{ISSUER}/api/mcp/tools/v1");

    // Discovery: metadata and the 401 challenge.
    let metadata = json_of(
        call(
            app,
            Method::GET,
            "/.well-known/oauth-authorization-server",
            None,
            &[],
            None,
        )
        .await,
    )
    .await;
    assert_eq!(metadata["issuer"], ISSUER);
    assert_eq!(
        metadata["code_challenge_methods_supported"],
        json!(["S256"])
    );
    assert_eq!(
        metadata["token_endpoint_auth_methods_supported"],
        json!(["none"])
    );
    let response = post(app, None, None, &[], rpc(1, "initialize", json!({}))).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let challenge_header = response.headers()[header::WWW_AUTHENTICATE]
        .to_str()
        .unwrap();
    assert!(
        challenge_header.contains(&format!(
            "resource_metadata=\"{ISSUER}/.well-known/oauth-protected-resource/api/mcp/tools/v1\""
        )),
        "{challenge_header}"
    );
    let protected = json_of(
        call(
            app,
            Method::GET,
            "/.well-known/oauth-protected-resource/api/mcp/tools/v1",
            None,
            &[],
            None,
        )
        .await,
    )
    .await;
    assert_eq!(protected["resource"], resource.as_str());
    assert_eq!(protected["authorization_servers"], json!([ISSUER]));
    // A group denial is not an OAuth problem: no challenge.
    let response = post(
        app,
        Some(&setup.carol),
        None,
        &[],
        rpc(1, "initialize", json!({})),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(response.headers().get(header::WWW_AUTHENTICATE).is_none());

    // Registration checks the request schema before accepting client metadata.
    let invalid_metadata = [
        json!(["Test client", [REDIRECT], "none"]),
        json!({"redirect_uris": [REDIRECT, 42]}),
        json!({"redirect_uris": [REDIRECT], "token_endpoint_auth_method": 42}),
    ];
    for body in invalid_metadata {
        let response = call(
            app,
            Method::POST,
            "/oauth/register",
            None,
            &[],
            Some(("application/json", body.to_string())),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json_of(response).await["error"], "invalid_client_metadata");
    }
    let response = call(
        app,
        Method::POST,
        "/oauth/register",
        None,
        &[],
        Some((
            "application/json",
            json!({"redirect_uris": [REDIRECT], "extension": "x".repeat(64 * 1024)}).to_string(),
        )),
    )
    .await;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let response = call(
        app,
        Method::POST,
        "/oauth/register",
        None,
        &[],
        Some((
            "application/json",
            json!({"redirect_uris": ["http://evil.example/cb"]}).to_string(),
        )),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let client_id = register(app).await;

    // An unregistered redirect URI is never redirected to.
    let response = call(
        app,
        Method::GET,
        &format!(
            "/oauth/authorize?{}",
            form(&[
                ("response_type", "code"),
                ("client_id", &client_id),
                ("redirect_uri", "http://127.0.0.1:9999/other"),
                ("code_challenge", &challenge(VERIFIER)),
                ("code_challenge_method", "S256"),
                ("resource", &resource),
            ])
        ),
        None,
        &[],
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let alice = console_session(app, "alice@example.com").await;

    // Wrong verifier, then the (single-use) code is gone.
    let redirect = consent(app, &client_id, &alice, &resource, true).await;
    let code = query_param(&redirect, "code").unwrap();
    let (status, body) = token(
        app,
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", REDIRECT),
            ("client_id", &client_id),
            (
                "code_verifier",
                "wrong-verifier-wrong-verifier-wrong-verifier-000",
            ),
        ],
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("invalid_grant"))
    );
    let (status, _) = exchange(app, &client_id, &code).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "a used code worked again");

    // The full flow.
    let redirect = consent(app, &client_id, &alice, &resource, true).await;
    let code = query_param(&redirect, "code").unwrap();
    let (status, tokens) = exchange(app, &client_id, &code).await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    let access = tokens["access_token"].as_str().unwrap().to_owned();
    let refresh = tokens["refresh_token"].as_str().unwrap().to_owned();
    assert!(access.starts_with("dko_") && refresh.starts_with("dkr_"));
    assert_eq!(tokens["expires_in"], 3600);
    let (status, _) = exchange(app, &client_id, &code).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "code reuse");

    assert_eq!(mcp_status(app, "tools", &access).await, StatusCode::OK);
    {
        let seen = setup.fake.seen.lock().unwrap();
        let (_, headers, _) = seen.last().unwrap();
        let all: String = headers
            .iter()
            .map(|(_, v)| v.to_str().unwrap_or_default())
            .collect();
        assert!(!all.contains(&access), "OAuth token leaked upstream");
    }
    // Audience: a token for tools/v1 does not open other/v1.
    assert_eq!(
        mcp_status(app, "other", &access).await,
        StatusCode::UNAUTHORIZED
    );

    // Refresh rotates; replaying the old refresh token revokes the connection.
    let (status, rotated) = token(
        app,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh),
            ("client_id", &client_id),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rotated}");
    let new_access = rotated["access_token"].as_str().unwrap().to_owned();
    assert_ne!(rotated["refresh_token"].as_str().unwrap(), refresh);
    assert_eq!(mcp_status(app, "tools", &new_access).await, StatusCode::OK);
    let (status, body) = token(
        app,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh),
            ("client_id", &client_id),
        ],
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("invalid_grant"))
    );
    assert_eq!(
        mcp_status(app, "tools", &new_access).await,
        StatusCode::UNAUTHORIZED
    );

    // Connected apps: list and revoke your own.
    let redirect = consent(app, &client_id, &alice, &resource, true).await;
    let (_, tokens) = exchange(app, &client_id, &query_param(&redirect, "code").unwrap()).await;
    let access = tokens["access_token"].as_str().unwrap().to_owned();
    let list = json_of(
        call(
            app,
            Method::GET,
            "/platform/oauth/connections",
            Some(&alice),
            &[],
            None,
        )
        .await,
    )
    .await;
    let list = if list.get("connections").is_some() {
        list
    } else {
        list["response"].clone()
    };
    let connections = list["connections"].as_array().unwrap();
    assert_eq!(connections.len(), 1, "{list}");
    assert_eq!(connections[0]["server"], "tools/v1");
    let connection_id = connections[0]["connection_id"].as_str().unwrap();
    let bob = console_session(app, "bob@example.com").await;
    let response = call(
        app,
        Method::DELETE,
        &format!("/platform/oauth/connections/{connection_id}"),
        Some(&bob),
        &[],
        None,
    )
    .await;
    assert_eq!(
        response.status(),
        StatusCode::NOT_FOUND,
        "bob revoked alice's app"
    );
    let response = call(
        app,
        Method::DELETE,
        &format!("/platform/oauth/connections/{connection_id}"),
        Some(&alice),
        &[],
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        mcp_status(app, "tools", &access).await,
        StatusCode::UNAUTHORIZED
    );

    // Admin revoke-all.
    let redirect = consent(app, &client_id, &alice, &resource, true).await;
    let (_, tokens) = exchange(app, &client_id, &query_param(&redirect, "code").unwrap()).await;
    let access = tokens["access_token"].as_str().unwrap().to_owned();
    let admin = console_session(app, "admin@doorman.dev").await;
    let response = call(
        app,
        Method::DELETE,
        "/platform/oauth/users/alice/connections",
        Some(&admin),
        &[],
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        mcp_status(app, "tools", &access).await,
        StatusCode::UNAUTHORIZED
    );

    // Declining, and a user without access, both send access_denied back.
    let redirect = consent(app, &client_id, &alice, &resource, false).await;
    assert_eq!(
        query_param(&redirect, "error").as_deref(),
        Some("access_denied")
    );
    let carol = console_session(app, "carol@example.com").await;
    let redirect = consent(app, &client_id, &carol, &resource, true).await;
    assert_eq!(
        query_param(&redirect, "error").as_deref(),
        Some("access_denied")
    );
    assert!(query_param(&redirect, "code").is_none());
}

#[tokio::test]
async fn mcp_oauth_is_off_without_public_url() {
    if std::env::var_os("DOORMAN_PUBLIC_URL").is_some() {
        return;
    }
    let setup = setup(json!({"require_subscription": false})).await;
    let response = call(
        &setup.app,
        Method::GET,
        "/.well-known/oauth-authorization-server",
        None,
        &[],
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let response = post(&setup.app, None, None, &[], rpc(1, "initialize", json!({}))).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(response.headers().get(header::WWW_AUTHENTICATE).is_none());
    // A dko_-shaped token is just an invalid credential.
    let response = post(
        &setup.app,
        Some("dko_not-a-real-token"),
        None,
        &[],
        rpc(1, "initialize", json!({})),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn mcp_oauth_consent_requires_the_same_access_as_the_server() {
    if run_in_child(
        "mcp_oauth_consent_requires_the_same_access_as_the_server",
        &[
            ("DOORMAN_PUBLIC_URL", ISSUER),
            ("DOORMAN_CONSOLE_URL", CONSOLE),
        ],
    ) {
        return;
    }
    // Subscription required (the default): the right group alone is not enough.
    let setup = setup(json!({})).await;
    let app = &setup.app;
    let resource = format!("{ISSUER}/api/mcp/tools/v1");
    let client_id = register(app).await;
    let alice = console_session(app, "alice@example.com").await;
    let redirect = consent(app, &client_id, &alice, &resource, true).await;
    assert_eq!(
        query_param(&redirect, "error").as_deref(),
        Some("access_denied")
    );
    setup
        .storage
        .insert_one(
            "subscriptions",
            json!({"username": "alice", "apis": ["tools/v1"]}),
        )
        .await
        .unwrap();
    let redirect = consent(app, &client_id, &alice, &resource, true).await;
    let code = query_param(&redirect, "code").expect("subscribed user gets a code");
    let (status, tokens) = exchange(app, &client_id, &code).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        mcp_status(app, "tools", tokens["access_token"].as_str().unwrap()).await,
        StatusCode::OK
    );
}
