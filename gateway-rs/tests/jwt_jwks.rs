//! MIG-062: data-plane API JWTs from external issuers (`JWT_OIDC_ISSUERS`),
//! checked against their JWKS, next to Doorman's own tokens. The parity
//! cases follow `backend-services/tests/test_oidc_jwks_auth.py`.

#[path = "common/mcp.rs"]
mod mcp_common;

#[path = "common/idp.rs"]
mod idp;

use std::sync::atomic::Ordering;

use http::StatusCode;
use mcp_common::*;
use serde_json::{Value, json};

async fn call_with(app: &axum::Router, token: &str, extra: &[(&str, &str)]) -> (StatusCode, Value) {
    let response = post(
        app,
        Some(token),
        None,
        extra,
        rpc(1, "initialize", json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}})),
    )
    .await;
    let status = response.status();
    (status, json_of(response).await)
}

fn error_code(body: &Value) -> &str {
    body.get("response")
        .filter(|inner| !inner.is_null())
        .unwrap_or(body)["error_code"]
        .as_str()
        .unwrap_or_default()
}

#[tokio::test]
async fn external_issuer_jwts_on_the_data_plane() {
    let port = std::env::var("SSO_TEST_IDP_PORT").ok();
    if port.is_none() {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port().to_string();
        drop(probe);
        let base = format!("http://127.0.0.1:{port}");
        let issuers = json!([
            // jwks_uri comes from discovery.
            {"issuer": format!("{base}/realms/doorman"), "audiences": ["doorman-api"],
             "username_claim": "preferred_username"},
            // An issuer whose keys cannot be fetched.
            {"issuer": "https://down.example.com", "jwks_uri": format!("{base}/down"),
             "audiences": ["doorman-api"]},
        ])
        .to_string();
        assert!(run_in_child(
            "external_issuer_jwts_on_the_data_plane",
            &[
                ("SSO_TEST_IDP_PORT", port.as_str()),
                ("JWT_OIDC_ISSUERS", issuers.as_str()),
            ],
        ));
        return;
    }
    let listener = tokio::net::TcpListener::bind(format!("127.0.0.1:{}", port.unwrap()))
        .await
        .unwrap();
    let base = idp::start_on(listener).await;
    let issuer = format!("{base}/realms/doorman");
    let setup = setup(json!({"require_subscription": false})).await;
    let app = &setup.app;
    let token = |kid: &str, extra: Value| {
        let mut claims = json!({"iss": issuer, "aud": "doorman-api", "sub": "svc-123",
            "preferred_username": "alice", "exp": idp::now() + 300});
        for (key, value) in extra.as_object().unwrap() {
            claims[key] = value.clone();
        }
        idp::sign(kid, claims)
    };

    // A valid RS256 token from the configured issuer acts as the local user;
    // two calls fetch the JWKS once.
    let good = token("idp-a", json!({}));
    let (status, body) = call_with(app, &good, &[]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = call_with(app, &token("idp-a", json!({"jti": "second"})), &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(idp::KEY_FETCHES.load(Ordering::SeqCst), 1);

    // The config view reports health for the URI discovery resolved, and
    // for the unreachable issuer once a verification has failed.
    let admin = admin_session(app).await;
    let view = |admin: (String, String)| async move {
        let response = call(
            app,
            http::Method::GET,
            "/platform/sso/config",
            Some(&admin),
            &[],
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let view = json_of(response).await;
        view.get("response")
            .filter(|inner| !inner.is_null())
            .unwrap_or(&view)["jwt_issuers"]
            .clone()
    };
    let issuers = view(admin.clone()).await;
    assert_eq!(
        issuers[0]["resolved_jwks_uri"],
        format!("{base}/keys/idp-a"),
        "{issuers}"
    );
    assert!(issuers[0]["last_fetch_at"].as_u64().is_some(), "{issuers}");
    assert!(issuers[0]["last_error"].is_null(), "{issuers}");

    // Unknown issuer → 401 GTW016.
    let (status, body) = call_with(
        app,
        &token("idp-a", json!({"iss": "https://unknown-idp.example.com"})),
        &[],
    )
    .await;
    assert_eq!(
        (status, error_code(&body)),
        (StatusCode::UNAUTHORIZED, "GTW016"),
        "{body}"
    );

    // Audience mismatch (a browser client ID is not an API audience) → 401 GTW017.
    let (status, body) =
        call_with(app, &token("idp-a", json!({"aud": "doorman-console"})), &[]).await;
    assert_eq!(
        (status, error_code(&body)),
        (StatusCode::UNAUTHORIZED, "GTW017"),
        "{body}"
    );

    // Keys unavailable → 503 GTW015.
    let (status, body) = call_with(
        app,
        &token("idp-a", json!({"iss": "https://down.example.com"})),
        &[],
    )
    .await;
    assert_eq!(
        (status, error_code(&body)),
        (StatusCode::SERVICE_UNAVAILABLE, "GTW015"),
        "{body}"
    );
    let issuers = view(admin.clone()).await;
    assert!(issuers[1]["last_error"].is_string(), "{issuers}");
    assert_eq!(
        idp::KEY_FETCHES.load(Ordering::SeqCst),
        1,
        "viewing config fetched keys"
    );

    // A key the issuer does not publish, and an expired token → 401.
    for bad in [
        token("idp-b", json!({})),
        token("idp-a", json!({"exp": idp::now() - 600})),
        token("idp-a", json!({"preferred_username": null})),
    ] {
        let (status, body) = call_with(app, &bad, &[]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    }

    // The username claim must name an existing, active local user.
    let (status, _) = call_with(
        app,
        &token("idp-a", json!({"preferred_username": "nobody"})),
        &[],
    )
    .await;
    assert!(
        status == StatusCode::NOT_FOUND || status == StatusCode::UNAUTHORIZED,
        "{status}"
    );
    setup
        .storage
        .update_one(
            "users",
            &json!({"username": "bob"}),
            &json!({"active": false}),
        )
        .await
        .unwrap();
    let (status, _) = call_with(
        app,
        &token("idp-a", json!({"preferred_username": "bob"})),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Doorman's own HS256 token still works next to the external issuers.
    let (cookie, _) = console_session(app, "alice@example.com").await;
    let local = cookie
        .split("; ")
        .find_map(|part| part.strip_prefix("access_token_cookie="))
        .unwrap()
        .to_owned();
    let (status, body) = call_with(app, &local, &[]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // An HS256 token claiming an external issuer is never sent to the JWKS path.
    let forged = jsonwebtoken::encode(
        &jsonwebtoken::Header::default(),
        &json!({"iss": issuer, "aud": "doorman-api", "sub": "alice", "jti": "x", "exp": idp::now() + 300}),
        &jsonwebtoken::EncodingKey::from_secret(b"guess"),
    )
    .unwrap();
    let (status, _) = call_with(app, &forged, &[]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}
