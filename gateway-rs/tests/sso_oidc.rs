//! Console SSO through OIDC (step 9). SSO reads its environment once per
//! process, so configured cases run in a child process with it set.

#[path = "common/mcp.rs"]
mod mcp_common;

use http::{Method, StatusCode};
use mcp_common::*;
use serde_json::{Value, json};

fn body(value: &Value) -> &Value {
    if value["response"].is_null() {
        value
    } else {
        &value["response"]
    }
}

#[tokio::test]
async fn sso_status_and_config_routes() {
    let token = "scim-token-for-tests-0123456789abcdef";
    if run_in_child(
        "sso_status_and_config_routes",
        &[
            ("DOORMAN_PUBLIC_URL", "http://127.0.0.1:3001"),
            ("SSO_OIDC_ISSUER", "http://127.0.0.1:9/realms/doorman"),
            ("SSO_OIDC_CLIENT_ID", "doorman-console"),
            ("SSO_OIDC_CLIENT_SECRET", "oidc-secret-never-shown"),
            ("SSO_OIDC_DISPLAY_NAME", "Okta"),
            ("SSO_GROUP_MAP", r#"{"eng":["eng"]}"#),
            ("SSO_REQUIRED", "true"),
            ("SSO_BREAKGLASS_USERS", "admin,alice"),
            ("SCIM_TOKEN", token),
        ],
    ) {
        return;
    }
    let setup = setup(json!({})).await;
    let app = &setup.app;

    // Public: the login page reads it before anyone is signed in.
    let response = call(app, Method::GET, "/platform/sso/status", None, &[], None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let status = json_of(response).await;
    let status = body(&status);
    assert_eq!(status["oidc"]["enabled"], true, "{status}");
    assert_eq!(status["oidc"]["display_name"], "Okta");
    assert_eq!(status["oidc"]["login_url"], "/sso/oidc/login");
    assert_eq!(status["saml"]["enabled"], false);
    assert_eq!(status["sso_required"], true);
    assert_eq!(status["password_login"], false);

    // manage_security only, and never a secret.
    let response = call(app, Method::GET, "/platform/sso/config", None, &[], None).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let alice = console_session(app, "alice@example.com").await;
    let response = call(
        app,
        Method::GET,
        "/platform/sso/config",
        Some(&alice),
        &[],
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let admin = admin_session(app).await;
    let response = call(
        app,
        Method::GET,
        "/platform/sso/config",
        Some(&admin),
        &[],
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let view = json_of(response).await;
    let text = view.to_string();
    assert!(!text.contains("oidc-secret-never-shown") && !text.contains(token));
    let view = body(&view);
    assert_eq!(
        view["oidc"]["redirect_uri"],
        "http://127.0.0.1:3001/sso/oidc/callback"
    );
    assert_eq!(view["oidc"]["client_secret_set"], true);
    assert_eq!(view["scim"]["base_url"], "http://127.0.0.1:3001/scim/v2");
    assert_eq!(view["mapping"]["groups"]["eng"], json!(["eng"]));
    assert_eq!(view["mapping"]["default_role"], "user");
}

#[tokio::test]
async fn sso_status_when_off() {
    let setup = setup(json!({})).await;
    let response = call(
        &setup.app,
        Method::GET,
        "/platform/sso/status",
        None,
        &[],
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let status = json_of(response).await;
    let status = body(&status);
    assert_eq!(status["oidc"]["enabled"], false, "{status}");
    assert_eq!(status["saml"]["enabled"], false);
    assert_eq!(status["password_login"], true);
}

#[path = "common/idp.rs"]
mod idp;

#[tokio::test]
async fn oidc_core_discovers_and_verifies_idp_tokens() {
    use doorman_gateway::sso::oidc::{Expectations, discover, verify};
    let base = idp::start().await;
    let issuer = format!("{base}/realms/doorman");
    let discovery = discover(&issuer).await.unwrap();
    assert_eq!(discovery.jwks_uri, format!("{base}/keys/idp-a"));
    assert!(discover(&format!("{base}/nothing")).await.is_err());

    let audiences = ["doorman-api".to_owned()];
    let algorithms = ["RS256".to_owned()];
    let expect = |jwks_uri: &'static str| Expectations {
        issuer: Box::leak(issuer.clone().into_boxed_str()),
        jwks_uri: Box::leak(format!("{base}{jwks_uri}").into_boxed_str()),
        audiences: &audiences,
        algorithms: &algorithms,
    };
    let claims = |extra: Value| {
        let mut claims =
            json!({"iss": issuer, "aud": "doorman-api", "sub": "alice", "exp": idp::now() + 300});
        claims
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        claims
    };

    let ok = verify(
        &idp::sign("idp-a", claims(json!({}))),
        &expect("/keys/idp-a"),
    )
    .await;
    assert_eq!(ok.unwrap()["sub"], "alice");
    for (token, why) in [
        (
            idp::sign("idp-a", claims(json!({"aud": "other"}))),
            "wrong audience",
        ),
        (
            idp::sign("idp-a", claims(json!({"iss": "https://evil.example.com"}))),
            "wrong issuer",
        ),
        (
            idp::sign("idp-a", claims(json!({"exp": idp::now() - 120}))),
            "expired",
        ),
        // Signed by a key the issuer does not publish.
        (idp::sign("idp-b", claims(json!({}))), "unknown key"),
    ] {
        assert!(
            verify(&token, &expect("/keys/idp-a")).await.is_err(),
            "{why}"
        );
    }
    // A key is only trusted from the configured JWKS URI.
    let token_b = idp::sign("idp-b", claims(json!({})));
    assert!(verify(&token_b, &expect("/keys/idp-b")).await.is_ok());
    // A failing JWKS endpoint with nothing cached fails closed; redirects are not followed.
    let token_a = idp::sign("idp-a", claims(json!({})));
    assert!(verify(&token_a, &expect("/down")).await.is_err());
    assert!(verify(&token_a, &expect("/redirect")).await.is_err());
}

fn code_for(claims: Value) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(claims.to_string())
}

fn location(response: &axum::response::Response) -> String {
    // A redirect, or the success page's `Refresh: 0;url=...`.
    let headers = response.headers();
    if let Some(to) = headers.get(http::header::LOCATION) {
        return to.to_str().unwrap_or_default().to_owned();
    }
    headers
        .get(http::header::REFRESH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once("url="))
        .map(|(_, to)| to.to_owned())
        .unwrap_or_default()
}

fn query_of(url: &str, name: &str) -> Option<String> {
    url::Url::parse(url)
        .unwrap()
        .query_pairs()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

#[tokio::test]
async fn oidc_sign_in_end_to_end() {
    // The child binds this port for its IdP; SSO config is read once per process.
    let port = std::env::var("SSO_TEST_IDP_PORT").ok();
    if port.is_none() {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port().to_string();
        drop(probe);
        let issuer = format!("http://127.0.0.1:{port}/realms/doorman");
        assert!(run_in_child(
            "oidc_sign_in_end_to_end",
            &[
                ("SSO_TEST_IDP_PORT", port.as_str()),
                ("DOORMAN_PUBLIC_URL", "http://127.0.0.1:3001"),
                ("DOORMAN_CONSOLE_URL", "http://127.0.0.1:3000"),
                ("SSO_OIDC_ISSUER", issuer.as_str()),
                ("SSO_OIDC_CLIENT_ID", "doorman-console"),
                (
                    "SSO_GROUP_MAP",
                    r#"{"idp-eng":["eng"],"idp-sales":["sales"]}"#
                ),
                (
                    "SSO_ROLE_MAP",
                    r#"[{"idp_group":"idp-admins","role":"admin"}]"#
                ),
                ("SSO_REQUIRED", "true"),
                ("SSO_BREAKGLASS_USERS", "admin"),
                ("SSO_LINK_BY_EMAIL", "true"),
            ],
        ));
        return;
    }
    let port = port.unwrap();
    let base = idp::start_on(
        tokio::net::TcpListener::bind(format!("127.0.0.1:{port}"))
            .await
            .unwrap(),
    )
    .await;
    let setup = setup(json!({})).await;
    let app = &setup.app;

    let start = |return_to: &'static str| {
        let app = app.clone();
        let base = base.clone();
        async move {
            let uri = format!("/sso/oidc/login?return_to={}", urlencoding(return_to));
            let response = call(&app, Method::GET, &uri, None, &[], None).await;
            assert_eq!(response.status(), StatusCode::FOUND);
            let to = location(&response);
            let flow = response
                .headers()
                .get(http::header::SET_COOKIE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_owned();
            assert!(
                flow.contains(&format!(
                    "doorman_sso_flow={}",
                    query_of(&to, "state").unwrap()
                )) && flow.contains("HttpOnly"),
                "{flow}"
            );
            assert!(
                to.starts_with(&format!("{base}/realms/doorman/auth?")),
                "{to}"
            );
            assert_eq!(
                query_of(&to, "code_challenge_method").as_deref(),
                Some("S256")
            );
            assert_eq!(
                query_of(&to, "redirect_uri").as_deref(),
                Some("http://127.0.0.1:3001/sso/oidc/callback")
            );
            (
                query_of(&to, "state").unwrap(),
                query_of(&to, "nonce").unwrap(),
            )
        }
    };
    let callback = |state: String, claims: Value| {
        let app = app.clone();
        async move {
            let uri = format!("/sso/oidc/callback?state={state}&code={}", code_for(claims));
            let cookie = format!("doorman_sso_flow={state}");
            call(&app, Method::GET, &uri, None, &[("cookie", &cookie)], None).await
        }
    };
    const REJECTED: &str = "http://127.0.0.1:3000/login?sso_error=SSO002";

    // A callback from a browser that did not start the flow is refused
    // (login CSRF), even with a valid state and code.
    let (state, nonce) = start("/").await;
    let uri = format!(
        "/sso/oidc/callback?state={state}&code={}",
        code_for(json!({"sub": "okta-mallory", "email": "mallory@example.com", "nonce": nonce}))
    );
    let response = call(app, Method::GET, &uri, None, &[], None).await;
    assert_eq!(location(&response), REJECTED);

    // New employee: created at first sign-in, mapped groups, default role,
    // session cookies set, back to the consent page they came from.
    let (state, nonce) = start("/oauth/consent?request=abc").await;
    let response = callback(state.clone(), json!({"sub": "okta-dana", "email": "dana@example.com",
        "email_verified": true, "preferred_username": "dana", "groups": ["idp-eng", "other"], "nonce": nonce})).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        location(&response),
        "http://127.0.0.1:3000/oauth/consent?request=abc"
    );
    let cookies: Vec<String> = response
        .headers()
        .get_all(http::header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_owned())
        .collect();
    assert!(
        cookies
            .iter()
            .any(|c| c.starts_with("access_token_cookie=")),
        "{cookies:?}"
    );
    let csrf = cookies
        .iter()
        .find_map(|c| c.strip_prefix("csrf_token="))
        .unwrap()
        .to_owned();
    let dana = setup
        .storage
        .find_one("users", &json!({"username": "dana"}))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(dana["groups"], json!(["eng"]));
    assert_eq!(dana["role"], "user");
    assert_eq!(dana["managed_by"], "sso");
    assert_eq!(dana["sso"]["provider"], "oidc");
    assert!(dana.get("password").is_none());
    // The session is a real console session: signed in, but not an admin.
    let session = (cookies.join("; "), csrf);
    let response = call(
        app,
        Method::GET,
        "/platform/sso/config",
        Some(&session),
        &[],
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    // The same state cannot be used twice.
    let response = callback(state, json!({"sub": "okta-dana", "nonce": nonce})).await;
    assert_eq!(location(&response), REJECTED);
    // A wrong nonce, a foreign audience or a made-up state are rejected.
    let (state, _) = start("/").await;
    assert_eq!(
        location(
            &callback(
                state,
                json!({"sub": "x", "email": "x@example.com", "nonce": "wrong"})
            )
            .await
        ),
        REJECTED
    );
    let (state, nonce) = start("/").await;
    assert_eq!(
        location(
            &callback(
                state,
                json!({"sub": "x", "aud": "other-app", "nonce": nonce})
            )
            .await
        ),
        REJECTED
    );
    assert_eq!(
        location(&callback("made-up".to_owned(), json!({"sub": "x"})).await),
        REJECTED
    );

    // An existing account is linked only when the IdP vouches for the email.
    let (state, nonce) = start("/").await;
    let response = callback(state, json!({"sub": "okta-alice", "email": "alice@example.com", "email_verified": false, "nonce": nonce})).await;
    assert_eq!(location(&response), REJECTED);
    let (state, nonce) = start("/").await;
    let response = callback(
        state,
        json!({"sub": "okta-alice", "email": "alice@example.com", "email_verified": true,
        "groups": ["idp-sales", "idp-admins"], "nonce": nonce}),
    )
    .await;
    assert_eq!(location(&response), "http://127.0.0.1:3000/");
    let alice = setup
        .storage
        .find_one("users", &json!({"username": "alice"}))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(alice["sso"]["subject"], "okta-alice");
    // Mapped groups replace mapped groups; admin only through SSO_ROLE_MAP.
    assert_eq!(alice["groups"], json!(["sales"]));
    assert_eq!(alice["role"], "admin");
    // Leaving the IdP admin group removes admin at the next sign-in.
    let (state, nonce) = start("/").await;
    callback(state, json!({"sub": "okta-alice", "email": "alice@example.com", "groups": ["idp-eng"], "nonce": nonce})).await;
    let alice = setup
        .storage
        .find_one("users", &json!({"username": "alice"}))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(alice["role"], "user");
    assert_eq!(alice["groups"], json!(["eng"]));

    // A privileged or break-glass account is never linked by email.
    let (state, nonce) = start("/").await;
    let response = callback(state, json!({"sub": "okta-admin", "email": "admin@doorman.dev", "email_verified": true, "nonce": nonce})).await;
    assert_eq!(location(&response), REJECTED);
    let admin = setup
        .storage
        .find_one("users", &json!({"email": "admin@doorman.dev"}))
        .await
        .unwrap()
        .unwrap();
    assert!(admin.get("sso_key").is_none());
    // Entra group overage: membership unknown, so nothing changes.
    let (state, nonce) = start("/").await;
    let response = callback(
        state,
        json!({"sub": "okta-alice", "email": "alice@example.com",
        "_claim_names": {"groups": "src1"}, "nonce": nonce}),
    )
    .await;
    assert_eq!(location(&response), REJECTED);
    let alice = setup
        .storage
        .find_one("users", &json!({"username": "alice"}))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(alice["groups"], json!(["eng"]));

    // A disabled account cannot sign in through SSO.
    setup
        .storage
        .update_one(
            "users",
            &json!({"username": "dana"}),
            &json!({"active": false}),
        )
        .await
        .unwrap();
    let (state, nonce) = start("/").await;
    let response = callback(state, json!({"sub": "okta-dana", "nonce": nonce})).await;
    assert_eq!(
        location(&response),
        "http://127.0.0.1:3000/login?sso_error=AUTH007"
    );

    // SSO required: password login refused except for break-glass accounts.
    let response = call(
        app,
        Method::POST,
        "/platform/authorization",
        None,
        &[],
        Some((
            "application/json",
            json!({"email": "bob@example.com", "password": ADMIN_PASSWORD}).to_string(),
        )),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(json_of(response).await.to_string().contains("SSO003"));
    admin_session(app).await;

    // An unsafe return_to falls back to the console root.
    let response = call(
        app,
        Method::GET,
        "/sso/oidc/login?return_to=https://evil.example.com",
        None,
        &[],
        None,
    )
    .await;
    let state = query_of(&location(&response), "state").unwrap();
    let nonce = query_of(&location(&response), "nonce").unwrap();
    let response = callback(state, json!({"sub": "okta-bob", "email": "bob-new@example.com", "email_verified": true, "nonce": nonce})).await;
    assert_eq!(location(&response), "http://127.0.0.1:3000/");
}

fn urlencoding(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}
