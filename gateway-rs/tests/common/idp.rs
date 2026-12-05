//! A loopback IdP for the SSO tests: JWKS documents from `tests/fixtures/sso`, and tokens
//! signed with the matching throwaway keys.
use axum::{Router, extract::Path, http::StatusCode, routing::get};
use serde_json::{Value, json};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/sso");

/// How many JWKS documents `/keys/{kid}` has served (one test per process).
pub static KEY_FETCHES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

pub fn jwks(kid: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(format!("{FIXTURES}/{kid}.jwks.json")).unwrap())
        .unwrap()
}

pub fn sign(kid: &str, claims: Value) -> String {
    let pem = std::fs::read(format!("{FIXTURES}/{kid}.pem")).unwrap();
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
    header.kid = Some(kid.to_owned());
    jsonwebtoken::encode(
        &header,
        &claims,
        &jsonwebtoken::EncodingKey::from_rsa_pem(&pem).unwrap(),
    )
    .unwrap()
}

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Token endpoint: the code is base64url JSON claims (the test picks
/// them); they come back as an ID token signed with `idp-a`, after the
/// PKCE verifier and redirect URI are checked to be present.
async fn token(
    axum::extract::State(base): axum::extract::State<String>,
    axum::Form(form): axum::Form<std::collections::HashMap<String, String>>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    use base64::Engine;
    if form.get("grant_type").map(String::as_str) != Some("authorization_code")
        || form.get("code_verifier").is_none_or(|v| v.len() < 43)
        || form
            .get("redirect_uri")
            .is_none_or(|v| !v.ends_with("/sso/oidc/callback"))
    {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({"error": "invalid_grant"})),
        )
            .into_response();
    }
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(form.get("code").cloned().unwrap_or_default())
        .unwrap_or_default();
    let mut claims: Value = serde_json::from_slice(&raw).unwrap_or(json!({}));
    let defaults = json!({"iss": format!("{base}/realms/doorman"), "aud": "doorman-console", "exp": now() + 300});
    for (key, value) in defaults.as_object().unwrap() {
        if claims.get(key).is_none() {
            claims[key] = value.clone();
        }
    }
    axum::Json(json!({"id_token": sign("idp-a", claims), "token_type": "Bearer"})).into_response()
}

#[allow(dead_code)]
pub async fn start() -> String {
    start_on(tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap()).await
}

/// Serves `/keys/{kid}` (that key's JWKS), `/down` (HTTP 500),
/// `/redirect` (302 to `/keys/idp-a`), discovery and a token endpoint
/// under `/realms/doorman`. Returns the base URL.
pub async fn start_on(listener: tokio::net::TcpListener) -> String {
    let router = Router::new()
        .route(
            "/keys/{kid}",
            get(|Path(kid): Path<String>| async move {
                KEY_FETCHES.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                axum::Json(jwks(&kid))
            }),
        )
        .route("/down", get(|| async { StatusCode::INTERNAL_SERVER_ERROR }))
        .route(
            "/redirect",
            get(|| async { axum::response::Redirect::temporary("/keys/idp-a") }),
        )
        .route(
            "/realms/doorman/.well-known/openid-configuration",
            get(
                |axum::extract::State(base): axum::extract::State<String>| async move {
                    axum::Json(json!({
                        "issuer": format!("{base}/realms/doorman"),
                        "authorization_endpoint": format!("{base}/realms/doorman/auth"),
                        "token_endpoint": format!("{base}/realms/doorman/token"),
                        "jwks_uri": format!("{base}/keys/idp-a"),
                    }))
                },
            ),
        );
    let router = router.route("/realms/doorman/token", axum::routing::post(token));
    let base = format!("http://{}", listener.local_addr().unwrap());
    let router = router.with_state(base.clone());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    base
}
