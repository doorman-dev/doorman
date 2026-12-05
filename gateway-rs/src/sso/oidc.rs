//! OIDC discovery, JWKS fetch/cache and IdP JWT verification. Shared by
//! console OIDC sign-in (C2) and MIG-062 API JWT checks (C4).
//!
//! Fetches are restricted: https (http only on loopback), no redirects, a
//! 5 s timeout and a 512 KiB body cap. Keys are cached for an hour; an
//! unknown `kid` triggers at most one refetch a minute; while the IdP is down
//! cached keys stay usable for 24 h, then verification fails closed.

use std::{
    collections::HashMap,
    str::FromStr,
    sync::{Mutex, OnceLock},
    time::Duration,
};

use jsonwebtoken::{
    Algorithm, DecodingKey, Validation, decode, decode_header,
    jwk::{Jwk, JwkSet},
};
use serde_json::{Map, Value};

use crate::oauth::url_problem;

pub const FRESH_SECONDS: u64 = 3_600;
pub const REFETCH_MIN_SECONDS: u64 = 60;
pub const MAX_STALE_SECONDS: u64 = 86_400;
pub const LEEWAY_SECONDS: u64 = 60;
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_BODY_BYTES: usize = 512 * 1024;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

fn client() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(FETCH_TIMEOUT)
            .build()
            .expect("OIDC HTTP client")
    })
}

/// GET a document from an IdP under the fetch restrictions above.
async fn fetch_bytes(url: &str, accept: &str) -> Result<Vec<u8>, String> {
    if let Some(problem) = url_problem(url) {
        return Err(format!("{url} {problem}"));
    }
    let mut response = client()
        .get(url)
        .header(http::header::ACCEPT, accept)
        .send()
        .await
        .map_err(|err| format!("{url} could not be fetched: {}", err.without_url()))?;
    if !response.status().is_success() {
        return Err(format!(
            "{url} answered HTTP {}",
            response.status().as_u16()
        ));
    }
    if response
        .content_length()
        .is_some_and(|length| length as usize > MAX_BODY_BYTES)
    {
        return Err(format!("{url} is larger than {MAX_BODY_BYTES} bytes"));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|err| format!("{url} could not be read: {}", err.without_url()))?
    {
        body.extend_from_slice(&chunk);
        if body.len() > MAX_BODY_BYTES {
            return Err(format!("{url} is larger than {MAX_BODY_BYTES} bytes"));
        }
    }
    Ok(body)
}

/// GET a JSON document from an IdP under the fetch restrictions above.
pub async fn fetch_json(url: &str) -> Result<Value, String> {
    let body = fetch_bytes(url, "application/json").await?;
    serde_json::from_slice(&body).map_err(|_| format!("{url} did not return JSON"))
}

/// GET a text document (SAML metadata) under the same restrictions.
pub async fn fetch_text(url: &str) -> Result<String, String> {
    let body = fetch_bytes(
        url,
        "application/samlmetadata+xml, application/xml, text/xml",
    )
    .await?;
    String::from_utf8(body).map_err(|_| format!("{url} did not return UTF-8 text"))
}

/// POST a form to an IdP endpoint (the token exchange) under the same
/// restrictions as [`fetch_json`]; `basic` is client_secret_basic auth.
pub async fn post_form_json(
    url: &str,
    form: &[(&str, &str)],
    basic: Option<(&str, &str)>,
) -> Result<Value, String> {
    if let Some(problem) = url_problem(url) {
        return Err(format!("{url} {problem}"));
    }
    let mut request = client()
        .post(url)
        .header(http::header::ACCEPT, "application/json")
        .form(form);
    if let Some((user, password)) = basic {
        request = request.basic_auth(user, Some(password));
    }
    let mut response = request
        .send()
        .await
        .map_err(|err| format!("{url} could not be reached: {}", err.without_url()))?;
    let status = response.status();
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|err| format!("{url} could not be read: {}", err.without_url()))?
    {
        body.extend_from_slice(&chunk);
        if body.len() > MAX_BODY_BYTES {
            return Err(format!("{url} is larger than {MAX_BODY_BYTES} bytes"));
        }
    }
    let value: Value =
        serde_json::from_slice(&body).map_err(|_| format!("{url} did not return JSON"))?;
    if !status.is_success() {
        return Err(format!(
            "{url} answered HTTP {}: {}",
            status.as_u16(),
            value
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("error")
        ));
    }
    Ok(value)
}

/// The parts of an OpenID Provider configuration Doorman uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Discovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
}

struct Cached<T> {
    value: T,
    fetched_at: u64,
}

fn discovery_cache() -> &'static Mutex<HashMap<String, Cached<Discovery>>> {
    static CACHE: OnceLock<Mutex<HashMap<String, Cached<Discovery>>>> = OnceLock::new();
    CACHE.get_or_init(Default::default)
}

/// `{issuer}/.well-known/openid-configuration`, cached for an hour. The
/// document's `issuer` must equal the configured one exactly (OIDC Discovery §4.3).
pub async fn discover(issuer: &str) -> Result<Discovery, String> {
    let issuer = issuer.trim_end_matches('/');
    if let Some(cached) = discovery_cache().lock().unwrap().get(issuer)
        && now().saturating_sub(cached.fetched_at) < FRESH_SECONDS
    {
        return Ok(cached.value.clone());
    }
    let document = fetch_json(&format!("{issuer}/.well-known/openid-configuration")).await;
    let document = match document {
        Ok(document) => document,
        Err(err) => {
            // An IdP outage keeps a recently discovered configuration usable.
            if let Some(cached) = discovery_cache().lock().unwrap().get(issuer)
                && now().saturating_sub(cached.fetched_at) < MAX_STALE_SECONDS
            {
                return Ok(cached.value.clone());
            }
            return Err(err);
        }
    };
    let discovery = parse_discovery(issuer, &document)?;
    discovery_cache().lock().unwrap().insert(
        issuer.to_owned(),
        Cached {
            value: discovery.clone(),
            fetched_at: now(),
        },
    );
    Ok(discovery)
}

fn parse_discovery(issuer: &str, document: &Value) -> Result<Discovery, String> {
    let field = |name: &str| -> Result<String, String> {
        let value = document
            .get(name)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("discovery document has no {name}"))?;
        if let Some(problem) = url_problem(value) {
            return Err(format!("discovery {name} {problem}"));
        }
        Ok(value.to_owned())
    };
    let advertised = document
        .get("issuer")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim_end_matches('/');
    if advertised != issuer {
        return Err(format!(
            "discovery issuer {advertised:?} does not match {issuer:?}"
        ));
    }
    Ok(Discovery {
        issuer: issuer.to_owned(),
        authorization_endpoint: field("authorization_endpoint")?,
        token_endpoint: field("token_endpoint")?,
        jwks_uri: field("jwks_uri")?,
    })
}

#[derive(Default)]
struct JwksEntry {
    keys: Vec<Jwk>,
    fetched_at: u64,
    attempted_at: u64,
    last_error: Option<String>,
}

fn jwks_cache() -> &'static Mutex<HashMap<String, JwksEntry>> {
    static CACHE: OnceLock<Mutex<HashMap<String, JwksEntry>>> = OnceLock::new();
    CACHE.get_or_init(Default::default)
}

#[derive(Debug, PartialEq, Eq)]
enum Plan {
    Use,
    Refetch,
}

/// Whether the cached set can answer for `kid` now, or should be fetched again.
fn plan(entry: Option<&JwksEntry>, kid: Option<&str>, now: u64) -> Plan {
    let Some(entry) = entry.filter(|entry| entry.fetched_at > 0) else {
        return Plan::Refetch;
    };
    let age = now.saturating_sub(entry.fetched_at);
    let since_attempt = now.saturating_sub(entry.attempted_at);
    if age >= FRESH_SECONDS && since_attempt >= REFETCH_MIN_SECONDS {
        return Plan::Refetch;
    }
    if find_key(&entry.keys, kid).is_none() && since_attempt >= REFETCH_MIN_SECONDS {
        return Plan::Refetch;
    }
    Plan::Use
}

fn find_key<'a>(keys: &'a [Jwk], kid: Option<&str>) -> Option<&'a Jwk> {
    match kid {
        Some(kid) => keys
            .iter()
            .find(|key| key.common.key_id.as_deref() == Some(kid)),
        // A token without a kid is only accepted when the set has one key.
        None if keys.len() == 1 => keys.first(),
        None => None,
    }
}

/// Why an IdP JWT was not accepted. API JWTs map these to the Python parity
/// codes: `Unavailable` → 503 GTW015, `Audience` → 401 GTW017, else 401.
#[derive(Debug, PartialEq, Eq)]
pub enum VerifyError {
    /// The issuer's keys cannot be fetched (or are past the 24 h stale limit).
    Unavailable(String),
    /// `aud` is not one of the expected audiences.
    Audience(String),
    /// Anything else wrong with the token.
    Invalid(String),
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable(reason) => write!(f, "keys unavailable: {reason}"),
            Self::Audience(reason) | Self::Invalid(reason) => f.write_str(reason),
        }
    }
}

/// The key for `kid` from `jwks_uri`, refetching under the cache rules.
pub async fn key_for(jwks_uri: &str, kid: Option<&str>) -> Result<Jwk, VerifyError> {
    let current = now();
    let needs_fetch = {
        let cache = jwks_cache().lock().unwrap();
        plan(cache.get(jwks_uri), kid, current) == Plan::Refetch
    };
    if needs_fetch {
        let fetched = fetch_json(jwks_uri).await.and_then(|document| {
            serde_json::from_value::<JwkSet>(document)
                .map_err(|_| format!("{jwks_uri} is not a JWK set"))
        });
        let mut cache = jwks_cache().lock().unwrap();
        let entry = cache.entry(jwks_uri.to_owned()).or_default();
        entry.attempted_at = current;
        match fetched {
            Ok(set) => {
                entry.keys = set.keys;
                entry.fetched_at = current;
                entry.last_error = None;
            }
            Err(err) => entry.last_error = Some(err),
        }
    }
    let cache = jwks_cache().lock().unwrap();
    let Some(entry) = cache.get(jwks_uri).filter(|entry| entry.fetched_at > 0) else {
        return Err(VerifyError::Unavailable(
            cache
                .get(jwks_uri)
                .and_then(|entry| entry.last_error.clone())
                .unwrap_or_else(|| format!("no keys from {jwks_uri}")),
        ));
    };
    if current.saturating_sub(entry.fetched_at) >= MAX_STALE_SECONDS {
        return Err(VerifyError::Unavailable(format!(
            "keys from {jwks_uri} are older than 24 h and cannot be refreshed: {}",
            entry.last_error.as_deref().unwrap_or("unknown error")
        )));
    }
    find_key(&entry.keys, kid)
        .cloned()
        .ok_or_else(|| VerifyError::Invalid(format!("no key {kid:?} in {jwks_uri}")))
}

/// Last successful fetch and last error for a JWKS URI (the SSO config view).
pub fn jwks_health(jwks_uri: &str) -> (Option<u64>, Option<String>) {
    let cache = jwks_cache().lock().unwrap();
    cache.get(jwks_uri).map_or((None, None), |entry| {
        (
            (entry.fetched_at > 0).then_some(entry.fetched_at),
            entry.last_error.clone(),
        )
    })
}

/// The JWKS URI an earlier discovery resolved for `issuer`, from the cache
/// only (the SSO config view must not trigger fetches).
pub fn cached_jwks_uri(issuer: &str) -> Option<String> {
    discovery_cache()
        .lock()
        .unwrap()
        .get(issuer)
        .map(|cached| cached.value.jwks_uri.clone())
}

/// What a token must satisfy.
pub struct Expectations<'a> {
    pub issuer: &'a str,
    pub jwks_uri: &'a str,
    pub audiences: &'a [String],
    pub algorithms: &'a [String],
}

/// Verify an IdP-signed JWT: allowed asymmetric algorithm, a key from the
/// issuer's JWKS, `iss`, `aud` and `exp` required, 60 s clock leeway.
pub async fn verify(
    token: &str,
    expect: &Expectations<'_>,
) -> Result<Map<String, Value>, VerifyError> {
    let invalid = |reason: &str| VerifyError::Invalid(reason.to_owned());
    let header = decode_header(token).map_err(|_| invalid("malformed token"))?;
    let algorithm = header.alg;
    if matches!(
        algorithm,
        Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512
    ) || !expect
        .algorithms
        .iter()
        .filter_map(|name| Algorithm::from_str(name).ok())
        .any(|allowed| allowed == algorithm)
    {
        return Err(VerifyError::Invalid(format!(
            "algorithm {algorithm:?} is not allowed"
        )));
    }
    let jwk = key_for(expect.jwks_uri, header.kid.as_deref()).await?;
    if let Some(key_algorithm) = jwk.common.key_algorithm
        && format!("{key_algorithm:?}") != format!("{algorithm:?}")
    {
        return Err(invalid("token algorithm does not match the key"));
    }
    let key = DecodingKey::from_jwk(&jwk).map_err(|_| invalid("unusable JWK"))?;
    let mut validation = Validation::new(algorithm);
    validation.leeway = LEEWAY_SECONDS;
    validation.set_issuer(&[expect.issuer]);
    validation.set_audience(expect.audiences);
    validation.set_required_spec_claims(&["exp", "iss", "aud"]);
    decode::<Map<String, Value>>(token, &key, &validation)
        .map(|data| data.claims)
        .map_err(|err| match err.kind() {
            jsonwebtoken::errors::ErrorKind::InvalidAudience => {
                VerifyError::Audience("token audience is not accepted".to_owned())
            }
            _ => VerifyError::Invalid(format!("token rejected: {err}")),
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn jwk(kid: &str) -> Jwk {
        serde_json::from_value(json!({
            "kty": "RSA", "kid": kid, "alg": "RS256", "use": "sig",
            "n": "sXchDaQebHnPiGvyDOAT4saGEUetSyo9MKLOoWFsueri23bOdgWp4Dy1WlUzewbgBHod5pcM9H95GQRV3JDXboIRROSBigeC5yjU1hGzHHyXss8UDprecbAYxknTcQkhslANGRUZmdTOQ5qTRsLAt6BTYuyvVRdhS8exSZEy_c4gs_7svlJJQ4H9_NxsiIoLwAEk7-Q3UXERGYw_75IDrGA84-lA_-Ct4eTlXHBIY2EaV7t7LjJaynVJCpkv4LKjTTAumiGUIuQhrNhZLuF_RJLqHpM2kgWFLU7-VTdL1VbC2tejvcI2BlMkEpk1BzBZI0KQB0GaDWFLN-aEAw3vRw",
            "e": "AQAB"
        }))
        .unwrap()
    }

    fn entry(fetched_at: u64, attempted_at: u64) -> JwksEntry {
        JwksEntry {
            keys: vec![jwk("k1")],
            fetched_at,
            attempted_at,
            last_error: None,
        }
    }

    #[test]
    fn cache_plan() {
        let t = 1_000_000;
        assert_eq!(plan(None, Some("k1"), t), Plan::Refetch);
        assert_eq!(plan(Some(&entry(t - 10, t - 10)), Some("k1"), t), Plan::Use);
        // Unknown kid: refetch, but at most once a minute.
        assert_eq!(plan(Some(&entry(t - 10, t - 10)), Some("k2"), t), Plan::Use);
        assert_eq!(
            plan(Some(&entry(t - 120, t - 120)), Some("k2"), t),
            Plan::Refetch
        );
        // Stale after an hour.
        assert_eq!(
            plan(Some(&entry(t - 4_000, t - 4_000)), Some("k1"), t),
            Plan::Refetch
        );
        assert_eq!(
            plan(Some(&entry(t - 4_000, t - 5)), Some("k1"), t),
            Plan::Use
        );
    }

    #[test]
    fn kidless_token_needs_a_single_key() {
        assert!(find_key(&[jwk("a")], None).is_some());
        assert!(find_key(&[jwk("a"), jwk("b")], None).is_none());
        assert!(find_key(&[jwk("a"), jwk("b")], Some("b")).is_some());
    }

    #[test]
    fn discovery_issuer_must_match() {
        let document = json!({
            "issuer": "https://idp.example.com",
            "authorization_endpoint": "https://idp.example.com/auth",
            "token_endpoint": "https://idp.example.com/token",
            "jwks_uri": "https://idp.example.com/keys"
        });
        assert!(parse_discovery("https://idp.example.com", &document).is_ok());
        assert!(parse_discovery("https://other.example.com", &document).is_err());
        let mut bad = document.clone();
        bad["jwks_uri"] = json!("http://idp.example.com/keys");
        assert!(parse_discovery("https://idp.example.com", &bad).is_err());
    }

    #[tokio::test]
    async fn hs_and_unlisted_algorithms_are_refused() {
        let token = jsonwebtoken::encode(
            &jsonwebtoken::Header::default(),
            &json!({"iss": "https://idp.example.com", "aud": "a", "exp": now() + 60}),
            &jsonwebtoken::EncodingKey::from_secret(b"shared-secret"),
        )
        .unwrap();
        let expect = Expectations {
            issuer: "https://idp.example.com",
            jwks_uri: "https://idp.example.com/keys",
            audiences: &["a".to_owned()],
            algorithms: &["RS256".to_owned(), "HS256".to_owned()],
        };
        let err = verify(&token, &expect).await.unwrap_err();
        assert!(err.to_string().contains("not allowed"), "{err}");
    }
}
