//! Doorman as an OAuth 2.1 authorization server for MCP clients (step 8).
//! On only when `DOORMAN_PUBLIC_URL` is set; that URL is the issuer.

pub mod console;
pub mod server;

use std::sync::OnceLock;

use serde_json::{Value, json};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OauthConfig {
    /// Issuer and base of every OAuth and MCP URL Doorman advertises.
    pub public_url: Option<String>,
    /// Where the consent page lives (the web console). Defaults to `public_url`.
    pub console_url: Option<String>,
    /// Why OAuth is off, when it is.
    pub problem: Option<String>,
}

impl OauthConfig {
    pub fn from_env() -> Self {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Self {
        let read = |name: &str| {
            lookup(name)
                .map(|value| value.trim().trim_end_matches('/').to_owned())
                .filter(|value| !value.is_empty())
        };
        let Some(public_url) = read("DOORMAN_PUBLIC_URL") else {
            return Self {
                problem: Some("DOORMAN_PUBLIC_URL is not set".to_owned()),
                ..Self::default()
            };
        };
        let console_url = read("DOORMAN_CONSOLE_URL").unwrap_or_else(|| public_url.clone());
        for (name, value) in [
            ("DOORMAN_PUBLIC_URL", &public_url),
            ("DOORMAN_CONSOLE_URL", &console_url),
        ] {
            if let Some(problem) = url_problem(value) {
                return Self {
                    problem: Some(format!("{name} {problem}")),
                    ..Self::default()
                };
            }
        }
        Self {
            public_url: Some(public_url),
            console_url: Some(console_url),
            problem: None,
        }
    }

    pub fn enabled(&self) -> bool {
        self.public_url.is_some()
    }

    pub fn issuer(&self) -> Option<&str> {
        self.public_url.as_deref()
    }
}

/// An absolute https URL (http only for loopback) with no query or fragment.
pub(crate) fn url_problem(value: &str) -> Option<&'static str> {
    let Ok(url) = url::Url::parse(value) else {
        return Some("is not a valid URL");
    };
    let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if !(url.scheme() == "https" || url.scheme() == "http" && loopback) {
        return Some("must use https (http is allowed only for localhost)");
    }
    if url.query().is_some() || url.fragment().is_some() || !url.username().is_empty() {
        return Some("must not contain credentials, a query or a fragment");
    }
    None
}

pub fn config() -> &'static OauthConfig {
    static CONFIG: OnceLock<OauthConfig> = OnceLock::new();
    CONFIG.get_or_init(OauthConfig::from_env)
}

/// `GET /platform/ai/mcp/status`.
pub fn status() -> Value {
    let config = config();
    json!({
        "oauth": {
            "enabled": config.enabled(),
            "reason": config.problem,
            "issuer": config.issuer(),
            "console_url": config.console_url,
            "metadata_url": config
                .issuer()
                .map(|issuer| format!("{issuer}/.well-known/oauth-authorization-server")),
        },
        "mcp_path_prefix": "/api/mcp",
        "upstream_auth_header_default": crate::ai::mcp::DEFAULT_UPSTREAM_AUTH_HEADER,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(pairs: &[(&str, &str)]) -> OauthConfig {
        let pairs: Vec<(String, String)> = pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect();
        OauthConfig::from_lookup(|name| {
            pairs
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.clone())
        })
    }

    #[test]
    fn public_url_rules() {
        assert_eq!(
            with(&[]).problem.as_deref(),
            Some("DOORMAN_PUBLIC_URL is not set")
        );
        let config = with(&[("DOORMAN_PUBLIC_URL", "https://doorman.example.com/")]);
        assert_eq!(config.issuer(), Some("https://doorman.example.com"));
        assert_eq!(
            config.console_url.as_deref(),
            Some("https://doorman.example.com")
        );
        assert!(with(&[("DOORMAN_PUBLIC_URL", "http://127.0.0.1:3001")]).enabled());
        assert!(!with(&[("DOORMAN_PUBLIC_URL", "http://doorman.example.com")]).enabled());
        assert!(!with(&[("DOORMAN_PUBLIC_URL", "https://doorman.example.com/?a=1")]).enabled());
        let split = with(&[
            ("DOORMAN_PUBLIC_URL", "https://gw.example.com"),
            ("DOORMAN_CONSOLE_URL", "https://console.example.com"),
        ]);
        assert_eq!(
            split.console_url.as_deref(),
            Some("https://console.example.com")
        );
    }
}
