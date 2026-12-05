//! Console single sign-on (OIDC + SAML), SCIM provisioning and IdP-verified
//! API JWTs (step 9). Configured only through environment variables; an
//! invalid configuration stops the gateway at startup.

pub mod identity;
pub mod jwt;
pub mod oidc;
pub mod saml;
pub mod web;

use std::{collections::BTreeMap, sync::OnceLock};

use serde::Deserialize;
use serde_json::{Value, json};

use crate::oauth::{OauthConfig, url_problem};

pub const DEFAULT_OIDC_SCOPES: &str = "openid email profile";
pub const DEFAULT_GROUPS_CLAIM: &str = "groups";
pub const DEFAULT_ROLE: &str = "user";
/// Roles that may never be handed out without an explicit `SSO_ROLE_MAP` entry.
const ADMIN_ROLES: &[&str] = &["admin"];
/// Asymmetric algorithms accepted for IdP-signed JWTs; HS* and `none` never are.
pub(crate) const JWKS_ALGORITHMS: &[&str] = &[
    "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "EdDSA",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcSettings {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub scopes: String,
    pub groups_claim: String,
    pub display_name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SamlMetadata {
    Url(String),
    File(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SamlSettings {
    pub metadata: SamlMetadata,
    pub sp_entity_id: String,
    pub email_attribute: Option<String>,
    pub groups_attribute: String,
    pub display_name: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct RoleRule {
    pub idp_group: String,
    pub role: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct JwtIssuer {
    pub issuer: String,
    #[serde(default)]
    pub jwks_uri: Option<String>,
    pub audiences: Vec<String>,
    #[serde(default = "default_algorithms")]
    pub algorithms: Vec<String>,
    #[serde(default = "default_username_claim")]
    pub username_claim: String,
    #[serde(default)]
    pub groups_claim: Option<String>,
}

fn default_algorithms() -> Vec<String> {
    vec!["RS256".to_owned()]
}

fn default_username_claim() -> String {
    "sub".to_owned()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SsoConfig {
    /// `DOORMAN_PUBLIC_URL`; required when OIDC, SAML or SCIM is on.
    pub public_url: Option<String>,
    pub console_url: Option<String>,
    pub oidc: Option<OidcSettings>,
    pub saml: Option<SamlSettings>,
    pub group_map: BTreeMap<String, Vec<String>>,
    pub role_map: Vec<RoleRule>,
    pub default_role: String,
    pub jit: bool,
    pub link_by_email: bool,
    pub required: bool,
    pub breakglass_users: Vec<String>,
    /// `hash_key(SCIM_TOKEN)`; the raw token is never kept.
    pub scim_token_hash: Option<String>,
    pub jwt_issuers: Vec<JwtIssuer>,
}

impl Default for SsoConfig {
    fn default() -> Self {
        Self {
            public_url: None,
            console_url: None,
            oidc: None,
            saml: None,
            group_map: BTreeMap::new(),
            role_map: Vec::new(),
            default_role: DEFAULT_ROLE.to_owned(),
            jit: true,
            link_by_email: false,
            required: false,
            breakglass_users: Vec::new(),
            scim_token_hash: None,
            jwt_issuers: Vec::new(),
        }
    }
}

fn parse_bool(name: &str, value: Option<String>, default: bool) -> Result<bool, String> {
    match value.as_deref().map(str::to_ascii_lowercase).as_deref() {
        None => Ok(default),
        Some("1" | "true" | "yes" | "on") => Ok(true),
        Some("0" | "false" | "no" | "off") => Ok(false),
        Some(_) => Err(format!("{name} must be true or false")),
    }
}

fn check_url(name: &str, value: &str) -> Result<(), String> {
    match url_problem(value) {
        Some(problem) => Err(format!("{name} {problem}")),
        None => Ok(()),
    }
}

impl SsoConfig {
    pub fn from_env() -> Result<Self, String> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let read = |name: &str| {
            lookup(name)
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
        };
        let oauth = OauthConfig::from_lookup(&lookup);
        let mut config = Self {
            public_url: oauth.public_url.clone(),
            console_url: oauth.console_url.clone(),
            ..Self::default()
        };

        if let Some(issuer) = read("SSO_OIDC_ISSUER") {
            let issuer = issuer.trim_end_matches('/').to_owned();
            check_url("SSO_OIDC_ISSUER", &issuer)?;
            let client_id = read("SSO_OIDC_CLIENT_ID")
                .ok_or("SSO_OIDC_CLIENT_ID is required when SSO_OIDC_ISSUER is set")?;
            let scopes = read("SSO_OIDC_SCOPES").unwrap_or_else(|| DEFAULT_OIDC_SCOPES.to_owned());
            if !scopes.split_whitespace().any(|scope| scope == "openid") {
                return Err("SSO_OIDC_SCOPES must include openid".to_owned());
            }
            config.oidc = Some(OidcSettings {
                issuer,
                client_id,
                client_secret: read("SSO_OIDC_CLIENT_SECRET"),
                scopes,
                groups_claim: read("SSO_OIDC_GROUPS_CLAIM")
                    .unwrap_or_else(|| DEFAULT_GROUPS_CLAIM.to_owned()),
                display_name: read("SSO_OIDC_DISPLAY_NAME").unwrap_or_else(|| "SSO".to_owned()),
            });
        } else if read("SSO_OIDC_CLIENT_ID").is_some() {
            return Err("SSO_OIDC_ISSUER is required when SSO_OIDC_CLIENT_ID is set".to_owned());
        }

        let metadata = match (
            read("SSO_SAML_IDP_METADATA_URL"),
            read("SSO_SAML_IDP_METADATA_FILE"),
        ) {
            (Some(_), Some(_)) => {
                return Err(
                    "set only one of SSO_SAML_IDP_METADATA_URL and SSO_SAML_IDP_METADATA_FILE"
                        .to_owned(),
                );
            }
            (Some(url), None) => {
                check_url("SSO_SAML_IDP_METADATA_URL", &url)?;
                Some(SamlMetadata::Url(url))
            }
            (None, Some(path)) => Some(SamlMetadata::File(path)),
            (None, None) => None,
        };
        if let Some(metadata) = metadata {
            let public = config.public_url.as_deref().ok_or_else(|| {
                format!(
                    "SAML sign-in needs DOORMAN_PUBLIC_URL ({})",
                    oauth.problem.as_deref().unwrap_or("not set")
                )
            })?;
            config.saml = Some(SamlSettings {
                metadata,
                sp_entity_id: read("SSO_SAML_SP_ENTITY_ID")
                    .unwrap_or_else(|| format!("{public}/sso/saml/metadata")),
                email_attribute: read("SSO_SAML_EMAIL_ATTRIBUTE"),
                groups_attribute: read("SSO_SAML_GROUPS_ATTRIBUTE")
                    .unwrap_or_else(|| DEFAULT_GROUPS_CLAIM.to_owned()),
                display_name: read("SSO_SAML_DISPLAY_NAME").unwrap_or_else(|| "SAML".to_owned()),
            });
        }
        if config.oidc.is_some() && config.public_url.is_none() {
            return Err(format!(
                "OIDC sign-in needs DOORMAN_PUBLIC_URL ({})",
                oauth.problem.as_deref().unwrap_or("not set")
            ));
        }

        if let Some(raw) = read("SSO_GROUP_MAP") {
            config.group_map = serde_json::from_str(&raw).map_err(|_| {
                "SSO_GROUP_MAP must be a JSON object of IdP group to a list of Doorman groups"
                    .to_owned()
            })?;
        }
        if let Some(raw) = read("SSO_ROLE_MAP") {
            config.role_map = serde_json::from_str(&raw).map_err(|_| {
                "SSO_ROLE_MAP must be a JSON list of {\"idp_group\", \"role\"}".to_owned()
            })?;
        }
        if let Some(role) = read("SSO_DEFAULT_ROLE") {
            config.default_role = role;
        }
        if ADMIN_ROLES.contains(&config.default_role.as_str()) {
            return Err(
                "SSO_DEFAULT_ROLE must not be an admin role; grant admin through SSO_ROLE_MAP"
                    .to_owned(),
            );
        }
        config.jit = parse_bool("SSO_JIT", read("SSO_JIT"), true)?;
        config.link_by_email = parse_bool("SSO_LINK_BY_EMAIL", read("SSO_LINK_BY_EMAIL"), false)?;
        config.required = parse_bool("SSO_REQUIRED", read("SSO_REQUIRED"), false)?;
        config.breakglass_users = read("SSO_BREAKGLASS_USERS")
            .map(|raw| {
                raw.split(',')
                    .map(str::trim)
                    .filter(|name| !name.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        if config.required && !config.sign_in_enabled() {
            return Err("SSO_REQUIRED needs SSO_OIDC_ISSUER or SAML metadata".to_owned());
        }

        if let Some(token) = read("SCIM_TOKEN") {
            if token.len() < 32 {
                return Err("SCIM_TOKEN must be at least 32 characters".to_owned());
            }
            if config.public_url.is_none() {
                return Err("SCIM needs DOORMAN_PUBLIC_URL".to_owned());
            }
            config.scim_token_hash = Some(crate::ai::keys::hash_key(&token));
        }

        if let Some(raw) = read("JWT_OIDC_ISSUERS") {
            config.jwt_issuers = serde_json::from_str(&raw).map_err(|err| {
                format!("JWT_OIDC_ISSUERS must be a JSON list of issuers ({err})")
            })?;
            for entry in &mut config.jwt_issuers {
                entry.issuer = entry.issuer.trim_end_matches('/').to_owned();
                check_url("JWT_OIDC_ISSUERS issuer", &entry.issuer)?;
                if let Some(uri) = &entry.jwks_uri {
                    check_url("JWT_OIDC_ISSUERS jwks_uri", uri)?;
                }
                if entry.audiences.is_empty() {
                    return Err(format!(
                        "JWT_OIDC_ISSUERS {} needs at least one audience",
                        entry.issuer
                    ));
                }
                if entry.algorithms.is_empty()
                    || entry
                        .algorithms
                        .iter()
                        .any(|alg| !JWKS_ALGORITHMS.contains(&alg.as_str()))
                {
                    return Err(format!(
                        "JWT_OIDC_ISSUERS {} algorithms must be from {}",
                        entry.issuer,
                        JWKS_ALGORITHMS.join(", ")
                    ));
                }
            }
        }
        Ok(config)
    }

    pub fn sign_in_enabled(&self) -> bool {
        self.oidc.is_some() || self.saml.is_some()
    }

    /// Password login is refused while SSO is required, except for break-glass users.
    pub fn password_login_allowed(&self, username: &str) -> bool {
        !self.required || self.breakglass_users.iter().any(|name| name == username)
    }

    pub(crate) fn url(&self, path: &str) -> Option<String> {
        self.public_url
            .as_deref()
            .map(|base| format!("{base}{path}"))
    }
}

static CONFIG: OnceLock<SsoConfig> = OnceLock::new();

/// Parse and check the SSO environment once at startup.
pub fn init_from_env() -> Result<&'static SsoConfig, String> {
    if let Some(config) = CONFIG.get() {
        return Ok(config);
    }
    let config = SsoConfig::from_env()?;
    Ok(CONFIG.get_or_init(|| config))
}

/// The active SSO configuration. Off (but valid) if startup never set it.
pub fn config() -> &'static SsoConfig {
    CONFIG.get_or_init(|| SsoConfig::from_env().unwrap_or_default())
}

/// `GET /platform/sso/status` (public; the login page reads it).
pub fn status(config: &SsoConfig) -> Value {
    json!({
        "oidc": {
            "enabled": config.oidc.is_some(),
            "display_name": config.oidc.as_ref().map(|oidc| oidc.display_name.clone()),
            "login_url": config.oidc.as_ref().map(|_| "/sso/oidc/login"),
        },
        "saml": {
            "enabled": config.saml.is_some(),
            "display_name": config.saml.as_ref().map(|saml| saml.display_name.clone()),
            "login_url": config.saml.as_ref().map(|_| "/sso/saml/login"),
        },
        "sso_required": config.required,
        "password_login": !config.required,
    })
}

/// `GET /platform/sso/config` (manage_security). Never includes secrets.
pub fn config_view(config: &SsoConfig) -> Value {
    json!({
        "public_url": config.public_url,
        "oidc": config.oidc.as_ref().map(|oidc| json!({
            "issuer": oidc.issuer,
            "client_id": oidc.client_id,
            "client_secret_set": oidc.client_secret.is_some(),
            "scopes": oidc.scopes,
            "groups_claim": oidc.groups_claim,
            "display_name": oidc.display_name,
            "redirect_uri": config.url("/sso/oidc/callback"),
        })),
        "saml": config.saml.as_ref().map(|saml| json!({
            "idp_metadata": match &saml.metadata {
                SamlMetadata::Url(url) => json!({"url": url}),
                SamlMetadata::File(path) => json!({"file": path}),
            },
            "sp_entity_id": saml.sp_entity_id,
            "acs_url": config.url("/sso/saml/acs"),
            "metadata_url": config.url("/sso/saml/metadata"),
            "email_attribute": saml.email_attribute,
            "groups_attribute": saml.groups_attribute,
            "display_name": saml.display_name,
        })),
        "mapping": {
            "groups": config.group_map,
            "roles": config.role_map.iter().map(|rule| json!({"idp_group": rule.idp_group, "role": rule.role})).collect::<Vec<_>>(),
            "default_role": config.default_role,
        },
        "jit": config.jit,
        "link_by_email": config.link_by_email,
        "sso_required": config.required,
        "breakglass_users": config.breakglass_users,
        "scim": {
            "enabled": config.scim_token_hash.is_some(),
            "base_url": config.scim_token_hash.as_ref().and_then(|_| config.url("/scim/v2")),
        },
        "jwt_issuers": config.jwt_issuers.iter().map(|issuer| {
            // A discovery-based issuer reports health for the URI discovery resolved.
            let resolved = issuer.jwks_uri.clone().or_else(|| oidc::cached_jwks_uri(&issuer.issuer));
            let (last_fetch_at, last_error) = resolved.as_deref().map_or((None, None), oidc::jwks_health);
            json!({
            "issuer": issuer.issuer,
            "jwks_uri": issuer.jwks_uri,
            "resolved_jwks_uri": resolved,
            "audiences": issuer.audiences,
            "algorithms": issuer.algorithms,
            "username_claim": issuer.username_claim,
            "groups_claim": issuer.groups_claim,
            "last_fetch_at": last_fetch_at,
            "last_error": last_error,
        })}).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(pairs: &[(&str, &str)]) -> Result<SsoConfig, String> {
        let pairs: Vec<(String, String)> = pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect();
        SsoConfig::from_lookup(|name| {
            pairs
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.clone())
        })
    }

    const PUBLIC: (&str, &str) = ("DOORMAN_PUBLIC_URL", "https://gw.example.com");

    #[test]
    fn empty_env_is_off_and_valid() {
        let config = with(&[]).unwrap();
        assert!(!config.sign_in_enabled());
        assert!(config.password_login_allowed("anyone"));
        assert_eq!(status(&config)["password_login"], true);
    }

    #[test]
    fn oidc_rules() {
        let config = with(&[
            PUBLIC,
            ("SSO_OIDC_ISSUER", "https://idp.example.com/"),
            ("SSO_OIDC_CLIENT_ID", "doorman"),
            ("SSO_OIDC_DISPLAY_NAME", "Okta"),
        ])
        .unwrap();
        let oidc = config.oidc.as_ref().unwrap();
        assert_eq!(oidc.issuer, "https://idp.example.com");
        assert_eq!(oidc.scopes, DEFAULT_OIDC_SCOPES);
        assert_eq!(
            config_view(&config)["oidc"]["redirect_uri"],
            "https://gw.example.com/sso/oidc/callback"
        );
        assert_eq!(status(&config)["oidc"]["display_name"], "Okta");
        // Needs a public URL, a client ID, https and the openid scope.
        assert!(
            with(&[
                ("SSO_OIDC_ISSUER", "https://i.example.com"),
                ("SSO_OIDC_CLIENT_ID", "x")
            ])
            .is_err()
        );
        assert!(with(&[PUBLIC, ("SSO_OIDC_ISSUER", "https://i.example.com")]).is_err());
        assert!(
            with(&[
                PUBLIC,
                ("SSO_OIDC_ISSUER", "http://i.example.com"),
                ("SSO_OIDC_CLIENT_ID", "x")
            ])
            .is_err()
        );
        assert!(
            with(&[
                PUBLIC,
                ("SSO_OIDC_ISSUER", "https://i.example.com"),
                ("SSO_OIDC_CLIENT_ID", "x"),
                ("SSO_OIDC_SCOPES", "email")
            ])
            .is_err()
        );
        assert!(with(&[PUBLIC, ("SSO_OIDC_CLIENT_ID", "x")]).is_err());
    }

    #[test]
    fn saml_rules() {
        let config = with(&[PUBLIC, ("SSO_SAML_IDP_METADATA_FILE", "/etc/idp.xml")]).unwrap();
        let saml = config.saml.as_ref().unwrap();
        assert_eq!(
            saml.sp_entity_id,
            "https://gw.example.com/sso/saml/metadata"
        );
        assert_eq!(
            config_view(&config)["saml"]["acs_url"],
            "https://gw.example.com/sso/saml/acs"
        );
        assert!(with(&[("SSO_SAML_IDP_METADATA_FILE", "/etc/idp.xml")]).is_err());
        assert!(
            with(&[
                PUBLIC,
                ("SSO_SAML_IDP_METADATA_FILE", "/a"),
                ("SSO_SAML_IDP_METADATA_URL", "https://i.example.com/m")
            ])
            .is_err()
        );
    }

    #[test]
    fn mapping_required_and_breakglass() {
        let config = with(&[
            PUBLIC,
            ("SSO_SAML_IDP_METADATA_FILE", "/etc/idp.xml"),
            ("SSO_GROUP_MAP", r#"{"eng":["engineering","ai-users"]}"#),
            (
                "SSO_ROLE_MAP",
                r#"[{"idp_group":"it-admins","role":"admin"}]"#,
            ),
            ("SSO_REQUIRED", "true"),
            ("SSO_BREAKGLASS_USERS", "admin, ops "),
        ])
        .unwrap();
        assert_eq!(config.group_map["eng"], vec!["engineering", "ai-users"]);
        assert_eq!(config.role_map[0].role, "admin");
        assert!(config.password_login_allowed("ops"));
        assert!(!config.password_login_allowed("alice"));
        assert_eq!(status(&config)["password_login"], false);
        assert!(with(&[("SSO_DEFAULT_ROLE", "admin")]).is_err());
        assert!(with(&[("SSO_REQUIRED", "true")]).is_err());
        assert!(with(&[("SSO_JIT", "maybe")]).is_err());
        assert!(with(&[("SSO_GROUP_MAP", r#"{"eng":"engineering"}"#)]).is_err());
    }

    #[test]
    fn scim_and_jwt_issuers() {
        let token = "s".repeat(40);
        let config = with(&[PUBLIC, ("SCIM_TOKEN", &token)]).unwrap();
        assert_eq!(
            config.scim_token_hash,
            Some(crate::ai::keys::hash_key(&token))
        );
        let view = config_view(&config);
        assert_eq!(view["scim"]["base_url"], "https://gw.example.com/scim/v2");
        assert!(!view.to_string().contains(&token));
        assert!(with(&[PUBLIC, ("SCIM_TOKEN", "short")]).is_err());
        assert!(with(&[("SCIM_TOKEN", &token)]).is_err());

        let config = with(&[(
            "JWT_OIDC_ISSUERS",
            r#"[{"issuer":"https://idp.example.com/","audiences":["doorman-api"]}]"#,
        )])
        .unwrap();
        assert_eq!(config.jwt_issuers[0].issuer, "https://idp.example.com");
        assert_eq!(config.jwt_issuers[0].algorithms, vec!["RS256"]);
        assert_eq!(config.jwt_issuers[0].username_claim, "sub");
        for bad in [
            r#"[{"issuer":"https://i.example.com","audiences":[]}]"#,
            r#"[{"issuer":"https://i.example.com","audiences":["a"],"algorithms":["HS256"]}]"#,
            r#"[{"issuer":"https://i.example.com","audiences":["a"],"algorithms":["none"]}]"#,
            r#"[{"issuer":"http://i.example.com","audiences":["a"]}]"#,
            r#"[{"issuer":"https://i.example.com","audiences":["a"],"extra":1}]"#,
        ] {
            assert!(with(&[("JWT_OIDC_ISSUERS", bad)]).is_err(), "{bad}");
        }
    }

    #[test]
    fn oidc_secret_is_never_shown() {
        let config = with(&[
            PUBLIC,
            ("SSO_OIDC_ISSUER", "https://idp.example.com"),
            ("SSO_OIDC_CLIENT_ID", "doorman"),
            ("SSO_OIDC_CLIENT_SECRET", "very-secret-value"),
        ])
        .unwrap();
        let view = config_view(&config).to_string();
        assert!(!view.contains("very-secret-value"));
        assert!(view.contains("\"client_secret_set\":true"));
    }
}
