//! Turning an IdP identity into a Doorman user: link, create (JIT) and apply
//! the group and role mapping on every sign-in.

use std::collections::BTreeSet;

use serde_json::{Value, json};

use crate::storage::runtime::SharedStorage;

use super::SsoConfig;

#[derive(Clone, Debug)]
pub struct Identity {
    /// `"oidc"` or `"saml"`.
    pub provider: &'static str,
    pub issuer: String,
    pub subject: String,
    pub email: Option<String>,
    /// The IdP vouches for the email (OIDC `email_verified`, or SAML's configured attribute).
    pub email_trusted: bool,
    pub preferred_username: Option<String>,
    pub groups: Vec<String>,
}

impl Identity {
    /// Lookup key stored on the user (`sso_key`); `sso` holds the readable parts.
    pub fn key(&self) -> String {
        format!("{}#{}", self.issuer, self.subject)
    }
}

/// Why a sign-in was refused; maps to the contract's error codes.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    /// SSO002: rejected; the reason is logged, never shown.
    Rejected(String),
    /// SSO004: no account and JIT is off.
    NoAccount,
    /// AUTH007: the account is disabled.
    Inactive,
}

impl Refusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Rejected(_) => crate::error_codes::ErrorCode::SSO_RESPONSE_REJECTED,
            Self::NoAccount => crate::error_codes::ErrorCode::SSO_NO_ACCOUNT,
            Self::Inactive => crate::error_codes::ErrorCode::AUTH_USER_INACTIVE,
        }
    }
}

fn storage_error(err: impl std::fmt::Display) -> Refusal {
    Refusal::Rejected(format!("storage: {err}"))
}

/// The role `SSO_ROLE_MAP` gives these IdP groups (first match), if any.
pub fn mapped_role<'a>(config: &'a SsoConfig, groups: &[String]) -> Option<&'a str> {
    config
        .role_map
        .iter()
        .find(|rule| groups.contains(&rule.idp_group))
        .map(|rule| rule.role.as_str())
}

/// Doorman groups after a sign-in: groups the mapping manages are replaced by
/// the mapped ones; any other group the user has is kept.
pub fn mapped_groups(config: &SsoConfig, current: &[String], idp_groups: &[String]) -> Vec<String> {
    let managed: BTreeSet<&String> = config.group_map.values().flatten().collect();
    let mut groups: Vec<String> = current
        .iter()
        .filter(|group| !managed.contains(group))
        .cloned()
        .collect();
    for idp_group in idp_groups {
        for group in config.group_map.get(idp_group).into_iter().flatten() {
            if !groups.contains(group) {
                groups.push(group.clone());
            }
        }
    }
    groups
}

/// The role after a sign-in. A mapped role always wins. Without a match, a
/// role that only the mapping hands out falls back to the default (so leaving
/// the IdP admin group removes admin); any other role is kept.
pub fn next_role(config: &SsoConfig, current: Option<&str>, idp_groups: &[String]) -> String {
    if let Some(role) = mapped_role(config, idp_groups) {
        return role.to_owned();
    }
    match current {
        Some(role) if !config.role_map.iter().any(|rule| rule.role == role) => role.to_owned(),
        _ => config.default_role.clone(),
    }
}

pub(crate) fn string_list(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

pub(crate) fn clean_username(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let cleaned = cleaned.trim_matches('-').to_owned();
    let mut cleaned: String = cleaned.chars().take(40).collect();
    while cleaned.len() < 3 {
        cleaned.push('0');
    }
    cleaned
}

pub(crate) async fn free_username(storage: &SharedStorage, base: &str) -> Result<String, Refusal> {
    for n in 1..100 {
        let candidate = if n == 1 {
            base.to_owned()
        } else {
            format!("{base}-{n}")
        };
        if storage
            .find_one("users", &json!({"username": candidate}))
            .await
            .map_err(storage_error)?
            .is_none()
        {
            return Ok(candidate);
        }
    }
    Err(Refusal::Rejected(format!("no free username for {base}")))
}

/// Has the role any `manage_*` permission? Used to refuse handing out an
/// admin-level default role without an explicit mapping.
pub(crate) async fn role_is_admin_level(
    storage: &SharedStorage,
    role: &str,
) -> Result<bool, Refusal> {
    let role = storage
        .find_one("roles", &json!({"role_name": role}))
        .await
        .map_err(storage_error)?;
    Ok(role
        .and_then(|role| role.as_object().cloned())
        .is_some_and(|role| {
            role.iter()
                .any(|(field, value)| field.starts_with("manage_") && value.as_bool() == Some(true))
        }))
}

/// Resolve the identity to a Doorman user (linking or creating it), apply the
/// mapping, and return the stored user.
pub async fn sign_in(
    storage: &SharedStorage,
    config: &SsoConfig,
    identity: &Identity,
) -> Result<Value, Refusal> {
    let key = identity.key();
    let sso = json!({"provider": identity.provider, "issuer": identity.issuer, "subject": identity.subject});
    let mut user = storage
        .find_one("users", &json!({"sso_key": key}))
        .await
        .map_err(storage_error)?;

    let existing = match (&user, &identity.email) {
        (None, Some(email)) => storage
            .find_one("users", &json!({"email": email}))
            .await
            .map_err(storage_error)?,
        _ => None,
    };
    // The IdP provisioned a SCIM account itself, so its email binds it. Any
    // other account links by email only when SSO_LINK_BY_EMAIL is on and the
    // IdP vouches for the email.
    let scim_account = existing
        .as_ref()
        .is_some_and(|existing| existing.get("managed_by").and_then(Value::as_str) == Some("scim"));
    if let Some(existing) = existing
        && (scim_account || config.link_by_email && identity.email_trusted)
    {
        let email = identity.email.as_deref().unwrap_or_default();
        if existing.get("sso_key").and_then(Value::as_str).is_some() {
            return Err(Refusal::Rejected(format!(
                "{email} is already linked to another SSO identity"
            )));
        }
        let existing_name = existing["username"].as_str().unwrap_or_default();
        if !scim_account
            && (config
                .breakglass_users
                .iter()
                .any(|name| name == existing_name)
                || role_is_admin_level(
                    storage,
                    existing
                        .get("role")
                        .and_then(Value::as_str)
                        .unwrap_or_default(),
                )
                .await?)
        {
            return Err(Refusal::Rejected(format!(
                "{existing_name} is privileged or break-glass and is never linked by email"
            )));
        }
        let username = existing["username"].as_str().unwrap_or_default().to_owned();
        let mut link = json!({"sso_key": key, "sso": sso});
        if existing.get("managed_by").is_none_or(Value::is_null) {
            link["managed_by"] = json!("sso");
        }
        user = storage
            .update_one("users", &json!({"username": username}), &link)
            .await
            .map_err(storage_error)?;
    }

    let user = match user {
        Some(user) => user,
        None => {
            if !config.jit {
                return Err(Refusal::NoAccount);
            }
            let Some(email) = identity.email.clone() else {
                return Err(Refusal::Rejected(
                    "the IdP sent no email, which a new account needs".to_owned(),
                ));
            };
            if storage
                .find_one("users", &json!({"email": email}))
                .await
                .map_err(storage_error)?
                .is_some()
            {
                // Same email, but not trusted for linking: never take the account over.
                return Err(Refusal::Rejected(format!(
                    "{email} belongs to an existing account that cannot be linked"
                )));
            }
            let role = next_role(config, None, &identity.groups);
            if mapped_role(config, &identity.groups).is_none()
                && role_is_admin_level(storage, &role).await?
            {
                return Err(Refusal::Rejected(format!(
                    "SSO_DEFAULT_ROLE {role} has manage permissions; map it through SSO_ROLE_MAP"
                )));
            }
            let base = identity
                .preferred_username
                .as_deref()
                .unwrap_or_else(|| email.split('@').next().unwrap_or("user"));
            let username = free_username(storage, &clean_username(base)).await?;
            let user = json!({
                "username": username,
                "email": email,
                "role": role,
                "groups": mapped_groups(config, &[], &identity.groups),
                "active": true,
                "ui_access": true,
                "sso_key": key,
                "sso": sso,
                "managed_by": "sso",
            });
            storage
                .insert_one("users", user)
                .await
                .map_err(storage_error)?
        }
    };

    if user.get("active").and_then(Value::as_bool) == Some(false) {
        return Err(Refusal::Inactive);
    }
    // SCIM owns group membership for the accounts it provisions; sign-in
    // must not undo it (a SAML IdP may send no groups at all).
    if user.get("managed_by").and_then(Value::as_str) == Some("scim") {
        return Ok(user);
    }
    let username = user["username"].as_str().unwrap_or_default().to_owned();
    let current_groups = string_list(user.get("groups"));
    let groups = mapped_groups(config, &current_groups, &identity.groups);
    let role = next_role(
        config,
        user.get("role").and_then(Value::as_str),
        &identity.groups,
    );
    if groups != current_groups || user.get("role").and_then(Value::as_str) != Some(role.as_str()) {
        return storage
            .update_one(
                "users",
                &json!({"username": username}),
                &json!({"groups": groups, "role": role}),
            )
            .await
            .map_err(storage_error)?
            .ok_or_else(|| Refusal::Rejected("user vanished during sign-in".to_owned()));
    }
    Ok(user)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sso::RoleRule;

    fn config() -> SsoConfig {
        SsoConfig {
            group_map: [
                (
                    "idp-eng".to_owned(),
                    vec!["eng".to_owned(), "ai".to_owned()],
                ),
                ("idp-sales".to_owned(), vec!["sales".to_owned()]),
            ]
            .into(),
            role_map: vec![RoleRule {
                idp_group: "idp-admins".to_owned(),
                role: "admin".to_owned(),
            }],
            ..SsoConfig::default()
        }
    }

    fn list(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_owned()).collect()
    }

    #[test]
    fn groups_mapping_keeps_unmanaged_groups() {
        let config = config();
        assert_eq!(
            mapped_groups(&config, &list(&["sales", "manual"]), &list(&["idp-eng"])),
            list(&["manual", "eng", "ai"])
        );
        assert_eq!(
            mapped_groups(&config, &list(&["eng"]), &[]),
            Vec::<String>::new()
        );
    }

    #[test]
    fn roles_only_from_explicit_mapping() {
        let config = config();
        assert_eq!(next_role(&config, None, &list(&["idp-admins"])), "admin");
        assert_eq!(next_role(&config, None, &list(&["idp-eng"])), "user");
        // Leaving the IdP admin group removes the mapped admin role...
        assert_eq!(
            next_role(&config, Some("admin"), &list(&["idp-eng"])),
            "user"
        );
        // ...but a role set by hand is kept.
        assert_eq!(next_role(&config, Some("developer"), &[]), "developer");
    }

    #[test]
    fn usernames_are_cleaned() {
        assert_eq!(clean_username("Alice Smith"), "alice-smith");
        assert_eq!(clean_username("a"), "a00");
        assert_eq!(clean_username("bob@corp"), "bob-corp");
    }
}
