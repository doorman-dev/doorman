use std::{
    collections::BTreeSet,
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use rand::{Rng, SeedableRng, prelude::SliceRandom, rngs::StdRng};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::{
    observability::analytics_aggregator::global_analytics,
    storage::{field_encryption::encrypt_value, runtime::SharedStorage},
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SeedOptions {
    pub users: usize,
    pub apis: usize,
    pub endpoints: usize,
    pub groups: usize,
    pub protos: usize,
    pub logs: usize,
    pub seed: Option<u64>,
}

impl Default for SeedOptions {
    fn default() -> Self {
        Self {
            users: 60,
            apis: 20,
            endpoints: 6,
            groups: 10,
            protos: 6,
            logs: 2_000,
            seed: None,
        }
    }
}

pub async fn run_seed(
    storage: &SharedStorage,
    options: &SeedOptions,
) -> Result<Value, Box<dyn std::error::Error>> {
    let mut rng = options
        .seed
        .map(StdRng::seed_from_u64)
        .unwrap_or_else(StdRng::from_os_rng);
    let roles = ensure_roles(storage).await?;
    let apis = seed_apis(storage, options.apis, &roles, &mut rng).await?;
    let api_keys = apis
        .iter()
        .map(|(name, version)| format!("{name}/{version}"))
        .collect::<Vec<_>>();
    let groups = seed_groups(storage, options.groups, &api_keys, &mut rng).await?;
    let users = seed_users(storage, options.users, &roles, &groups, &mut rng).await?;
    seed_ai(storage, &users, &mut rng).await?;
    seed_endpoints(storage, &apis, options.endpoints, &mut rng).await?;
    let credit_groups = seed_credits(storage, &mut rng).await?;
    seed_user_credits(storage, &users, &credit_groups, &mut rng).await?;
    seed_subscriptions(storage, &users, &api_keys, &mut rng).await?;
    seed_logs(options.logs, &users, &apis, &mut rng)?;
    // Sample .proto files are optional; the container root is read-only.
    if let Err(error) = seed_protos(options.protos, &apis, &mut rng) {
        tracing::warn!(%error, "demo seed skipped sample proto files");
    }
    seed_metrics(&users, &apis, &mut rng);

    let mut result = serde_json::Map::new();
    for (name, collection) in [
        ("users", "users"),
        ("apis", "apis"),
        ("endpoints", "endpoints"),
        ("groups", "groups"),
        ("roles", "roles"),
        ("subscriptions", "subscriptions"),
        ("credit_defs", "credit_defs"),
        ("user_credits", "user_credits"),
    ] {
        result.insert(
            name.to_owned(),
            json!(storage.find_many(collection, &json!({})).await?.len()),
        );
    }
    Ok(Value::Object(result))
}

async fn ensure_roles(storage: &SharedStorage) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let roles = [
        (
            "developer",
            json!({"manage_apis": true, "manage_endpoints": true, "manage_subscriptions": true, "manage_credits": true, "view_logs": true}),
        ),
        ("analyst", json!({"view_logs": true, "export_logs": true})),
        ("viewer", json!({"view_logs": true})),
        (
            "ops",
            json!({"manage_gateway": true, "view_logs": true, "export_logs": true, "manage_security": true}),
        ),
    ];
    for (name, extra) in roles {
        if storage
            .find_one("roles", &json!({"role_name": name}))
            .await?
            .is_none()
        {
            let mut value = json!({"role_name": name, "role_description": format!("{name} role")});
            if let (Some(target), Some(extra)) = (value.as_object_mut(), extra.as_object()) {
                target.extend(extra.clone());
            }
            storage.insert_one("roles", value).await?;
        }
    }
    Ok(["admin", "developer", "analyst", "viewer", "ops"]
        .into_iter()
        .map(str::to_owned)
        .collect())
}

async fn seed_apis(
    storage: &SharedStorage,
    count: usize,
    roles: &[String],
    rng: &mut StdRng,
) -> Result<Vec<(String, String)>, Box<dyn std::error::Error>> {
    let bases = [
        "customers",
        "orders",
        "billing",
        "weather",
        "news",
        "crypto",
        "search",
        "inventory",
        "shipping",
        "payments",
        "alerts",
        "metrics",
        "recommendations",
    ];
    let versions = ["v1", "v2", "v3"];
    let mut result = Vec::new();
    for _ in 0..count {
        let name = format!("{}-{}", choose(&bases, rng), random_word(3, 6, rng));
        let version = choose(&versions, rng).to_string();
        if storage
            .find_one("apis", &json!({"api_name": name, "api_version": version}))
            .await?
            .is_none()
        {
            storage
                .insert_one(
                    "apis",
                    json!({
                        "api_name": name, "api_version": version,
                        "api_description": format!("Auto API {name}/{version}"),
                        "api_allowed_roles": sample(roles, rng.random_range(1..=roles.len().min(3)), rng),
                        "api_allowed_groups": ["ALL", "admin"],
                        "api_servers": [format!("http://localhost:{}", 8_000 + rng.random_range(0..1_000))],
                        "api_type": "REST", "api_allowed_retry_count": rng.random_range(0..=3),
                        "api_id": Uuid::new_v4().to_string(), "api_path": format!("/{name}/{version}")
                    }),
                )
                .await?;
        }
        result.push((name, version));
    }
    Ok(result)
}

async fn seed_groups(
    storage: &SharedStorage,
    count: usize,
    api_keys: &[String],
    rng: &mut StdRng,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let mut result = Vec::new();
    for index in 0..count {
        let name = format!("team-{}-{index}", random_word(3, 6, rng));
        if storage
            .find_one("groups", &json!({"group_name": name}))
            .await?
            .is_none()
        {
            let access = if api_keys.is_empty() {
                Vec::new()
            } else {
                let maximum = (api_keys.len() / 3).max(1);
                sample(api_keys, rng.random_range(1..=maximum), rng)
            };
            storage.insert_one("groups", json!({"group_name": name, "group_description": format!("Auto group {name}"), "api_access": access})).await?;
        }
        result.push(name);
    }
    for name in ["ALL", "admin"] {
        if storage
            .find_one("groups", &json!({"group_name": name}))
            .await?
            .is_none()
        {
            storage.insert_one("groups", json!({"group_name": name, "group_description": format!("{name} group"), "api_access": []})).await?;
        }
        if !result.iter().any(|item| item == name) {
            result.push(name.to_owned());
        }
    }
    Ok(result)
}

async fn seed_users(
    storage: &SharedStorage,
    count: usize,
    roles: &[String],
    groups: &[String],
    rng: &mut StdRng,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let firsts = [
        "alex", "casey", "morgan", "sam", "taylor", "riley", "jamie", "jordan", "drew", "quinn",
        "kyle", "parker", "blake", "devon",
    ];
    let lasts = [
        "lee", "kim", "patel", "garcia", "nguyen", "williams", "brown", "davis", "miller",
        "wilson", "moore", "taylor", "thomas",
    ];
    let domains = ["example.com", "acme.io", "contoso.net", "demo.dev"];
    let mut result = Vec::new();
    for index in 0..count {
        let username = format!("{}.{}_{}", choose(&firsts, rng), choose(&lasts, rng), index);
        if storage
            .find_one("users", &json!({"username": username}))
            .await?
            .is_none()
        {
            let password = bcrypt::hash(random_password(rng), bcrypt::DEFAULT_COST)?;
            let group_count = rng.random_range(1..=groups.len().min(3));
            storage.insert_one("users", json!({
                "username": username, "email": format!("{}@{}", username.replace('.', "_"), choose(&domains, rng)),
                "password": password, "role": choose(roles, rng), "groups": sample(groups, group_count, rng),
                "rate_limit_duration": rng.random_range(100..=10_000), "rate_limit_duration_type": choose(&["minute", "hour", "day"], rng),
                "throttle_duration": rng.random_range(1_000..=100_000), "throttle_duration_type": choose(&["second", "minute"], rng),
                "throttle_wait_duration": rng.random_range(100..=10_000), "throttle_wait_duration_type": choose(&["seconds", "minutes"], rng),
                "custom_attributes": {"dept": choose(&["sales", "eng", "support", "ops"], rng)}, "active": true,
                "ui_access": rng.random_bool(0.5)
            })).await?;
        }
        result.push(username);
    }
    Ok(result)
}

async fn seed_endpoints(
    storage: &SharedStorage,
    apis: &[(String, String)],
    per_api: usize,
    rng: &mut StdRng,
) -> Result<(), Box<dyn std::error::Error>> {
    let methods = ["GET", "POST", "PUT", "DELETE", "PATCH"];
    let uris = [
        "/status",
        "/health",
        "/items",
        "/items/{id}",
        "/search",
        "/reports",
        "/export",
        "/metrics",
        "/list",
        "/detail/{id}",
    ];
    for (name, version) in apis {
        let api = storage
            .find_one("apis", &json!({"api_name": name, "api_version": version}))
            .await?;
        let api_id = api
            .as_ref()
            .and_then(|value| value.get("api_id"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        let mut created = BTreeSet::new();
        for _ in 0..per_api {
            let method = choose(&methods, rng);
            let uri = choose(&uris, rng);
            if !created.insert((method, uri)) || storage.find_one("endpoints", &json!({"api_name": name, "api_version": version, "endpoint_method": method, "endpoint_uri": uri})).await?.is_some() { continue; }
            storage.insert_one("endpoints", json!({"api_name": name, "api_version": version, "endpoint_method": method, "endpoint_uri": uri, "endpoint_description": format!("{method} {uri} for {name}"), "api_id": api_id, "endpoint_id": Uuid::new_v4().to_string()})).await?;
        }
    }
    Ok(())
}

/// Example Anthropic rates from plan Appendix B (as of 2026-10-06; verify).
fn ai_example_pricing() -> Vec<Value> {
    vec![
        json!({"pricing_id": "demo-claude-opus-5-5", "provider": "anthropic", "model_pattern": "claude-opus-5-5", "input_usd_per_mtok": 4.0, "output_usd_per_mtok": 20.0, "cache_read_usd_per_mtok": 0.2, "cache_write_usd_per_mtok": null, "effective_from": "2026-10-06", "note": "verify"}),
        json!({"pricing_id": "demo-claude-sonnet-5-5", "provider": "anthropic", "model_pattern": "claude-sonnet-5-5", "input_usd_per_mtok": 2.0, "output_usd_per_mtok": 10.0, "cache_read_usd_per_mtok": 0.2, "cache_write_usd_per_mtok": null, "effective_from": "2026-10-06", "note": "verify"}),
        json!({"pricing_id": "demo-claude-haiku-5-5", "provider": "anthropic", "model_pattern": "claude-haiku-5-5", "input_usd_per_mtok": 0.1, "output_usd_per_mtok": 0.5, "cache_read_usd_per_mtok": null, "cache_write_usd_per_mtok": null, "effective_from": "2026-10-06", "note": "verify; >100K-token prompts priced higher"}),
        json!({"pricing_id": "demo-llama-demo", "provider": "openai_compatible", "model_pattern": "llama-demo", "input_usd_per_mtok": 1.0, "output_usd_per_mtok": 2.0, "cache_read_usd_per_mtok": null, "cache_write_usd_per_mtok": null, "effective_from": "2026-10-06", "note": "demo price for the keyless local model"}),
        json!({"pricing_id": "demo-claude-fable-5-1", "provider": "anthropic", "model_pattern": "claude-fable-5-1", "input_usd_per_mtok": 10.0, "output_usd_per_mtok": 50.0, "cache_read_usd_per_mtok": null, "cache_write_usd_per_mtok": null, "effective_from": "2026-10-06", "note": "verify"}),
    ]
}

/// One AI API per provider. Their credential groups hold **no key** (never
/// seed real keys), so calls answer `AI006` until an admin adds one. The
/// exception is `demo-local-llm`, a keyless OpenAI-compatible upstream at
/// `DEMO_LOCAL_LLM_URL` (default `http://localhost:11434`, Ollama's port; the
/// demo compose file points it at `docker/demo-llm.py`, which also answers
/// Bedrock and Vertex routes for manual tests). Also an example pricing set,
/// one budget, one guardrail and 30 days of usage.
async fn seed_ai(
    storage: &SharedStorage,
    users: &[String],
    rng: &mut StdRng,
) -> Result<(), Box<dyn std::error::Error>> {
    let local_llm =
        std::env::var("DEMO_LOCAL_LLM_URL").unwrap_or_else(|_| "http://localhost:11434".to_owned());
    let apis = [
        (
            "demo-openai",
            "openai",
            "https://api.openai.com",
            "openai-demo",
            "authorization",
            vec!["gpt-demo", "gpt-demo-mini*"],
        ),
        (
            "demo-claude",
            "anthropic",
            "https://api.anthropic.com",
            "anthropic-demo",
            "x-api-key",
            vec!["claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5"],
        ),
        (
            "demo-gemini",
            "gemini",
            "https://generativelanguage.googleapis.com",
            "gemini-demo",
            "x-goog-api-key",
            vec!["gemini-demo"],
        ),
        (
            "demo-azure",
            "azure_openai",
            "https://demo-resource.openai.azure.com",
            "azure-demo",
            "api-key",
            vec!["gpt-demo-deployment"],
        ),
        (
            "demo-local-llm",
            "openai_compatible",
            local_llm.as_str(),
            "none",
            "authorization",
            vec!["llama-demo"],
        ),
        (
            "demo-bedrock",
            "bedrock",
            "https://bedrock-runtime.us-east-1.amazonaws.com",
            "bedrock-demo",
            "authorization",
            vec!["us.anthropic.claude-sonnet-5-5", "us.anthropic.*"],
        ),
        (
            "demo-vertex",
            "vertex",
            "https://aiplatform.googleapis.com",
            "vertex-demo",
            "authorization",
            vec!["claude-sonnet-5-5*", "gemini-3.8-flash"],
        ),
    ];
    for (name, provider, server, credential_group, header, models) in &apis {
        if *credential_group != "none"
            && storage
                .find_one(
                    "credit_defs",
                    &json!({"api_credit_group": credential_group}),
                )
                .await?
                .is_none()
        {
            storage
                .insert_one(
                    "credit_defs",
                    json!({"api_credit_group": credential_group, "api_key": "", "api_key_header": header,
                        "api_key_new": null, "api_key_rotation_expires": null, "credit_tiers": []}),
                )
                .await?;
        }
        if storage
            .find_one("apis", &json!({"api_name": name, "api_version": "v1"}))
            .await?
            .is_some()
        {
            continue;
        }
        let ai_config = json!({"credential_group": credential_group, "allowed_models": models,
            "model_aliases": {}, "stream_allowed": true, "forward_user_id": true});
        let description = if *credential_group == "none" {
            "Demo local model (no provider key needed)".to_owned()
        } else {
            format!("Demo {provider} AI API (add a provider key to {credential_group} to use it)")
        };
        storage
            .insert_one(
                "apis",
                json!({
                    "api_id": Uuid::new_v4().to_string(), "api_name": name, "api_version": "v1",
                    "api_path": format!("/{name}/v1"), "api_type": "AI", "api_ai_provider": provider,
                    "api_description": description,
                    "api_servers": [server], "api_allowed_groups": ["ALL"], "api_allowed_roles": [],
                    "api_public": false, "api_auth_required": true, "api_allowed_retry_count": 0,
                    "api_credits_enabled": false, "active": true,
                    "api_ai_config": ai_config,
                }),
            )
            .await?;
    }
    let pricing = ai_example_pricing();
    if storage
        .find_many("ai_pricing", &json!({}))
        .await?
        .is_empty()
    {
        for row in &pricing {
            let mut row = row.clone();
            row["updated_at"] = json!(
                OffsetDateTime::now_utc()
                    .format(&time::format_description::well_known::Rfc3339)
                    .unwrap_or_default()
            );
            storage.insert_one("ai_pricing", row).await?;
        }
    }
    if storage
        .find_one("ai_budgets", &json!({"budget_id": "demo-monthly-ai-spend"}))
        .await?
        .is_none()
    {
        storage
            .insert_one(
                "ai_budgets",
                json!({"budget_id": "demo-monthly-ai-spend", "name": "Demo monthly AI spend", "scope": "global",
                    "target": "", "period": "month", "limit_type": "cost", "limit_value": 100_000_000_000u64,
                    "action": "warn", "downgrade_model": null, "warn_at_percent": 80, "enabled": true}),
            )
            .await?;
    }
    if storage
        .find_one(
            "ai_guardrails",
            &json!({"guardrail_id": "demo-redact-secrets"}),
        )
        .await?
        .is_none()
    {
        storage
            .insert_one(
                "ai_guardrails",
                json!({"guardrail_id": "demo-redact-secrets", "name": "Redact secrets and email", "enabled": true,
                    "applies_to": {"apis": ["*"], "groups": ["*"]}, "direction": "input",
                    "detectors": [{"type": "builtin", "id": "email"}, {"type": "builtin", "id": "aws_access_key"},
                        {"type": "builtin", "id": "private_key_pem"}, {"type": "builtin", "id": "generic_api_key"}],
                    "action": "redact", "mode": "enforce"}),
            )
            .await?;
    }
    // One-endpoint demo route (step 5): `fast` tries Claude Haiku, then the local model.
    if storage
        .find_one(
            "settings",
            &json!({"type": crate::storage::ai_settings::SETTINGS_TYPE}),
        )
        .await?
        .is_none()
    {
        let mut settings = crate::storage::ai_settings::defaults();
        settings["unified"] = json!({"enabled": true, "routes": [{"model": "fast", "targets": [
            {"api": "demo-claude/v1", "model": "claude-haiku-5-5"},
            {"api": "demo-local-llm/v1", "model": "llama-demo"}
        ]}]});
        storage.insert_one("settings", settings).await?;
    }
    storage.bump_policy_revision().await?;

    // 30 days of daily rollups for a sample of users, priced with the example table.
    let prices = crate::ai::pricing::PriceTable::from_docs(&pricing)
        .unwrap_or_else(|_| crate::ai::pricing::PriceTable::empty())
        .with_builtin();
    let models = [
        ("demo-claude/v1", "anthropic", "claude-sonnet-5-5"),
        ("demo-claude/v1", "anthropic", "claude-haiku-5-5"),
        ("demo-claude/v1", "anthropic", "claude-opus-5-5"),
        ("demo-openai/v1", "openai", "gpt-demo-mini"),
        (
            "demo-bedrock/v1",
            "bedrock",
            "us.anthropic.claude-sonnet-5-5",
        ),
        ("demo-vertex/v1", "vertex", "gemini-3.8-flash"),
    ];
    let today = OffsetDateTime::now_utc().date();
    // Month-to-date spend per user and group, to size the demo allowances below.
    let mut month_spend: Vec<(String, Vec<String>, u64)> = Vec::new();
    for username in users.iter().take(8) {
        let groups = storage
            .find_one("users", &json!({"username": username}))
            .await?
            .and_then(|user| user.get("groups").cloned())
            .unwrap_or_else(|| json!([]));
        let mut user_month = 0u64;
        for days_ago in 0..30 {
            let date = today - Duration::days(days_ago);
            let in_month = date.month() == today.month() && date.year() == today.year();
            let day = date.to_string();
            for (api, provider, model) in models {
                if rng.random_bool(0.4) {
                    continue;
                }
                let requests: u64 = rng.random_range(1..=25);
                let usage = crate::ai::usage::AiUsage {
                    input_tokens: requests * rng.random_range(200..4_000),
                    output_tokens: requests * rng.random_range(50..1_200),
                    cache_read_tokens: requests * rng.random_range(0..500),
                    ..Default::default()
                };
                let cost = prices.cost(provider, model, &usage, OffsetDateTime::now_utc());
                if in_month {
                    user_month += cost.cost_nanos;
                }
                let errors = u64::from(rng.random_bool(0.05));
                let as_i64 = |value: u64| i64::try_from(value).unwrap_or(i64::MAX);
                storage
                    .ai_usage_increment(
                        &format!("{day}|{api}|{model}|{username}"),
                        &json!({"day": day, "api": api, "provider": provider, "model": model,
                            "username": username, "groups": groups}),
                        &[
                            ("requests", as_i64(requests)),
                            ("errors", as_i64(errors)),
                            ("input_tokens", as_i64(usage.input_tokens)),
                            ("output_tokens", as_i64(usage.output_tokens)),
                            ("cache_read_tokens", as_i64(usage.cache_read_tokens)),
                            ("cache_write_tokens", 0),
                            ("cost_nanos", as_i64(cost.cost_nanos)),
                            ("estimated_requests", 0),
                            (
                                "unpriced_requests",
                                if cost.unpriced { as_i64(requests) } else { 0 },
                            ),
                            (
                                "latency_ms_total",
                                as_i64(requests * rng.random_range(300..4_000)),
                            ),
                            (
                                "ttft_ms_total",
                                as_i64(requests * rng.random_range(80..900)),
                            ),
                        ],
                    )
                    .await?;
            }
        }
        let group_names = groups
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        month_spend.push((username.clone(), group_names, user_month));
    }
    seed_ai_keys(storage, users).await?;
    seed_ai_allowances(storage, &month_spend).await?;
    Ok(())
}

/// One personal AI key per sample user, so the keys pages are not empty. The
/// plaintext is discarded: these keys are for display and never authenticate.
async fn seed_ai_keys(
    storage: &SharedStorage,
    users: &[String],
) -> Result<(), Box<dyn std::error::Error>> {
    let created_at =
        OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339)?;
    for username in users.iter().take(8) {
        if storage
            .find_one(
                "ai_access_keys",
                &json!({"username": username, "name": "Laptop"}),
            )
            .await?
            .is_some()
        {
            continue;
        }
        let key = crate::ai::keys::generate_key();
        storage
            .insert_one(
                "ai_access_keys",
                json!({"key_id": Uuid::new_v4().to_string(), "username": username, "name": "Laptop",
                    "key_prefix": crate::ai::keys::key_prefix(&key), "key_hash": crate::ai::keys::hash_key(&key),
                    "created_at": created_at, "expires_at": null, "last_used_at": null,
                    "revoked": false, "api_scope": null}),
            )
            .await?;
    }
    Ok(())
}

/// A per-person allowance near its limit (the top spender) and a roomier one
/// for that person's first group. Both only warn, so the demo never blocks.
async fn seed_ai_allowances(
    storage: &SharedStorage,
    month_spend: &[(String, Vec<String>, u64)],
) -> Result<(), Box<dyn std::error::Error>> {
    const MIN_LIMIT: u64 = 1_000_000_000; // $1
    let Some((username, groups, spent)) = month_spend.iter().max_by_key(|(_, _, spent)| *spent)
    else {
        return Ok(());
    };
    let mut budgets = vec![
        json!({"budget_id": "demo-user-ai-spend", "name": format!("{username} monthly AI spend"),
        "scope": "user", "target": username, "period": "month", "limit_type": "cost",
        "limit_value": (spent + spent / 7).max(MIN_LIMIT), "action": "warn", "downgrade_model": null,
        "warn_at_percent": 80, "enabled": true}),
    ];
    if let Some(group) = groups.first() {
        let group_spent: u64 = month_spend
            .iter()
            .filter(|(_, member_of, _)| member_of.contains(group))
            .map(|(_, _, spent)| spent)
            .sum();
        budgets.push(json!({"budget_id": "demo-group-ai-spend", "name": format!("{group} monthly AI spend"),
            "scope": "group", "target": group, "period": "month", "limit_type": "cost",
            "limit_value": (group_spent * 3).max(MIN_LIMIT), "action": "warn", "downgrade_model": null,
            "warn_at_percent": 80, "enabled": true}));
    }
    let user_budget_spend = *spent;
    let group_budget_spend = budgets.get(1).map(|_| {
        let group = &groups[0];
        month_spend
            .iter()
            .filter(|(_, member_of, _)| member_of.contains(group))
            .map(|(_, _, spent)| spent)
            .sum::<u64>()
    });
    for budget in budgets {
        if storage
            .find_one("ai_budgets", &json!({"budget_id": budget["budget_id"]}))
            .await?
            .is_none()
        {
            storage.insert_one("ai_budgets", budget).await?;
        }
    }
    storage.bump_policy_revision().await?;
    // Budget bars read live counters, which only real requests fill. Start them
    // at this month's seeded spend so the demo bars match the usage pages.
    let total: u64 = month_spend.iter().map(|(_, _, spent)| spent).sum();
    let now = OffsetDateTime::now_utc();
    for (budget_id, amount) in [
        ("demo-monthly-ai-spend", Some(total)),
        ("demo-user-ai-spend", Some(user_budget_spend)),
        ("demo-group-ai-spend", group_budget_spend),
    ] {
        let (Some(amount), Some(spec)) = (
            amount.filter(|amount| *amount > 0),
            storage
                .find_one("ai_budgets", &json!({"budget_id": budget_id}))
                .await?
                .as_ref()
                .and_then(crate::ai::budgets::BudgetSpec::from_value),
        ) else {
            continue;
        };
        let key = spec.counter_key(now);
        if storage.current_counter(&key).await? == 0 {
            storage
                .incr_by(&key, amount, crate::ai::budgets::ttl_seconds(&spec.period))
                .await?;
        }
    }
    Ok(())
}

async fn seed_credits(
    storage: &SharedStorage,
    rng: &mut StdRng,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let groups = [
        "ai-basic",
        "ai-pro",
        "maps-basic",
        "maps-pro",
        "news-tier",
        "weather-tier",
    ];
    let catalog = [
        json!({"tier_name":"basic","credits":100,"input_limit":100,"output_limit":100,"reset_frequency":"monthly"}),
        json!({"tier_name":"pro","credits":1000,"input_limit":500,"output_limit":500,"reset_frequency":"monthly"}),
        json!({"tier_name":"enterprise","credits":10000,"input_limit":2000,"output_limit":2000,"reset_frequency":"monthly"}),
    ];
    for group in groups {
        if storage
            .find_one("credit_defs", &json!({"api_credit_group": group}))
            .await?
            .is_none()
        {
            let tiers = sample(&catalog, rng.random_range(1..=3), rng);
            storage.insert_one("credit_defs", json!({"api_credit_group": group, "api_key": encrypt_value(Some(&Uuid::new_v4().simple().to_string())), "api_key_header": choose(&["x-api-key", "authorization", "x-token"], rng), "credit_tiers": tiers})).await?;
        }
    }
    Ok(groups.into_iter().map(str::to_owned).collect())
}

async fn seed_user_credits(
    storage: &SharedStorage,
    users: &[String],
    groups: &[String],
    rng: &mut StdRng,
) -> Result<(), Box<dyn std::error::Error>> {
    let selected = sample(users, (users.len() / 2).max(1).min(users.len()), rng);
    for username in selected {
        let mut credits = serde_json::Map::new();
        for group in sample(groups, rng.random_range(1..=groups.len().min(3)), rng) {
            let days = rng.random_range(1..=30);
            credits.insert(group, json!({"tier_name": choose(&["basic", "pro", "enterprise"], rng), "available_credits": rng.random_range(10..=10_000), "reset_date": date_after(days), "user_api_key": encrypt_value(Some(&Uuid::new_v4().simple().to_string()))}));
        }
        let value = json!({"users_credits": credits});
        if storage
            .find_one("user_credits", &json!({"username": username}))
            .await?
            .is_some()
        {
            storage
                .update_one("user_credits", &json!({"username": username}), &value)
                .await?;
        } else {
            storage
                .insert_one(
                    "user_credits",
                    json!({"username": username, "users_credits": credits}),
                )
                .await?;
        }
    }
    Ok(())
}

async fn seed_subscriptions(
    storage: &SharedStorage,
    users: &[String],
    api_keys: &[String],
    rng: &mut StdRng,
) -> Result<(), Box<dyn std::error::Error>> {
    for username in users {
        let subscriptions = if api_keys.is_empty() {
            Vec::new()
        } else {
            sample(api_keys, rng.random_range(1..=api_keys.len().min(5)), rng)
        };
        if storage
            .find_one("subscriptions", &json!({"username": username}))
            .await?
            .is_some()
        {
            storage
                .update_one(
                    "subscriptions",
                    &json!({"username": username}),
                    &json!({"apis": subscriptions}),
                )
                .await?;
        } else {
            storage
                .insert_one(
                    "subscriptions",
                    json!({"username": username, "apis": subscriptions}),
                )
                .await?;
        }
    }
    Ok(())
}

fn seed_logs(
    count: usize,
    users: &[String],
    apis: &[(String, String)],
    rng: &mut StdRng,
) -> Result<(), Box<dyn std::error::Error>> {
    let directory = std::env::var_os("LOGS_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| "logs".into());
    fs::create_dir_all(&directory)?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(directory.join("doorman.log"))?;
    for _ in 0..count {
        let (api, version) = apis
            .get(rng.random_range(0..apis.len().max(1)))
            .cloned()
            .unwrap_or_else(|| ("demo".to_owned(), "v1".to_owned()));
        let user = users
            .get(rng.random_range(0..users.len().max(1)))
            .map(String::as_str)
            .unwrap_or("admin");
        writeln!(
            file,
            "{} - doorman.gateway - INFO - {} | Username: {user} | From: 127.0.0.1:{} | Endpoint: {} /{api}/{version}{} | Total time: {}ms",
            timestamp(),
            Uuid::new_v4(),
            rng.random_range(10_000..=65_000),
            choose(&["GET", "POST", "PUT", "DELETE", "PATCH"], rng),
            choose(
                &[
                    "/status",
                    "/list",
                    "/items",
                    "/items/123",
                    "/search?q=test",
                    "/export",
                    "/metrics"
                ],
                rng
            ),
            rng.random_range(5..=500)
        )?;
    }
    Ok(())
}

fn seed_protos(
    count: usize,
    apis: &[(String, String)],
    rng: &mut StdRng,
) -> Result<(), Box<dyn std::error::Error>> {
    fs::create_dir_all("proto")?;
    fs::create_dir_all("generated")?;
    for (name, version) in sample(apis, count.min(apis.len()), rng) {
        let key = format!("{name}_{version}").replace('-', "_");
        let service = name.split('-').map(capitalize).collect::<String>();
        let content = format!(
            "syntax = \"proto3\";\n\npackage {key};\n\nservice {service}Service {{\n  rpc GetStatus (StatusRequest) returns (StatusReply) {{}}\n}}\n\nmessage StatusRequest {{\n  string id = 1;\n}}\n\nmessage StatusReply {{\n  string status = 1;\n  string message = 2;\n}}\n"
        );
        fs::write(Path::new("proto").join(format!("{key}.proto")), content)?;
    }
    Ok(())
}

fn seed_metrics(users: &[String], apis: &[(String, String)], rng: &mut StdRng) {
    // Mirrors Python's seed_metrics(minutes=400): backfill 400 historical
    // one-minute buckets (oldest first) instead of recording everything into
    // the current minute, so a freshly seeded instance shows a real
    // multi-hour timeseries.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    for minutes_ago in (1..=400).rev() {
        let timestamp = now.saturating_sub(minutes_ago * 60);
        for _ in 0..rng.random_range(0..=50) {
            let status = *choose(&[200_u16, 200, 200, 201, 204, 400, 401, 403, 404, 500], rng);
            let api = apis
                .get(rng.random_range(0..apis.len().max(1)))
                .map(|item| format!("rest:{}", item.0));
            let user = users
                .get(rng.random_range(0..users.len().max(1)))
                .map(String::as_str);
            global_analytics().record_request_at(
                timestamp,
                api.as_deref(),
                user,
                None,
                status,
                rng.random_range(10.0..400.0),
                0,
                0,
            );
        }
    }
}

fn choose<'a, T>(values: &'a [T], rng: &mut StdRng) -> &'a T {
    &values[rng.random_range(0..values.len())]
}

fn sample<T: Clone>(values: &[T], count: usize, rng: &mut StdRng) -> Vec<T> {
    let mut values = values.to_vec();
    values.shuffle(rng);
    values.truncate(count.min(values.len()));
    values
}

fn random_word(minimum: usize, maximum: usize, rng: &mut StdRng) -> String {
    (0..rng.random_range(minimum..=maximum))
        .map(|_| char::from(rng.random_range(b'a'..=b'z')))
        .collect()
}

fn random_password(rng: &mut StdRng) -> String {
    let mut bytes = Vec::new();
    bytes.push(*choose(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ", rng));
    bytes.extend((0..8).map(|_| *choose(b"abcdefghijklmnopqrstuvwxyz", rng)));
    bytes.extend((0..4).map(|_| *choose(b"0123456789", rng)));
    bytes.push(*choose(b"!@#$%^&*()-_=+[]{};:,.<>?/", rng));
    bytes.extend((0..6).map(|_| {
        *choose(
            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
            rng,
        )
    }));
    bytes.shuffle(rng);
    String::from_utf8(bytes).expect("ASCII password")
}

fn date_after(days: i64) -> String {
    let date = (OffsetDateTime::now_utc() + Duration::days(days)).date();
    format!(
        "{:04}-{:02}-{:02}",
        date.year(),
        date.month() as u8,
        date.day()
    )
}

fn timestamp() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    OffsetDateTime::from_unix_timestamp(seconds)
        .unwrap_or(OffsetDateTime::UNIX_EPOCH)
        .to_string()
}

fn capitalize(value: &str) -> String {
    let mut characters = value.chars();
    characters
        .next()
        .map(char::to_uppercase)
        .into_iter()
        .flatten()
        .chain(characters)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_the_python_seed_command() {
        assert_eq!(
            SeedOptions::default(),
            SeedOptions {
                users: 60,
                apis: 20,
                endpoints: 6,
                groups: 10,
                protos: 6,
                logs: 2_000,
                seed: None
            }
        );
    }

    #[test]
    fn seed_metrics_backfills_historical_minute_buckets_like_python() {
        let aggregator = crate::observability::analytics_aggregator::AnalyticsAggregator::new();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        // Mirror seed_metrics' own backfill loop against an isolated aggregator
        // (not the process-global one) so the test is hermetic.
        for minutes_ago in (1..=400).rev() {
            let timestamp = now.saturating_sub(minutes_ago * 60);
            aggregator.record_request_at(
                timestamp,
                Some("rest:demo"),
                Some("admin"),
                None,
                200,
                42.0,
                0,
                0,
            );
        }
        let series = aggregator.get_timeseries();
        assert_eq!(series.len(), 400, "one bucket per historical minute");
        let mut timestamps: Vec<u64> = series.iter().map(|point| point.timestamp).collect();
        let deduped_len = {
            timestamps.dedup();
            timestamps.len()
        };
        assert_eq!(
            deduped_len, 400,
            "each bucket has a distinct minute timestamp"
        );
        assert!(
            timestamps.windows(2).all(|pair| pair[0] < pair[1]),
            "strictly increasing"
        );
    }

    #[test]
    fn seeded_generators_are_reproducible() {
        let mut first = StdRng::seed_from_u64(17);
        let mut second = StdRng::seed_from_u64(17);
        assert_eq!(
            random_word(4, 10, &mut first),
            random_word(4, 10, &mut second)
        );
        assert_eq!(random_password(&mut first), random_password(&mut second));
    }
}
