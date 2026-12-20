use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use serde_json::{Value, json};
use tokio::sync::RwLock;

use crate::storage::models::PolicyDocuments;

#[derive(Clone, Default)]
pub struct MemoryStorage {
    pub collections: Arc<RwLock<HashMap<String, Vec<Value>>>>,
    pub counters: Arc<RwLock<HashMap<String, ExpiringValue>>>,
    pub policy_revision: Arc<AtomicU64>,
    /// Counter writes since the last expired-entry sweep.
    counter_writes: Arc<AtomicU64>,
}

/// Sweep expired counters once per this many writes. Time-bucketed and
/// one-use keys are rarely touched again after their window, so read-time
/// expiry alone would let them accumulate indefinitely.
const COUNTER_SWEEP_INTERVAL: u64 = 4096;

#[derive(Clone)]
pub struct ExpiringValue {
    pub value: Value,
    pub expires_at: Option<Instant>,
}

impl MemoryStorage {
    pub fn new() -> Self {
        let mut collections = HashMap::new();
        for name in [
            "users",
            "apis",
            "endpoints",
            "groups",
            "roles",
            "subscriptions",
            "routings",
            "credit_defs",
            "user_credits",
            "endpoint_validations",
            "settings",
            "revocations",
            "vault_entries",
            "tiers",
            "user_tier_assignments",
            "rate_limit_rules",
            "config_snapshots",
            "tls_profiles",
            "ai_access_keys",
            "ai_budgets",
            "ai_guardrails",
            "ai_prompt_logs",
        ] {
            collections.insert(name.to_owned(), Vec::new());
        }
        Self {
            collections: Arc::new(RwLock::new(collections)),
            counters: Arc::new(RwLock::new(HashMap::new())),
            policy_revision: Arc::new(AtomicU64::new(0)),
            counter_writes: Arc::new(AtomicU64::new(0)),
        }
    }

    pub async fn load_policy_documents(&self) -> PolicyDocuments {
        let collections = self.collections.read().await;
        let get = |name: &str| collections.get(name).cloned().unwrap_or_default();
        PolicyDocuments {
            apis: get("apis"),
            endpoints: get("endpoints"),
            endpoint_validations: get("endpoint_validations"),
            users: get("users"),
            roles: get("roles"),
            subscriptions: get("subscriptions"),
            routings: get("routings"),
            credit_defs: get("credit_defs"),
            user_credits: get("user_credits"),
            settings: get("settings"),
            revocations: get("revocations"),
            tiers: get("tiers"),
            tier_assignments: get("user_tier_assignments"),
            ai_access_keys: get("ai_access_keys"),
            ai_budgets: get("ai_budgets"),
            ai_guardrails: get("ai_guardrails"),
        }
    }

    pub fn revision(&self) -> u64 {
        self.policy_revision.load(Ordering::SeqCst)
    }

    pub fn bump_revision(&self) -> u64 {
        self.policy_revision.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Amortized reclamation of expired counters, run under the caller's write
    /// lock. It never extends a TTL or touches a live entry.
    fn maybe_sweep(&self, counters: &mut HashMap<String, ExpiringValue>, now: Instant) {
        if self.counter_writes.fetch_add(1, Ordering::Relaxed) % COUNTER_SWEEP_INTERVAL
            == COUNTER_SWEEP_INTERVAL - 1
        {
            counters.retain(|_, entry| entry.expires_at.is_none_or(|expiry| expiry > now));
        }
    }

    pub async fn increment(&self, key: &str, amount: u64, ttl_seconds: u64) -> u64 {
        let mut counters = self.counters.write().await;
        let now = Instant::now();
        self.maybe_sweep(&mut counters, now);
        if counters
            .get(key)
            .and_then(|entry| entry.expires_at)
            .is_some_and(|expiry| expiry <= now)
        {
            counters.remove(key);
        }
        let entry = counters
            .entry(key.to_owned())
            .or_insert_with(|| ExpiringValue {
                value: json!(0),
                expires_at: Some(now + Duration::from_secs(ttl_seconds.max(1))),
            });
        let next = entry.value.as_u64().unwrap_or(0).saturating_add(amount);
        entry.value = json!(next);
        if entry.expires_at.is_none() {
            entry.expires_at = Some(now + Duration::from_secs(ttl_seconds.max(1)));
        }
        next
    }

    pub async fn get_value(&self, key: &str) -> Option<Value> {
        let mut counters = self.counters.write().await;
        if counters
            .get(key)
            .and_then(|entry| entry.expires_at)
            .is_some_and(|expiry| expiry <= Instant::now())
        {
            counters.remove(key);
        }
        counters.get(key).map(|entry| entry.value.clone())
    }

    pub async fn set_value(&self, key: &str, value: Value, ttl_seconds: u64) {
        let mut counters = self.counters.write().await;
        let now = Instant::now();
        self.maybe_sweep(&mut counters, now);
        counters.insert(
            key.to_owned(),
            ExpiringValue {
                value,
                expires_at: Some(now + Duration::from_secs(ttl_seconds.max(1))),
            },
        );
    }

    pub async fn clear_runtime(&self) {
        self.counters.write().await.clear();
        self.bump_revision();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn expired_counters_are_reclaimed_without_being_touched_again() {
        let memory = MemoryStorage::new();
        memory.counters.write().await.insert(
            "rate:old-window".to_owned(),
            ExpiringValue {
                value: json!(3),
                expires_at: Some(Instant::now() - Duration::from_secs(1)),
            },
        );
        memory.increment("rate:live", 1, 60).await;
        for _ in 0..COUNTER_SWEEP_INTERVAL {
            memory.increment("rate:live", 1, 60).await;
        }
        let counters = memory.counters.read().await;
        assert!(!counters.contains_key("rate:old-window"));
        assert_eq!(
            counters.get("rate:live").map(|entry| entry.value.clone()),
            Some(json!(COUNTER_SWEEP_INTERVAL + 1))
        );
    }
}
