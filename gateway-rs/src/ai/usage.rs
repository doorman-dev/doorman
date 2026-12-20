//! Normalised token usage and the stream usage parser contract (plan §5.10).

/// Normalised: input_tokens = UNCACHED input. OpenAI: prompt - cached. Anthropic: as-is.
/// Gemini: prompt - cachedContent; Gemini output = candidates + thoughts.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct AiUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
    pub reasoning_tokens: u64,
    pub estimated: bool,
    pub refusal: bool,
}

pub trait StreamUsageParser: Send {
    fn on_event(&mut self, event: &crate::ai::sse::SseEvent);
    /// Text deltas only, capped at 256 KiB.
    fn completion_text(&self) -> Option<&str>;
    /// None → caller estimates (bytes/4) and sets estimated=true.
    fn finish(self: Box<Self>) -> Option<AiUsage>;
    /// True once the provider's end-of-reply marker was seen (OpenAI `[DONE]`,
    /// Anthropic `message_stop`, a Gemini `finishReason`, Bedrock
    /// `messageStop`). Only such streams are stored in the response cache.
    fn terminal_seen(&self) -> bool {
        false
    }
}

use std::{
    future::Future,
    path::PathBuf,
    pin::Pin,
    sync::{
        Arc, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};

use bytes::Bytes;
use futures_util::{Stream, stream::BoxStream};

use serde_json::{Value, json};

use crate::{
    ai::{
        adapter::AiProvider,
        pricing::{CostResult, PriceTable},
        sse::SseParser,
    },
    storage::runtime::SharedStorage,
};

/// Failed usage writes (exposed as `doorman_ai_usage_record_failures_total`).
pub static USAGE_RECORD_FAILURES: AtomicU64 = AtomicU64::new(0);

const PRICE_CACHE_TTL: Duration = Duration::from_secs(60);
/// After a failed `ai_pricing` read, how soon the next lookup retries.
const PRICE_RETRY_AFTER_FAILURE: Duration = Duration::from_secs(5);
/// Failed `ai_pricing` refreshes (served the last loaded table instead).
pub static PRICE_REFRESH_FAILURES: AtomicU64 = AtomicU64::new(0);

/// Price tables keyed by storage instance (one per gateway in production).
type CachedPrices = std::collections::HashMap<u64, (Instant, Arc<PriceTable>)>;

fn price_cache() -> &'static RwLock<CachedPrices> {
    static CACHE: std::sync::OnceLock<RwLock<CachedPrices>> = std::sync::OnceLock::new();
    CACHE.get_or_init(Default::default)
}

/// Drops the cached price tables; the next lookup reloads `ai_pricing`.
pub fn invalidate_price_table() {
    if let Ok(mut cache) = price_cache().write() {
        cache.clear();
    }
}

/// The `ai_pricing` table, cached for 60 s. Invalid rows are skipped (and
/// logged) so one bad row never unprices everything.
pub async fn price_table(storage: Option<&SharedStorage>) -> Arc<PriceTable> {
    // A per-storage id, not its address: a freed storage's address can be
    // reused by a new one, which would then see stale prices.
    let cache_key = storage.map_or(0, SharedStorage::instance_id);
    let mut last_good: Option<Arc<PriceTable>> = None;
    if let Ok(cache) = price_cache().read()
        && let Some((loaded_at, table)) = cache.get(&cache_key)
    {
        if loaded_at.elapsed() < PRICE_CACHE_TTL {
            return table.clone();
        }
        last_good = Some(table.clone());
    }
    let docs = match storage {
        Some(storage) => match storage.find_many("ai_pricing", &json!({})).await {
            Ok(docs) => docs,
            Err(error) => {
                // A failed read is not an empty table: keep charging at the
                // last loaded (negotiated) rates and retry soon. Only a cold
                // start with no prior table falls back to built-in prices.
                PRICE_REFRESH_FAILURES.fetch_add(1, Ordering::Relaxed);
                tracing::error!(%error, "failed to load AI pricing; keeping last loaded table");
                let table =
                    last_good.unwrap_or_else(|| Arc::new(PriceTable::empty().with_builtin()));
                let retry_at = Instant::now()
                    .checked_sub(PRICE_CACHE_TTL.saturating_sub(PRICE_RETRY_AFTER_FAILURE))
                    .unwrap_or_else(Instant::now);
                if let Ok(mut cache) = price_cache().write() {
                    cache.insert(cache_key, (retry_at, table.clone()));
                }
                return table;
            }
        },
        None => Vec::new(),
    };
    let valid: Vec<Value> = docs
        .into_iter()
        .filter(|doc| match crate::ai::pricing::validate_pricing_doc(doc) {
            Ok(()) => true,
            Err(error) => {
                tracing::warn!(%error, "skipping invalid AI pricing row");
                false
            }
        })
        .collect();
    let table = Arc::new(
        PriceTable::from_docs(&valid)
            .unwrap_or_else(|_| PriceTable::empty())
            .with_builtin(),
    );
    if let Ok(mut cache) = price_cache().write() {
        cache.insert(cache_key, (Instant::now(), table.clone()));
    }
    table
}

/// Largest single SSE event the usage tap buffers (plan P2.1).
const MAX_SSE_EVENT_BYTES: usize = 1024 * 1024;

/// Everything `record_usage` needs about one AI request.
#[derive(Clone)]
pub struct FinalizeCtx {
    pub storage: Option<Arc<SharedStorage>>,
    pub request_id: String,
    pub provider: AiProvider,
    /// "{name}/{ver}" as requested.
    pub api: String,
    /// The model actually sent upstream.
    pub model: String,
    pub username: Option<String>,
    pub operation: &'static str,
    pub metered: bool,
    pub stream: bool,
    pub status: u16,
    pub started: Instant,
    pub ttft_ms: Option<u64>,
    pub request_bytes: u64,
    pub response_bytes: u64,
    /// Bandwidth counter key and TTL, when the API meters bandwidth.
    pub bandwidth: Option<(String, u64)>,
    pub redactions: u32,
    /// Upstream targets that failed before one answered (failover).
    pub fallbacks: u32,
    /// The user's groups at request time (snapshot for the group breakdown).
    pub groups: Vec<String>,
    /// The user's role and tier at request time (snapshots for the breakdown).
    pub role: Option<String>,
    pub tier: Option<String>,
    /// Activity log directory, when activity logging is enabled.
    pub log_dir: Option<PathBuf>,
    /// Budget counters to charge once usage is known.
    pub budget_charges: Vec<crate::ai::budgets::BudgetCharge>,
    /// Set when the effective log level is `full`.
    pub prompt_log: Option<PromptLog>,
    /// The model name the client sent to the unified endpoint (`/api/ai/v1`);
    /// None for native requests.
    pub unified_model: Option<String>,
    /// Set on a response-cache hit: the provider usage the stored answer cost
    /// when it was first made (recorded as savings; the hit itself is free).
    pub cache_saved: Option<AiUsage>,
    /// OpenTelemetry: the request's SERVER span and the answering upstream
    /// attempt's CLIENT span (None when tracing is off).
    pub server_span: Option<tracing::Span>,
    pub client_span: Option<tracing::Span>,
    /// Milliseconds to the first streamed event carrying output text.
    pub first_chunk_ms: Option<u64>,
}

/// Records a streamed reply while it is forwarded and stores it in the
/// response cache when the stream ends cleanly (step 6).
pub struct StreamCache {
    pub storage: Option<Arc<SharedStorage>>,
    pub key: String,
    pub ttl_seconds: u64,
    /// Status, content type, headers and model; body and usage are filled in.
    pub template: crate::ai::cache::CachedReply,
}

impl StreamCache {
    /// Stores `body` with `usage` when the reply qualifies (decision 6).
    pub fn store(self, body: Vec<u8>, usage: &AiUsage) {
        let mut reply = self.template;
        reply.body = body;
        reply.set_usage(usage);
        if !crate::ai::cache::storable(&reply, usage) {
            return;
        }
        let (storage, key, ttl) = (self.storage, self.key, self.ttl_seconds);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                crate::ai::cache::put(storage.as_deref(), &key, reply, ttl).await;
            });
        }
    }
}

/// Content captured for `ai_prompt_logs` (log level `full`, C8). Text is
/// redacted with the request's guardrails and encrypted when written.
#[derive(Clone)]
pub struct PromptLog {
    pub prompt: String,
    pub completion: Option<String>,
    pub rails: Arc<crate::ai::guardrails::CompiledGuardrails>,
    pub groups: Vec<String>,
    pub retention_days: u64,
    pub redactions: Vec<(String, u32)>,
}

impl PromptLog {
    fn redact(&self, api: &str, text: &str) -> String {
        use crate::ai::guardrails::{Direction, redact_text};
        let mut rails = self.rails.applicable(api, &self.groups, Direction::Input);
        for rail in self.rails.applicable(api, &self.groups, Direction::Output) {
            if !rails.iter().any(|existing| existing.id == rail.id) {
                rails.push(rail);
            }
        }
        redact_text(text, &rails)
    }
}

/// Writes one encrypted prompt log. Without field-encryption key material the
/// content is never stored in plaintext: the log is skipped with an error.
async fn write_prompt_log(storage: &SharedStorage, ctx: &FinalizeCtx, log: &PromptLog) {
    use crate::storage::field_encryption::{encrypt_value, key_material};
    if key_material().is_none() {
        USAGE_RECORD_FAILURES.fetch_add(1, Ordering::Relaxed);
        tracing::error!(
            "AI prompt logging is `full` but no TOKEN_ENCRYPTION_KEY/MEM_ENCRYPTION_KEY is set; prompt not stored"
        );
        return;
    }
    let now = time::OffsetDateTime::now_utc();
    let prompt = log.redact(&ctx.api, &log.prompt);
    let completion = log
        .completion
        .as_deref()
        .map(|completion| log.redact(&ctx.api, completion));
    let redactions: Vec<Value> = log
        .redactions
        .iter()
        .map(|(detector, count)| json!({"detector": detector, "count": count}))
        .collect();
    let document = json!({
        "log_id": uuid::Uuid::new_v4().to_string(),
        "request_id": ctx.request_id,
        "at": now.format(&time::format_description::well_known::Rfc3339).unwrap_or_default(),
        "username": ctx.username,
        "api": ctx.api,
        "model": ctx.model,
        "prompt_enc": encrypt_value(Some(&prompt)),
        "completion_enc": encrypt_value(completion.as_deref()),
        "redactions": redactions,
        "cached": ctx.cache_saved.is_some(),
        "expires_at": (now.unix_timestamp().max(0) as u64)
            .saturating_add(log.retention_days.saturating_mul(86_400)),
    });
    if let Err(error) = storage.insert_one("ai_prompt_logs", document).await {
        USAGE_RECORD_FAILURES.fetch_add(1, Ordering::Relaxed);
        tracing::error!(%error, "failed to write AI prompt log");
    }
}

/// Cost of `usage` at the current price table (unpriced → 0 nanos).
pub async fn cost_for(ctx: &FinalizeCtx, usage: &AiUsage) -> CostResult {
    let table = price_table(ctx.storage.as_deref()).await;
    let now = time::OffsetDateTime::now_utc();
    let cost = table.cost(ctx.provider.as_str(), &ctx.model, usage, now);
    // Unpriced as sent: try the base model (Bedrock inference profiles, ARNs).
    let base = crate::ai::providers::adapter_for(ctx.provider).pricing_model(&ctx.model);
    if cost.unpriced && base != ctx.model {
        return table.cost(ctx.provider.as_str(), &base, usage, now);
    }
    cost
}

/// The `ai` block of an activity-log record (plan §5.9).
pub fn activity_block(ctx: &FinalizeCtx, usage: &AiUsage, cost: CostResult) -> Value {
    json!({
        "provider": ctx.provider.as_str(),
        "model": ctx.model,
        "input_tokens": usage.input_tokens,
        "output_tokens": usage.output_tokens,
        "cache_read_tokens": usage.cache_read_tokens,
        "cache_write_tokens": usage.cache_write_tokens,
        "cost_nanos": cost.cost_nanos,
        "estimated": usage.estimated,
        "stream": ctx.stream,
        "redactions": ctx.redactions,
        "fallbacks": ctx.fallbacks,
        "entry": if ctx.unified_model.is_some() { "unified" } else { "native" },
        "cached": ctx.cache_saved.is_some(),
        "requested_model": ctx.unified_model,
    })
}

/// Token estimate used when the provider reported no usage: bytes / 4.
pub fn estimate_usage(request_bytes: u64, response_bytes: u64) -> AiUsage {
    AiUsage {
        input_tokens: request_bytes / 4,
        output_tokens: response_bytes / 4,
        estimated: true,
        ..AiUsage::default()
    }
}

/// Records one finished AI request: the durable daily rollup, the live
/// counters and, for streams, a separate `ai_usage` activity line. Failures
/// are logged and counted and never reach the client.
pub async fn record_usage(mut ctx: FinalizeCtx, usage: AiUsage, cost: Option<CostResult>) {
    if ctx.stream {
        if let (Some(storage), Some((key, ttl))) = (ctx.storage.as_ref(), ctx.bandwidth.as_ref()) {
            let bytes = ctx.request_bytes.saturating_add(ctx.response_bytes);
            if let Err(error) = storage.add_bandwidth(key, bytes, *ttl).await {
                tracing::error!(error = %error, "AI stream bandwidth accounting failed");
            }
        }
    }
    if !ctx.metered {
        crate::ai::telemetry::finish(&mut ctx, &usage, None, 0);
        return;
    }
    let success = (200..300).contains(&ctx.status);
    let cost = match cost {
        Some(cost) => cost,
        None if success => cost_for(&ctx, &usage).await,
        None => CostResult::default(),
    };
    let now = time::OffsetDateTime::now_utc();
    let day = now.date().to_string();
    let username = ctx.username.clone().unwrap_or_default();
    let id = format!("{day}|{}|{}|{username}", ctx.api, ctx.model);
    let latency_ms = ctx.started.elapsed().as_millis() as i64;
    let as_i64 = |value: u64| i64::try_from(value).unwrap_or(i64::MAX);
    let saved = ctx.cache_saved.clone().unwrap_or_default();
    let saved_cost = if ctx.cache_saved.is_some() {
        cost_for(&ctx, &saved).await.cost_nanos
    } else {
        0
    };
    crate::ai::telemetry::finish(&mut ctx, &usage, Some(cost.cost_nanos), saved_cost);
    let inc = [
        ("cache_hits", i64::from(ctx.cache_saved.is_some())),
        // Everything the provider would have read: uncached input plus its
        // own prompt-cache reads and writes (adapters report them apart).
        (
            "saved_input_tokens",
            as_i64(
                saved
                    .input_tokens
                    .saturating_add(saved.cache_read_tokens)
                    .saturating_add(saved.cache_write_tokens),
            ),
        ),
        ("saved_output_tokens", as_i64(saved.output_tokens)),
        ("saved_cost_nanos", as_i64(saved_cost)),
        ("requests", 1),
        ("errors", i64::from(!success)),
        ("input_tokens", as_i64(usage.input_tokens)),
        ("output_tokens", as_i64(usage.output_tokens)),
        ("cache_read_tokens", as_i64(usage.cache_read_tokens)),
        ("cache_write_tokens", as_i64(usage.cache_write_tokens)),
        ("cost_nanos", as_i64(cost.cost_nanos)),
        ("estimated_requests", i64::from(success && usage.estimated)),
        ("unpriced_requests", i64::from(success && cost.unpriced)),
        ("latency_ms_total", latency_ms),
        ("ttft_ms_total", as_i64(ctx.ttft_ms.unwrap_or(0))),
    ];
    let set_on_insert = json!({
        "day": day,
        "api": ctx.api,
        "provider": ctx.provider.as_str(),
        "model": ctx.model,
        "username": username,
        "groups": ctx.groups,
        "role": ctx.role,
        "tier": ctx.tier,
    });
    if let Some(storage) = ctx.storage.as_ref() {
        if success {
            if cost.unpriced
                && ctx
                    .budget_charges
                    .iter()
                    .any(|charge| charge.unit == crate::ai::budgets::BudgetUnit::Cost)
            {
                tracing::warn!(
                    provider = ctx.provider.as_str(),
                    model = %ctx.model,
                    "AI model has no price; USD budgets are not charged for this request. Add a price under AI Gateway pricing"
                );
            }
            crate::ai::budgets::charge(storage, &ctx.budget_charges, &usage, cost.cost_nanos).await;
        }
        if let Some(log) = ctx.prompt_log.as_ref() {
            write_prompt_log(storage, &ctx, log).await;
        }
        if let Err(error) = storage.ai_usage_increment(&id, &set_on_insert, &inc).await {
            USAGE_RECORD_FAILURES.fetch_add(1, Ordering::Relaxed);
            tracing::error!(%error, request_id = %ctx.request_id, "failed to record AI usage rollup");
        }
        let minute = (now.unix_timestamp().max(0) as u64) / 60 * 60;
        let live = [
            ("req", 1),
            ("in", usage.input_tokens),
            ("out", usage.output_tokens),
            ("cost", cost.cost_nanos),
        ];
        if let Err(error) = storage.ai_live_increment(minute, &live).await {
            USAGE_RECORD_FAILURES.fetch_add(1, Ordering::Relaxed);
            tracing::error!(%error, "failed to record AI live counters");
        }
    }
    if ctx.stream
        && let Some(log_dir) = ctx.log_dir.as_deref()
    {
        let mut record = activity_block(&ctx, &usage, cost);
        if let Some(object) = record.as_object_mut() {
            object.insert(
                "time".to_owned(),
                json!(
                    now.format(&time::format_description::well_known::Rfc3339)
                        .unwrap_or_default()
                ),
            );
            object.insert("name".to_owned(), json!("doorman.gateway.rust"));
            object.insert("level".to_owned(), json!("INFO"));
            object.insert("message".to_owned(), json!("ai stream usage recorded"));
            object.insert("type".to_owned(), json!("ai_usage"));
            object.insert("request_id".to_owned(), json!(ctx.request_id));
            object.insert("user".to_owned(), json!(ctx.username));
            object.insert("api".to_owned(), json!(ctx.api));
        }
        if let Err(error) = crate::middleware::activity::append_json_record(log_dir, &record).await
        {
            USAGE_RECORD_FAILURES.fetch_add(1, Ordering::Relaxed);
            tracing::error!(%error, "failed to append AI usage log line");
        }
    }
}

fn spawn_record(ctx: FinalizeCtx, usage: AiUsage) {
    if tokio::runtime::Handle::try_current().is_err() {
        tracing::error!("AI usage dropped: no async runtime");
        return;
    }
    spawn_usage_write(record_usage(ctx, usage, None));
}

/// Usage writes (rollups, logs, charges) still running after their response.
static PENDING_USAGE_WRITES: AtomicU64 = AtomicU64::new(0);

fn usage_writes_idle() -> &'static tokio::sync::Notify {
    static NOTIFY: std::sync::OnceLock<tokio::sync::Notify> = std::sync::OnceLock::new();
    NOTIFY.get_or_init(tokio::sync::Notify::new)
}

struct PendingUsageWrite;

impl Drop for PendingUsageWrite {
    fn drop(&mut self) {
        if PENDING_USAGE_WRITES.fetch_sub(1, Ordering::AcqRel) == 1 {
            usage_writes_idle().notify_waiters();
        }
    }
}

/// Spawns a detached usage write that graceful shutdown waits for
/// ([`drain_usage_writes`]). The response is never delayed by it.
pub fn spawn_usage_write<F>(write: F)
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    PENDING_USAGE_WRITES.fetch_add(1, Ordering::AcqRel);
    let guard = PendingUsageWrite;
    tokio::spawn(async move {
        let _guard = guard;
        write.await;
    });
}

/// Waits up to `limit` for outstanding usage writes; returns how many are
/// still unfinished (0 when fully drained).
pub async fn drain_usage_writes(limit: Duration) -> u64 {
    let wait = async {
        loop {
            let idle = usage_writes_idle().notified();
            tokio::pin!(idle);
            idle.as_mut().enable();
            if PENDING_USAGE_WRITES.load(Ordering::Acquire) == 0 {
                return;
            }
            idle.await;
        }
    };
    let _ = tokio::time::timeout(limit, wait).await;
    PENDING_USAGE_WRITES.load(Ordering::Acquire)
}

/// Forwards upstream SSE bytes unchanged while feeding a copy to the provider's
/// usage parser. Usage is recorded exactly once: at stream end, on idle
/// timeout, on upstream error, or when the client disconnects (drop).
/// Splits a streamed response into events for the usage parser. The client
/// always receives the original bytes.
/// `event: error`, or data that is a JSON error envelope (a top-level
/// `error` field or `"type": "error"`, in any field order): a stream carrying
/// one of these is never cached. AWS frames are checked by message type.
fn is_error_event(event: &crate::ai::sse::SseEvent) -> bool {
    event.event.as_deref() == Some("error")
        || serde_json::from_str::<Value>(&event.data)
            .is_ok_and(|data| crate::ai::cache::is_error_envelope(&data))
}

enum Framer {
    Sse(SseParser),
    /// Bedrock. `failed` = a frame did not decode; usage falls back to the estimate.
    AwsEventStream {
        decoder: crate::ai::eventstream::Decoder,
        failed: bool,
    },
}

impl Framer {
    fn new(framing: crate::ai::adapter::StreamFraming) -> Self {
        match framing {
            crate::ai::adapter::StreamFraming::Sse => {
                Framer::Sse(SseParser::new(MAX_SSE_EVENT_BYTES))
            }
            crate::ai::adapter::StreamFraming::AwsEventStream => Framer::AwsEventStream {
                decoder: crate::ai::eventstream::Decoder::new(MAX_SSE_EVENT_BYTES),
                failed: false,
            },
        }
    }

    /// Returns true when an error event was seen in this chunk.
    fn push(&mut self, chunk: &[u8], parser: &mut Option<Box<dyn StreamUsageParser>>) -> bool {
        let mut saw_error = false;
        match self {
            Framer::Sse(sse) => {
                let was_done = sse.done();
                for event in sse.push(chunk) {
                    saw_error |= is_error_event(&event);
                    if let Some(parser) = parser.as_mut() {
                        parser.on_event(&event);
                    }
                }
                // `[DONE]` is not an event for usage, but it ends the reply.
                if !was_done
                    && sse.done()
                    && let Some(parser) = parser.as_mut()
                {
                    parser.on_event(&crate::ai::sse::SseEvent {
                        event: None,
                        data: "[DONE]".to_owned(),
                    });
                }
            }
            Framer::AwsEventStream { decoder, failed } => {
                if *failed {
                    return saw_error;
                }
                for frame in decoder.push(chunk) {
                    match frame {
                        Ok(frame) => {
                            let event = frame.to_sse_event();
                            saw_error |= frame.is_error() || is_error_event(&event);
                            if let Some(parser) = parser.as_mut() {
                                parser.on_event(&event);
                            }
                        }
                        Err(error) => {
                            tracing::warn!(
                                ?error,
                                "AI event stream did not decode; estimating usage"
                            );
                            *failed = true;
                            *parser = None;
                            return saw_error;
                        }
                    }
                }
            }
        }
        saw_error
    }

    /// True when some of the stream was not seen by the usage parser.
    fn incomplete(&self) -> bool {
        match self {
            Framer::Sse(sse) => sse.overflowed(),
            Framer::AwsEventStream { failed, .. } => *failed,
        }
    }

    /// Every byte was decoded into whole events: nothing skipped, nothing
    /// left half-received when the stream ended.
    fn clean(&self) -> bool {
        !self.incomplete()
            && match self {
                Framer::Sse(sse) => !sse.has_partial(),
                Framer::AwsEventStream { decoder, .. } => !decoder.has_partial(),
            }
    }
}

/// The completion text of a recorded stream (a cache hit with `full` prompt
/// logging), parsed the same way as a live stream.
pub fn stream_completion_text(
    body: &[u8],
    framing: crate::ai::adapter::StreamFraming,
    parser: Box<dyn StreamUsageParser>,
) -> Option<String> {
    let mut framer = Framer::new(framing);
    let mut parser = Some(parser);
    framer.push(body, &mut parser);
    parser?.completion_text().map(str::to_owned)
}

pub struct UsageTap {
    inner: BoxStream<'static, Result<Bytes, reqwest::Error>>,
    framer: Framer,
    parser: Option<Box<dyn StreamUsageParser>>,
    ctx: Option<FinalizeCtx>,
    idle: Duration,
    deadline: Pin<Box<tokio::time::Sleep>>,
    done: bool,
    /// Response cache recording: the writer, the bytes so far, and whether the
    /// stream stopped qualifying (too large or an error event).
    cache: Option<StreamCache>,
    recorded: Vec<u8>,
    uncacheable: bool,
}

impl UsageTap {
    pub fn new(
        inner: BoxStream<'static, Result<Bytes, reqwest::Error>>,
        parser: Box<dyn StreamUsageParser>,
        ctx: FinalizeCtx,
        idle: Duration,
    ) -> Self {
        Self::with_framing(
            inner,
            parser,
            ctx,
            idle,
            crate::ai::adapter::StreamFraming::Sse,
        )
    }

    pub fn with_framing(
        inner: BoxStream<'static, Result<Bytes, reqwest::Error>>,
        parser: Box<dyn StreamUsageParser>,
        ctx: FinalizeCtx,
        idle: Duration,
        framing: crate::ai::adapter::StreamFraming,
    ) -> Self {
        Self {
            inner,
            framer: Framer::new(framing),
            parser: Some(parser),
            ctx: Some(ctx),
            idle,
            deadline: Box::pin(tokio::time::sleep(idle)),
            done: false,
            cache: None,
            recorded: Vec::new(),
            uncacheable: false,
        }
    }

    /// Records the stream for the response cache (step 6).
    pub fn with_cache(mut self, cache: Option<StreamCache>) -> Self {
        self.cache = cache;
        self
    }

    fn finalize(&mut self, complete: bool) {
        let Some(mut ctx) = self.ctx.take() else {
            return;
        };
        if let (Some(log), Some(parser)) = (ctx.prompt_log.as_mut(), self.parser.as_ref()) {
            log.completion = parser.completion_text().map(str::to_owned);
        }
        let terminal = self
            .parser
            .as_ref()
            .is_some_and(|parser| parser.terminal_seen());
        let parsed = self.parser.take().and_then(|parser| parser.finish());
        let usage = match parsed {
            Some(mut usage) => {
                usage.estimated |= !complete || self.framer.incomplete();
                usage
            }
            None => estimate_usage(ctx.request_bytes, ctx.response_bytes),
        };
        // Stored only when the provider said the reply is finished and every
        // frame arrived whole; HTTP end-of-body alone is not enough.
        if let Some(cache) = self.cache.take()
            && complete
            && terminal
            && !self.uncacheable
            && self.framer.clean()
        {
            cache.store(std::mem::take(&mut self.recorded), &usage);
        }
        spawn_record(ctx, usage);
    }
}

impl Stream for UsageTap {
    type Item = Result<Bytes, std::io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = &mut *self;
        if this.done {
            return Poll::Ready(None);
        }
        match this.inner.as_mut().poll_next(cx) {
            Poll::Ready(Some(Ok(chunk))) => {
                let deadline = tokio::time::Instant::now() + this.idle;
                this.deadline.as_mut().reset(deadline);
                if let Some(ctx) = this.ctx.as_mut() {
                    ctx.response_bytes = ctx.response_bytes.saturating_add(chunk.len() as u64);
                    if ctx.ttft_ms.is_none() {
                        ctx.ttft_ms = Some(ctx.started.elapsed().as_millis() as u64);
                    }
                }
                let saw_error = this.framer.push(&chunk, &mut this.parser);
                if let Some(ctx) = this.ctx.as_mut()
                    && ctx.first_chunk_ms.is_none()
                    && this
                        .parser
                        .as_ref()
                        .and_then(|parser| parser.completion_text())
                        .is_some_and(|text| !text.is_empty())
                {
                    ctx.first_chunk_ms = Some(ctx.started.elapsed().as_millis() as u64);
                }
                if this.cache.is_some() && !this.uncacheable {
                    if saw_error
                        || this.recorded.len() + chunk.len() > crate::ai::cache::MAX_ENTRY_BYTES
                    {
                        this.uncacheable = true;
                        this.recorded = Vec::new();
                    } else {
                        this.recorded.extend_from_slice(&chunk);
                    }
                }
                Poll::Ready(Some(Ok(chunk)))
            }
            Poll::Ready(Some(Err(error))) => {
                this.done = true;
                this.finalize(false);
                Poll::Ready(Some(Err(std::io::Error::other(error))))
            }
            Poll::Ready(None) => {
                this.done = true;
                this.finalize(true);
                Poll::Ready(None)
            }
            Poll::Pending => match this.deadline.as_mut().poll(cx) {
                Poll::Ready(()) => {
                    tracing::warn!("AI stream idle timeout; ending stream");
                    // The unified endpoint translates this body; a clean EOF
                    // would read as a finished reply there, so it gets an
                    // error it can surface as an incomplete stream. The native
                    // pass-through keeps its existing end-of-body behaviour.
                    let unified = this
                        .ctx
                        .as_ref()
                        .is_some_and(|ctx| ctx.unified_model.is_some());
                    this.done = true;
                    this.finalize(false);
                    if unified {
                        Poll::Ready(Some(Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "AI stream idle timeout",
                        ))))
                    } else {
                        Poll::Ready(None)
                    }
                }
                Poll::Pending => Poll::Pending,
            },
        }
    }
}

impl Drop for UsageTap {
    fn drop(&mut self) {
        // Client disconnected before the stream ended.
        self.finalize(false);
    }
}
