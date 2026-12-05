# Configuration Reference

## Core Settings

| Variable | Default | Description |
|----------|---------|-------------|
| `ENV` | `development` | `development` or `production`. Production enforces HTTPS |
| `PORT` | `3001` | Backend API port |
| `WEB_PORT` | `3000` | Frontend port (Docker only) |
| `THREADS` | `4` | Worker threads. Must be `1` in MEM mode |
| `DEV_RELOAD` | `false` | Legacy Python auto-reload; ignored by the Rust gateway |
| `PID_FILE` | `doorman.pid` | Process ID file path |

## Frontend Configuration

The web client is **domain-agnostic** and automatically detects the correct API URL at runtime:

- **Development (port 3000):** API calls → `http://localhost:3001`
- **Production/Reverse Proxy:** API calls → same origin as web client

**No configuration needed for reverse proxy deployments!** The frontend will automatically use the correct domain.

**Advanced Override (optional):**

If you need to manually override the API URL (e.g., separate API subdomain), you can set it in browser localStorage:

```javascript
localStorage.setItem('API_URL', 'https://api.doorman.example.com')
```

## Admin Credentials (Required)

| Variable | Description |
|----------|-------------|
| `DOORMAN_ADMIN_EMAIL` | Admin email (auto-created in MEM mode) |
| `DOORMAN_ADMIN_PASSWORD` | Admin password (min 12 chars) |

## Cache & Database

| Variable | Default | Description |
|----------|---------|-------------|
| `MEM_OR_EXTERNAL` | `MEM` | `MEM` (in-memory) or `REDIS` (production) |
| `MEM_ENCRYPTION_KEY` | - | 32+ char secret for memory dumps (required for dumps) |
| `MEM_DUMP_PATH` | `generated/memory_dump.bin` | Memory dump file path. Relative paths are resolved from the service working directory; the container default maps to the `/app/data` volume. |
| `MEM_AUTO_SAVE_ENABLED` | `false` | Periodically dump memory-mode data to `MEM_DUMP_PATH`. **Migration note:** the Python gateway dumped periodically even when this was unset or `false`; set it to `true` to keep that behaviour. |
| `MEM_AUTO_SAVE_FREQ` | `900` | Seconds between memory auto-saves (minimum 60). |
| `SECURITY_SETTINGS_FILE` | `generated/security_settings.json` | Best-effort JSON mirror of security settings. Memory-mode startup loads it only when no settings document exists; external mode always uses MongoDB. Compose defaults to `/app/data/security_settings.json` on its persistent volume. |
| `PYTHONINTMAXSTRDIGITS` | `4300` | Digit limit for security-settings interval strings and autosave environment integers. Use `0` for unlimited digits or a value from `640` to `2147483647`. Captured at startup; invalid values prevent startup. |
| `REDIS_HOST` | `localhost` | Redis hostname |
| `REDIS_PORT` | `6379` | Redis port |
| `REDIS_DB` | `0` | Redis database number |
| `MONGO_DB_HOSTS` | `localhost:27017` | MongoDB hosts (comma-separated) |
| `MONGO_REPLICA_SET_NAME` | `rs0` | MongoDB replica set name |

**Note:** `THREADS=1` required when `MEM_OR_EXTERNAL=MEM`

## Security & Authentication

| Variable | Default | Description |
|----------|---------|-------------|
| `JWT_SECRET_KEY` | - | **Required.** JWT signing secret (32+ chars) |
| `LOGIN_ACCOUNT_RATE_LIMIT` / `LOGIN_ACCOUNT_RATE_WINDOW` | `10` / `900` | Login attempts allowed per account per window (seconds); complements the per-IP limit |
| `REGISTER_ACCOUNT_RATE_LIMIT` / `REGISTER_ACCOUNT_RATE_WINDOW` | `5` / `3600` | Registration attempts per account per window (seconds) |
| `AUTH_EXPIRE_TIME` | `30` | Access token expiration (numeric) |
| `AUTH_EXPIRE_TIME_FREQ` | `minutes` | `seconds`, `minutes`, `hours`, `days` |
| `AUTH_REFRESH_EXPIRE_TIME` | `7` | Refresh token expiration (numeric) |
| `AUTH_REFRESH_EXPIRE_FREQ` | `days` | `seconds`, `minutes`, `hours`, `days` |
| `TOKEN_ENCRYPTION_KEY` | - | Encrypts provider and API keys at rest. **Required in production with external storage** (32+ characters). Set it before first start: changing it later invalidates every personal AI key. |
| `HTTPS_ONLY` | `false` | **Required in production.** Enforces HTTPS, secure cookies, CSRF |
| `DOWNSTREAM_TLS_MODE` | `proxy` | `proxy` keeps external TLS termination; `native` terminates TLS in the Rust listener. |
| `DOWNSTREAM_TLS_CERT_FILE` | unset | PEM certificate chain for native TLS. Required when mode is `native`. |
| `DOWNSTREAM_TLS_KEY_FILE` | unset | PEM private key for native TLS. Required when mode is `native`. |
| `TLS_PROFILES_FILE` | unset | YAML file defining file-managed client-CA and upstream TLS profiles. |
| `TLS_SECRET_ENCRYPTION_KEY` | unset | Base64 of exactly 32 random bytes, shared across nodes. Required for admin-managed TLS material; without it uploads are rejected. |

## IP Access Control

| Variable | Default | Description |
|----------|---------|-------------|
| `LOCAL_HOST_IP_BYPASS` | `false` | Localhost bypasses IP filters. **Disable in production** |

**Platform IP Settings** (configured via UI/API):

- `ip_whitelist` - Allowed IPs/CIDRs
- `ip_blacklist` - Denied IPs/CIDRs  
- `trust_x_forwarded_for` - Trust proxy headers
- `xff_trusted_proxies` - Trusted proxy IPs/CIDRs. An empty list trusts any direct peer when forwarding-header trust is enabled.

IP lists preserve supplied strings and convert JSON scalar items to strings. A null field leaves its list unchanged; an empty list clears it. Invalid IP patterns never match a client or proxy, so a nonempty whitelist with no matching valid entry denies access.

Policy matching trims surrounding whitespace. IPv4 networks accept prefix lengths, dotted netmasks such as `203.0.113.0/255.255.255.0`, and hostmasks such as `203.0.113.0/0.0.0.255`. IPv6 networks accept numeric prefix lengths. Numeric prefixes use unsigned ASCII digits.

## Request Limits

| Variable | Default | Description |
|----------|---------|-------------|
| `MAX_BODY_SIZE_BYTES` | `1048576` (1MB) | Global max request body size |
| `MAX_BODY_SIZE_BYTES_REST` | - | Override for `/api/rest/*` |
| `MAX_BODY_SIZE_BYTES_SOAP` | - | Override for `/api/soap/*` (e.g., 2MB) |
| `MAX_BODY_SIZE_BYTES_GRAPHQL` | - | Override for `/api/graphql/*` |
| `MAX_BODY_SIZE_BYTES_GRPC` | - | Override for `/api/grpc/*` |
| `MAX_BODY_SIZE_AI` | `33554432` (32 MiB) | Max request body for `/api/ai/*`; ignored when `DISABLE_BODY_SIZE_LIMIT=true` |
| `MAX_MULTIPART_SIZE_BYTES` | `10485760` (10MB) | Max multipart upload size |

## AI Gateway

| Variable | Default | Description |
|----------|---------|-------------|
| `AI_USER_ID_SALT` | Derived from `TOKEN_ENCRYPTION_KEY` / `MEM_ENCRYPTION_KEY` | Optional HMAC salt for pseudonymous provider user IDs (`safety_identifier` / `metadata.user_id`). Changing it breaks per-user continuity at the provider. |
| `AI_CACHE_MAX_BYTES` | `268435456` (256 MiB) | Most memory the AI response cache uses when Doorman runs without external storage. With external storage, answers go to Redis and this is ignored. |
| `AI_BUILTIN_PRICES` | `true` | Set to `false` to stop using the built-in model price list. Only prices entered in AI Gateway → Providers → Model prices are then used. |
| `DOORMAN_EGRESS_IPS` | unset | Comma-separated outbound IPs, displayed in AI settings for provider allowlisting. Does not configure network routing. |
| `REVOCATION_PURGE_INTERVAL_SECONDS` | `300` | How often expired token revocations and expired AI prompt logs are purged |
| `DOORMAN_AI_LIVE_TEST` | unset | Set to `1` to opt into live provider tests when separately configured credentials are available. Never required for fixture tests. |

## MCP Gateway

| Variable | Default | Description |
|----------|---------|-------------|
| `DOORMAN_PUBLIC_URL` | unset | Canonical public gateway base URL and MCP OAuth issuer. Use HTTPS, or HTTP on loopback for local development. Leave unset to use personal Doorman keys without MCP OAuth. |
| `DOORMAN_CONSOLE_URL` | Same as `DOORMAN_PUBLIC_URL` | Public base URL of the web console that serves MCP OAuth consent. Set this if the gateway and console use separate URLs. |
| `DOORMAN_MCP_DEMO_PORT` | `8098` | Local host port for the SDK fixture in `docker/mcp-demo/compose.yaml`. Set the demo registration's upstream URL to match if you change it. |
| `DOORMAN_MCP_DEMO_TOKEN` | `doorman-mcp-demo-only` | Bearer required by the local SDK fixture. Supply it as the mapped upstream credential through Doorman. |

## Single Sign-On and SCIM

Set these on the gateway before startup. For provider setup and a local walkthrough, see the [SSO guide](09-sso.md).

| Variable | Default | Description |
|----------|---------|-------------|
| `DOORMAN_PUBLIC_URL` | unset | Required for console OIDC, SAML, and SCIM. Use the public base URL that serves those routes. Use HTTPS outside local loopback testing. |
| `DOORMAN_CONSOLE_URL` | Public URL | Base URL of the console that receives users after sign-in. |
| `SSO_OIDC_ISSUER` | unset | Exact OIDC issuer, including any tenant or realm path. Enables OIDC sign-in. |
| `SSO_OIDC_CLIENT_ID` | unset | Required when OIDC is enabled. |
| `SSO_OIDC_CLIENT_SECRET` | unset | Secret for a confidential OIDC client. A public client uses PKCE without a secret. |
| `SSO_OIDC_SCOPES` | `openid email profile` | Space-separated scopes. Include `openid`. |
| `SSO_OIDC_GROUPS_CLAIM` | `groups` | Literal ID token claim name. Accepts a string or string array. |
| `SSO_OIDC_DISPLAY_NAME` | `SSO` | Sign-in button label. |
| `SSO_SAML_IDP_METADATA_URL` | unset | URL of trusted IdP metadata. Set this or the file to enable SAML. |
| `SSO_SAML_IDP_METADATA_FILE` | unset | Path to trusted IdP metadata mounted on the gateway. Mutually exclusive with the URL. |
| `SSO_SAML_SP_ENTITY_ID` | `{public URL}/sso/saml/metadata` | Doorman's SAML service-provider entity ID. |
| `SSO_SAML_EMAIL_ATTRIBUTE` | NameID | SAML attribute holding the email address. Set an explicit attribute when NameID is an opaque persistent identifier. |
| `SSO_SAML_GROUPS_ATTRIBUTE` | `groups` | SAML attribute holding IdP groups. |
| `SSO_SAML_DISPLAY_NAME` | `SAML` | Sign-in button label. |
| `SSO_GROUP_MAP` | `{}` | JSON object mapping IdP group names to Doorman group arrays. SCIM uses the pushed group's display name. |
| `SSO_ROLE_MAP` | `[]` | Ordered JSON array of `{"idp_group":"name","role":"role"}` objects. The first matching rule wins. |
| `SSO_DEFAULT_ROLE` | `user` | Role for newly provisioned users without a matching role rule. Use a non-administrative role. |
| `SSO_JIT` | `true` | Create an account on the first eligible SSO sign-in. |
| `SSO_LINK_BY_EMAIL` | `false` | Opt into verified email linking for eligible existing users. Privileged and recovery accounts are excluded. |
| `SSO_REQUIRED` | `false` | Require SSO for console sign-in. Requires OIDC or SAML to be configured. |
| `SSO_BREAKGLASS_USERS` | unset | Comma-separated Doorman usernames allowed to use password sign-in when SSO is required. |
| `SCIM_TOKEN` | unset | Bearer token of at least 32 characters. Enables `/scim/v2`. |
| `JWT_OIDC_ISSUERS` | `[]` | JSON array of external API JWT issuers. Each entry has `issuer`, required `audiences`, optional `jwks_uri`, `algorithms` (default `["RS256"]`), `username_claim` (default `sub`), and optional `groups_claim`. API permissions use the active local user. |

## OpenTelemetry

Set these variables on the gateway process or container before startup. See the [AI Gateway OpenTelemetry guide](08-ai-gateway.md#opentelemetry) for a local Collector example and the exported fields.

| Variable | Default | Description |
|----------|---------|-------------|
| `OTEL_EXPORTER_OTLP_ENDPOINT` | unset | Base endpoint for both signals. HTTP/protobuf appends `/v1/traces` and `/v1/metrics`. For gRPC, use the receiver's gRPC address. |
| `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` | unset | Overrides the base endpoint for traces. For HTTP/protobuf, supply the full trace URL, including its path. |
| `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT` | unset | Overrides the base endpoint for metrics. For HTTP/protobuf, supply the full metrics URL, including its path. |
| `OTEL_EXPORTER_OTLP_PROTOCOL` | `http/protobuf` | OTLP transport. Set to `grpc` to use gRPC. |
| `OTEL_EXPORTER_OTLP_HEADERS` | unset | Comma-separated `key=value` pairs for the exporter. Percent-encode reserved characters in values. |
| `OTEL_SERVICE_NAME` | `doorman-gateway` | Service name shown in the observability backend. |
| `OTEL_RESOURCE_ATTRIBUTES` | unset | Comma-separated resource attributes, for example `deployment.environment.name=production`. |
| `OTEL_TRACES_SAMPLER` | `parentbased_always_on` | Trace sampling policy. The default samples new traces and respects upstream sampling decisions. |
| `OTEL_TRACES_SAMPLER_ARG` | unset | Sampler argument, such as `0.1` for `parentbased_traceidratio`. |
| `OTEL_SDK_DISABLED` | `false` | Set to `true` to disable both signals even when endpoints are configured. |
| `DOORMAN_OTEL_INCLUDE_USER` | `false` | Set to `true` to include the Doorman username as `enduser.id` on AI server spans. Metrics never include it. |

## Logging

| Variable | Default | Description |
|----------|---------|-------------|
| `LOGS_ENABLED` | `true` | Set to `false` to disable stored request/audit logs, logging APIs, and the Logs page. Metrics and analytics remain enabled. |
| `LOG_FORMAT` | `plain` | `plain` or `json` (use json in production) |
| `LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL` |

## HTTP Resilience

| Variable | Default | Description |
|----------|---------|-------------|
| `HTTP_CONNECT_TIMEOUT` | `5.0` | TCP connection timeout (seconds) |
| `HTTP_READ_TIMEOUT` | `30.0` | Response read timeout |
| `HTTP_WRITE_TIMEOUT` | `30.0` | Legacy Python write timeout; ignored by the Rust gateway |
| `HTTP_TIMEOUT` | `30.0` | Legacy Python pool-acquire timeout; ignored by the Rust gateway |
| `HTTP_MAX_KEEPALIVE` | `50` | Idle pooled upstream connections (per upstream host) |
| `HTTP_KEEPALIVE_EXPIRY` | `30.0` | Seconds an idle upstream connection is kept |
| `ENABLE_HTTPX_CLIENT_CACHE` | `true` | `false` disables upstream connection reuse |
| `HTTP_ENABLE_HTTP2` | `false` | `true` allows HTTP/2 to upstreams; otherwise HTTP/1.1 only |
| `HTTP_MAX_CONNECTIONS` | `100` | Legacy Python total connection cap; ignored by the Rust gateway |
| `HTTP_RETRY_BASE_DELAY` | `0.25` | Retry base delay (seconds) |
| `HTTP_RETRY_MAX_DELAY` | `2.0` | Max retry backoff |
| `CIRCUIT_BREAKER_ENABLED` | `true` | Enable circuit breaker |
| `CIRCUIT_BREAKER_THRESHOLD` | `5` | Failures before opening |
| `CIRCUIT_BREAKER_TIMEOUT` | `30` | Seconds before half-open probe |

**Per-API overrides:** `api_connect_timeout`, `api_read_timeout`, `api_write_timeout`, `api_pool_timeout`, `api_allowed_retry_count`

## Other

| Variable | Default | Description |
|----------|---------|-------------|
| `STRICT_RESPONSE_ENVELOPE` | `false` | Wrap all platform API responses in envelope |

## Best Practices

**Development:**
- `MEM_OR_EXTERNAL=MEM`, `THREADS=1`
- `DEV_RELOAD=true`, `LOG_LEVEL=DEBUG`

**Production:**
- `ENV=production`, `HTTPS_ONLY=true` (required)
- `MEM_OR_EXTERNAL=REDIS`, `THREADS=4-8`
- `CORS_STRICT=true` with explicit origins
- `LOG_FORMAT=json`
- Store secrets in vault
- `LOCAL_HOST_IP_BYPASS=false`
