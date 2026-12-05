# Configuration Reference

## Core Settings

| Variable | Default | Description |
|----------|---------|-------------|
| `ENV` | `development` | `development` or `production`. Production enforces HTTPS |
| `PORT` | `3001` | Backend API port |
| `WEB_PORT` | `3000` | Frontend port (Docker only) |
| `THREADS` | `4` | Worker threads. Must be `1` in MEM mode |
| `DEV_RELOAD` | `false` | Auto-reload on code changes |
| `PID_FILE` | `doorman.pid` | Process ID file path |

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
| `MEM_DUMP_PATH` | `generated/memory_dump.bin` | Memory dump file path |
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
| `AUTH_EXPIRE_TIME` | `30` | Access token expiration (numeric) |
| `AUTH_EXPIRE_TIME_FREQ` | `minutes` | `seconds`, `minutes`, `hours`, `days` |
| `AUTH_REFRESH_EXPIRE_TIME` | `7` | Refresh token expiration (numeric) |
| `AUTH_REFRESH_EXPIRE_FREQ` | `days` | `seconds`, `minutes`, `hours`, `days` |
| `TOKEN_ENCRYPTION_KEY` | - | Encrypt API keys at rest (recommended) |
| `HTTPS_ONLY` | `false` | **Required in production.** Enforces HTTPS, secure cookies, CSRF |

## Single Sign-On and SCIM

Set these on the gateway before startup. For provider setup and a local walkthrough, see the [SSO guide](sso.md).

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

## CORS

| Variable | Default | Description |
|----------|---------|-------------|
| `ALLOWED_ORIGINS` | `*` | Comma-separated origins. **No `*` in production** |
| `ALLOW_CREDENTIALS` | `false` | Allow cookies/auth headers |
| `ALLOW_METHODS` | `GET,POST,PUT,DELETE,OPTIONS,PATCH,HEAD` | Allowed HTTP methods |
| `ALLOW_HEADERS` | `*` | Allowed request headers |
| `CORS_STRICT` | `false` | Disallow wildcards with credentials (production) |
| `COOKIE_DOMAIN` | `localhost` | Cookie domain |

## IP Access Control

| Variable | Default | Description |
|----------|---------|-------------|
| `LOCAL_HOST_IP_BYPASS` | `false` | Localhost bypasses IP filters. **Disable in production** |

**Platform IP Settings** (configured via UI/API):
- `ip_whitelist` - Allowed IPs/CIDRs
- `ip_blacklist` - Denied IPs/CIDRs  
- `trust_x_forwarded_for` - Trust proxy headers
- `xff_trusted_proxies` - Trusted proxy IPs (required when trust=true)

## Request Limits

| Variable | Default | Description |
|----------|---------|-------------|
| `MAX_BODY_SIZE_BYTES` | `1048576` (1MB) | Global max request body size |
| `MAX_BODY_SIZE_BYTES_REST` | - | Override for `/api/rest/*` |
| `MAX_BODY_SIZE_BYTES_SOAP` | - | Override for `/api/soap/*` (e.g., 2MB) |
| `MAX_BODY_SIZE_BYTES_GRAPHQL` | - | Override for `/api/graphql/*` |
| `MAX_BODY_SIZE_BYTES_GRPC` | - | Override for `/api/grpc/*` |
| `MAX_MULTIPART_SIZE_BYTES` | `10485760` (10MB) | Max multipart upload size |

## Logging

| Variable | Default | Description |
|----------|---------|-------------|
| `LOG_FORMAT` | `plain` | `plain` or `json` (use json in production) |
| `LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL` |

## HTTP Resilience

| Variable | Default | Description |
|----------|---------|-------------|
| `HTTP_CONNECT_TIMEOUT` | `5.0` | TCP connection timeout (seconds) |
| `HTTP_READ_TIMEOUT` | `30.0` | Response read timeout |
| `HTTP_WRITE_TIMEOUT` | `30.0` | Request write timeout |
| `HTTP_TIMEOUT` | `30.0` | Pool acquire timeout |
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
