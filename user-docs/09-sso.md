# Single Sign-On and SCIM

Doorman supports console sign-in through OpenID Connect or SAML 2.0, user and
group provisioning through SCIM 2.0, and external JWTs on protected gateway
APIs. Configure each feature through gateway environment variables. Admins
with Manage Security can review the effective configuration, copy setup URLs,
and inspect JWKS fetch status in **Settings → SSO settings**.

## Before you start

Set `DOORMAN_PUBLIC_URL` to the browser-facing HTTPS base URL. Route
`/sso/*` and, if enabled, `/scim/v2/*` to the gateway. Set
`DOORMAN_CONSOLE_URL` to the browser-facing console URL when it differs.
For a split console and gateway deployment, use a configuration in which
the session cookies issued by the gateway are available to the console.
Use the exact callback or ACS URL displayed in **SSO settings**.

Map IdP group values to existing Doorman groups with `SSO_GROUP_MAP`. Use
`SSO_ROLE_MAP` when group membership should grant a Doorman role. The first
matching role rule wins. This example maps Engineering and Doorman Operators.

```dotenv
SSO_GROUP_MAP='{"Engineering":["engineering"]}'
SSO_ROLE_MAP='[{"idp_group":"Doorman Operators","role":"operator"}]'
SSO_DEFAULT_ROLE=user
```

Test an ordinary user and a recovery account before enabling `SSO_REQUIRED`.
Put recovery usernames in `SSO_BREAKGLASS_USERS`. The **Use a recovery account**
option on the login page opens the password form when SSO is required.
Users created by SSO or SCIM start without a Doorman password.

## OpenID Connect

Register a Web application for Authorization Code with PKCE (S256). Register
`{public URL}/sso/oidc/callback` exactly, configure the issuer and client ID,
and supply the client secret for a confidential client. Doorman uses
`openid email profile` by default. Configure your IdP to put groups in the ID
token and set `SSO_OIDC_GROUPS_CLAIM` to the claim's exact name when needed.

- In **Okta**, create an OIDC Web Application and assign the intended users or
  groups. Use the issuer shown by the Okta authorization server you selected.
  Configure a filtered groups claim in the ID token. If Okta also issues
  access tokens for the Doorman API, use a custom authorization server with
  a dedicated API audience. [Web sign-in](https://developer.okta.com/docs/guides/sign-into-web-app-redirect/) · [Group claims](https://developer.okta.com/docs/guides/customize-tokens-groups-claim/)
- In **Microsoft Entra ID**, register a single-tenant Web application, add the
  callback, and configure a client secret. Set the issuer to
  `https://login.microsoftonline.com/{tenant-id}/v2.0`. In Token configuration,
  use **Groups assigned to the application** and map the group object IDs
  that appear in the token. Entra can omit groups when the token exceeds the
  group limit. Doorman rejects an overage response when a group or role
  mapping is configured. [Redirect URIs](https://learn.microsoft.com/en-us/entra/identity-platform/how-to-add-redirect-uri) · [Group claims](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/how-to-connect-fed-group-claims)
- In **Google Cloud**, create a Web application OAuth client with the exact callback
  and configure its consent screen and intended audience. Set the issuer to
  `https://accounts.google.com`. Google ID tokens have no standard Workspace
  group list. For a Workspace-only deployment, choose the internal audience
  in your Google configuration. [Google OIDC](https://developers.google.com/identity/openid-connect/openid-connect)
- In your **Keycloak** realm, create an OpenID Connect client, enable Standard
  flow, and require S256. Set the exact redirect URI. Set the issuer to
  `{Keycloak base}/realms/{realm}`. Add a Group Membership mapper to the ID
  token. Turn off full group paths if your mappings use only group names.
  [Keycloak administration](https://www.keycloak.org/docs/latest/server_admin/) · [Protocol mappers](https://www.keycloak.org/admin-api/protocol-mappers)

Doorman binds an SSO identity to the issuer and subject. Existing eligible
accounts can be linked by verified email when `SSO_LINK_BY_EMAIL=true`.
SCIM-provisioned accounts can bind on their first SSO sign-in and keep their
SCIM ownership.

## SAML 2.0

Register Doorman as a service provider using the metadata at
`{public URL}/sso/saml/metadata`. Use its entity ID and configure
`{public URL}/sso/saml/acs` as the HTTP-POST assertion consumer service.

- Export trusted IdP metadata with a **signing certificate** and an
  **HTTP-Redirect SingleSignOnService**. Configure exactly one of
  `SSO_SAML_IDP_METADATA_URL` or `SSO_SAML_IDP_METADATA_FILE`.
- Sign the SAML response or assertion with **SHA-256 or stronger**. Doorman
  rejects SHA-1.
- Use a **persistent NameID** as the account subject. Map a separate email
  attribute with `SSO_SAML_EMAIL_ATTRIBUTE` when the NameID is opaque. Set
  `SSO_SAML_GROUPS_ATTRIBUTE` to the attribute carrying group values.
- Start sign-in from Doorman. The gateway checks that the response matches
  the service provider's request.

For Keycloak, create a SAML client whose Client ID is the Doorman entity ID.
Set the POST ACS URL, enable response or assertion signing with RSA_SHA256,
and set Name ID format to persistent. Add email and group mappers and point
Doorman to `{Keycloak base}/realms/{realm}/protocol/saml/descriptor`.
[Keycloak SAML clients](https://www.keycloak.org/docs/latest/server_admin/#_saml_clients)

The browser carries the short-lived `doorman_sso_flow` cookie from sign-in to
the callback. On HTTPS it uses `SameSite=None; Secure` to support the SAML
POST binding. Once the callback succeeds, the completion page navigates to
the requested console page with the regular Doorman session cookies.

## SCIM provisioning

Set `SCIM_TOKEN` to a secret with at least 32 characters. In Okta or Entra,
configure the tenant URL as `{public URL}/scim/v2` and set the bearer token.
Use `userName` or `externalId` for user matching and `displayName` for group
matching. Push the groups you want represented in Doorman. SCIM maps groups
by their **display name** through `SSO_GROUP_MAP` and `SSO_ROLE_MAP`.

The identity provider owns a SCIM user's username, email, active status,
and mapped memberships. Edit those fields in the identity provider. Doorman
keeps the same SCIM resource ID when the IdP changes `userName`. A PATCH
with `active=false` disables the account. A SCIM **DELETE also disables the
Doorman account**, detaches it from provisioning, and removes its SCIM
memberships. An inactive account cannot use existing sessions or personal
keys. SCIM deactivation also revokes connected OAuth applications.
[Okta SCIM](https://developer.okta.com/docs/api/openapi/okta-scim/guides/scim-20/) · [Entra provisioning](https://learn.microsoft.com/en-us/entra/identity/app-provisioning/use-scim-to-provision-users-and-groups)

## External API JWTs

Set `JWT_OIDC_ISSUERS` for access tokens reaching the gateway data plane.
Use an API-only audience distinct from the browser application's client ID.
The configured username claim must match an active Doorman user. Doorman
uses that account's local groups and subscriptions to authorize requests.
It validates the issuer, audience, expiration and configured asymmetric
signature algorithms. An optional `jwks_uri` overrides issuer discovery.

```json
[{"issuer":"https://idp.example.com/realms/doorman","audiences":["doorman-api"],"username_claim":"doorman_username","algorithms":["RS256"]}]
```

For Keycloak client credentials, enable service accounts on a confidential
client, add an Audience mapper for `doorman-api` to the access token, and
include a claim that matches the dedicated Doorman service account.
[Keycloak audience mapper](https://www.keycloak.org/admin-api/protocol-mappers)

## Run the local Keycloak demo

Start the demo from the repository root.

```sh
docker compose -p doorman-sso -f docker/sso-demo/compose.yaml up -d --build
docker compose -p doorman-sso -f docker/sso-demo/compose.yaml logs seed
```

Open [Doorman](http://127.0.0.1:18000/login?next=%2Fmy-ai). All credentials below
are fixtures for this loopback-only stack. Use separate private windows to
test the two browser sign-ins independently.

| Sign-in | Username or email | Password |
|---------|-------------------|----------|
| Keycloak OIDC | `alice` | `local-alice-password` |
| Keycloak SAML | `bob` | `local-bob-password` |
| Doorman recovery | `admin@doorman.dev` | `local-doorman-recovery-only` |

The gateway API is on port `18001`, and Keycloak is on port `18080`.
The seed service creates the `api-service` user, maps it into `ALL`, and registers
the authenticated MCP demo server. Once the seed logs report success, request
a service token and initialize that server through Doorman.

```sh
token=$(curl -fsS -u 'doorman-service:local-doorman-service-secret' \
  -d grant_type=client_credentials \
  http://127.0.0.1:18080/realms/doorman/protocol/openid-connect/token | jq -r .access_token)

curl -fsS --max-time 10 http://127.0.0.1:18001/api/mcp/demo-mcp/v1 \
  -H "Authorization: Bearer $token" \
  -H 'X-Upstream-Authorization: Bearer doorman-mcp-demo-only' \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"sso-demo","version":"1"}}}'
```

Stop the demo with `docker compose -p doorman-sso -f docker/sso-demo/compose.yaml down`.
