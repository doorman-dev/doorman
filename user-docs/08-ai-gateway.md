# AI Gateway

Doorman gives employees and internal applications one governed endpoint for your
organization's AI providers. Your organization supplies its own provider API keys
(BYOK). Doorman applies existing authentication, subscriptions, groups, roles,
network controls and API lifecycle policies, then records usage and enforces AI
model access, budgets and guardrails.

## Roll out AI to your employees

The fastest path is **AI Setup** in the sidebar (requires `manage_ai`,
`manage_apis` and `manage_credits`). It takes four steps:

1. **Providers.** Tick OpenAI, Anthropic, Gemini, Azure OpenAI or an
   OpenAI-compatible server, paste each company API key once, and list the
   allowed models (`gpt-*`, `claude-*`, …). Keys are encrypted and never shown
   to employees.
2. **Who gets access.** Everyone, or selected groups. No per-person
   subscriptions are needed: anyone in those groups, including people who join
   later, can use the providers.
3. **Allowances.** Pick how usage is limited, per provider and per month:

   | Plan | Example | Budget created |
   |------|---------|----------------|
   | Same allowance for every employee | $50 OpenAI + $30 Claude each | scope `global`, `per_user: true`, one per provider |
   | One shared company pool | $2,000 OpenAI for the whole company | scope `global`, `per_user: false` |
   | Different allowance per group | Engineering $100 each, Sales $20 each | scope `group`, `per_user: true` |
   | Different allowance per tier | Pro $100 each, Standard $10 each | scope `tier`, `per_user: true` |
   | No limits | track usage only | none |

   Choose dollars or tokens, and whether hitting the limit **blocks** until the
   next period or only **warns**. Dollar allowances need prices: the wizard asks
   for your contract rates for any provider that has none yet.
4. **Review** and **Create everything**. The final screen has a message to send
   to employees.

**Individual exceptions** (one person gets more) are a *One user* budget in
**AI Gateway → Allowances**. When several budgets apply, every one is enforced, so
a person can have both a personal Claude allowance and a share of a company pool.

### What employees do

Employees open **My AI** in the sidebar. It shows their allowance per provider
(used, left, reset date), lets them create a personal `dk_` access key (shown
once), and gives copy-paste setup for every provider they can use: environment
variables for most tools, Claude Code, Python, Node.js and curl, already filled
in with the right base URL and an allowed model. When an allowance runs out,
requests return `AI004` with the reset time; `downgrade` budgets switch to a
cheaper model instead.

## Set up a provider

1. In **Credits → Credit definitions**, create a provider credential using the
   matching preset. Store your organization's provider credential. See the
   [Bedrock](#amazon-bedrock) and [Vertex AI](#google-vertex-ai) setup below. Provider
   credentials can have an empty credit-tier list. Consumer subscriptions such
   as ChatGPT Plus, Claude Pro/Max and Gemini subscriptions are unsupported.
2. In **APIs → Add API**, select **AI (LLM provider)** and the provider. Choose a
   name/version, upstream server and credential group. Public access is disabled;
   authentication is required. Per-group credential overrides select your
   organization's separate provider accounts when needed.
3. Add a nonempty allowed-model list. Exact IDs and trailing `*` prefixes work.
   Aliases map friendly names to allowed models. Set an optional output-token cap
   and allow streaming as needed. Keep user attribution enabled where supported.
   Local model lists show concrete allowed IDs; trailing-`*` rules are not expanded
   into a provider model catalog.
4. Grant users/groups access through the API's normal policy and subscriptions,
   then activate its version. To grant access by group membership alone (no
   per-person subscriptions), set `api_ai_config.require_subscription` to
   `false`; members of `api_allowed_groups` (`ALL` = everyone) can then call it.
   AI Setup does this for you.
5. In **My AI**, create a scoped key, copy it once and
   store it securely. Use that Doorman key in your SDK. Provider keys stay in the
   gateway vault. Revoke lost keys from the same panel.

Rotating `TOKEN_ENCRYPTION_KEY` or `MEM_ENCRYPTION_KEY` invalidates all issued
`dk_` access keys because their hashes use deployment-derived key material.
Plan to issue replacement access keys when rotating that material.

| Provider | Upstream server | SDK base URL for an example API |
| --- | --- | --- |
| OpenAI | `https://api.openai.com` | `https://gw.example.com/api/ai/corp-openai/v1/v1` |
| Anthropic | `https://api.anthropic.com` | `https://gw.example.com/api/ai/corp-claude/v1` |
| Gemini API | `https://generativelanguage.googleapis.com` | `https://gw.example.com/api/ai/corp-gemini/v1` |
| Azure OpenAI | Your resource's `https://RESOURCE.openai.azure.com` | `https://gw.example.com/api/ai/corp-azure/v1` |
| OpenAI-compatible | Your configured server, such as `http://ollama:11434` | `https://gw.example.com/api/ai/local-llm/v1/v1` |
| Amazon Bedrock | `https://bedrock-runtime.{region}.amazonaws.com` | `https://gw.example.com/api/ai/corp-bedrock/v1` |
| Google Vertex AI | `https://{location}-aiplatform.googleapis.com` or `https://aiplatform.googleapis.com` | `https://gw.example.com/api/ai/corp-vertex/v1` |

Copy the base URL from the API's **Connect your SDK** box. In the OpenAI example,
the first `v1` is the Doorman API version and the second is OpenAI's path prefix.
For Azure, allowed models are deployment names; the SDK must supply the provider
`api-version` query parameter. Compatible providers can use a custom API-key
header from the credit definition. The explicit credential group `none` is only
permitted for compatible upstreams on private networks or Docker service names.

### Backups and failover

Give a provider backups so requests keep working when it is down. In
**AI Gateway → Providers**, select **Backups** on the provider's card. Each
backup is another key, another server (a second region or Azure deployment), or
both.

Doorman moves a request to the next backup only before anything has been sent
back to the caller, and only when the provider:

- returns 502, 503 or 504 after the API's normal retries,
- does not send a first byte within the first-byte timeout, or
- cannot be reached.

A 429 (rate limit) is never moved to a backup. It goes back to the caller with
its `Retry-After`, as rule C3 below requires. A 500 is not retried either,
because the provider may already have charged for it.

A backup that fails sits out for 15 seconds, so the next requests go to a
healthy one first. The response header `x-doorman-ai-fallbacks` and the
`fallbacks` field in the request log show how many backups were skipped.

**Spread traffic across servers** sends a share of requests to each backup on
a different server, by weight (the provider itself counts as 1). Backups that
only use another key on the same server stay standby and are never load
balanced. In `api_ai_config` these settings are `fallback_targets`
(`credential_group`, `server`, `weight`) and `load_balance`.

## One endpoint for every model

Open **My AI → Any model** to copy the OpenAI-compatible base URL and see the
models available to you. Use your personal `dk_` key from **Access keys** as
the API key. This endpoint accepts `Authorization: Bearer` and the other AI-key
headers Doorman already supports, such as `x-api-key`.

| What you configure | Example |
| --- | --- |
| SDK base URL | `https://gw.example.com/api/ai/v1` |
| Chat completions | `POST /api/ai/v1/chat/completions` |
| Model discovery | `GET /api/ai/v1/models` |
| Model field | An allowed model ID, an alias, or a named route such as `fast` |

```bash
curl 'https://gw.example.com/api/ai/v1/chat/completions' \
  -H "Authorization: Bearer $DOORMAN_AI_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"model":"fast","messages":[{"role":"user","content":"Hello"}]}'
```

Set `DOORMAN_AI_KEY` to your key before running the example. Replace `fast`
with a name shown in **Any model**. For a streaming request, set `stream: true`
and add `stream_options: {"include_usage": true}` if you want a final usage
chunk. The provider-specific SDK connections are still available under
[Connect an SDK](#connect-an-sdk).

### Named routes and automatic resolution

An administrator can open **AI Gateway → Providers → One endpoint** to turn
the shared endpoint on or off, add routes, and preview model resolution by
username. The endpoint is on by default. Editing settings requires
`manage_ai`. Opening the page and previewing resolution require `manage_apis`.
`v1` is reserved as an AI API name.

Doorman first looks for a named route that matches the request's `model`.
You can configure up to 50 routes. Each route can have up to five ordered
targets, each with an AI API and a model.
For example, `fast` can try a Claude model first and an OpenAI model second.
Users only reach targets their account and key scope allow. The admin preview
shows the account's access before any individual key's scope is applied.

When there is no named route, Doorman resolves an allowed model ID or model alias
by provider order. Doorman tries OpenAI first, followed by Azure OpenAI,
Anthropic, Gemini API, Vertex AI, Bedrock, and OpenAI-compatible. Within a
provider, Doorman sorts by API name and version.
Model discovery lists named routes, concrete allowed model IDs, and aliases.
Wildcard model rules allow concrete matching names on requests.

Doorman tries another route target on an eligible upstream outage, such as a
502–504 response, a first-byte timeout, an unreachable upstream, or all targets
for an API being benched. It can move to another provider only before any
response bytes reach the client. Budget blocks, guardrail blocks and other
4xx responses end the request. Each attempt uses the selected API's own
subscriptions, allowances, guardrails, and pricing.

### Chat features and provider differences

The common chat format supports text, image inputs, function tools, JSON output,
streaming, and token usage. Send one choice per request (`n: 1`).
Responses, embeddings, audio, and legacy text completions are outside this
endpoint's scope. Use a provider-native connection for those operations where
the provider and API configuration support them.

| Target | Common format and provider requirements |
| --- | --- |
| OpenAI, Azure OpenAI and OpenAI-compatible | Doorman forwards the chat fields. Features such as `logprobs`, JSON formatting, image URLs and reasoning depend on the target model. Azure uses the selected deployment in the upstream path. |
| Anthropic and Vertex Claude | Doorman translates to Messages. Inline base64 images and HTTPS image URLs work where the model accepts them. The token limit comes from `max_completion_tokens`, then `max_tokens`, then Doorman's default of 4096. JSON schema mode and thinking need model support. JSON object mode gives the model an instruction to return an object. |
| Gemini API and Vertex Gemini | Doorman translates to GenerateContent. Gemini API uses inline base64 images. Vertex can also use public HTTPS image URLs with a supported filename extension, such as `.png` or `.jpeg`. JSON schema mode uses Gemini's schema subset, and thinking depends on the model generation. Tool calls can carry an optional `thought_signature` for subsequent requests. |
| Amazon Bedrock | Doorman uses Converse or ConverseStream. Send images as inline base64 data URLs. JSON schema mode and forced tools require model support. JSON object mode gives the model an instruction to return an object. Reasoning effort is mapped for supported Claude and Nova 2 models. |

Translated targets return `AI012` for `logprobs`. Gemini and Bedrock have no
portable equivalent for `parallel_tool_calls: false`.

### Set up an OpenAI-compatible client

For all of these clients, use the base URL above, your `dk_` key and an allowed
model name.

| Client | Setup |
| --- | --- |
| OpenAI Python | Set `OpenAI(base_url=..., api_key=...)` or `OPENAI_BASE_URL` and `OPENAI_API_KEY`. Call `client.chat.completions.create(...)`. [Python SDK](https://github.com/openai/openai-python) |
| OpenAI TypeScript | Set `new OpenAI({ baseURL, apiKey })`. Call `client.chat.completions.create(...)`. [TypeScript SDK](https://github.com/openai/openai-node/blob/main/docs/configuration.md) |
| LangChain | Set `ChatOpenAI(base_url=..., api_key=..., model=..., use_responses_api=False)`. Set `stream_usage=True` for streaming token counts. [ChatOpenAI](https://docs.langchain.com/oss/python/integrations/chat/openai) |
| Vercel AI SDK OpenAI | Call `createOpenAI({ baseURL, apiKey }).chat(model)` to select Chat Completions. [OpenAI provider](https://ai-sdk.dev/providers/ai-sdk-providers/openai) |
| Vercel AI SDK OpenAI-compatible | Set `createOpenAICompatible({ name: 'doorman', baseURL, apiKey, includeUsage: true })`. Set `supportsStructuredOutputs: true` when you use a model with schema output. [Compatible provider](https://ai-sdk.dev/providers/openai-compatible-providers) |
| Open WebUI | Add an OpenAI-compatible connection under **Admin Settings → Connections** and use Chat Completions. The connection can discover models from Doorman. [Connection setup](https://docs.openwebui.com/getting-started/quick-start/connect-a-provider/starting-with-openai-compatible/) |
| LibreChat | Configure a custom endpoint with `baseURL` and `apiKey` in `librechat.yaml`. List IDs in `models.default` or enable discovery with `models.fetch: true`. [Custom endpoints](https://www.librechat.ai/docs/configuration/librechat_yaml/object_structure/custom_endpoint) |
| Continue | In `config.yaml`, set `provider: openai`, `apiBase`, `apiKey` and `model`. Use a model that Continue calls via Chat Completions. [Continue setup](https://docs.continue.dev/customize/model-providers/top-level/openai) |
| Cursor | Under **Settings → Models**, set the OpenAI key and **Override OpenAI Base URL**, then add the model ID. Compatibility depends on the model and the API path your Cursor version uses. [Cursor API keys](https://cursor.com/help/models-and-usage/api-keys), [base URL setting](https://forum.cursor.com/t/cursor-managed-models-are-routed-through-override-openai-base-url/169088) |
| Aider / LiteLLM | In Aider, set `OPENAI_API_BASE` and `OPENAI_API_KEY`, then run `aider --model openai/<model-id>`. With the LiteLLM client, call `completion(model="openai/<model-id>", api_base=..., api_key=..., ...)`. [Aider](https://aider.chat/docs/llms/openai-compat.html), [LiteLLM](https://docs.litellm.ai/docs/providers/openai_compatible) |

### Unified endpoint errors

Doorman responds with an OpenAI-style `error` object containing `message`,
`type`, `code` and `param`. Gateway errors keep their Doorman code in
`error.code`.

| HTTP status | Code | Meaning |
| --- | --- | --- |
| 400 | `AI012` | The request has a field or value the selected target cannot translate. Check `error.message` for the field or constraint. |
| 404 | `AI013` | Your account and key have no eligible target for the requested model. Check the names in **My AI** and the key's scope. |
| 401 | | The request needs a personal Doorman AI key. Use a `dk_` key from **My AI**. |

An unresolved model returns this response.

```json
{
  "error": {
    "message": "No AI provider you can use serves the model not-a-model",
    "type": "not_found_error",
    "code": "AI013",
    "param": null
  }
}
```

## Connect an SDK

Set `DOORMAN_AI_KEY` in your application's environment to its Doorman access key.
These snippets make no assumptions about provider keys or model entitlements.

### OpenAI

```python
import os
from openai import OpenAI

client = OpenAI(
    base_url="https://gw.example.com/api/ai/corp-openai/v1/v1",
    api_key=os.environ["DOORMAN_AI_KEY"],
)
reply = client.chat.completions.create(
    model="YOUR_ALLOWED_MODEL",
    messages=[{"role": "user", "content": "Hello"}],
)
```

```typescript
import OpenAI from 'openai'

const client = new OpenAI({
  baseURL: 'https://gw.example.com/api/ai/corp-openai/v1/v1',
  apiKey: process.env.DOORMAN_AI_KEY,
})
const reply = await client.chat.completions.create({
  model: 'YOUR_ALLOWED_MODEL',
  messages: [{ role: 'user', content: 'Hello' }],
})
```

### Anthropic

```python
import os
import anthropic

client = anthropic.Anthropic(
    base_url="https://gw.example.com/api/ai/corp-claude/v1",
    api_key=os.environ["DOORMAN_AI_KEY"],
)
reply = client.messages.create(
    model="claude-opus-5-5", max_tokens=1024,
    messages=[{"role": "user", "content": "Hello"}],
)
```

```typescript
import Anthropic from '@anthropic-ai/sdk'

const client = new Anthropic({
  baseURL: 'https://gw.example.com/api/ai/corp-claude/v1',
  apiKey: process.env.DOORMAN_AI_KEY,
})
const reply = await client.messages.create({
  model: 'claude-opus-5-5', max_tokens: 1024,
  messages: [{ role: 'user', content: 'Hello' }],
})
```

### Gemini

```python
import os
from google import genai
from google.genai import types

client = genai.Client(
    api_key=os.environ["DOORMAN_AI_KEY"],
    http_options=types.HttpOptions(
        base_url="https://gw.example.com/api/ai/corp-gemini/v1",
    ),
)
reply = client.models.generate_content(
    model="YOUR_ALLOWED_MODEL", contents="Hello",
)
```

```typescript
import { GoogleGenAI } from '@google/genai'

const client = new GoogleGenAI({
  apiKey: process.env.DOORMAN_AI_KEY,
  httpOptions: { baseUrl: 'https://gw.example.com/api/ai/corp-gemini/v1' },
})
const reply = await client.models.generateContent({
  model: 'YOUR_ALLOWED_MODEL', contents: 'Hello',
})
```

### Amazon Bedrock

In **AI → Providers → Add provider**, select **Amazon Bedrock** and choose an
AWS region. The standard endpoint is
`https://bedrock-runtime.{region}.amazonaws.com`. For a backup in another region,
select it in **Backups**. Doorman uses the target endpoint's region for signing.

- For a **Bedrock API key**, paste the key. Doorman sends it upstream as a bearer
  token.
- For an **IAM access key**, enter the access key ID, secret access key and any
  session token. For manual setup, store a JSON credential with
  `access_key_id`, `secret_access_key` and optional `session_token`. Doorman signs
  upstream calls with SigV4. Grant `bedrock:InvokeModel` for inference and
  `bedrock:InvokeModelWithResponseStream` for streaming on the resources you
  allow. Add `bedrock:CountTokens` if clients use token counting. Keep the
  gateway host clock synchronized with NTP. AWS signatures depend on the
  gateway's UTC time. [AWS Bedrock permissions](https://docs.aws.amazon.com/service-authorization/latest/reference/list_bedrock.html)

| Operation | Path after the Doorman base URL |
| --- | --- |
| Converse | `/model/{id}/converse` |
| ConverseStream | `/model/{id}/converse-stream` |
| InvokeModel, Anthropic models | `/model/{id}/invoke` |
| InvokeModelWithResponseStream, Anthropic models | `/model/{id}/invoke-with-response-stream` |
| CountTokens | `/model/{id}/count-tokens` |

For CountTokens, send `input.converse` with the conversation or
`input.invokeModel.body` with the base64-encoded model request. The AWS SDKs
encode the InvokeModel body when you pass it as bytes.
[AWS CountTokens API](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_CountTokens.html)

Use a concrete model ID, inference-profile ID or URL-encoded ARN in the path.
If your model uses a cross-region inference profile, include the full ID with
its prefix, such as `us.`, `eu.`, `apac.` or `global.`, in the allowed models
and the client request. Allow the profile and the model resources it invokes in
IAM. Doorman relays AWS event-stream frames, including mid-stream errors.
[AWS inference profiles](https://docs.aws.amazon.com/bedrock/latest/userguide/inference-profiles.html)

Employees use a `dk_` key from **My AI** as `Authorization: Bearer`. Copy the
Bedrock base URL from **My AI** and set `BEDROCK_BASE` to it. Use an allowed
Claude model with Claude Code and the Anthropic SDKs.

```sh
export CLAUDE_CODE_USE_BEDROCK=1
export ANTHROPIC_BEDROCK_BASE_URL="$BEDROCK_BASE"
export AWS_REGION=us-east-1
export CLAUDE_CODE_SKIP_BEDROCK_AUTH=1
export ANTHROPIC_CUSTOM_HEADERS="Authorization: Bearer $DOORMAN_AI_KEY"
export ANTHROPIC_MODEL=YOUR_ALLOWED_CLAUDE_MODEL
claude
```

For the AWS SDKs, set `AWS_BEARER_TOKEN_BEDROCK` to the Doorman key in the
client's environment. Use a current version of the SDK with bearer support.
The AWS SDKs need Doorman's HTTPS address. They refuse to send the key over
plain HTTP.

```python
import os
import boto3

os.environ["AWS_BEARER_TOKEN_BEDROCK"] = os.environ["DOORMAN_AI_KEY"]
client = boto3.client(
    "bedrock-runtime", region_name="us-east-1", endpoint_url=os.environ["BEDROCK_BASE"],
)
reply = client.converse(
    modelId="YOUR_ALLOWED_MODEL",
    messages=[{"role": "user", "content": [{"text": "Hello"}]}],
)
```

```typescript
import { BedrockRuntimeClient } from '@aws-sdk/client-bedrock-runtime'

const client = new BedrockRuntimeClient({
  region: 'us-east-1',
  endpoint: process.env.BEDROCK_BASE,
  token: async () => ({ token: process.env.DOORMAN_AI_KEY! }),
  authSchemePreference: ['httpBearerAuth'],
})
```

For Anthropic, construct one of the following clients and call
`client.messages.create` with an allowed Claude model. Use boto3 or the
AWS SDK for JS for Bedrock CountTokens.

```python
import os
from anthropic import AnthropicBedrock

client = AnthropicBedrock(
    base_url=os.environ["BEDROCK_BASE"], aws_region="us-east-1",
    api_key=os.environ["DOORMAN_AI_KEY"],
)
```

```typescript
import { AnthropicBedrock } from '@anthropic-ai/bedrock-sdk'

const client = new AnthropicBedrock({
  baseURL: process.env.BEDROCK_BASE, awsRegion: 'us-east-1',
  apiKey: process.env.DOORMAN_AI_KEY,
})
```

[AWS bearer setup](https://docs.aws.amazon.com/bedrock/latest/userguide/api-keys-use.html),
[Claude Code protocol](https://code.claude.com/docs/en/llm-gateway-protocol)

### Google Vertex AI

Enable the Vertex AI API and grant the service account
`roles/aiplatform.user` on the target project. In **AI → Providers → Add
provider**, select **Google Vertex AI**, choose a location, and paste or drop the
service-account JSON file. The browser shows its project and client email while
keeping the private key hidden. The regional endpoint is
`https://{location}-aiplatform.googleapis.com`. For `global`, use
`https://aiplatform.googleapis.com`. Check that the publisher model is
available in your location. Keep the gateway clock synchronized with NTP for
the service-account JWT exchange. [Google Cloud access control](https://docs.cloud.google.com/gemini-enterprise-agent-platform/models/access-control),
[model locations](https://docs.cloud.google.com/gemini-enterprise-agent-platform/resources/locations)

| Publisher | Supported operations |
| --- | --- |
| Google | `generateContent`, `streamGenerateContent`, `countTokens` |
| Anthropic | `rawPredict`, `streamRawPredict`, `count-tokens:rawPredict` |

Vertex paths start with
`/v1/projects/{project}/locations/{location}/publishers/{publisher}/models/`.
Doorman fills in the configured project and location. The service-account
project supplies the default project. For Anthropic count tokens, the route
ends in `count-tokens:rawPredict` and the real Claude model goes in the body.
Claude streaming uses `streamRawPredict` with `"stream": true`. Google
streaming with `?alt=sse` uses SSE. Without it, Doorman buffers the JSON array.
[Google Claude request formats](https://docs.cloud.google.com/gemini-enterprise-agent-platform/models/partner-models/claude/use-claude)

Set `VERTEX_BASE` to the Doorman URL from **My AI**. Anthropic client base URLs
include the extra `/v1` API prefix. The Google SDK appends its API version
itself. The example project and location form the client path, and Doorman
rewrites them for the target. Each client sends the employee's `dk_` key as a
bearer token.

```sh
export CLAUDE_CODE_USE_VERTEX=1
export ANTHROPIC_VERTEX_BASE_URL="$VERTEX_BASE/v1"
export CLOUD_ML_REGION=global
export ANTHROPIC_VERTEX_PROJECT_ID=your-project
export CLAUDE_CODE_SKIP_VERTEX_AUTH=1
export ANTHROPIC_CUSTOM_HEADERS="Authorization: Bearer $DOORMAN_AI_KEY"
export ANTHROPIC_MODEL=YOUR_ALLOWED_CLAUDE_MODEL
claude
```

The Google Gen AI SDK in Vertex mode always loads Google credentials, so give
it the Doorman key as a static access token. Passing only an `Authorization`
header fails on machines without `gcloud` credentials.

```python
import os
from google import genai
from google.genai import types
from google.oauth2.credentials import Credentials
from google.genai import types
from google.oauth2.credentials import Credentials

client = genai.Client(
    vertexai=True, project="your-project", location="global",
    credentials=Credentials(token=os.environ["DOORMAN_AI_KEY"]),
    http_options=types.HttpOptions(base_url=os.environ["VERTEX_BASE"], api_version="v1"),
)
reply = client.models.generate_content(model="YOUR_ALLOWED_GEMINI_MODEL", contents="Hello")
```

```python
import os
from anthropic import AnthropicVertex

client = AnthropicVertex(
    base_url=os.environ["VERTEX_BASE"] + "/v1",
    project_id="your-project", region="global",
    access_token=os.environ["DOORMAN_AI_KEY"],
)
```

In TypeScript, configure an explicit auth client to pass the Doorman token
through the Anthropic Vertex SDK's Google auth flow.

```typescript
import { AnthropicVertex } from '@anthropic-ai/vertex-sdk'
import { OAuth2Client } from 'google-auth-library'

const authClient = new OAuth2Client()
authClient.setCredentials({ access_token: process.env.DOORMAN_AI_KEY })
const client = new AnthropicVertex({
  baseURL: process.env.VERTEX_BASE + '/v1',
  projectId: 'your-project', region: 'global', authClient,
})
```

[Google Gen AI SDK custom base URL](https://googleapis.github.io/python-genai/#custom-base-url),
[Anthropic Vertex TypeScript client](https://github.com/anthropics/anthropic-sdk-typescript/blob/main/packages/vertex-sdk/src/client.ts)

## Usage, pricing and budgets

**AI Gateway → Usage** shows requests, uncached input, output, cache reads and
writes, spend and active users. Thinking tokens from Gemini count as output.
OpenAI reasoning tokens are already part of output and are never charged twice.
Missing provider usage is estimated from bytes; analytics marks estimated and
unpriced requests.

The **Breakdown** section splits spend by **Employees, Groups, Roles, Tiers,
Providers, Models or AI APIs**, and the filters (provider, model, group, role,
tier and date range) apply to every chart and table. Select a group, role, tier,
provider or model to see the employees behind it; select an employee for their
usage by provider and model. Each request counts under the employee's groups,
role and tier at the time it was made. Usage recorded before role and tier
snapshots existed uses the employee's current role and tier. The same filters
are available on the API as `provider`, `model`, `group`, `role`, `tier` and
`username`, and `dimension` accepts `user`, `group`, `role`, `tier`, `provider`,
`model` or `api`. Models without a matching price cost zero until an admin
configures pricing; that zero does not mean provider access is free.

Doorman ships built-in prices for current OpenAI, Anthropic, Gemini and Azure
OpenAI models, generated from LiteLLM's public price list (MIT licence) and
refreshed each release. They are used whenever you haven't set a price. In
**AI Gateway → Providers → Model prices**, add your own USD-per-million-token
rates and effective dates to override them, for example negotiated rates.
Any matching price you set wins over the built-in list; among yours, an exact
model beats the longest `*` prefix. An empty cache-write rate uses the input
rate. Set `AI_BUILTIN_PRICES=false` to turn the built-in list off.

When requests were recorded without a price, **Recalculate past usage**
re-prices the last 90 days from the stored token counts. A model-day that was
only partly priced is left as it was, and budget counters are not changed.
Costs are stored as integer nano-USD (`$1 = 1,000,000,000` nanos), shown to the
cent, and exported in full.

**AI Gateway → Usage → Export** exports metadata CSV by user or group, with `role`,
`tier` and `provider` columns for pivoting. Users in
multiple groups contribute to each group, so adding group totals may double-count.
There is no bulk export of prompt/completion pairs.

**AI Gateway → Allowances** supports per-minute, per-hour, daily, weekly (ISO week) and monthly allowances
for one user, a group, a tier, one AI API or everyone. A budget can be limited
to one **provider** (only requests to that provider count). For group, tier, API
and everyone budgets, choose **one shared pool** or **each member gets this
amount** (`per_user`); a per-member budget's list row shows the total across
members, and each person sees their own usage on My AI. Actions warn, downgrade to an
allowed model, or block. Periods use UTC. Token budgets count uncached input,
output and cache writes; cache reads are excluded. A tier's monthly token
allowance acts as a per-user blocking budget.

For rate limits, choose **Per minute** or **Per hour** and count **Requests**,
**Tokens** or **USD**. These short windows always block, and the 429 (`AI004`)
says when the window resets. Requests are counted when they finish
successfully, and token counts are known only after a response, so one large
request can go slightly over. Doorman's normal per-user request rate limits
also apply to AI APIs.

Budgets are **soft limits**. Doorman checks the counter before a request and
charges it after the response finishes; nothing is reserved up front. What that
means in practice:

- **Concurrent requests overshoot together.** Every request already in flight
  when the limit is crossed is charged in full, so the total overshoot is up to
  *requests in flight × cost of each request*.
- **Only successful responses are charged.** Provider errors (non-2xx) do not
  count. A stream the client abandons is still charged, using estimated usage
  if the provider never reported it.
- **Models without a price do not count toward USD budgets.** Their cost is
  recorded as $0, so a USD budget never advances or blocks for them, and the
  gateway logs a warning. Add a price for every model you budget in dollars,
  or use a token or request budget instead. Analytics counts these as
  *unpriced requests*.
- **A fallback provider is charged once.** When the primary fails and a backup
  answers, the request and the backup's tokens are charged once, not once per
  attempted provider.
- **Storage failures fail open.** If the counter store (Redis, or memory) cannot
  be read, the request is allowed even for someone over their allowance; if a
  charge cannot be written, it is logged and that spend is not counted.
  Enforcement resumes as soon as the store is back.
- **Counters do not survive every restart.** In shared mode they live in Redis,
  so they survive a gateway restart but not the loss of Redis data. In memory
  mode they are not part of the dump: after a restart, allowances start again
  from zero for the rest of the period, although the usage history in
  **Usage** is kept.

Cost limits are entered in dollars in the UI and stored as integer nanos in the API.

Review your own usage in **My AI**, **Quota → AI usage** or **My AI**.
Administrators manage budgets in **AI Gateway → Allowances**; Groups and Users have
shortcuts that prefill the budget target. Usage bars show each budget's current
period, independently of the analytics date range.

## Response caching

When someone sends exactly the same request again, Doorman can replay the
stored answer instead of calling the provider. A cached answer costs nothing,
comes back right away, and Usage shows what caching saved.

Caching is off by default. To turn it on, open **AI Gateway → Providers**,
select **Caching** on a provider card and choose:

| Setting | Options |
| --- | --- |
| Cache answers | On or off for this provider |
| Keep answers for | 5 minutes, 1 hour (default), 1 day, 7 days, or a custom time in whole seconds from 60 (1 minute) to 604800 (7 days) |
| Who gets a stored answer | **Only the same person** (default), or **Everyone who can use this provider** |

Choose **Everyone who can use this provider** only when prompts don't contain
personal information. Someone who sends the same prompt as a colleague then
gets the colleague's answer.

### What counts as the same request

Two requests match only when everything that can change the answer is the
same:

- the body as it would be sent to the provider, after input guardrails, the
  model alias and the output-token cap. Key order and whitespace don't matter,
  and any other difference, such as a changed word, temperature or tool list,
  makes it a different request;
- the provider settings: the API itself (an API deleted and created again
  under the same name starts empty), its servers, its AI settings, and the
  provider account the person's group uses;
- headers sent on to the provider, such as `anthropic-version`,
  `anthropic-beta` or `openai-beta`. Tracing, `User-Agent` and SDK
  `x-stainless-*` headers are ignored;
- the query string, in the order sent;
- the output guardrails that apply to the person. Changing a guardrail starts
  a new set of answers;
- with **Only the same person**, the account. A user deleted and created again
  with the same username starts empty.

A streamed and a non-streamed request are cached separately. Requests through the one-endpoint address
(`/api/ai/v1/chat/completions`) use the same cache as the provider's own
address.

Doorman stores only complete, successful answers, up to 1 MiB each, after
output guardrails. A stream is stored only when the provider's end marker
arrives (for example `data: [DONE]` or `message_stop`) and every frame is
whole. Errors, error bodies returned with status 200, refused answers, answers
that a guardrail blocked, and streams that are cut off or carry an error event
are never stored. If an allowance switched the request to a cheaper model, that
answer isn't stored either. Answers from providers that report no token counts
are stored too, and their savings are estimated from the answer's size.

### How a request uses the cache

1. Input guardrails run first. A blocked prompt stays blocked, even if an answer
   for it was stored earlier.
2. Doorman looks up the stored answer. On a hit, the current output guardrails
   run on it again (non-stream answers), and it is replayed with the original
   content type, including streams. The request is recorded as a free request.
3. On a miss, allowances, failover and the provider call run as usual, and the
   answer is stored for the chosen time.

A cache hit doesn't use token or dollar allowances. It still counts as a
request: request allowances (per minute, hour, day or month) and bandwidth
limits apply to hits, and a hit is refused with `429` when a request allowance
is used up. Doorman's own rate limits for the user and the API also apply.

### Skip the cache for one request

Send one of these headers:

- `Cache-Control: no-store` or `Cache-Control: no-cache`
- `x-doorman-cache: bypass`

Every AI response includes `x-doorman-cache`, which shows what happened:

| Value | Meaning |
| --- | --- |
| `hit` | Replayed from the cache, with no provider call and no cost |
| `miss` | Sent to the provider. A successful answer is now stored |
| `bypass` | The request asked to skip the cache |
| `off` | Caching is off for this provider, or the request can't be cached |

Responses that Doorman makes itself, such as a guardrail block or an allowance
limit, carry the header too.

### Savings, storage and clearing

**AI Gateway → Usage** shows **Saved by caching** with the dollars and tokens
that cache hits avoided, and a **From cache** column in the breakdown when there
are hits. **My AI** shows each person's own savings. The usage CSV export
includes `cache_hits` and `saved_cost_usd`.

When Doorman runs with external storage, answers are stored in Redis,
encrypted with the field-encryption key (`TOKEN_ENCRYPTION_KEY` or
`MEM_ENCRYPTION_KEY`), and every gateway instance shares them. Without a key,
nothing is cached in Redis, because answers are never stored unencrypted.
**AI Gateway → Settings** warns about this. Otherwise they
are kept in the gateway's memory, up to `AI_CACHE_MAX_BYTES` (256 MiB by
default). The least recently used answers are removed first, and memory
answers don't survive a restart. **AI Gateway → Settings** shows which backend is
in use.

To remove every stored answer for a provider, for example after you change a
system prompt, open **Caching** on its card and select **Clear cache**. You can
also call `DELETE /platform/ai/cache/{api_name}/{api_version}`, which requires
`manage_ai` and returns `404` for an API that doesn't exist. Clearing takes
effect at once on every gateway instance, including answers that were still
being written. If the backend fails, the call returns `503` and nothing is
reported as cleared. `GET /platform/ai/cache` returns the backend, whether
answers are encrypted, and, for memory, the number of entries and bytes.

## OpenTelemetry

Doorman exports traces and AI metrics over OTLP to your observability stack.
Export is off until you configure an endpoint. Set the environment variables
on the gateway and restart it. Check **AI Gateway → Policies → Prompt logging**
for the read-only **Telemetry (OpenTelemetry)** status, the configured receivers,
the protocol, the user identity setting, and the last exporter error. The status
is also available at `GET /platform/ai/telemetry` with **Manage AI** permission.

### Traces

Doorman creates a SERVER span for gateway requests under `/api/*`. Its name is
the HTTP method and normalized route, such as `POST /api/ai/corp-openai/v1`.
When an incoming W3C trace context is valid, Doorman adds this span as a child
of the caller's span. For a model call, Doorman creates a child CLIENT span
for each upstream attempt, named by the operation
and requested model, such as `chat gpt-4o`. Cache hits and policy blocks are
visible on the server span. Model-list and token-count operations have no
GenAI client span. Streaming spans include the time spent sending or receiving
the stream.

| Scope | Attributes |
| --- | --- |
| HTTP server span | `http.request.method`, `http.route`, `http.response.status_code`, `url.scheme`, `doorman.request_id` |
| AI server span | `doorman.api`, `doorman.cache` (`hit`, `miss`, `bypass` or `off`), `doorman.fallbacks`, `doorman.cost_usd`, `doorman.guardrail.redactions`, `doorman.unified_model`, when available |
| GenAI client span | `gen_ai.operation.name`, `gen_ai.provider.name`, `gen_ai.request.model`, `gen_ai.request.stream`, `server.address`, `server.port` |
| Upstream result | `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens`, `gen_ai.response.time_to_first_chunk` for streams with output, and `error.type` on failure, when available |
| AI server span with user identity enabled | `enduser.id`, the authenticated Doorman username |

The provider values are `openai`, `anthropic`, `gcp.gemini` (Gemini API),
`gcp.vertex_ai`, `aws.bedrock`, `azure.ai.openai` and `openai_compatible`.
Input token totals include provider prompt-cache tokens. The model attribute
is the model Doorman requested from the provider.

Doorman never exports prompts, completions, API keys, or request or response
headers. W3C trace context is used to link the inbound span and is stripped
before AI requests go upstream. Set `DOORMAN_OTEL_INCLUDE_USER=true` only if
your trace destination is approved to receive employee usernames. Usernames,
groups, and tiers are never metric labels.

The default trace sampler is `parentbased_always_on`. It samples new traces and
honors an incoming trace's sampling decision. For example, set
`OTEL_TRACES_SAMPLER=parentbased_traceidratio` and
`OTEL_TRACES_SAMPLER_ARG=0.1` to sample 10% of traces that start at Doorman.
Trace sampling does not affect metric export.

### Metrics

Metrics cover AI traffic. The GenAI histograms use the OpenTelemetry GenAI
v0.1.0 instrument names. Gateway counters include requests served from cache.
The existing Prometheus `/metrics` endpoint stays separate.

| Instrument | Type and unit | Measures |
| --- | --- | --- |
| `gen_ai.client.inference.duration` | Histogram, seconds | Time spent on a model inference operation |
| `gen_ai.client.inference.operation.input_tokens` | Histogram, tokens | Input tokens per inference operation |
| `gen_ai.client.inference.operation.output_tokens` | Histogram, tokens | Output tokens per inference operation |
| `gen_ai.client.inference.time_to_first_chunk` | Histogram, seconds | Time until the first decoded stream event carrying output |
| `gen_ai.client.embeddings.duration` | Histogram, seconds | Time spent on an embeddings operation |
| `gen_ai.client.embeddings.operation.input_tokens` | Histogram, tokens | Input tokens per embeddings operation |
| `doorman.ai.requests` | Counter, requests | AI requests, including cache hits and policy blocks |
| `doorman.ai.cost` | Counter, USD | Recorded provider cost |
| `doorman.ai.cache.hits` | Counter, hits | Responses served from Doorman's cache |
| `doorman.ai.cache.saved_cost` | Counter, USD | Estimated provider cost avoided by cache hits |

Metric dimensions include `gen_ai.provider.name`, `gen_ai.request.model`,
`gen_ai.operation.name` and `doorman.api` when available. The request counter
adds `doorman.status_class` and `doorman.cache`. Provider duration can include
`error.type` when a request fails.

### Try a local Collector and Jaeger

From a Doorman checkout, start the demo:

```sh
docker compose -f docker/otel/compose.yaml up -d
```

In the environment where the native gateway starts, set these variables:

```sh
export OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf
export OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318
export OTEL_SERVICE_NAME=doorman-gateway
```

Start the gateway and send an AI request. Open Jaeger at
[localhost:16686](http://localhost:16686), select `doorman-gateway`, and find
the trace. The demo sends traces to Jaeger and prints traces and metrics to the
Collector log. The first metric export can take up to a minute.

```sh
docker compose -f docker/otel/compose.yaml logs -f collector
```

When you're done, stop the demo with `docker compose -f docker/otel/compose.yaml down`.

For gRPC, set `OTEL_EXPORTER_OTLP_PROTOCOL=grpc` and use
`http://127.0.0.1:4317`. For HTTP/protobuf, Doorman appends `/v1/traces` and
`/v1/metrics` to the shared base URL. To configure a single signal or override a
destination, set `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` or
`OTEL_EXPORTER_OTLP_METRICS_ENDPOINT` to the full receiver URL, including the
path for HTTP. Supply receiver authentication in `OTEL_EXPORTER_OTLP_HEADERS`.
Set `OTEL_SDK_DISABLED=true` to turn export off.

## MCP gateway

Register a remote Model Context Protocol (MCP) server in Doorman to manage
which tools employees can discover and call. MCP tool access uses the
server's normal Doorman group and subscription rules. Clients connect to
`/api/mcp/{name}/{version}` over Streamable HTTP.

### Register a server

1. Open **AI Gateway → Tools → Add MCP server**. Enter a name, version, and
   the complete HTTP or HTTPS upstream MCP endpoint.
2. Enter the groups that can use the server. Use `ALL` for company-wide access.
   Leave **Require a subscription** selected if users also need subscriptions.
3. Set the default tool patterns. A literal name allows one tool. `search_*`
   allows names beginning with `search_` and `*` allows every tool. Clear the
   list to deny all tools. Add ordered group rules to give particular groups
   different patterns. The first matching rule supplies that user's tool
   list. You can also turn off access to MCP resources and prompts.
4. Configure upstream header names if the remote server needs credentials.
   Keep credential values in the MCP client.

Doorman filters `tools/list` to the caller's allowed tools and checks the
same policy on `tools/call`. A denied tool call returns JSON-RPC error
`-32602` and does not reach the upstream server.

Choose **Preview tools** on a saved server to inspect its current tools and
the default and group policies. Supply any required upstream credentials in
the preview form. Doorman uses those values for that preview without adding
them to the server configuration.

Use an account with **Manage APIs** to register or edit servers. **Manage AI**
also lets you read the browser sign-in status, which is available from
`GET /platform/ai/mcp/status`.

### Authenticate the client and the upstream separately

| HTTP header | What to send |
| --- | --- |
| `Authorization` | The employee's personal Doorman key as `Bearer dk_…`, or the bearer received through Doorman OAuth. Doorman consumes this credential at the gateway. |
| `X-Upstream-Authorization` | The upstream server's own credential, for example `Bearer <upstream-token>`. Doorman forwards it as `Authorization` by default. Use the mapped name configured for the server. |
| Other approved headers | Send the exact names registered under **Other forwarded header names**. Doorman forwards their values unchanged. |

Doorman stores the header names in configuration. Clients supply the
upstream credential on each request. Leave the mapped header blank when the
upstream accepts requests without an authorization header.

### Connect a client

Use your Doorman gateway URL and the server's name and version. These examples
use `https://gateway.example.com/api/mcp/company-tools/v1`.

Open **AI Gateway → My AI → Tools** for a copyable Claude Code command.
After you approve an app through browser sign-in, you can revoke it from
**My AI → Connected apps**. Revocation ends that app's OAuth access to the
server. Any personal Doorman keys are managed separately on **Access**.

**Claude Code with a personal key.** Set `DOORMAN_MCP_KEY` and, for an upstream
that requires a separate bearer, `UPSTREAM_MCP_TOKEN` in your shell. Omit the
second header for an upstream that requires no credential.

```sh
claude mcp add-json company-tools \
  '{"type":"http","url":"https://gateway.example.com/api/mcp/company-tools/v1","headers":{"Authorization":"Bearer ${DOORMAN_MCP_KEY}","X-Upstream-Authorization":"Bearer ${UPSTREAM_MCP_TOKEN}"}}'
```

The single quotes preserve the variable references for Claude Code to resolve.

**Claude Code with browser sign-in.** When the Tools page shows OAuth enabled,
add the URL with no configured `Authorization` header. Then run
`claude mcp login company-tools` or choose the server in `/mcp`. Sign in with
your Doorman account and approve access. For a server that requires an
upstream token, set only the mapped upstream header in the client.
[Claude Code MCP setup](https://code.claude.com/docs/en/mcp)

**Cursor.** In `.cursor/mcp.json`, add a remote server under `mcpServers`.
For browser sign-in, omit the configured `Authorization` header and follow
Cursor's sign-in prompt. This example uses personal-key mode. Add the mapped
upstream header under `headers` if the server requires it.

```json
{
  "mcpServers": {
    "company-tools": {
      "url": "https://gateway.example.com/api/mcp/company-tools/v1",
      "headers": { "Authorization": "Bearer ${env:DOORMAN_MCP_KEY}" }
    }
  }
}
```

[Cursor MCP setup](https://cursor.com/docs/mcp)

**VS Code editor.** In `.vscode/mcp.json`, register an entry under `servers`
with `type: "http"` and the Doorman URL. Use its OAuth prompt or configure
`headers.Authorization` as `Bearer ${input:doorman-mcp-key}`, with a
password input named `doorman-mcp-key`. Add the upstream header to `headers`
when required. These fields apply to editor-managed MCP servers.
[VS Code MCP configuration](https://code.visualstudio.com/docs/agents/reference/mcp-configuration)

**ChatGPT custom MCP apps.** Use a publicly reachable HTTPS Doorman endpoint
with OAuth enabled and an upstream that accepts requests without a second
client credential. The hosted connector's documented OAuth flow supplies
the Doorman bearer. [ChatGPT custom MCP setup](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt)

### Configure browser sign-in

Set `DOORMAN_PUBLIC_URL` to the public gateway base URL to enable the MCP OAuth
authorization server. Set `DOORMAN_CONSOLE_URL` if the Doorman web console is
served separately. Employees sign in to that console to approve an MCP client.
The gateway binds the resulting access to the registered MCP endpoint.
When the public URL is unset, use personal Doorman keys.

### Review tool calls

Open **AI Gateway → Usage → Tool calls** with **View logs** permission. Choose
a period or filter by server, tool, user, or status. The totals cover matching
retained calls. **Counts by tool** shows calls, policy denials, and errors for
each server and tool.

Metadata logging records who called a tool, its outcome, and the duration.
Full logging can retain redacted, encrypted arguments and results when field
encryption is configured. For a call with retained content, choose **Show
content**. Tool logs use the AI logging and retention settings. A server
can lower the configured global log level.

### Try the local demo

Start the SDK fixture from the repository root.

```sh
docker compose -f docker/mcp-demo/compose.yaml up -d --build
```

Register `demo-mcp/v1` using `docker/mcp-demo/seed.json`
as the body for the authenticated `POST /platform/api` management request, or
enter the same settings on the Tools page. The seed points a native gateway at
`http://127.0.0.1:8098/mcp`. If you run the gateway in a container, use a demo
address reachable from that container. Set your client's upstream bearer to
`doorman-mcp-demo-only`, the Compose fixture's default. The demo exposes
`echo`, `add`, and `demo_status`. The seed's policy denies
`delete_everything`, a simulation that only returns a message.

Connect your client to `/api/mcp/demo-mcp/v1` through Doorman and call
`add`. The upstream bearer travels in the mapped header, and the Doorman
credential authenticates the employee. When you finish, stop the local stack
with `docker compose -f docker/mcp-demo/compose.yaml down`.

## Guardrails and prompt privacy

In **AI Gateway → Policies → Guardrails**, configure built-in email, US SSN, credit-card,
AWS access-key, private-key and generic API-key detectors, or your own regexes
and keywords. Scope rails to APIs/groups and choose input, output or both.
Actions redact (`[REDACTED:detector]`), block or log detector counts. Dry-run mode
records matches without altering content. Test with sample text before enforcing.
Image, tool-use and tool-result blocks are left untouched.

Output guardrails on streaming responses are **log-only** in this release;
they cannot prevent content reaching the client. Nonstreaming output guardrails
can redact or block. Provider safety refusals pass through without attempts to
evade them. Match outcomes contain detector names and counts, never matched text;
the explicit admin sample-text test returns spans for the supplied text.

The default prompt log level is **Metadata**. A per-API override can only reduce
the global level; it cannot enable Full while the global setting is Metadata or
None. **Full** stores encrypted prompt
and completion text, capped at 256 KiB each, after configured redaction. An admin
must configure employee notice text in **AI Gateway → Policies → Prompt logging**, and every
user then sees the notice as a dismissible banner. Full logging needs
`TOKEN_ENCRYPTION_KEY` (or `MEM_ENCRYPTION_KEY`); without one, prompts are not
stored and the gateway logs an error. Retention (1–3650 days, default 30) is
enforced by the background purge task, which runs every
`REVOCATION_PURGE_INTERVAL_SECONDS` (default 300 s), not by a database TTL index,
so expired prompts can remain for up to one interval. Users with `view_logs` can view individual retained prompts;
deletion requires `manage_security`. **None** disables content-related activity
details; usage counts remain available for budgets and analytics. Streams emit
a separate `type: "ai_usage"` activity record linked by request ID.

## Compliance responsibilities

- **C1 — Your provider account:** every provider credential belongs to your
  organization. Doorman supplies no shared or fallback provider key.
- **C2 — API access only:** consumer subscription/session tokens are unsupported;
  inbound cookies and provider-key headers are stripped before forwarding.
- **C3 — Respect provider limits:** key rotation replaces credentials without
  pooling accounts. A provider 429 and its `Retry-After` pass through; Doorman
  never switches keys to evade that limit. Backups take over only on outages
  (502-504, timeouts, unreachable), and load balancing only spreads traffic
  across different servers, never across keys on the same server.
- **C4 — Per-user attribution:** supported providers receive a stable pseudonymous
  user ID when enabled. OpenAI uses `safety_identifier`, Anthropic uses
  `metadata.user_id`, and Azure uses `user`. Existing client values are preserved.
  Gemini has no corresponding attribution field.
- **C5 — Provider safety:** refusals remain visible, and guardrails only redact,
  block or report detector counts.
- **C6 — Minimize content reuse:** metadata chargeback exports are available;
  bulk training-dataset exports are not.
- **C7 — Tenant isolation:** hosted tenants use separate storage and credentials;
  a tenant's access key cannot authorize another tenant's gateway.
- **C8 — Employee notice:** start with metadata logging, give employees the
  required notice before enabling full content logging, choose appropriate
  retention and restrict access. Review your applicable workplace/privacy rules.

Administrators remain responsible for provider terms, organizational policies
and legal obligations. Check current terms before production rollout.

## Errors and limits

Gateway errors use `{error_code, error_message}`. Provider errors retain their
native status/body so official SDK exception handling still works.

| Code | HTTP | Meaning |
| --- | --- | --- |
| AI001 | 404 | Operation is not allowed |
| AI002 | 403 | Requested model is not allowed |
| AI003 | 400 | Invalid JSON or missing model |
| AI004 | 429 | Budget exceeded; includes budget name and reset time |
| AI005 | 400 | Guardrail blocked content; never includes matched text |
| AI006 | 502 | Provider credential is missing or cannot be decrypted |
| AI007 | 401 | Access key is invalid, expired or revoked |
| AI008 | 400 | Streaming is disabled for this API |
| AI009 | 400 | Invalid AI API configuration |
| AI010 | 504 | Provider first-byte timeout |
| AI011 | 502 | Could not sign in to the AI provider |

Inspect `X-Doorman-AI-Model`, `X-Doorman-AI-Model-Downgraded`,
`X-Doorman-AI-Budget-Warning` and `X-Doorman-AI-Redactions` when diagnosing policy.
Provider rate-limit and request-ID headers are preserved.

Supported operations are OpenAI chat, Responses and embeddings; Anthropic
messages and token counting; Gemini generation, token counting and embeddings;
Azure deployment chat and embeddings, and the operations listed for
[Amazon Bedrock](#amazon-bedrock) and [Google Vertex AI](#google-vertex-ai).
Where available, model lists are governed local lists. Bedrock and Vertex AI
have no model-list endpoint through Doorman.
Files, batches, fine-tuning, realtime/WebSockets, assistants and image
generation are outside this release.

Gemini `streamGenerateContent` without `alt=sse` returns its JSON array buffered
until completion. SSE responses pass bytes through incrementally. AI uses a
60-second default first-byte timeout and 120-second stream-idle timeout, both
configurable per API. AI request bodies default to 32 MiB. Access keys are limited
to 20 active keys per user, with optional expiration of 1–365 days.

See the Configuration Reference for `MAX_BODY_SIZE_AI`, `AI_USER_ID_SALT`,
`DOORMAN_EGRESS_IPS` and `DOORMAN_AI_LIVE_TEST`. Changing the attribution salt
changes the pseudonymous IDs providers see. Egress IPs are displayed for provider
allowlisting; the setting does not configure networking.
