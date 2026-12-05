const gateway = 'http://127.0.0.1:3001'
const scimHeaders = {
  Authorization: `Bearer ${process.env.SCIM_TOKEN}`,
  'Content-Type': 'application/scim+json',
}

async function request(path, { method = 'GET', headers, body, allowMissing = false } = {}) {
  const response = await fetch(gateway + path, {
    method, headers, body: body && JSON.stringify(body), signal: AbortSignal.timeout(10000),
  })
  const data = await response.json()
  const result = data.response ?? data
  if (allowMissing && response.status === 400 && result.error_code === 'API003') return null
  if (!response.ok) throw new Error(`${method} ${path}: HTTP ${response.status}`)
  return result
}

async function ensureScimResource(kind, field, value, attributes) {
  const path = `/scim/v2/${kind}`
  const query = new URLSearchParams({ filter: `${field} eq ${JSON.stringify(value)}` })
  const list = await request(`${path}?${query}`, { headers: scimHeaders })
  return list.Resources[0] ?? request(path, { method: 'POST', headers: scimHeaders, body: attributes })
}

const userName = 'api-service@example.test'
const user = await ensureScimResource('Users', 'userName', userName, {
  schemas: ['urn:ietf:params:scim:schemas:core:2.0:User'],
  userName, displayName: 'Doorman demo API service', active: true,
})
const group = await ensureScimResource('Groups', 'displayName', 'employees', {
  schemas: ['urn:ietf:params:scim:schemas:core:2.0:Group'],
  displayName: 'employees', members: [{ value: user.id }],
})
if (!group.members?.some(member => member.value === user.id)) {
  const response = await fetch(`${gateway}/scim/v2/Groups/${encodeURIComponent(group.id)}`, {
    method: 'PATCH', headers: scimHeaders, signal: AbortSignal.timeout(10000),
    body: JSON.stringify({
      schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
      Operations: [{ op: 'add', path: 'members', value: [{ value: user.id }] }],
    }),
  })
  if (!response.ok) throw new Error(`Adding the demo service to employees: HTTP ${response.status}`)
}

const login = await fetch(`${gateway}/platform/authorization`, {
  method: 'POST', headers: { 'Content-Type': 'application/json' }, signal: AbortSignal.timeout(10000),
  body: JSON.stringify({ email: process.env.DOORMAN_ADMIN_EMAIL, password: process.env.DOORMAN_ADMIN_PASSWORD }),
})
if (!login.ok) throw new Error(`Local recovery account sign-in: HTTP ${login.status}`)
const cookies = Object.fromEntries(login.headers.getSetCookie().map(header => {
  const pair = header.split(';', 1)[0]
  const separator = pair.indexOf('=')
  return [pair.slice(0, separator), pair.slice(separator + 1)]
}))
const adminHeaders = {
  Cookie: Object.entries(cookies).map(([name, value]) => `${name}=${value}`).join('; '),
  'X-CSRF-Token': cookies.csrf_token,
  'X-Requested-With': 'XMLHttpRequest',
  'Content-Type': 'application/json',
}
const api = await request('/platform/api/demo-mcp/v1', { headers: adminHeaders, allowMissing: true })
if (!api) {
  await request('/platform/api', {
    method: 'POST', headers: adminHeaders,
    body: {
      api_name: 'demo-mcp', api_version: 'v1', api_type: 'MCP',
      api_description: 'Synthetic MCP tools for the local SSO demo',
      api_servers: ['http://mcp-demo:8000/mcp'], api_public: false, api_auth_required: true,
      api_allowed_groups: ['ALL'],
      api_mcp_config: { require_subscription: false, allowed_tools: ['add', 'echo', 'demo_status'] },
    },
  })
}
console.log('Seeded the local API service principal and demo MCP server.')
