'use client'

import { useEffect, useState } from 'react'
import { SignalCopyButton } from '@/components/signal/Signal'
import { getJson } from '@/utils/api'
import { SERVER_URL } from '@/utils/config'

type Inventory = {
  servers: {
    name: string
    version: string
    description: string | null
    path: string
    resource: string | null
    upstream_auth: { authorization_header: string | null; forward_headers: string[] }
  }[]
  oauth_enabled: boolean
  public_url: string | null
}

const shellQuote = (value: string) => `'${value.replaceAll("'", "'\\''")}'`

function gatewayEndpoint(value: string): URL | null {
  try {
    const url = new URL(value)
    if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.hash || url.search || !/\/api\/mcp\/[^/]+\/[^/]+\/?$/.test(url.pathname)) return null
    return url
  } catch {
    return null
  }
}

export default function McpToolsSetup() {
  const [inventory, setInventory] = useState<Inventory | null>(null)
  const [loadError, setLoadError] = useState(false)
  const [serverPath, setServerPath] = useState('')
  const [authPreference, setAuthPreference] = useState<'oauth' | 'key'>('oauth')

  useEffect(() => {
    let active = true
    getJson<Inventory>(`${SERVER_URL}/platform/ai/mcp/me`)
      .then(value => { if (active) setInventory(value) })
      .catch(() => { if (active) setLoadError(true) })
    return () => { active = false }
  }, [])

  const server = inventory?.servers.find(item => item.path === serverPath) ?? inventory?.servers[0]
  const mode = inventory?.oauth_enabled ? authPreference : 'key'
  const url = server ? gatewayEndpoint(server.resource ?? `${(inventory?.public_url || SERVER_URL).replace(/\/$/, '')}${server.path}`) : null
  const slug = url?.pathname.replace(/\/$/, '').split('/').slice(-2).join('-') || 'tools'
  const alias = `doorman-${slug.replace(/[^a-zA-Z0-9_-]/g, '-')}`
  const header = mode === 'key' ? ' --header "Authorization: Bearer ${DOORMAN_MCP_KEY}"' : ''
  const command = url ? `claude mcp add --transport http ${alias} ${shellQuote(url.href)}${header}` : ''
  const upstreamHeaders = server ? [server.upstream_auth.authorization_header, ...server.upstream_auth.forward_headers].filter(Boolean) : []

  return <section className="card min-w-0 space-y-4 p-5 sm:p-6" aria-labelledby="my-ai-mcp-tools">
    <div>
      <h2 id="my-ai-mcp-tools" className="card-title">Tools</h2>
      <p className="mt-1 text-sm text-gray-600">Connect Claude Code to an MCP server your Doorman administrator has shared with you.</p>
    </div>
    {loadError && <p role="alert" className="text-sm text-red-600">Unable to load your MCP servers.</p>}
    {!inventory && !loadError && <p role="status" className="text-sm text-gray-500">Loading MCP servers…</p>}
    {inventory?.servers.length === 0 && <p className="text-sm text-gray-500">No MCP servers are available to your account.</p>}
    {server && <>
      <label className="block text-sm">MCP server
        <select className="input mt-1 w-full" value={server.path} onChange={event => setServerPath(event.target.value)}>
          {inventory?.servers.map(item => <option key={item.path} value={item.path}>{item.name}/{item.version}</option>)}
        </select>
      </label>
      {server.description && <p className="break-words text-sm text-gray-600">{server.description}</p>}
      {url ? <>
        <label className="block text-sm">Authentication
          <select className="input mt-1 w-full sm:w-auto" value={mode} onChange={event => setAuthPreference(event.target.value === 'key' ? 'key' : 'oauth')}>
            {inventory?.oauth_enabled && <option value="oauth">Browser sign-in</option>}
            <option value="key">Personal Doorman key</option>
          </select>
        </label>
        <div className="relative min-w-0">
          <pre className="whitespace-pre-wrap break-all rounded-lg border border-gray-200 bg-gray-50 p-4 pt-12 text-xs sm:pr-32 sm:pt-4"><code>{command}</code></pre>
          <div className="absolute right-2 top-2"><SignalCopyButton text={command} label="Copy setup command" /></div>
        </div>
        <p className="text-sm text-gray-600">{mode === 'oauth' ? 'After adding the server, select it from /mcp in Claude Code and approve the Doorman connection.' : 'Create a personal key on the Access tab and set DOORMAN_MCP_KEY in your shell before running the command.'}</p>
        {upstreamHeaders.length > 0 && <p className="break-words text-sm text-gray-600">If the upstream requires a credential, ask your administrator what to send in these headers: {upstreamHeaders.join(', ')}.</p>}
      </> : <p role="alert" className="text-sm text-red-600">This server has an invalid gateway URL.</p>}
    </>}
  </section>
}
