'use client'

import { useState, type FormEvent } from 'react'
import { postJson } from '@/utils/api'
import { SERVER_URL } from '@/utils/config'
import { mcpServerRef, type McpServerRecord } from '@/utils/mcp'

type Preview = {
  tools: Array<{ name: string; title?: string | null; description?: string | null; allowed_by_default: boolean; allowed_groups: string[] }>
  truncated: boolean
  protocol_version?: string | null
}

export default function McpToolsPreview({ server, defaultAuthHeader, onClose }: {
  server: McpServerRecord; defaultAuthHeader: string; onClose: () => void
}) {
  const [result, setResult] = useState<Preview | null>(null)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)
  const auth = server.api_mcp_config?.upstream_auth
  const mappedHeader = auth?.authorization_header === undefined ? defaultAuthHeader : auth.authorization_header
  const names = [...new Set([mappedHeader, ...(auth?.forward_headers ?? [])].filter((name): name is string => !!name))]

  async function load(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const data = new FormData(form)
    const headers = Object.fromEntries(names.flatMap(name => {
      const value = data.get(name)
      return typeof value === 'string' && value.trim() ? [[name, value]] : []
    }))
    form.reset()
    setResult(null)
    setError('')
    setLoading(true)
    try {
      setResult(await postJson<Preview>(`${SERVER_URL}/platform/ai/mcp/${mcpServerRef(server)}/preview`, { headers }))
    } catch (error) {
      setError(error instanceof Error ? error.message : 'Unable to load the upstream tools.')
    } finally {
      setLoading(false)
    }
  }

  return <section aria-label="Tools preview" className="space-y-3 border-t border-gray-200 pt-3">
    <h3 className="text-sm font-semibold">Tools preview</h3>
    <form onSubmit={load} className="space-y-3" autoComplete="off">
      {names.length > 0 && <>
        <p className="text-xs text-gray-500">Enter any upstream credentials required for this preview. Values are cleared when submitted.</p>
        {names.map(name => <label key={name} className="block break-all text-sm">{name}
          <input name={name} type="password" autoComplete="off" className="input mt-1 w-full" disabled={loading} />
        </label>)}
      </>}
      <div className="flex flex-wrap gap-2">
        <button type="submit" disabled={loading} className="btn btn-primary">{loading ? 'Loading tools…' : 'Load tools'}</button>
        <button type="button" onClick={onClose} className="btn btn-secondary">Close preview</button>
      </div>
    </form>
    {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
    {result && <div className="space-y-2">
      <p role="status" className="text-xs text-gray-500">{result.tools.length} {result.tools.length === 1 ? 'tool' : 'tools'}{result.protocol_version ? ` · MCP ${result.protocol_version}` : ''}{result.truncated ? ' · Partial list' : ''}</p>
      {result.tools.length === 0 && <p className="text-sm text-gray-600">The upstream returned no tools.</p>}
      <ul className="max-h-96 space-y-2 overflow-y-auto">
        {result.tools.map(tool => <li key={tool.name} className="space-y-1 rounded-lg border border-gray-200 p-2 text-sm">
          <p className="break-all font-medium">{tool.title && tool.title !== tool.name ? `${tool.title} (${tool.name})` : tool.name}</p>
          {tool.description && <p className="break-words text-gray-600">{tool.description}</p>}
          <p className="break-words text-xs text-gray-500">{tool.allowed_by_default ? 'Allowed by default' : 'Denied by default'}{tool.allowed_groups.length > 0 ? ` · Group rules allow ${tool.allowed_groups.join(', ')}` : ''}</p>
        </li>)}
      </ul>
    </div>}
  </section>
}
