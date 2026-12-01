'use client'

import { useEffect, useRef, useState } from 'react'
import { postJson, putJson } from '@/utils/api'
import { SERVER_URL } from '@/utils/config'
import { mcpServerRef, type McpServerRecord } from '@/utils/mcp'

const RESERVED_HEADERS = new Set([
  'authorization', 'proxy-authorization', 'proxy-authenticate', 'cookie', 'host', 'connection',
  'keep-alive', 'transfer-encoding', 'te', 'trailer', 'upgrade', 'content-length', 'x-api-key',
  'api-key', 'x-goog-api-key', 'mcp-session-id', 'mcp-protocol-version', 'mcp-method', 'mcp-name',
  'accept', 'content-type', 'last-event-id', 'traceparent', 'tracestate', 'baggage',
])
const HTTP_HEADER_NAME = /^[!#$%&'*+.^_`|~0-9a-z-]+$/
const lines = (value: string) => value.split('\n').map(line => line.trim()).filter(Boolean)

function validEndpoint(value: string) {
  try {
    const url = new URL(value)
    return ['http:', 'https:'].includes(url.protocol) && !url.username && !url.password && !url.hash
  } catch {
    return false
  }
}

export default function McpServerEditor({ server, defaultAuthHeader, onCancel, onSaved }: {
  server?: McpServerRecord
  defaultAuthHeader: string
  onCancel: () => void
  onSaved: (server: McpServerRecord) => void
}) {
  const config = server?.api_mcp_config
  const [draft, setDraft] = useState(() => ({
    name: server?.api_name || '',
    version: server?.api_version || 'v1',
    description: server?.api_description || '',
    endpoints: (server?.api_servers || []).join('\n'),
    groups: (server?.api_allowed_groups ?? ['ALL']).join('\n'),
    patterns: (config?.allowed_tools ?? ['*']).join('\n'),
    subscription: config?.require_subscription ?? true,
    resources: config?.allow_resources ?? true,
    prompts: config?.allow_prompts ?? true,
    authHeader: config?.upstream_auth?.authorization_header === null ? '' : config?.upstream_auth?.authorization_header || defaultAuthHeader,
    forwardHeaders: (config?.upstream_auth?.forward_headers || []).join('\n'),
  }))
  const [rules, setRules] = useState(() => (config?.group_tools || []).map((rule, id) => ({
    id, group: rule.group, patterns: rule.allowed_tools.join('\n'),
  })))
  const nextRuleId = useRef(rules.length)
  const editor = useRef<HTMLFormElement>(null)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    editor.current?.scrollIntoView({ block: 'start' })
  }, [])

  const update = (changes: Partial<typeof draft>) => setDraft(current => ({ ...current, ...changes }))
  const updateRule = (id: number, changes: { group?: string; patterns?: string }) =>
    setRules(current => current.map(rule => rule.id === id ? { ...rule, ...changes } : rule))
  const moveRule = (index: number, offset: number) => {
    setRules(current => {
      const reordered = [...current]
      const [rule] = reordered.splice(index, 1)
      reordered.splice(index + offset, 0, rule)
      return reordered
    })
  }

  const save = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    setError('')
    const name = draft.name.trim()
    const version = draft.version.trim()
    const endpoints = lines(draft.endpoints)
    const allowedTools = lines(draft.patterns)
    const groupTools = rules.map(rule => ({ group: rule.group.trim(), allowed_tools: lines(rule.patterns) }))
    const authHeader = draft.authHeader.trim().toLowerCase() || null
    const forwardHeaders = lines(draft.forwardHeaders).map(header => header.toLowerCase())
    const headers = authHeader ? [authHeader, ...forwardHeaders] : forwardHeaders
    const invalidPatterns = (values: string[]) => values.length > 200 || values.some(value => value.length > 128)

    if (!name || !version || [name, version].some(value => /[\s/?#]/.test(value))) {
      setError('Enter a name and version that each fit in one URL segment.')
      return
    }
    if (!endpoints.length || endpoints.some(value => !validEndpoint(value))) {
      setError('Enter at least one HTTP or HTTPS MCP endpoint. Keep credentials and fragments out of the URL.')
      return
    }
    if (invalidPatterns(allowedTools) || groupTools.some(rule => invalidPatterns(rule.allowed_tools))) {
      setError('Each tool list can have up to 200 patterns, with up to 128 characters per pattern.')
      return
    }
    if (groupTools.some(rule => !rule.group)) {
      setError('Enter a group name for each tool rule.')
      return
    }
    if (forwardHeaders.length > 20 || headers.some(header => !HTTP_HEADER_NAME.test(header) || RESERVED_HEADERS.has(header))) {
      setError('Use valid, non-reserved header names and at most 20 forwarded headers.')
      return
    }
    if (new Set(headers).size !== headers.length) {
      setError('Use each client header only once.')
      return
    }

    const fields = {
      api_description: draft.description.trim(),
      api_servers: endpoints,
      api_allowed_groups: lines(draft.groups),
      api_mcp_config: {
        ...config,
        allowed_tools: allowedTools,
        group_tools: groupTools,
        allow_resources: draft.resources,
        allow_prompts: draft.prompts,
        require_subscription: draft.subscription,
        upstream_auth: { authorization_header: authHeader, forward_headers: forwardHeaders },
      },
    }
    const saved = { ...fields, api_name: name, api_version: version, api_type: 'MCP' }
    setSaving(true)
    try {
      if (server) await putJson(`${SERVER_URL}/platform/api/${mcpServerRef(server)}`, fields)
      else await postJson(`${SERVER_URL}/platform/api`, { ...saved, api_public: false, api_auth_required: true })
      onSaved(saved)
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Unable to save the MCP server.')
    } finally {
      setSaving(false)
    }
  }

  return (
    <form ref={editor} onSubmit={save} className="card grid max-w-3xl gap-5 p-5 sm:p-6">
      <h2 className="text-lg font-semibold">{server ? `Edit ${server.api_name}/${server.api_version}` : 'Add MCP server'}</h2>
      <fieldset disabled={saving} className="grid min-w-0 gap-5">
        {!server && <div className="grid min-w-0 gap-3 sm:grid-cols-2">
          <label className="text-sm">Name<input value={draft.name} onChange={event => update({ name: event.target.value })} className="input mt-1 w-full" required maxLength={64} placeholder="company-tools" /></label>
          <label className="text-sm">Version<input value={draft.version} onChange={event => update({ version: event.target.value })} className="input mt-1 w-full" required maxLength={16} /></label>
        </div>}
        <label className="text-sm">Description<input value={draft.description} onChange={event => update({ description: event.target.value })} className="input mt-1 w-full" /></label>
        <label className="text-sm">Upstream MCP endpoints
          <textarea value={draft.endpoints} onChange={event => update({ endpoints: event.target.value })} className="input mt-1 w-full font-mono" rows={2} required placeholder="https://tools.example.com/mcp" />
          <span className="block text-xs text-gray-500">One full Streamable HTTP URL per line. The gateway uses the first endpoint.</span>
        </label>
        <div className="grid gap-3">
          <h3 className="font-medium">Access and tools</h3>
          <label className="text-sm">Groups with server access
            <textarea value={draft.groups} onChange={event => update({ groups: event.target.value })} className="input mt-1 w-full" rows={2} />
            <span className="block text-xs text-gray-500">One group name per line. Use ALL for everyone.</span>
          </label>
          <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={draft.subscription} onChange={event => update({ subscription: event.target.checked })} /> Require a subscription</label>
          <label className="text-sm">Default allowed tool patterns
            <textarea value={draft.patterns} onChange={event => update({ patterns: event.target.value })} className="input mt-1 w-full font-mono" rows={3} />
            <span className="block text-xs text-gray-500">One per line. Use * for any tool. Leave blank to deny all tools.</span>
          </label>
          <section aria-labelledby="mcp-group-rules" className="grid min-w-0 gap-3">
            <div>
              <h4 id="mcp-group-rules" className="text-sm font-medium">Group tool rules</h4>
              <p className="text-xs text-gray-500">The first matching group rule replaces the default patterns.</p>
            </div>
            {rules.map((rule, index) => (
              <fieldset key={rule.id} className="grid min-w-0 gap-2 rounded-lg border border-gray-200 p-3">
                <legend className="px-1 text-xs text-gray-600">Rule {index + 1}</legend>
                <label className="text-sm">Group name<input value={rule.group} onChange={event => updateRule(rule.id, { group: event.target.value })} className="input mt-1 w-full" required /></label>
                <label className="text-sm">Allowed tool patterns
                  <textarea value={rule.patterns} onChange={event => updateRule(rule.id, { patterns: event.target.value })} className="input mt-1 w-full font-mono" rows={2} />
                </label>
                <div className="flex flex-wrap gap-2">
                  <button type="button" className="btn btn-secondary" aria-label={`Move rule ${index + 1} up`} disabled={index === 0} onClick={() => moveRule(index, -1)}>Move up</button>
                  <button type="button" className="btn btn-secondary" aria-label={`Move rule ${index + 1} down`} disabled={index === rules.length - 1} onClick={() => moveRule(index, 1)}>Move down</button>
                  <button type="button" className="btn btn-secondary" aria-label={`Remove rule ${index + 1}`} onClick={() => setRules(current => current.filter(item => item.id !== rule.id))}>Remove</button>
                </div>
              </fieldset>
            ))}
            <button type="button" className="btn btn-secondary justify-self-start" disabled={rules.length >= 50}
              onClick={() => {
                const id = nextRuleId.current++
                setRules(current => [...current, { id, group: '', patterns: '' }])
              }}>Add group rule</button>
          </section>
          <div className="flex flex-wrap gap-x-6 gap-y-2 text-sm">
            <label className="flex items-center gap-2"><input type="checkbox" checked={draft.resources} onChange={event => update({ resources: event.target.checked })} /> Allow resources</label>
            <label className="flex items-center gap-2"><input type="checkbox" checked={draft.prompts} onChange={event => update({ prompts: event.target.checked })} /> Allow prompts</label>
          </div>
        </div>
        <div className="grid gap-3">
          <h3 className="font-medium">Upstream headers</h3>
          <label className="text-sm">Client header mapped to upstream Authorization
            <input value={draft.authHeader} onChange={event => update({ authHeader: event.target.value })} className="input mt-1 w-full font-mono" autoComplete="off" spellCheck={false} />
            <span className="block text-xs text-gray-500">Enter the header name. Leave blank to turn off mapping.</span>
          </label>
          <label className="text-sm">Other forwarded header names
            <textarea value={draft.forwardHeaders} onChange={event => update({ forwardHeaders: event.target.value })} className="input mt-1 w-full font-mono" rows={2} spellCheck={false} />
            <span className="block text-xs text-gray-500">One name per line. Clients supply the values when they connect.</span>
          </label>
        </div>
      </fieldset>
      {error && <p role="alert" className="break-words text-sm text-red-600">{error}</p>}
      <div className="flex flex-wrap gap-2">
        <button type="submit" className="btn btn-primary" disabled={saving}>{saving ? 'Saving…' : 'Save MCP server'}</button>
        <button type="button" className="btn btn-secondary" disabled={saving} onClick={onCancel}>Cancel</button>
      </div>
    </form>
  )
}
