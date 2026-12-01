'use client'

import { useEffect, useState } from 'react'
import AiPage from '@/components/AiPage'
import McpServerEditor from '@/components/McpServerEditor'
import McpToolsPreview from '@/components/McpToolsPreview'
import { useAuth } from '@/contexts/AuthContext'
import { fetchAllPaginated, getJson } from '@/utils/api'
import { SERVER_URL } from '@/utils/config'
import { MCP_PATH_PREFIX, MCP_UPSTREAM_AUTH_HEADER, mcpServerRef, type McpGatewayStatus, type McpServerRecord } from '@/utils/mcp'

export default function AiToolsPage() {
  const { permissions } = useAuth()
  const [servers, setServers] = useState<McpServerRecord[] | null>(null)
  const [listError, setListError] = useState('')
  const [status, setStatus] = useState<McpGatewayStatus | 'unavailable' | null>(null)
  const [editing, setEditing] = useState<McpServerRecord | 'new' | null>(null)
  const [previewing, setPreviewing] = useState<string | null>(null)
  const [notice, setNotice] = useState('')
  const canReadStatus = !!permissions?.manage_ai

  useEffect(() => {
    let active = true
    fetchAllPaginated<McpServerRecord>(
      (page, size) => `${SERVER_URL}/platform/api/all?page=${page}&page_size=${size}`,
      data => Array.isArray(data) ? data : data.apis || [],
    ).then(apis => {
      if (active) setServers(apis.filter(api => api.api_type?.toUpperCase() === 'MCP'))
    }).catch(error => {
      if (active) setListError(error instanceof Error ? error.message : 'Unable to load MCP servers.')
    })
    return () => { active = false }
  }, [])

  useEffect(() => {
    if (!canReadStatus) return
    let active = true
    getJson<McpGatewayStatus>(`${SERVER_URL}/platform/ai/mcp/status`)
      .then(value => { if (active) setStatus(value) })
      .catch(() => { if (active) setStatus('unavailable') })
    return () => { active = false }
  }, [canReadStatus])

  const gateway = status && status !== 'unavailable' ? status : null
  const oauth = gateway?.oauth
  const defaultAuthHeader = gateway?.upstream_auth_header_default || MCP_UPSTREAM_AUTH_HEADER
  const saveServer = (server: McpServerRecord) => {
    const id = mcpServerRef(server)
    setServers(current => [...(current || []).filter(item => mcpServerRef(item) !== id), server])
    setEditing(null)
    setNotice(`Saved ${server.api_name}/${server.api_version}.`)
  }

  return (
    <AiPage title="Tools" description="Register MCP servers and control the tools employees can use." permission="manage_apis"
      className="pt-8 lg:pt-0" actions={!editing && servers ? (
        <button type="button" className="btn btn-primary" onClick={() => { setNotice(''); setEditing('new') }}>Add MCP server</button>
      ) : undefined}>
      {canReadStatus && <section aria-labelledby="mcp-oauth-status" className="card p-4 text-sm">
        <h2 id="mcp-oauth-status" className="font-semibold">MCP browser sign-in</h2>
        <p className="mt-1 text-gray-600">
          {status === 'unavailable' ? 'Status unavailable.' : !oauth ? 'Loading status…' : oauth.enabled ? 'OAuth enabled. Employees can connect in their browser or use a personal Doorman key.' : 'OAuth off. Employees connect with a personal Doorman key.'}
        </p>
        {oauth?.enabled && oauth.issuer && <p className="mt-1 break-all text-xs text-gray-500">Issuer <code>{oauth.issuer}</code></p>}
        {oauth?.reason && <p className="mt-1 break-words text-xs text-gray-500">{oauth.reason}</p>}
      </section>}

      {listError && <p role="alert" className="text-sm text-red-600">{listError}</p>}
      {!servers && !listError && <p role="status" className="text-sm text-gray-500">Loading MCP servers…</p>}
      {notice && <p role="status" className="text-sm text-green-700">{notice}</p>}
      {editing ? <McpServerEditor key={editing === 'new' ? 'new' : mcpServerRef(editing)}
        server={editing === 'new' ? undefined : editing}
        defaultAuthHeader={defaultAuthHeader}
        onCancel={() => setEditing(null)} onSaved={saveServer} /> : (
        servers && (servers.length === 0 ? <p className="card p-5 text-sm text-gray-600">No MCP servers registered.</p> : (
          <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
            {[...servers].sort((a, b) => mcpServerRef(a).localeCompare(mcpServerRef(b))).map(server => {
              const ref = mcpServerRef(server)
              const config = server.api_mcp_config
              const patterns = config?.allowed_tools ?? ['*']
              return <article key={ref} className="card flex min-w-0 flex-col gap-3 p-5">
                <div>
                  <h2 className="break-words font-semibold">{server.api_name}/{server.api_version}</h2>
                  {server.api_description && <p className="mt-1 break-words text-sm text-gray-600">{server.api_description}</p>}
                </div>
                <code className="break-all text-xs">{gateway?.mcp_path_prefix || MCP_PATH_PREFIX}/{ref}</code>
                <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-2 text-sm">
                  <dt className="text-gray-500">Tool patterns</dt>
                  <dd className="break-words">{patterns.includes('*') ? 'All tools' : patterns.join(', ') || 'Deny all'}</dd>
                  <dt className="text-gray-500">Group rules</dt><dd>{config?.group_tools?.length || 0}</dd>
                  <dt className="text-gray-500">Access</dt>
                  <dd>{config?.require_subscription === false ? 'Group access' : 'Subscription required'}</dd>
                </dl>
                {previewing === ref ? <McpToolsPreview server={server} defaultAuthHeader={defaultAuthHeader} onClose={() => setPreviewing(null)} /> : (
                  <div className="mt-auto flex flex-wrap gap-2">
                    <button type="button" className="btn btn-secondary" aria-label={`Edit ${server.api_name}/${server.api_version}`}
                      onClick={() => { setNotice(''); setEditing(server) }}>Edit</button>
                    <button type="button" className="btn btn-secondary" aria-label={`Preview tools for ${server.api_name}/${server.api_version}`}
                      onClick={() => setPreviewing(ref)}>Preview tools</button>
                  </div>
                )}
              </article>
            })}
          </div>
        ))
      )}
    </AiPage>
  )
}
