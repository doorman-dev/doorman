'use client'

import { useEffect, useState } from 'react'
import { delJson, getJson } from '@/utils/api'
import { SERVER_URL } from '@/utils/config'

const CONNECTIONS_URL = `${SERVER_URL}/platform/oauth/connections`

type Connection = {
  connection_id: string
  client_name: string
  server: string
  created_at: string
  last_used_at: string | null
  expires_at: string
}

export default function McpConnectedApps() {
  const [connections, setConnections] = useState<Connection[] | null>(null)
  const [loadError, setLoadError] = useState('')
  const [error, setError] = useState('')
  const [pending, setPending] = useState<string | null>(null)
  const [revoking, setRevoking] = useState(false)
  const [notice, setNotice] = useState('')

  useEffect(() => {
    let active = true
    getJson<{ connections: Connection[] }>(CONNECTIONS_URL)
      .then(value => { if (active) setConnections(value.connections) })
      .catch((error: { error_code?: string }) => {
        if (active) setLoadError(error.error_code === 'OAUTH002' ? 'Browser sign-in is off on this gateway.' : 'Unable to load connected apps.')
      })
    return () => { active = false }
  }, [])

  async function revoke(connection: Connection) {
    setRevoking(true)
    setError('')
    setNotice('')
    try {
      await delJson(`${CONNECTIONS_URL}/${encodeURIComponent(connection.connection_id)}`)
      setConnections(current => current?.filter(item => item.connection_id !== connection.connection_id) ?? null)
      setNotice(`Revoked ${connection.client_name} access to ${connection.server}.`)
      setPending(null)
    } catch {
      setError('Unable to revoke this connection. Try again.')
    } finally {
      setRevoking(false)
    }
  }

  return <section className="card space-y-4 p-5 sm:p-6" aria-labelledby="mcp-connected-apps">
    <div>
      <h2 id="mcp-connected-apps" className="card-title">Connected apps</h2>
      <p className="mt-1 text-sm text-gray-600">Manage apps you approved to use MCP tools through Doorman.</p>
    </div>
    {loadError && <p role="alert" className="text-sm text-red-600">{loadError}</p>}
    {!connections && !loadError && <p role="status" className="text-sm text-gray-500">Loading connected apps…</p>}
    {notice && <p role="status" className="text-sm text-green-700">{notice}</p>}
    {connections?.length === 0 && <p className="text-sm text-gray-500">No connected apps.</p>}
    {connections?.map(connection => <article key={connection.connection_id} className="space-y-3 border-t border-gray-200 pt-3">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h3 className="break-all text-sm font-medium">{connection.client_name}</h3>
          <p className="break-all text-sm text-gray-600">{connection.server}</p>
        </div>
        {pending !== connection.connection_id && <button type="button" className="btn btn-secondary" disabled={revoking}
          aria-label={`Revoke ${connection.client_name} for ${connection.server}`}
          onClick={() => { setPending(connection.connection_id); setError('') }}>Revoke</button>}
      </div>
      <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-1 text-xs">
        <dt className="text-gray-500">Connected</dt><dd><time dateTime={connection.created_at}>{new Date(connection.created_at).toLocaleString()}</time></dd>
        <dt className="text-gray-500">Last used</dt><dd>{connection.last_used_at ? <time dateTime={connection.last_used_at}>{new Date(connection.last_used_at).toLocaleString()}</time> : 'Never'}</dd>
        <dt className="text-gray-500">Expires</dt><dd><time dateTime={connection.expires_at}>{new Date(connection.expires_at).toLocaleString()}</time></dd>
      </dl>
      {pending === connection.connection_id && <div className="space-y-2">
        <p className="text-sm text-gray-600">Revoke access to this server? The app can request access again.</p>
        {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
        <div className="flex flex-wrap gap-2">
          <button type="button" className="btn btn-primary" disabled={revoking} onClick={() => revoke(connection)}>{revoking ? 'Revoking…' : 'Revoke access'}</button>
          <button type="button" className="btn btn-secondary" disabled={revoking} onClick={() => setPending(null)}>Cancel</button>
        </div>
      </div>}
    </article>)}
  </section>
}
