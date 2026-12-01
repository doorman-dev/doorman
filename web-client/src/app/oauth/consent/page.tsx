'use client'

import { Suspense, useEffect, useState } from 'react'
import Link from 'next/link'
import { useRouter, useSearchParams } from 'next/navigation'
import { useAuth } from '@/contexts/AuthContext'
import { getJson, postJson } from '@/utils/api'
import { SERVER_URL } from '@/utils/config'

type ConsentRequest = {
  client_name: string
  redirect_host: string
  resource: string
  server: { name: string; version: string; description?: string | null }
  user_has_access: boolean
}

function ConsentReview({ requestId, username }: { requestId: string; username?: string }) {
  const [request, setRequest] = useState<ConsentRequest | null>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    let active = true
    getJson<ConsentRequest>(`${SERVER_URL}/platform/oauth/requests/${encodeURIComponent(requestId)}`)
      .then(value => { if (active) setRequest(value) })
      .catch((error: { status?: number }) => {
        if (!active) return
        setError(error.status === 404 ? 'This request expired or was already used. Start again from your MCP client.' : 'Unable to load the request. Start again from your MCP client.')
      })
    return () => { active = false }
  }, [requestId])

  async function submit(approve: boolean) {
    setError('')
    setBusy(true)
    try {
      const { redirect_url } = await postJson<{ redirect_url: string }>(`${SERVER_URL}/platform/oauth/consent`, { request_id: requestId, approve })
      const target = new URL(redirect_url)
      const web = target.protocol === 'https:' || (target.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(target.hostname))
      const browserSchemes = ['http:', 'https:', 'javascript:', 'vbscript:', 'data:', 'blob:', 'file:', 'about:', 'chrome:', 'chrome-extension:', 'resource:']
      if (!web && (browserSchemes.includes(target.protocol) || !redirect_url.startsWith(`${target.protocol}//`))) throw new Error('Invalid callback')
      window.location.assign(target.href)
    } catch (error) {
      const status = (error as { status?: number }).status
      setError(status === 404 ? 'This request expired or was already used. Start again from your MCP client.' : 'Unable to return to your MCP client. Start again from the client or retry here.')
      setBusy(false)
    }
  }

  return <>
    {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
    {!request && !error && <p role="status" className="text-sm text-gray-600">Loading access request…</p>}
    {!request && error && <Link href="/my-ai" className="btn btn-secondary self-start">Open My AI</Link>}
    {request && <>
      <p className="break-words text-sm text-gray-600"><strong>{request.client_name}</strong> wants to discover and call the tools you can use on this server.</p>
      <dl className="grid gap-x-4 gap-y-2 text-sm sm:grid-cols-[auto_minmax(0,1fr)]">
        {username && <><dt className="text-gray-500">Signed in as</dt><dd className="break-all">{username}</dd></>}
        <dt className="text-gray-500">MCP server</dt><dd className="break-all font-medium">{request.server.name}/{request.server.version}</dd>
        {request.server.description && <><dt className="text-gray-500">Description</dt><dd className="break-words">{request.server.description}</dd></>}
        <dt className="text-gray-500">Server URL</dt><dd className="break-all"><code>{request.resource}</code></dd>
        <dt className="text-gray-500">Return to</dt><dd className="break-all">{request.redirect_host}</dd>
      </dl>
      {!request.user_has_access && <p className="text-sm text-red-600">Your current Doorman group or subscription does not grant access to this MCP server.</p>}
      <div className="flex flex-wrap gap-3">
        {request.user_has_access && <button type="button" className="btn btn-primary" onClick={() => submit(true)} disabled={busy}>Approve</button>}
        <button type="button" className="btn btn-secondary" onClick={() => submit(false)} disabled={busy}>{request.user_has_access ? 'Deny' : 'Cancel'}</button>
      </div>
      {busy && <p role="status" className="text-sm text-gray-500">Returning to your MCP client…</p>}
    </>}
  </>
}

function ConsentPageContent() {
  const requestId = useSearchParams().get('request') || ''
  const { authResolved, isAuthenticated, hasUIAccess, user } = useAuth()
  const router = useRouter()

  useEffect(() => {
    if (!authResolved || isAuthenticated || !requestId) return
    const returnPath = `/oauth/consent?${new URLSearchParams({ request: requestId })}`
    router.replace(`/login?${new URLSearchParams({ next: returnPath })}`)
  }, [authResolved, isAuthenticated, requestId, router])

  if (!requestId) return <p role="alert" className="text-sm text-red-600">No access request was supplied. Start again from your MCP client.</p>
  if (!authResolved || !isAuthenticated) return <p role="status" className="text-sm text-gray-600">Checking your Doorman session…</p>
  if (!hasUIAccess) return <p role="alert" className="text-sm text-red-600">Your account does not have access to the Doorman console. Contact your administrator.</p>
  return <ConsentReview key={requestId} requestId={requestId} username={user?.username} />
}

export default function ConsentPage() {
  return <main className="mx-auto flex min-h-screen w-full max-w-xl flex-col justify-center px-4 py-8 sm:px-8">
    <section className="card flex min-w-0 flex-col gap-5 p-5 sm:p-8" aria-labelledby="consent-heading">
      <header>
        <p className="mb-1 text-sm font-medium text-gray-500">Doorman</p>
        <h1 id="consent-heading" className="text-2xl font-semibold">Connect an MCP app</h1>
      </header>
      <Suspense fallback={<p role="status" className="text-sm text-gray-600">Loading access request…</p>}><ConsentPageContent /></Suspense>
    </section>
  </main>
}
