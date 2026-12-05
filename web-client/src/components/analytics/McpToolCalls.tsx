'use client'

import { useEffect, useState, type FormEvent } from 'react'
import { getJson } from '@/utils/api'
import { SERVER_URL } from '@/utils/config'

const CALLS_URL = `${SERVER_URL}/platform/ai/mcp/tool-calls`
const STATUSES: Record<string, string> = {
  ok: 'Succeeded', denied: 'Denied', tool_error: 'Tool error',
  error: 'Error', upstream_error: 'Upstream error', no_reply: 'No reply',
}

type ToolCall = {
  log_id: string
  at: string
  api: string
  username: string
  tool: string
  status: string
  duration_ms: number
  error_code?: string | number | null
  has_content: boolean
}

type CallDetail = { arguments: unknown; result: unknown }
type ToolTotal = { api: string; tool: string; calls: number; errors: number; denied: number }
type ToolCallList = {
  calls: ToolCall[]
  totals: { calls: number; by_status: Record<string, number>; by_tool: ToolTotal[] }
}

function ToolCallContent({ id }: { id: string }) {
  const [content, setContent] = useState<CallDetail | null>(null)
  const [failed, setFailed] = useState(false)

  useEffect(() => {
    let active = true
    getJson<CallDetail>(`${CALLS_URL}/${encodeURIComponent(id)}`)
      .then(value => { if (active) setContent(value) })
      .catch(() => { if (active) setFailed(true) })
    return () => { active = false }
  }, [id])

  if (failed) return <p role="alert" className="text-sm text-red-600">Unable to load retained content.</p>
  if (!content) return <p role="status" className="text-sm text-gray-500">Loading content…</p>
  return <div className="grid min-w-0 gap-3 md:grid-cols-2">
    {([{ label: 'Arguments', value: content.arguments }, { label: 'Result', value: content.result }]).map(({ label, value }) => (
      <section className="min-w-0" key={label}>
        <h4 className="text-sm font-medium">{label}</h4>
        <pre className="mt-1 max-h-72 overflow-auto whitespace-pre-wrap break-all rounded-lg border border-gray-200 p-2 text-xs">{value == null ? 'Unavailable' : JSON.stringify(value, null, 2)}</pre>
      </section>
    ))}
  </div>
}

export default function McpToolCalls({ start, end }: { start: string; end: string }) {
  const [filters, setFilters] = useState('')
  const [list, setList] = useState<ToolCallList | null>(null)
  const [failed, setFailed] = useState(false)
  const [openId, setOpenId] = useState<string | null>(null)

  useEffect(() => {
    let active = true
    const query = new URLSearchParams(filters)
    query.set('start_date', start)
    query.set('end_date', end)
    setList(null)
    setFailed(false)
    setOpenId(null)
    getJson<ToolCallList>(`${CALLS_URL}?${query}`)
      .then(value => { if (active) setList(value) })
      .catch(() => { if (active) setFailed(true) })
    return () => { active = false }
  }, [filters, start, end])

  function applyFilters(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const query = new URLSearchParams()
    for (const [name, value] of new FormData(event.currentTarget)) {
      const text = String(value).trim()
      if (text) query.set(name, text)
    }
    setFilters(query.toString())
  }

  const total = list?.totals
  const denied = total?.by_status.denied ?? 0
  const succeeded = total?.by_status.ok ?? 0
  return <section aria-label="MCP tool calls" className="space-y-4">
    <form className="card grid items-end gap-3 p-4 sm:grid-cols-2 xl:grid-cols-5" onSubmit={applyFilters}>
      <label className="space-y-1 text-sm">MCP server<input name="api" placeholder="name/version" className="input w-full" /></label>
      <label className="space-y-1 text-sm">Tool<input name="tool" className="input w-full" /></label>
      <label className="space-y-1 text-sm">User<input name="username" className="input w-full" /></label>
      <label className="space-y-1 text-sm">Status<select name="status" className="input w-full">
        <option value="">Any status</option>
        {Object.entries(STATUSES).map(([status, label]) => <option key={status} value={status}>{label}</option>)}
      </select></label>
      <button type="submit" className="btn btn-secondary justify-self-start">Apply filters</button>
    </form>
    {failed && <p role="alert" className="text-sm text-red-600">Unable to load tool calls.</p>}
    {!list && !failed && <p role="status" className="text-sm text-gray-500">Loading tool calls…</p>}
    {list && total && <>
      <dl className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        {([{ label: 'Calls', value: total.calls }, { label: 'Succeeded', value: succeeded },
          { label: 'Denied', value: denied }, { label: 'Errors', value: total.calls - succeeded - denied }]).map(({ label, value }) => (
          <div key={label} className="card p-4"><dt className="text-sm text-gray-600">{label}</dt><dd className="text-xl font-semibold tabular-nums">{value.toLocaleString()}</dd></div>
        ))}
      </dl>
      {total.by_tool.length > 0 && <details className="card p-4">
        <summary className="cursor-pointer font-medium">Counts by tool</summary>
        <ul className="mt-3 space-y-2 text-sm">
          {total.by_tool.map(row => <li className="flex flex-wrap justify-between gap-x-4 gap-y-1 break-all" key={`${row.api}/${row.tool}`}>
            <span className="flex flex-wrap gap-x-2"><strong>{row.tool}</strong><span className="text-gray-500">{row.api}</span></span>
            <span className="text-gray-600">{row.calls} {row.calls === 1 ? 'call' : 'calls'} · {row.denied} denied · {row.errors} {row.errors === 1 ? 'error' : 'errors'}</span>
          </li>)}
        </ul>
      </details>}
      {list.calls.length === 0 ? <p className="card p-4 text-sm text-gray-600">No tool calls match this period and filters.</p> : (
        <div className="space-y-2">
          {list.calls.length < total.calls && <p className="text-sm text-gray-500">Showing the latest {list.calls.length} of {total.calls.toLocaleString()} calls.</p>}
          {list.calls.map(call => <article className="card min-w-0 space-y-3 p-4" key={call.log_id}>
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="min-w-0">
                <h3 className="break-all text-sm font-semibold">{call.tool}</h3>
                <p className="break-words text-sm text-gray-600">{call.api} · {call.username}</p>
              </div>
              <div className="text-sm">
                <span className="font-medium">{STATUSES[call.status] || call.status}</span>
                {call.error_code != null && <span className="ml-2 text-gray-500">{call.error_code}</span>}
              </div>
            </div>
            <p className="text-xs text-gray-500"><time dateTime={call.at}>{new Date(call.at).toLocaleString()}</time> · {call.duration_ms.toLocaleString()} ms</p>
            {call.has_content && <button type="button" className="btn btn-secondary" aria-expanded={openId === call.log_id} onClick={() => setOpenId(openId === call.log_id ? null : call.log_id)}>{openId === call.log_id ? 'Hide content' : 'Show content'}</button>}
            {openId === call.log_id && <ToolCallContent id={call.log_id} />}
          </article>)}
        </div>
      )}
    </>}
  </section>
}
