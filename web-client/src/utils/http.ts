export function getCookie(name: string): string | null {
  if (typeof document === 'undefined') return null
  const match = document.cookie.split('; ').find(c => c.startsWith(name + '='))
  return match ? decodeURIComponent(match.split('=')[1]) : null
}

/**
 * With STRICT_RESPONSE_ENVELOPE enabled the gateway answers platform errors as
 * HTTP 200 carrying the real status in `status_code`. Returns that status when
 * `data` is such an error envelope, otherwise null. Success envelopes carry a
 * `response` key (or a plain message) and are left alone.
 */
export function strictEnvelopeErrorStatus(data: any): number | null {
  if (!data || typeof data !== 'object' || Array.isArray(data)) return null
  const code = data.status_code
  if (typeof code !== 'number' || code < 400 || code > 599) return null
  if ('response' in data) return null
  if (!('error_code' in data || 'error_message' in data || 'message' in data || 'detail' in data)) return null
  return code
}

export async function fetchJson<T = any>(url: string, init: RequestInit = {}): Promise<T> {
  const headers: Record<string, string> = {
    Accept: 'application/json',
    'X-Requested-With': 'XMLHttpRequest',
    ...(init.headers as any)
  }
  const csrf = getCookie('csrf_token')
  if (csrf) headers['X-CSRF-Token'] = csrf

  const resp = await fetch(url, {
    credentials: 'include',
    ...init,
    headers
  })
  const data = await resp.json().catch(() => ({}))
  const unwrapped = (data && typeof data === 'object' && 'response' in data) ? (data as any).response : data
  const envelopeStatus = resp.ok ? strictEnvelopeErrorStatus(data) : null
  if (!resp.ok || envelopeStatus !== null) {
    const msg = (unwrapped && (unwrapped.error_message || unwrapped.message)) || resp.statusText || 'Request failed'
    throw Object.assign(new Error(msg), { status: envelopeStatus ?? resp.status, error_code: unwrapped?.error_code })
  }
  return unwrapped as T
}

export async function fetchWithCsrf(url: string, init: RequestInit = {}): Promise<Response> {
  const headers: Record<string, string> = {
    ...(init.headers as any)
  }
  const csrf = getCookie('csrf_token')
  if (csrf) headers['X-CSRF-Token'] = csrf

  const resp = await fetch(url, {
    credentials: 'include',
    ...init,
    headers
  })
  return unwrapStrictErrorResponse(resp)
}

/**
 * Raw Response consumers decide success from `resp.ok`/`resp.status`. When a
 * strict envelope hides an error inside HTTP 200, rebuild the Response with the
 * real status so those checks behave the same in both envelope modes. Non-JSON
 * bodies (downloads) and ordinary responses are returned untouched.
 */
async function unwrapStrictErrorResponse(resp: Response): Promise<Response> {
  if (resp.status !== 200) return resp
  const contentType = resp.headers.get('content-type') || ''
  if (!contentType.toLowerCase().includes('application/json')) return resp
  let data: any
  try {
    data = await resp.clone().json()
  } catch {
    return resp
  }
  const status = strictEnvelopeErrorStatus(data)
  if (status === null) return resp
  return new Response(JSON.stringify(data), { status, headers: resp.headers })
}
