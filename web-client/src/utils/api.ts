'use client'

import { fetchJson } from './http'

export async function getJson<T = any>(url: string): Promise<T> {
  return fetchJson<T>(url)
}

async function mutate<T>(url: string, init: RequestInit): Promise<T> {
  const result = await fetchJson<T>(url, init)
  clearPaginatedCache()
  return result
}

function withCsrf(headers: Record<string, string> = {}) {
  try {
    const mod = require('./http') as any
    const cookie = mod.getCookie ? mod.getCookie('csrf_token') : null
    if (cookie) return { 'X-CSRF-Token': cookie, ...headers }
  } catch {}
  return headers
}

export async function postJson<T = any>(url: string, body: any, headers: Record<string, string> = {}): Promise<T> {
  return mutate<T>(url, {
    method: 'POST',
    headers: withCsrf({ 'Content-Type': 'application/json', ...headers }),
    body: JSON.stringify(body)
  })
}

export async function putJson<T = any>(url: string, body: any, headers: Record<string, string> = {}): Promise<T> {
  return mutate<T>(url, {
    method: 'PUT',
    headers: withCsrf({ 'Content-Type': 'application/json', ...headers }),
    body: JSON.stringify(body)
  })
}

export async function delJson<T = any>(url: string, body?: any, headers: Record<string, string> = {}): Promise<T> {
  return mutate<T>(url, {
    method: 'DELETE',
    headers: withCsrf(body ? { 'Content-Type': 'application/json', ...headers } : headers),
    ...(body ? { body: JSON.stringify(body) } : {})
  })
}

/**
 * Fetch all pages from a paginated endpoint with graceful page-size fallback.
 *
 * Usage example:
 *   const items = await fetchAllPaginated(
 *     (page, size) => `${SERVER_URL}/platform/user/all?page=${page}&page_size=${size}`,
 *     (data) => (Array.isArray(data) ? data : (data.users || data.response?.users || []))
 *   )
 */
// Selector lists (roles, groups) cached per tab. Entries expire, and any
// mutation or sign-out clears them, so a later session or a just-created role
// or group is never hidden behind a stale list.
const PAGINATED_CACHE_TTL_MS = 60_000
const __paginatedCache: Map<string, { at: number; items: any[] }> = new Map()

export function clearPaginatedCache() {
  __paginatedCache.clear()
}

/** Thrown-free signal that fetchAllPaginated stopped at its page cap. */
export const PAGINATION_TRUNCATED_EVENT = 'doorman:pagination-truncated'

export async function fetchAllPaginated<T = any>(
  buildUrl: (page: number, size: number) => string,
  extractItems: (data: any) => T[],
  pageSizes: number[] = [50, 25, 10, 5, 3, 2, 1],
  maxPages: number = 50,
  cacheKey?: string
): Promise<T[]> {
  if (cacheKey) {
    const hit = __paginatedCache.get(cacheKey)
    if (hit && Date.now() - hit.at < PAGINATED_CACHE_TTL_MS) return (hit.items as T[]) || []
    __paginatedCache.delete(cacheKey)
  }
  for (const size of pageSizes) {
    const out: T[] = []
    let truncated = false
    try {
      let page = 1
      let previousBatch: string | undefined
      while (true) {
        const url = buildUrl(page, size)
        const data = await getJson<any>(url)
        const batch = extractItems(data) || []
        if (!Number.isFinite(maxPages)) {
          const signature = JSON.stringify(batch)
          if (signature === previousBatch) break
          previousBatch = signature
        }
        out.push(...batch)
        if (!Array.isArray(batch) || batch.length !== size) break
        page += 1
        if (page > maxPages) {
          // More data exists than the cap allows; tell the UI instead of
          // presenting a partial list as complete.
          truncated = true
          break
        }
      }
      if (truncated) {
        console.warn(`fetchAllPaginated: stopped after ${maxPages} pages of ${size}; results are incomplete`)
        if (typeof window !== 'undefined') {
          window.dispatchEvent(new CustomEvent(PAGINATION_TRUNCATED_EVENT, { detail: { url: buildUrl(1, size), count: out.length } }))
        }
      } else if (cacheKey) {
        __paginatedCache.set(cacheKey, { at: Date.now(), items: out })
      }
      return out
    } catch (e: any) {
      const msg = String(e?.message || '').toLowerCase()
      // Try next smaller size on paging validation failures
      if (msg.includes('page') || msg.includes('size')) continue
      // Non-paging failure: bubble up
      throw e
    }
  }
  return []
}
