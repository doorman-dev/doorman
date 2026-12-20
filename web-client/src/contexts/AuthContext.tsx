'use client'

import React, { createContext, useContext, useState, useEffect, useRef, ReactNode } from 'react'
import { useRouter } from 'next/navigation'
import {
  isAuthenticated,
  canAccessUI,
  canAccessPage,
  getCurrentUser,
  getUserPermissions,
  isTokenValid,
  hasUIAccess,
  isUserActive
} from '@/utils/auth'
import { fetchJson } from '@/utils/http'
import { postJson, clearPaginatedCache } from '@/utils/api'
import { SERVER_URL } from '@/utils/config'
import toast from 'react-hot-toast'

const DEBUG = process.env.NODE_ENV !== 'production'

interface AuthContextType {
  isAuthenticated: boolean
  authResolved: boolean
  hasUIAccess: boolean
  user: { username: string; role: string } | null
  permissions: any
  logsEnabled: boolean
  canAccessPage: (permission: string) => boolean
  logout: () => void
  checkAuth: () => Promise<void>
  refreshAuth: () => Promise<void>
}

const AuthContext = createContext<AuthContextType | undefined>(undefined)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [authState, setAuthState] = useState({
    isAuthenticated: false,
    authResolved: false,
    hasUIAccess: false,
    user: null as { username: string; role: string } | null,
    permissions: null as any,
    logsEnabled: false
  })
  const isAuthenticatedRef = useRef(false)
  // Bumped on logout so auth checks/refreshes started earlier cannot publish
  // a signed-in state after the user signed out.
  const authGenerationRef = useRef(0)
  const loggingOutRef = useRef(false)
  const router = useRouter()

  const checkAuth = async () => {
    if (DEBUG) console.log('=== AUTH CONTEXT DEBUG ===')
    if (loggingOutRef.current) return
    const generation = authGenerationRef.current
    const isCurrent = () => generation === authGenerationRef.current && !loggingOutRef.current
    try {
      await fetchJson(`${SERVER_URL}/platform/authorization/status`)
      const features: any = await fetchJson(`${SERVER_URL}/api/features`).catch(() => ({ logs_enabled: true }))
      const logsEnabled = (features?.response?.logs_enabled ?? features?.logs_enabled) !== false

      let user = null as any
      let permissions: any = null
      try {
        user = await fetchJson(`${SERVER_URL}/platform/user/me`)
        if (user?.role) {
          try {
            const role = await fetchJson(`${SERVER_URL}/platform/role/${encodeURIComponent(user.role)}`)
            permissions = role || null
          } catch { }
        }
      } catch { }

      if (!isCurrent()) return
      setAuthState({
        isAuthenticated: true,
        authResolved: true,
        hasUIAccess: !!(user && user.ui_access === true),
        user,
        permissions,
        logsEnabled
      })
    } catch (error) {
      if (DEBUG) console.warn('AuthContext - Not authenticated or status check failed:', error)
      if (!isCurrent()) return
      setAuthState({
        isAuthenticated: false,
        authResolved: true,
        hasUIAccess: false,
        user: null,
        permissions: null,
        logsEnabled: false
      })
    }
  }

  const refreshAuth = async () => {
    if (loggingOutRef.current) return
    try {
      await postJson(`${SERVER_URL}/platform/authorization/refresh`, {})
      await checkAuth()
    } catch (e) {
      if (DEBUG) console.warn('AuthContext - Token refresh failed or not applicable:', e)
    }
  }

  const logout = async () => {
    if (loggingOutRef.current) return
    loggingOutRef.current = true
    authGenerationRef.current += 1
    // The session cookie is HttpOnly, so only the server can end it. An
    // auth-class rejection means the session is already gone; anything else
    // (network/server failure) leaves the session possibly usable, so keep the
    // user signed in and let them retry instead of pretending it worked.
    let confirmed = false
    let lastError: any = null
    for (let attempt = 0; attempt < 2 && !confirmed; attempt++) {
      try {
        await postJson(`${SERVER_URL}/platform/authorization/invalidate`, {})
        confirmed = true
      } catch (e: any) {
        lastError = e
        if (e?.status === 401 || e?.status === 403) confirmed = true
      }
    }
    if (!confirmed) {
      if (DEBUG) console.warn('Logout invalidate failed:', lastError)
      loggingOutRef.current = false
      toast.error('Sign-out could not be confirmed with the server. Please try Log out again.')
      return
    }
    try {
      // Clear any local/session storage and best-effort cookie removal (preserve theme)
      const theme = localStorage.getItem('theme')
      localStorage.clear()
      if (theme) localStorage.setItem('theme', theme)
      sessionStorage.clear()
      clearPaginatedCache()
      document.cookie = 'access_token_cookie=; expires=Thu, 01 Jan 1970 00:00:00 UTC; path=/;'
    } catch { }
    setAuthState({
      isAuthenticated: false,
      authResolved: true,
      hasUIAccess: false,
      user: null,
      permissions: null,
      logsEnabled: false
    })
    loggingOutRef.current = false
    router.push('/login')
  }

  const canAccessPagePermission = (permission: string) => {
    if (!authState.isAuthenticated) return false
    // Superadmin bypass: admin always has all permissions
    if (authState.user?.username === 'admin' || authState.user?.role === 'admin') {
      return true
    }
    return !!(authState.permissions && authState.permissions[permission])
  }

  useEffect(() => {
    isAuthenticatedRef.current = authState.isAuthenticated
  }, [authState.isAuthenticated])

  useEffect(() => {
    const timer = setTimeout(() => {
      if (DEBUG) console.log('AuthContext - Initial auth check')
      checkAuth()
    }, 200)

    const interval = setInterval(() => {
      if (DEBUG) console.log('AuthContext - Periodic auth check')
      checkAuth()
    }, 60000)

    const refreshInterval = setInterval(() => {
      if (isAuthenticatedRef.current) {
        if (DEBUG) console.log('AuthContext - Proactive token refresh')
        refreshAuth()
      }
    }, 10 * 60 * 1000)

    return () => {
      clearTimeout(timer)
      clearInterval(interval)
      clearInterval(refreshInterval)
    }
  }, [])

  const value: AuthContextType = {
    isAuthenticated: authState.isAuthenticated,
    authResolved: authState.authResolved,
    hasUIAccess: authState.hasUIAccess,
    user: authState.user,
    permissions: authState.permissions,
    logsEnabled: authState.logsEnabled,
    canAccessPage: canAccessPagePermission,
    logout,
    checkAuth,
    refreshAuth
  }

  return (
    <AuthContext.Provider value={value}>
      {children}
    </AuthContext.Provider>
  )
}

export function useAuth() {
  const context = useContext(AuthContext)
  if (context === undefined) {
    throw new Error('useAuth must be used within an AuthProvider')
  }
  return context
}
