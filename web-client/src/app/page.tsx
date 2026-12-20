'use client'

import { useEffect } from 'react'
import { useRouter } from 'next/navigation'
import { useAuth } from '@/contexts/AuthContext'
import { landingPath } from '@/utils/gatewayMode'

export default function Home() {
  const router = useRouter()
  const { isAuthenticated, authResolved, hasUIAccess, permissions } = useAuth()

  useEffect(() => {
    if (!authResolved) {
      return
    }
    if (!isAuthenticated || !hasUIAccess) {
      router.push('/login')
      return
    }
    const hasAiAdmin = !!(permissions?.manage_ai || permissions?.view_analytics)
    router.replace(landingPath(hasAiAdmin))
  }, [authResolved, isAuthenticated, hasUIAccess, permissions, router])

  return null
}
