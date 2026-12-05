import { SignalStatusTag } from '@/components/signal/Signal'

export interface UserIdentity {
  managed_by?: 'sso' | 'scim' | null
  sso?: { provider: 'oidc' | 'saml' } | null
}

export default function UserIdentityBadges({ managed_by, sso }: UserIdentity) {
  if (!managed_by && !sso) return null

  return <div className="mt-1 flex flex-wrap gap-1">
    {managed_by === 'scim' && <SignalStatusTag status="info">SCIM managed</SignalStatusTag>}
    {(sso || managed_by === 'sso') && <SignalStatusTag>
      {sso ? `${sso.provider.toUpperCase()} SSO` : 'SSO managed'}
    </SignalStatusTag>}
  </div>
}
