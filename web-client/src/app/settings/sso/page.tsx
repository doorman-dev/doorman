'use client'

import { useEffect, useState } from 'react'
import Link from 'next/link'
import Layout from '@/components/Layout'
import { ProtectedRoute } from '@/components/ProtectedRoute'
import { SignalCopyButton, SignalPanel, SignalStatusTag } from '@/components/signal/Signal'
import { getJson } from '@/utils/api'
import { SERVER_URL } from '@/utils/config'

interface SsoConfig {
  public_url: string | null
  oidc: {
    issuer: string
    client_id: string
    client_secret_set: boolean
    scopes: string
    groups_claim: string
    display_name: string
    redirect_uri: string | null
  } | null
  saml: {
    idp_metadata: { url?: string; file?: string }
    sp_entity_id: string
    acs_url: string | null
    metadata_url: string | null
    email_attribute: string | null
    groups_attribute: string
    display_name: string
  } | null
  mapping: {
    groups: Record<string, string[]>
    roles: { idp_group: string; role: string }[]
    default_role: string
  }
  jit: boolean
  link_by_email: boolean
  sso_required: boolean
  breakglass_users: string[]
  scim: { enabled: boolean; base_url: string | null }
  jwt_issuers: {
    issuer: string
    jwks_uri: string | null
    resolved_jwks_uri?: string | null
    audiences: string[]
    algorithms: string[]
    username_claim: string
    groups_claim: string | null
    last_fetch_at: number | null
    last_error: string | null
  }[]
}

function ConfigValue({ label, value, copy = false }: { label: string; value: string | null; copy?: boolean }) {
  return <div className="min-w-0 space-y-1">
    <dt className="text-xs font-medium text-gray-600 dark:text-gray-400">{label}</dt>
    <dd className="flex flex-wrap items-center gap-2 text-sm">
      <span className="min-w-0 break-all">{value ?? 'Not configured'}</span>
      {copy && value && <SignalCopyButton text={value} label={`Copy ${label}`} />}
    </dd>
  </div>
}

const enabledLabel = (enabled: boolean) => enabled ? 'Enabled' : 'Disabled'

function SsoSettings() {
  const [config, setConfig] = useState<SsoConfig | null>(null)
  const [error, setError] = useState('')

  useEffect(() => {
    let active = true
    getJson<SsoConfig>(`${SERVER_URL}/platform/sso/config`)
      .then(value => { if (active) setConfig(value) })
      .catch((failure: { status?: number }) => {
        if (active) setError(failure.status === 403 ? 'You need the Manage Security permission to view SSO settings.' : 'Unable to load SSO settings.')
      })
    return () => { active = false }
  }, [])

  return <div className="space-y-6 pt-8 lg:pt-0">
    <header className="page-header">
      <div>
        <h1 className="page-title">SSO settings</h1>
        <p className="mt-1 text-sm text-gray-600 dark:text-gray-400">SSO and provisioning are configured through gateway environment variables.</p>
      </div>
      <Link href="/settings" className="btn btn-secondary">Back to Settings</Link>
    </header>
    {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
    {!config && !error && <p role="status" className="text-sm">Loading SSO settings…</p>}
    {config && <>
      <SignalPanel title="Sign-in policy">
        <dl className="grid gap-4 sm:grid-cols-2">
          <ConfigValue label="Gateway public URL" value={config.public_url} copy />
          <ConfigValue label="Require SSO" value={enabledLabel(config.sso_required)} />
          <ConfigValue label="Create users on first sign-in" value={enabledLabel(config.jit)} />
          <ConfigValue label="Link accounts by email" value={enabledLabel(config.link_by_email)} />
          <ConfigValue label="Password recovery accounts" value={config.breakglass_users.join(', ') || 'None'} />
        </dl>
      </SignalPanel>
      <div className="grid gap-6 lg:grid-cols-2">
        <SignalPanel title="OpenID Connect" className="min-w-0">
          {config.oidc ? <dl className="space-y-4">
            <ConfigValue label="Display name" value={config.oidc.display_name} />
            <ConfigValue label="OIDC issuer" value={config.oidc.issuer} copy />
            <ConfigValue label="OIDC redirect URI" value={config.oidc.redirect_uri} copy />
            <ConfigValue label="Client ID" value={config.oidc.client_id} copy />
            <ConfigValue label="Client secret" value={config.oidc.client_secret_set ? 'Configured' : 'Not configured'} />
            <ConfigValue label="Scopes" value={config.oidc.scopes} />
            <ConfigValue label="Groups claim" value={config.oidc.groups_claim} />
          </dl> : <SignalStatusTag>Disabled</SignalStatusTag>}
        </SignalPanel>
        <SignalPanel title="SAML" className="min-w-0">
          {config.saml ? <dl className="space-y-4">
            <ConfigValue label="Display name" value={config.saml.display_name} />
            <ConfigValue label="SAML entity ID" value={config.saml.sp_entity_id} copy />
            <ConfigValue label="SAML ACS URL" value={config.saml.acs_url} copy />
            <ConfigValue label="SAML metadata URL" value={config.saml.metadata_url} copy />
            <ConfigValue label="IdP metadata" value={config.saml.idp_metadata.url ?? config.saml.idp_metadata.file ?? null} />
            <ConfigValue label="Email attribute" value={config.saml.email_attribute ?? 'NameID'} />
            <ConfigValue label="Groups attribute" value={config.saml.groups_attribute} />
          </dl> : <SignalStatusTag>Disabled</SignalStatusTag>}
        </SignalPanel>
      </div>
      <SignalPanel title="Identity mapping">
        <div className="grid gap-4 sm:grid-cols-2">
          <div className="space-y-2">
            <h3 className="text-sm font-medium">Groups</h3>
            <dl className="space-y-2">
              {Object.entries(config.mapping.groups).map(([group, targets]) => <ConfigValue key={group} label={group} value={targets.join(', ') || 'No Doorman groups'} />)}
            </dl>
            {!Object.keys(config.mapping.groups).length && <p className="text-sm">No groups mapped.</p>}
          </div>
          <div className="space-y-2">
            <h3 className="text-sm font-medium">Roles (first match wins)</h3>
            <ol className="list-decimal space-y-1 pl-5 text-sm">
              {config.mapping.roles.map(({ idp_group, role }, index) => <li key={index} className="break-words">{idp_group} → {role}</li>)}
            </ol>
            <dl><ConfigValue label="Default role" value={config.mapping.default_role} /></dl>
          </div>
        </div>
      </SignalPanel>
      <SignalPanel title="SCIM provisioning">
        {config.scim.enabled ? <dl><ConfigValue label="SCIM base URL" value={config.scim.base_url} copy /></dl> : <SignalStatusTag>Disabled</SignalStatusTag>}
      </SignalPanel>
      <SignalPanel title="API JWT issuers">
        {!config.jwt_issuers.length && <p className="text-sm">No external issuers configured.</p>}
        <div className="space-y-4">
          {config.jwt_issuers.map(issuer => <article key={issuer.issuer} className="space-y-3 rounded-lg border border-gray-200 p-4 dark:border-gray-700">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="min-w-0 break-all text-sm font-medium">{issuer.issuer}</h3>
              {issuer.last_error ? <SignalStatusTag status="attention">JWKS fetch error</SignalStatusTag> :
                issuer.last_fetch_at ? <SignalStatusTag status="healthy">JWKS fetched</SignalStatusTag> : <SignalStatusTag>No fetch reported</SignalStatusTag>}
            </div>
            <dl className="grid gap-4 sm:grid-cols-2">
              <ConfigValue label="JWKS URL" value={issuer.resolved_jwks_uri ?? issuer.jwks_uri ?? 'From issuer discovery'} copy={!!(issuer.resolved_jwks_uri ?? issuer.jwks_uri)} />
              <ConfigValue label="Audiences" value={issuer.audiences.join(', ')} />
              <ConfigValue label="Algorithms" value={issuer.algorithms.join(', ')} />
              <ConfigValue label="Username claim" value={issuer.username_claim} />
              {issuer.groups_claim && <ConfigValue label="Groups claim" value={issuer.groups_claim} />}
              {issuer.last_fetch_at && <ConfigValue label="Last successful fetch" value={new Date(issuer.last_fetch_at * 1000).toLocaleString()} />}
              {issuer.last_error && <ConfigValue label="Last fetch error" value={issuer.last_error} />}
            </dl>
          </article>)}
        </div>
      </SignalPanel>
    </>}
  </div>
}

export default function SsoSettingsPage() {
  return <Layout><ProtectedRoute requiredPermission="manage_security"><SsoSettings /></ProtectedRoute></Layout>
}
