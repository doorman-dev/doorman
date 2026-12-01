export interface McpGroupRule {
  group: string
  allowed_tools: string[]
}

export interface McpServerConfig {
  allowed_tools?: string[]
  group_tools?: McpGroupRule[]
  allow_resources?: boolean
  allow_prompts?: boolean
  require_subscription?: boolean
  upstream_auth?: {
    authorization_header?: string | null
    forward_headers?: string[]
  }
  log_level?: 'none' | 'metadata' | 'full' | null
  request_timeout_ms?: number
  session_ttl_seconds?: number
}

export interface McpServerRecord {
  api_name: string
  api_version: string
  api_type: string
  api_description?: string
  api_servers?: string[]
  api_allowed_groups?: string[]
  api_mcp_config?: McpServerConfig
}

export interface McpGatewayStatus {
  oauth: {
    enabled: boolean
    reason: string | null
    issuer: string | null
    console_url: string | null
    metadata_url: string | null
  }
  mcp_path_prefix: string
  upstream_auth_header_default: string
}

export const MCP_PATH_PREFIX = '/api/mcp'
export const MCP_UPSTREAM_AUTH_HEADER = 'x-upstream-authorization'

export function mcpServerRef(api: Pick<McpServerRecord, 'api_name' | 'api_version'>) {
  return `${encodeURIComponent(api.api_name)}/${encodeURIComponent(api.api_version)}`
}
