/**
 * MCP client configuration reads and writes (Issue #39).
 *
 * The frozen contract publishes no route for this surface yet, so the payload types live here
 * next to the calls rather than in `schema.gen.ts`. Field names and the freshness vocabulary mirror
 * the server's provisional payload, so publishing the route later is a type import, not a redesign.
 */

import type { ApiClient, RequestOptions } from './client'

/** One supported MCP client profile. */
export interface McpClientProfile {
  readonly id: string
  readonly display_name: string
  readonly format: 'json' | 'toml'
  readonly default_paths: Readonly<Record<string, string>>
  readonly notes: readonly string[]
}

/** The freshness of one saved configuration. */
export interface McpClientConfigStatus {
  readonly freshness: 'current' | 'stale_version' | 'stale_scopes' | 'stale_endpoint' | 'unknown'
  readonly installed_version: string
  readonly current_version: string
  readonly missing_scopes: readonly string[]
  readonly extra_scopes: readonly string[]
  readonly endpoint_changed: boolean
  readonly needs_update: boolean
}

/** One saved configuration plus its generated, secret-free entry. */
export interface McpClientConfig {
  readonly alias: string
  readonly profile: string
  readonly endpoint: string
  readonly auth_kind: 'static_token' | 'oauth_client'
  readonly credential_ref: string
  readonly scopes: readonly string[]
  readonly contract_version: string
  readonly created_at: string
  readonly updated_at: string
  readonly snippet: string
  readonly table: string
  readonly secret_ref: string
  readonly token_env: string
  readonly warnings: readonly string[]
  readonly client: McpClientProfile
  readonly status: McpClientConfigStatus
}

/** The write payload. The owner and the contract revision are derived server-side. */
export interface McpClientConfigInput {
  readonly profile: string
  readonly endpoint: string
  readonly auth_kind: 'static_token' | 'oauth_client'
  readonly credential_ref: string
  readonly scopes: readonly string[]
}

/** Lists the supported client profiles. */
export async function listMcpClientProfiles(
  client: ApiClient,
  signal?: AbortSignal,
): Promise<readonly McpClientProfile[]> {
  const payload = await client.get<{ items: readonly McpClientProfile[] }>(
    '/mcp/client-profiles',
    signal === undefined ? {} : { signal },
  )
  return payload.items
}

/** Lists the signed-in account's saved configurations. */
export async function listMcpClientConfigs(
  client: ApiClient,
  signal?: AbortSignal,
): Promise<readonly McpClientConfig[]> {
  const payload = await client.get<{ items: readonly McpClientConfig[] }>(
    '/mcp/client-configs',
    signal === undefined ? {} : { signal },
  )
  return payload.items
}

/** Creates or replaces one saved configuration. `me` is the authenticated account. */
export async function saveMcpClientConfig(
  client: ApiClient,
  alias: string,
  input: McpClientConfigInput,
  signal?: AbortSignal,
): Promise<McpClientConfig> {
  return client.put<McpClientConfig>(
    `/users/me/mcp/client-configs/${encodeURIComponent(alias)}`,
    input,
    signal === undefined ? {} : { signal },
  )
}

/** Removes one saved configuration. */
export async function deleteMcpClientConfig(
  client: ApiClient,
  alias: string,
  options: RequestOptions = {},
): Promise<void> {
  await client.delete<void>(`/users/me/mcp/client-configs/${encodeURIComponent(alias)}`, options)
}
