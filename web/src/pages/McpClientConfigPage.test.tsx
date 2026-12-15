import { fireEvent, screen, waitFor } from '@testing-library/react'
import { describe, expect, it } from 'vitest'

import { ApiError } from '../api/client'
import type { McpClientConfig, McpClientProfile } from '../api/mcpclients'
import { createMockApiClient, problem } from '../test/fixtures'
import { renderWithProviders } from '../test/render'
import { McpClientConfigPage } from './McpClientConfigPage'

const profile: McpClientProfile = {
  id: 'codex',
  display_name: 'Codex',
  format: 'toml',
  default_paths: { linux: '~/.codex/config.toml' },
  notes: ['restart Codex after changing its configuration'],
}

const saved: McpClientConfig = {
  alias: 'prod',
  profile: 'codex',
  endpoint: 'https://fleetops.example.test/mcp',
  auth_kind: 'static_token',
  credential_ref: 'automation',
  scopes: ['mcp.read'],
  contract_version: '2026-07-28',
  created_at: '2026-12-15T09:00:00Z',
  updated_at: '2026-12-15T09:00:00Z',
  snippet: '[mcp_servers.prod]\nurl = "https://fleetops.example.test/mcp"\n',
  table: 'mcp_servers.prod',
  secret_ref: 'keystore://fleetops/prod/static_token',
  token_env: 'FLEETOPS_MCP_TOKEN',
  warnings: ['restart Codex after changing its configuration'],
  client: profile,
  status: {
    freshness: 'current',
    installed_version: '2026-07-28',
    current_version: '2026-07-28',
    missing_scopes: [],
    extra_scopes: [],
    endpoint_changed: false,
    needs_update: false,
  },
}

interface RoutesOptions {
  readonly configs?: readonly McpClientConfig[]
  readonly saved?: McpClientConfig
}

function routes(options: RoutesOptions = {}) {
  const state = { configs: [...(options.configs ?? [])] }
  return {
    GET: {
      '/mcp/client-profiles': () => ({ items: [profile] }),
      '/mcp/client-configs': () => ({ items: state.configs }),
    },
    PUT: {
      '/users/me/mcp/client-configs/prod': () => {
        const result = options.saved ?? saved
        state.configs = [result]
        return result
      },
    },
    DELETE: {
      '/users/me/mcp/client-configs/prod': () => {
        state.configs = []
        return undefined
      },
    },
  }
}

describe('McpClientConfigPage', () => {
  it('shows the empty state and a savable form', async () => {
    const client = createMockApiClient(routes())
    renderWithProviders(<McpClientConfigPage />, { client })

    expect(await screen.findByText('No client configuration is saved yet.')).toBeInTheDocument()
    expect(screen.getByLabelText('Client')).toHaveValue('codex')
    expect(screen.getByLabelText('MCP endpoint')).toBeInTheDocument()
  })

  it('saves a configuration and shows the generated template', async () => {
    const client = createMockApiClient(routes())
    renderWithProviders(<McpClientConfigPage />, { client })

    fireEvent.change(await screen.findByLabelText('Alias'), { target: { value: 'prod' } })
    fireEvent.change(screen.getByLabelText('MCP endpoint'), {
      target: { value: 'https://fleetops.example.test/mcp' },
    })
    fireEvent.click(screen.getByRole('button', { name: 'Save configuration' }))

    await waitFor(() => {
      expect(screen.getByText('Configuration saved.')).toBeInTheDocument()
    })
    expect(screen.getByText(/\[mcp_servers.prod\]/)).toBeInTheDocument()
    const call = client.calls.find((entry) => entry.method === 'PUT')
    expect(call?.path).toBe('/users/me/mcp/client-configs/prod')
    expect(call?.body).toEqual({
      profile: 'codex',
      endpoint: 'https://fleetops.example.test/mcp',
      auth_kind: 'static_token',
      credential_ref: '',
      scopes: ['mcp.read'],
    })
  })

  it('renders a stale configuration with the update hint', async () => {
    const stale: McpClientConfig = {
      ...saved,
      status: {
        ...saved.status,
        freshness: 'stale_version',
        installed_version: '2026-07-28',
        current_version: '2026-08-01',
        needs_update: true,
      },
    }
    const client = createMockApiClient(routes({ configs: [stale] }))
    renderWithProviders(<McpClientConfigPage />, { client })

    fireEvent.click(await screen.findByRole('button', { name: 'prod' }))

    expect(
      await screen.findByText(/The contract or the permission set changed/),
    ).toBeInTheDocument()
    expect(screen.getByText(/keystore:\/\/fleetops\/prod\/static_token/)).toBeInTheDocument()
  })

  it('reports a failed save with the translated problem code', async () => {
    const client = createMockApiClient({
      GET: {
        '/mcp/client-profiles': () => ({ items: [profile] }),
        '/mcp/client-configs': () => ({ items: [] }),
      },
      PUT: {
        '/users/me/mcp/client-configs/prod': () => {
          throw new ApiError(403, problem('permission_denied', 403))
        },
      },
    })
    renderWithProviders(<McpClientConfigPage />, { client })

    fireEvent.change(await screen.findByLabelText('Alias'), { target: { value: 'prod' } })
    fireEvent.click(screen.getByRole('button', { name: 'Save configuration' }))

    expect(await screen.findByText('You do not have permission to do that.')).toBeInTheDocument()
  })
})
