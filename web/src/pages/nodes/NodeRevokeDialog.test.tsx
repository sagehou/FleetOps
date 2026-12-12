import { fireEvent, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'

import { ApiError } from '../../api/client'
import { createMockApiClient, makeAgent, problem } from '../../test/fixtures'
import { renderWithProviders } from '../../test/render'
import { NodeRevokeDialog } from './NodeRevokeDialog'

describe('NodeRevokeDialog', () => {
  it('revokes the Agent with the selected reason and note', async () => {
    const client = createMockApiClient({
      POST: { '/agents/agent-1/revoke': () => makeAgent({ status: 'revoked' }) },
    })
    const onRevoked = vi.fn()
    const onClose = vi.fn()

    renderWithProviders(
      <NodeRevokeDialog agent={makeAgent()} onClose={onClose} onRevoked={onRevoked} />,
      { client },
    )

    fireEvent.change(screen.getByLabelText('Reason'), {
      target: { value: 'credential_compromised' },
    })
    fireEvent.change(screen.getByLabelText('Note'), { target: { value: 'key leak' } })
    fireEvent.click(screen.getByRole('button', { name: 'Revoke' }))

    expect(await screen.findByText('The Agent identity was revoked.')).toBeInTheDocument()
    expect(onRevoked).toHaveBeenCalledTimes(1)
    expect(onClose).toHaveBeenCalledTimes(1)
    expect(client.calls[0]).toMatchObject({
      path: '/agents/agent-1/revoke',
      body: { reason_code: 'credential_compromised', reason_note: 'key leak' },
    })
  })

  it('keeps the dialog open and shows a localized error', async () => {
    const client = createMockApiClient({
      POST: {
        '/agents/agent-1/revoke': () => {
          throw new ApiError(409, problem('conflict', 409))
        },
      },
    })
    renderWithProviders(
      <NodeRevokeDialog
        agent={makeAgent()}
        onClose={() => undefined}
        onRevoked={() => undefined}
      />,
      { client },
    )

    fireEvent.click(screen.getByRole('button', { name: 'Revoke' }))
    expect(
      await screen.findByText('The item changed since you loaded it. Reload and try again.'),
    ).toBeInTheDocument()
    expect(screen.getByRole('dialog', { name: 'Revoke Agent identity' })).toBeInTheDocument()
  })
})
