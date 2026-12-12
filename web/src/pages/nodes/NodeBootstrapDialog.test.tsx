import { fireEvent, screen, waitFor } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'

import { ApiError } from '../../api/client'
import { createMockApiClient, makeEnrollment, problem } from '../../test/fixtures'
import { renderWithProviders } from '../../test/render'
import { NodeBootstrapDialog } from './NodeBootstrapDialog'

afterEach(() => {
  Reflect.deleteProperty(navigator, 'clipboard')
})

function clipboard(writeText: (value: string) => Promise<void>): void {
  Object.defineProperty(navigator, 'clipboard', {
    configurable: true,
    value: { writeText },
  })
}

describe('NodeBootstrapDialog', () => {
  it('issues a one-time token and copies it', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined)
    clipboard(writeText)
    const client = createMockApiClient({
      POST: { '/agents/enrollments': () => makeEnrollment() },
    })
    const onClose = vi.fn()

    renderWithProviders(<NodeBootstrapDialog nodeId="node-1" onClose={onClose} />, { client })
    fireEvent.change(screen.getByLabelText('Expires'), { target: { value: '3600' } })
    fireEvent.change(screen.getByLabelText('Note'), { target: { value: 'rack 4' } })
    fireEvent.click(screen.getByRole('button', { name: 'Issue token' }))

    expect(await screen.findByTestId('bootstrap-token')).toHaveTextContent('bootstrap-token-secret')
    expect(screen.getByText('Copy this token now. It cannot be shown again.')).toBeInTheDocument()
    const call = client.calls[0]
    expect(call?.body).toEqual({
      node_id: 'node-1',
      expires_in_seconds: 3600,
      note: 'rack 4',
    })
    expect(call?.options?.idempotencyKey).toBeTruthy()

    fireEvent.click(screen.getByRole('button', { name: 'Copy' }))
    expect(await screen.findByText('Copied')).toBeInTheDocument()
    expect(writeText).toHaveBeenCalledWith('bootstrap-token-secret')

    const close = screen.getAllByRole('button', { name: 'Close' })[0]
    if (close === undefined) throw new Error('close button missing')
    fireEvent.click(close)
    expect(onClose).toHaveBeenCalledTimes(1)
  })


  it('revokes the issued token before it is used', async () => {
    const issued = makeEnrollment()
    const client = createMockApiClient({
      POST: {
        '/agents/enrollments': () => issued,
        '/agents/enrollments/enrollment-1/revoke': () => ({
          ...issued.enrollment,
          status: 'revoked',
        }),
      },
    })

    renderWithProviders(<NodeBootstrapDialog nodeId="node-1" onClose={() => undefined} />, {
      client,
    })
    fireEvent.click(screen.getByRole('button', { name: 'Issue token' }))
    expect(await screen.findByTestId('bootstrap-token')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Revoke token' }))
    expect(await screen.findByTestId('bootstrap-revoked')).toHaveTextContent(
      'The token was revoked and can no longer be used.',
    )
    expect(screen.queryByTestId('bootstrap-token')).not.toBeInTheDocument()
    const revokeCall = client.calls.find((call) => call.path.endsWith('/revoke'))
    expect(revokeCall?.method).toBe('POST')
  })

  it('reports a clipboard failure and a denied issue', async () => {
    clipboard(vi.fn().mockRejectedValue(new Error('denied')))
    const client = createMockApiClient({
      POST: {
        '/agents/enrollments': () => {
          throw new ApiError(403, problem('permission_denied', 403))
        },
      },
    })

    const first = renderWithProviders(
      <NodeBootstrapDialog nodeId="node-1" onClose={() => undefined} />,
      { client },
    )
    fireEvent.click(screen.getByRole('button', { name: 'Issue token' }))
    expect(await screen.findByText('You do not have permission to do that.')).toBeInTheDocument()
    first.unmount()

    const okClient = createMockApiClient({
      POST: { '/agents/enrollments': () => makeEnrollment() },
    })
    renderWithProviders(<NodeBootstrapDialog nodeId="node-1" onClose={() => undefined} />, {
      client: okClient,
    })
    fireEvent.click(screen.getByRole('button', { name: 'Issue token' }))
    expect(await screen.findByTestId('bootstrap-token')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Copy' }))
    expect(await screen.findByText('Copy failed')).toBeInTheDocument()
  })

  it('reports a clipboard failure when the API is unavailable', async () => {
    const client = createMockApiClient({
      POST: { '/agents/enrollments': () => makeEnrollment() },
    })
    renderWithProviders(<NodeBootstrapDialog nodeId="node-1" onClose={() => undefined} />, {
      client,
    })
    fireEvent.click(screen.getByRole('button', { name: 'Issue token' }))
    expect(await screen.findByTestId('bootstrap-token')).toBeInTheDocument()

    await waitFor(() => {
      expect(screen.getByRole('button', { name: 'Copy' })).toBeInTheDocument()
    })
    fireEvent.click(screen.getByRole('button', { name: 'Copy' }))
    expect(await screen.findByText('Copy failed')).toBeInTheDocument()
  })
})
