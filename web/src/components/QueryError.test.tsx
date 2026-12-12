import { fireEvent, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'

import { ApiError } from '../api/client'
import { createMockApiClient } from '../test/fixtures'
import { renderWithProviders } from '../test/render'
import { QueryError } from './QueryError'

const client = createMockApiClient({})

describe('QueryError', () => {
  it('explains a permission failure instead of showing an empty resource', () => {
    renderWithProviders(<QueryError error={new ApiError(403, null)} />, { client })
    expect(screen.getByRole('alert')).toHaveTextContent('You do not have access')
    expect(screen.getByRole('alert')).toHaveTextContent('You do not have permission to do that.')
  })

  it('renders a not-found state without a retry button', () => {
    renderWithProviders(<QueryError error={new ApiError(404, null)} />, { client })
    expect(screen.getByRole('status')).toHaveTextContent('Not found')
    expect(screen.queryByRole('button', { name: 'Retry' })).not.toBeInTheDocument()
  })

  it('renders a translated server error with retry and request id', () => {
    const onRetry = vi.fn()
    const problem = {
      type: '/problems/dependency_unavailable',
      title: 'Dependency unavailable',
      status: 503,
      code: 'dependency_unavailable' as const,
      request_id: 'req-7',
    }
    renderWithProviders(<QueryError error={new ApiError(503, problem)} onRetry={onRetry} />, {
      client,
    })

    expect(
      screen.getByText('A required service is unavailable. Try again shortly.'),
    ).toBeInTheDocument()
    expect(screen.getByText('Request ID: req-7')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
    expect(onRetry).toHaveBeenCalledTimes(1)
  })
})
