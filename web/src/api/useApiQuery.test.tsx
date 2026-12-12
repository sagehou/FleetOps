import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'

import { ApiError } from './client'
import { useApiQuery } from './useApiQuery'

function Probe({ load }: { readonly load: (signal: AbortSignal) => Promise<string> }) {
  const { state, reload } = useApiQuery(load)

  if (state.status === 'loading') return <p>loading</p>
  if (state.status === 'error') {
    return (
      <div>
        <p>error {state.error.code}</p>
        <button type="button" onClick={reload}>
          retry
        </button>
      </div>
    )
  }
  return (
    <div>
      <p>{state.data}</p>
      <button type="button" onClick={reload}>
        retry
      </button>
    </div>
  )
}

describe('useApiQuery', () => {
  it('starts loading and renders the resolved value', async () => {
    const load = vi.fn(() => Promise.resolve('ready'))
    render(<Probe load={load} />)

    expect(screen.getByText('loading')).toBeInTheDocument()
    expect(await screen.findByText('ready')).toBeInTheDocument()
    expect(load).toHaveBeenCalledTimes(1)
  })

  it('renders the normalized API error and retries', async () => {
    const load = vi
      .fn<(signal: AbortSignal) => Promise<string>>()
      .mockRejectedValueOnce(
        new ApiError(403, {
          type: '/problems/permission_denied',
          title: 'Permission denied',
          status: 403,
          code: 'permission_denied',
          request_id: 'req-test',
        }),
      )
      .mockRejectedValueOnce(new Error('transport'))
      .mockResolvedValue('recovered')

    render(<Probe load={load} />)
    expect(await screen.findByText('error permission_denied')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'retry' }))
    expect(await screen.findByText('error unknown')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'retry' }))
    expect(await screen.findByText('recovered')).toBeInTheDocument()
    expect(load).toHaveBeenCalledTimes(3)
  })

  it('aborts the request when the component unmounts', () => {
    let signal: AbortSignal | undefined
    const load = vi.fn((next: AbortSignal) => {
      signal = next
      return new Promise<string>(() => undefined)
    })

    const view = render(<Probe load={load} />)
    expect(signal?.aborted).toBe(false)
    view.unmount()
    expect(signal?.aborted).toBe(true)
  })
})
