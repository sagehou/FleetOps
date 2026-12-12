import { render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'

import { App } from './App'

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('App', () => {
  it('renders the application shell', () => {
    // The shell probes setup/session on mount; a signed-out response keeps the test offline and
    // deterministic without asserting any product page here.
    vi.stubGlobal(
      'fetch',
      vi.fn(
        async () =>
          new Response(JSON.stringify({ code: 'session_expired', request_id: 'test' }), {
            status: 401,
            headers: { 'Content-Type': 'application/problem+json' },
          }),
      ),
    )
    render(<App />)

    expect(screen.getByTestId('app-shell')).toBeInTheDocument()
  })
})
