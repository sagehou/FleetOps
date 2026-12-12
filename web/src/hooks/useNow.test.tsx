import { act, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'

import { useNow } from './useNow'

function Probe() {
  const now = useNow(1000)
  return <p>{String(now)}</p>
}

afterEach(() => {
  vi.useRealTimers()
})

describe('useNow', () => {
  it('seeds from the clock and refreshes on the interval', () => {
    vi.useFakeTimers()
    vi.setSystemTime(new Date('2026-12-12T12:00:00Z'))
    render(<Probe />)

    expect(screen.getByText(String(Date.parse('2026-12-12T12:00:00Z')))).toBeInTheDocument()

    vi.setSystemTime(new Date('2026-12-12T12:00:05Z'))
    act(() => {
      vi.advanceTimersByTime(1000)
    })
    expect(screen.getByText(String(Date.parse('2026-12-12T12:00:05Z')))).toBeInTheDocument()
  })

  it('clears the interval on unmount', () => {
    vi.useFakeTimers()
    const clear = vi.spyOn(globalThis, 'clearInterval')
    const view = render(<Probe />)
    view.unmount()
    expect(clear).toHaveBeenCalled()
  })
})
