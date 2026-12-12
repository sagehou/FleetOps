import { act, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'

import { ThemeProvider } from './ThemeProvider'
import { useTheme } from './context'
import { THEME_STORAGE_KEY, type ThemeStorage } from './theme'

function memoryStorage(): ThemeStorage & { read(): string | undefined } {
  const data = new Map<string, string>()
  return {
    read: () => data.get(THEME_STORAGE_KEY),
    getItem: (key) => data.get(key) ?? null,
    setItem: (key, value) => {
      data.set(key, value)
    },
  }
}

function Probe() {
  const { preference, resolved, setPreference } = useTheme()

  return (
    <div>
      <span data-testid="preference">{preference}</span>
      <span data-testid="resolved">{resolved}</span>
      <button type="button" onClick={() => setPreference('system')}>
        system
      </button>
      <button type="button" onClick={() => setPreference('light')}>
        light
      </button>
      <button type="button" onClick={() => setPreference('dark')}>
        dark
      </button>
    </div>
  )
}

function restoreMatchMedia(descriptor: PropertyDescriptor | undefined): void {
  if (descriptor === undefined) {
    delete (window as { matchMedia?: unknown }).matchMedia
    return
  }
  Object.defineProperty(window, 'matchMedia', descriptor)
}

function installMatchMedia(initial: boolean) {
  let listener: ((event: MediaQueryListEvent) => void) | undefined
  const query = {
    matches: initial,
    addEventListener: (_type: string, next: (event: MediaQueryListEvent) => void) => {
      listener = next
    },
    removeEventListener: vi.fn(),
  }
  const matchMedia = vi.fn(() => query as unknown as MediaQueryList)
  const original = Object.getOwnPropertyDescriptor(window, 'matchMedia')
  Object.defineProperty(window, 'matchMedia', {
    configurable: true,
    writable: true,
    value: matchMedia,
  })

  return {
    setDark(matches: boolean) {
      query.matches = matches
      listener?.({ matches } as MediaQueryListEvent)
    },
    restore() {
      restoreMatchMedia(original)
    },
  }
}

afterEach(() => {
  document.documentElement.removeAttribute('data-theme')
  document.documentElement.style.removeProperty('color-scheme')
})

describe('ThemeProvider', () => {
  it('applies the system theme and persists an explicit choice', () => {
    const media = installMatchMedia(true)
    const storage = memoryStorage()

    try {
      render(
        <ThemeProvider storage={storage}>
          <Probe />
        </ThemeProvider>,
      )

      expect(screen.getByTestId('preference')).toHaveTextContent('system')
      expect(screen.getByTestId('resolved')).toHaveTextContent('dark')
      expect(document.documentElement.dataset.theme).toBe('dark')

      fireEvent.click(screen.getByRole('button', { name: 'light' }))
      expect(screen.getByTestId('preference')).toHaveTextContent('light')
      expect(screen.getByTestId('resolved')).toHaveTextContent('light')
      expect(storage.read()).toBe('light')
      expect(document.documentElement.dataset.theme).toBe('light')
    } finally {
      media.restore()
    }
  })

  it('follows a live system change while the preference is system', () => {
    const media = installMatchMedia(false)

    try {
      render(
        <ThemeProvider storage={null}>
          <Probe />
        </ThemeProvider>,
      )

      expect(screen.getByTestId('resolved')).toHaveTextContent('light')
      act(() => {
        media.setDark(true)
      })
      expect(screen.getByTestId('resolved')).toHaveTextContent('dark')
      expect(document.documentElement.dataset.theme).toBe('dark')
    } finally {
      media.restore()
    }
  })

  it('restores a stored choice on mount', () => {
    const storage = memoryStorage()
    storage.setItem(THEME_STORAGE_KEY, 'dark')

    render(
      <ThemeProvider storage={storage}>
        <Probe />
      </ThemeProvider>,
    )

    expect(screen.getByTestId('preference')).toHaveTextContent('dark')
    expect(screen.getByTestId('resolved')).toHaveTextContent('dark')
  })

  it('works without a media query implementation', () => {
    const original = Object.getOwnPropertyDescriptor(window, 'matchMedia')
    Object.defineProperty(window, 'matchMedia', {
      configurable: true,
      writable: true,
      value: undefined,
    })

    try {
      render(
        <ThemeProvider storage={null}>
          <Probe />
        </ThemeProvider>,
      )
      expect(screen.getByTestId('resolved')).toHaveTextContent('light')
    } finally {
      restoreMatchMedia(original)
    }
  })

  it('throws when the hook is used without a provider', () => {
    function Broken() {
      useTheme()
      return null
    }

    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => undefined)
    expect(() => render(<Broken />)).toThrow('useTheme must be used inside a ThemeProvider')
    errorSpy.mockRestore()
  })
})
