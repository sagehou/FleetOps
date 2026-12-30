import '@testing-library/jest-dom/vitest'

import { cleanup } from '@testing-library/react'
import { afterEach } from 'vitest'

import { clearCsrfToken } from '../api/csrf'

if (typeof globalThis.ResizeObserver === 'undefined') {
  globalThis.ResizeObserver = class ResizeObserver {
    observe(): void {
      // jsdom does not implement layout observation.
    }
    unobserve(): void {
      // jsdom does not implement layout observation.
    }
    disconnect(): void {
      // jsdom does not implement layout observation.
    }
  }
}

if (typeof Element !== 'undefined' && typeof Element.prototype.scrollIntoView !== 'function') {
  Element.prototype.scrollIntoView = () => undefined
}

// Vitest runs without globals, so DOM cleanup is registered explicitly. The CSRF token
// lives in a module in production; clearing it keeps one test's authenticated session from
// changing the headers another test observes.
afterEach(() => {
  cleanup()
  clearCsrfToken()
})
