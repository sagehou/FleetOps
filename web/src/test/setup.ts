import '@testing-library/jest-dom/vitest'

import { cleanup } from '@testing-library/react'
import { afterEach } from 'vitest'

import { clearCsrfToken } from '../api/csrf'

// Vitest runs without globals, so DOM cleanup is registered explicitly. The CSRF token
// lives in a module in production; clearing it keeps one test's authenticated session from
// changing the headers another test observes.
afterEach(() => {
  cleanup()
  clearCsrfToken()
})
