import '@testing-library/jest-dom/vitest'

import { cleanup } from '@testing-library/react'
import { afterEach } from 'vitest'

// Vitest runs without globals, so DOM cleanup is registered explicitly.
afterEach(() => {
  cleanup()
})
