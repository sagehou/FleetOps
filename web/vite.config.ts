import { defineConfig } from 'vitest/config'
import react from '@vitejs/plugin-react'

// Build and test configuration for the FleetOps Web Console.
// Every gate below runs in GitHub Actions; see .github/workflows/web.yml.
export default defineConfig({
  plugins: [react()],
  build: {
    // Relative assets so the bundle can be served from any path by the reverse proxy.
    assetsDir: 'assets',
    sourcemap: true,
  },
  test: {
    environment: 'jsdom',
    globals: false,
    setupFiles: ['./src/test/setup.ts'],
    include: ['src/**/*.test.{ts,tsx}'],
    restoreMocks: true,
    coverage: {
      provider: 'v8',
      reporter: ['text', 'json-summary', 'lcov'],
      reportsDirectory: './coverage',
      include: ['src/**/*.{ts,tsx}'],
      exclude: ['src/**/*.test.{ts,tsx}', 'src/**/*.d.ts', 'src/test/**', 'src/main.tsx'],
      thresholds: {
        statements: 80,
        branches: 80,
        functions: 80,
        lines: 80,
        // Issue #57 requires the shared i18n foundation itself to be fully covered: these are
        // the surfaces every feature page consumes, so an untested branch here becomes an
        // untested branch in every page that renders a language picker or an error.
        'src/i18n/LocaleProvider.tsx': {
          statements: 100,
          branches: 100,
          functions: 100,
          lines: 100,
        },
        'src/i18n/hooks.ts': { statements: 100, branches: 100, functions: 100, lines: 100 },
        'src/i18n/context.ts': { statements: 100, branches: 100, functions: 100, lines: 100 },
        'src/i18n/components/**': { statements: 100, branches: 100, functions: 100, lines: 100 },
      },
    },
  },
})
