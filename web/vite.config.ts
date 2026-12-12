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
      },
    },
  },
})
