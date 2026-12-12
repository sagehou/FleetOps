import js from '@eslint/js'
import prettier from 'eslint-config-prettier/flat'
import reactHooks from 'eslint-plugin-react-hooks'
import reactRefresh from 'eslint-plugin-react-refresh'
import globals from 'globals'
import tseslint from 'typescript-eslint'

// Flat ESLint configuration for the FleetOps Web Console.
//
// `npm run lint` runs this in GitHub Actions with `--max-warnings 0`, so every
// rule below is a gate, not a suggestion.
//
// Layering:
//   1. Type-aware TypeScript + React rules for application sources in src/.
//   2. TypeScript parsing (no type information) for the config files at the
//      workspace root, which are outside the application tsconfig.
//   3. Node globals for build tooling.
export default tseslint.config(
  { ignores: ['dist', 'coverage', 'node_modules'] },

  // 1. Application sources.
  {
    files: ['src/**/*.{ts,tsx}'],
    extends: [...tseslint.configs.recommendedTypeChecked, prettier],
    languageOptions: {
      ecmaVersion: 2023,
      sourceType: 'module',
      globals: globals.browser,
      parserOptions: {
        projectService: true,
        tsconfigRootDir: import.meta.dirname,
      },
    },
    plugins: {
      'react-hooks': reactHooks,
      'react-refresh': reactRefresh,
    },
    rules: {
      ...reactHooks.configs.recommended.rules,
      'react-refresh/only-export-components': ['error', { allowConstantExport: true }],
      '@typescript-eslint/consistent-type-imports': [
        'error',
        { prefer: 'type-imports', fixStyle: 'inline-type-imports' },
      ],
    },
  },

  // 2. Build and lint configuration files (not part of the app tsconfig).
  {
    files: ['*.config.ts'],
    extends: [...tseslint.configs.recommended, prettier],
    languageOptions: {
      ecmaVersion: 2023,
      sourceType: 'module',
      globals: globals.node,
    },
  },
  {
    files: ['*.config.js'],
    extends: [js.configs.recommended, prettier],
    languageOptions: {
      ecmaVersion: 2023,
      sourceType: 'module',
      globals: globals.node,
    },
  },
)
