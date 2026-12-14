// Flat ESLint config. Intentionally lean; TypeScript's own checker does the
// heavy lifting via `npm run typecheck`.
import js from '@eslint/js';
import tsParser from '@typescript-eslint/parser';
import reactHooks from 'eslint-plugin-react-hooks';

export default [
  js.configs.recommended,
  {
    ignores: [
      '**/node_modules/**',
      '**/dist/**',
      '**/.next/**',
      '**/.next-*/**',
      '**/*.d.ts',
      'artifacts/**',
      'cache/**',
      'scratch/**',
      'apps/dashboard/design-review/**',
      'workers/**/tools/**',
      'workers/**/workspaces/**',
      'packages/licensing-sdk/**',
    ],
  },
  {
    files: ['**/*.{ts,tsx}'],
    languageOptions: { parser: tsParser, ecmaVersion: 2022, sourceType: 'module' },
    plugins: { 'react-hooks': reactHooks },
    rules: {
      'no-unused-vars': 'off',
      'no-undef': 'off',
      'no-redeclare': 'off',
      'no-useless-escape': 'off',
      'no-regex-spaces': 'off',
      'no-empty': ['error', { allowEmptyCatch: true }],
      'react-hooks/rules-of-hooks': 'error',
      'react-hooks/exhaustive-deps': 'warn',
    },
  },
  {
    files: ['**/*.config.mjs', '**/next.config.mjs'],
    languageOptions: { globals: { process: 'readonly' } },
  },
];
