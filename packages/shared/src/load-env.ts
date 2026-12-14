import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

/**
 * Loads the repository-root `.env` into process.env.
 *
 * Node-only — deliberately NOT re-exported from the package index so browser
 * bundles never pull in `node:fs`. Import it explicitly:
 *
 *     import { loadDotEnv } from '@bastion/shared/load-env';
 *
 * Rules:
 *  - Walks up from `startDir` to find the nearest `.env` (services run from
 *    their own workspace directory, the file lives at the repo root).
 *  - Never overrides an already-set variable, so real environment values from
 *    Docker/CI/the shell always win over the local file.
 */
export function loadDotEnv(startDir: string = process.cwd()): string | null {
  const path = findEnvFile(startDir);
  if (!path) return null;

  for (const rawLine of readFileSync(path, 'utf8').split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line === '' || line.startsWith('#')) continue;

    const eq = line.indexOf('=');
    if (eq <= 0) continue;

    const key = line.slice(0, eq).trim();
    if (key === '' || process.env[key] !== undefined) continue;

    let value = line.slice(eq + 1).trim();
    // Strip matching surrounding quotes, preserving inner content verbatim.
    if (
      value.length >= 2 &&
      ((value.startsWith('"') && value.endsWith('"')) ||
        (value.startsWith("'") && value.endsWith("'")))
    ) {
      value = value.slice(1, -1);
    }
    process.env[key] = value;
  }
  return path;
}

function findEnvFile(startDir: string): string | null {
  let dir = startDir;
  for (let depth = 0; depth < 6; depth++) {
    const candidate = join(dir, '.env');
    if (existsSync(candidate)) return candidate;
    const parent = dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return null;
}
