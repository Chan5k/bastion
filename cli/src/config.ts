import { homedir } from 'node:os';
import { join } from 'node:path';
import { chmodSync, mkdirSync, readFileSync, writeFileSync, existsSync } from 'node:fs';

/**
 * CLI config lives at ~/.bastion/config.json. It stores the API base URL and an
 * API key (never a password). Designed so CI can instead pass BASTION_API_KEY
 * and BASTION_API_URL via environment, with no interactive login.
 */
export interface CliConfig {
  apiUrl: string;
  apiKey?: string;
}

const dir = join(homedir(), '.bastion');
const file = join(dir, 'config.json');

export function loadConfig(): CliConfig {
  const envKey = process.env.BASTION_API_KEY;
  const envUrl = process.env.BASTION_API_URL;
  let fileCfg: Partial<CliConfig> = {};
  if (existsSync(file)) {
    try {
      chmodSync(file, 0o600);
      fileCfg = JSON.parse(readFileSync(file, 'utf8'));
    } catch {
      /* ignore malformed config */
    }
  }
  return {
    apiUrl: envUrl ?? fileCfg.apiUrl ?? 'http://localhost:4000',
    apiKey: envKey ?? fileCfg.apiKey,
  };
}

export function saveConfig(cfg: CliConfig): void {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  writeFileSync(file, JSON.stringify(cfg, null, 2), { mode: 0o600 });
  chmodSync(file, 0o600);
}
