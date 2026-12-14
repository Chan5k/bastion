import { existsSync } from 'node:fs';
import { delimiter, join } from 'node:path';
import { wholeJarLoaderPath } from './wholejar-loader.js';

export interface Availability { available: boolean; reason: string; tool?: string }

function executable(name: string): string | undefined {
  const suffixes = process.platform === 'win32' ? ['.exe', '.cmd', '.bat', ''] : [''];
  for (const dir of (process.env.PATH ?? '').split(delimiter)) {
    for (const suffix of suffixes) {
      const p = join(dir, name + suffix);
      if (dir && existsSync(p)) return p;
    }
  }
  return undefined;
}

/** JNI driver generation requires a C compiler and a full JDK. */
export function nativeAotAvailability(): Availability {
  const tool = process.env.CC || executable(process.platform === 'win32' ? 'clang' : 'gcc')
    || executable('clang');
  return tool
    ? { available: true, reason: 'JNI C compiler discovered', tool }
    : { available: false, reason: 'UNAVAILABLE: no gcc or clang C compiler is installed' };
}

/**
 * Selector shape accepted by the JNI driver. The bytecode emitter additionally
 * requires a static, pure, straight-line implementation before lifting it.
 */
export function isEligibleNativeSelector(selector: string): boolean {
  const match = /^[A-Za-z_$][\w$]*(?:\/[A-Za-z_$][\w$]*)*#[A-Za-z_$][\w$]*(\([^)]*\)I)$/.exec(selector);
  if (!match) return false;
  const descriptor = match[1] ?? '';
  return /^\(I{1,4}\)I$/.test(descriptor);
}

export function wholeJarLoaderAvailability(): Availability {
  const tool = wholeJarLoaderPath({});
  return existsSync(tool)
    ? { available: true, reason: 'Bundled loader available; runtime load test required', tool }
    : { available: false, reason: 'UNAVAILABLE: Bastion whole-jar loader tool is not installed' };
}
