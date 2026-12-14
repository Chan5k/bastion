/** Measurement primitives used by the analyzer. All heuristics are explicit. */

/** Shannon entropy (bits/char) — used to flag high-entropy secret-like strings. */
export function entropy(s: string): number {
  if (s.length === 0) return 0;
  const freq = new Map<string, number>();
  for (const ch of s) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let h = 0;
  for (const c of freq.values()) {
    const p = c / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

const SENSITIVE_PATTERNS: Array<{ re: RegExp; label: string }> = [
  { re: /https?:\/\/[^\s"']+/i, label: 'url' },
  { re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/, label: 'email' },
  { re: /\b(sk|pk|rk|api|key|token|secret|bearer|password|passwd|pwd|auth)[_-]?[A-Za-z0-9]/i, label: 'credential-like' },
  { re: /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/, label: 'jwt' },
  { re: /-----BEGIN [A-Z ]+-----/, label: 'pem' },
  { re: /\b[0-9a-f]{32,}\b/i, label: 'hex-secret' },
  { re: /\b[A-Za-z0-9+/]{24,}={0,2}\b/, label: 'base64-blob' },
];

export interface StringClass {
  value: string;
  sensitive: boolean;
  reason?: string;
}

/**
 * Classify a string literal as sensitive (a plausible secret/PII/endpoint) or
 * not. We ignore trivial/framework strings (very short, or obvious type/format
 * markers) to avoid false positives.
 */
export function classifyString(s: string): StringClass {
  if (s.length < 6) return { value: s, sensitive: false };
  for (const { re, label } of SENSITIVE_PATTERNS) {
    if (re.test(s)) return { value: s, sensitive: true, reason: label };
  }
  // High-entropy long tokens without spaces look like secrets/keys.
  if (s.length >= 20 && !/\s/.test(s) && entropy(s) >= 4.0) {
    return { value: s, sensitive: true, reason: 'high-entropy' };
  }
  return { value: s, sensitive: false };
}

/**
 * Is an identifier "semantic" (human-meaningful) vs an obfuscated short/opaque
 * name? R8 renames to names like `a`, `b`, `a1`; kept names look like real
 * words. We treat names <= 2 chars, or all-lowercase single tokens with no
 * vowel structure, as non-semantic. This is a heuristic and labeled as such.
 */
const COMMON_KEPT = new Set(['main', 'toString', 'hashCode', 'equals', 'values', 'valueOf']);

export function isSemanticName(name: string): boolean {
  if (!name) return false;
  const base = name.split('/').pop() ?? name;
  // Structural members (<init>/<clinit>) carry no semantic information.
  if (base.startsWith('<')) return false;
  if (COMMON_KEPT.has(base)) return true;
  if (base.length <= 2) return false;
  // Obfuscated names are typically short and vowel-poor (a, ab, a1, zz, z0…).
  if (base.length <= 3 && !/[aeiou]/i.test(base)) return false;
  // camelCase / PascalCase / snake_case with length >= 4 → semantic.
  if (/[A-Z]/.test(base.slice(1)) || base.includes('_') || base.length >= 4) return true;
  return false;
}

/**
 * A parsed R8/ProGuard mapping.txt. The mapping is the AUTHORITATIVE record of
 * what R8 renamed vs kept, for both classes and members — far more reliable than
 * scanning obfuscated output names heuristically.
 *
 * Member line forms:
 *   `    1:1:long fingerprint(long):0:0 -> a`   (method: name before `(`)
 *   `    long rounds -> z0`                     (field: last token before ` -> `)
 */
export interface Rename {
  original: string;
  renamed: string;
  /** Owning class (original name) for members; the class itself for classes. */
  owner: string;
}
export interface Mapping {
  classes: Rename[];
  members: Rename[];
}

/** Bastion's own injected runtime — excluded from customer-code measurements. */
const INFRA = /(^|[./])bastion[./]/;
export const isInfrastructure = (name: string): boolean => INFRA.test(name);

export function parseMapping(text: string): Mapping {
  const classes: Rename[] = [];
  const members: Rename[] = [];
  let currentClass = '';
  for (const raw of text.split('\n')) {
    if (raw.startsWith('#') || raw.trim() === '') continue;
    const cls = /^(\S[\w.$]*) -> (\S+):$/.exec(raw);
    if (cls) {
      currentClass = cls[1]!;
      classes.push({ original: cls[1]!, renamed: cls[2]!, owner: cls[1]! });
      continue;
    }
    const mem = /^\s+(.+?) -> (\S+)$/.exec(raw);
    if (mem) {
      const lhs = mem[1]!;
      const renamed = mem[2]!;
      const methodName = /([\w$<>]+)\s*\(/.exec(lhs); // token before '('
      const original = methodName ? methodName[1]! : (lhs.split(/\s+/).pop() ?? lhs);
      members.push({ original, renamed, owner: currentClass });
    }
  }
  return { classes, members };
}

/** Just the class part of an original binary name, e.g. a/b/Foo -> Foo. */
export function simpleName(name: string): string {
  return name.replace(/\//g, '.').split('.').pop() ?? name;
}

/**
 * Adversarial check: does the protected artifact leak its own string-protection
 * MECHANISM as static signatures (cipher/mode names, crypto type references, the
 * base64 alphabet)? A leaked mechanism gives a stable cross-build signature and,
 * combined with a recoverable key, enables static decryption. A hardened runtime
 * should expose none of these.
 */
const RUNTIME_SIGNATURES: Array<{ needle: string; label: string }> = [
  { needle: 'AES/CBC/PKCS5Padding', label: 'cipher-transform' },
  { needle: 'AES/', label: 'cipher-transform' },
  { needle: 'SecretKeySpec', label: 'key-type' },
  { needle: 'IvParameterSpec', label: 'iv-type' },
  { needle: 'javax.crypto', label: 'crypto-package' },
  { needle: 'javax/crypto', label: 'crypto-package' },
  { needle: 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/', label: 'base64-alphabet' },
];

export function cryptoSignatureHits(strings: string[]): string[] {
  const hits = new Set<string>();
  for (const s of strings) {
    for (const sig of RUNTIME_SIGNATURES) {
      if (s.includes(sig.needle)) hits.add(sig.label);
    }
  }
  return [...hits];
}
