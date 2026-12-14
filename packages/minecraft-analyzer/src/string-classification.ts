/**
 * Contextual string classification & sensitivity analysis (§Part 11/12).
 *
 * MEASUREMENT ONLY. This module decides which constant strings a reverse
 * engineer would find most valuable and buckets them by CONTEXT — it does not
 * change what the string-encryption pass protects (that pass still encrypts
 * every literal). Because it never alters bytecode it carries zero runtime or
 * Minecraft-compatibility risk; its only output is report/metric data.
 *
 * Classification uses two signals:
 *   1. the string's own shape (FQCN, URL, crypto-transform spec, resource path…),
 *   2. the reflection/resource/command APIs the enclosing method calls, so a
 *      literal handed to Class.forName is recognised as a reflection target even
 *      when its shape is ambiguous.
 *
 * Every function here is pure and unit-tested; nothing shells out.
 */

import { parseClassFile } from './classfile-parser.js';
import { isSensitiveString, isOpaqueBlob } from './before-after.js';
import type { StringCategory, StringClassificationSummary } from '@bastion/shared';

export type { StringCategory } from '@bastion/shared';

export type Sensitivity = 'HIGH' | 'MEDIUM' | 'LOW';

/** Context in which a string literal appears — drives context-aware buckets. */
export interface StringContext {
  /** Simple method names the enclosing method invokes (e.g. "forName"). */
  calledMethodNames: Set<string>;
  /** Owner classes the enclosing method references (dotted), for API hints. */
  referencedOwners?: Set<string>;
}

const REFLECTION_APIS = new Set([
  'forName', 'loadClass', 'getDeclaredMethod', 'getMethod', 'getDeclaredField',
  'getField', 'getDeclaredConstructor', 'getConstructor', 'getResourceAsStream',
]);
const RESOURCE_APIS = new Set([
  'getResource', 'getResourceAsStream', 'getFile', 'saveResource', 'getConfig',
]);
const COMMAND_APIS = new Set([
  'getCommand', 'registerCommand', 'registerCommands', 'setExecutor', 'setTabCompleter',
]);

const FQCN = /^[a-zA-Z_$][\w$]*(\.[a-zA-Z_$][\w$]*)+$/;
const INTERNAL_NAME = /^[a-zA-Z_$][\w$]*(\/[a-zA-Z_$][\w$]*)+$/;
const CRYPTO_TRANSFORM = /^(AES|DES|DESede|RSA|Blowfish|ChaCha20|RC4)(\/(CBC|ECB|GCM|CTR|CFB|OFB|NONE)(\/(NoPadding|PKCS5Padding|PKCS7Padding|OAEP\w*))?)?$/;
const DIGEST_MAC = /^(MD5|SHA-?(1|224|256|384|512)|HmacSHA(1|224|256|384|512)|PBKDF2With\w+|Ed25519|EC|X\.509)$/;
const RESOURCE_EXT = /\.(ya?ml|json|properties|txt|png|jpg|jpeg|gif|ogg|nbt|schematic|lang|mcmeta|toml|xml|csv|sql)$/i;
const MC_PACKAGE = /(^|\.)(org\.bukkit|net\.minecraft|io\.papermc|com\.mojang|net\.md_5\.bungee|org\.spigotmc)\b/;
const PERMISSION_NODE = /^[a-z][a-z0-9_]*(\.[a-z0-9_*]+){1,}$/; // e.g. myplugin.command.use
const NETWORK = /^(https?|wss?|ftp|jdbc):/i;
const IP_HOSTPORT = /^(\d{1,3}\.){3}\d{1,3}(:\d+)?$/;

/** Classify one string literal given its enclosing-method context. */
export function classifyString(value: string, ctx?: StringContext): StringCategory {
  const v = value;
  const called = ctx?.calledMethodNames;

  // Cryptographic material: transform specs, digest/MAC names, or opaque blobs
  // that look like embedded keys/ciphertext.
  if (CRYPTO_TRANSFORM.test(v) || DIGEST_MAC.test(v)) return 'CRYPTOGRAPHIC';

  // Licensing material (handled by the existing licensing architecture, but
  // still worth measuring where it appears as a literal).
  if (/licen[cs]e|activation[_-]?key|\bLIC-[A-Z0-9]/i.test(v)) return 'LICENSE';

  // Network endpoints.
  if (NETWORK.test(v) || IP_HOSTPORT.test(v)) return 'NETWORK';

  // Reflection targets: a class/member name used by a reflection API call.
  if (called && intersects(called, REFLECTION_APIS)) {
    if (FQCN.test(v) || INTERNAL_NAME.test(v)) return 'REFLECTION';
    // A bare identifier passed to getMethod/getField is a reflected member.
    if (/^[a-zA-Z_$][\w$]*$/.test(v)) return 'REFLECTION';
  }

  // Command registration tokens.
  if (called && intersects(called, COMMAND_APIS) && /^[a-z][a-z0-9_-]{0,31}$/i.test(v)) {
    return 'COMMAND';
  }

  // Minecraft metadata / API identifiers (compatibility-sensitive).
  if (MC_PACKAGE.test(v)) return 'MINECRAFT_METADATA';

  // Resource files (by extension) — checked before class names so that
  // `config.yml` is a resource, not a two-segment "class name".
  if (RESOURCE_EXT.test(v)) return 'RESOURCE_PATH';

  // Fully-qualified class names: a Java class has an Uppercase final segment
  // (or is an internal name with slashes). Lowercase dotted tokens fall through
  // to the permission-node / metadata bucket instead.
  if (INTERNAL_NAME.test(v) || (FQCN.test(v) && /(^|\.)[A-Z][\w$]*$/.test(v))) return 'CLASS_NAME';

  // Permission nodes / config keys (lowercase dotted) are Minecraft metadata.
  if (PERMISSION_NODE.test(v)) return 'MINECRAFT_METADATA';

  // Other resource paths (a slash-separated path, or handed to a resource API).
  if (
    (v.includes('/') && !v.includes(' ') && !NETWORK.test(v)) ||
    (called && intersects(called, RESOURCE_APIS) && !v.includes(' '))
  ) {
    return 'RESOURCE_PATH';
  }

  // Human-readable sensitive literals (credentials, inline SQL) not otherwise bucketed.
  if (isSensitiveString(v)) return 'SENSITIVE';

  // High-entropy opaque blobs (not readable, but not obviously anything else).
  if (isOpaqueBlob(v)) return 'CRYPTOGRAPHIC';

  // Ordinary readable text (messages, labels) — low protection value.
  if (/\s/.test(v) || /[a-z]/.test(v)) return 'NORMAL';

  return 'UNKNOWN';
}

/** How much a string in this category benefits from protection (§Part 12). */
export function sensitivityOf(category: StringCategory): Sensitivity {
  switch (category) {
    case 'CRYPTOGRAPHIC':
    case 'LICENSE':
    case 'REFLECTION':
    case 'CLASS_NAME':
    case 'SENSITIVE':
    case 'NETWORK':
      return 'HIGH';
    case 'RESOURCE_PATH':
    case 'COMMAND':
      return 'MEDIUM';
    case 'MINECRAFT_METADATA':
    case 'NORMAL':
    case 'UNKNOWN':
    default:
      return 'LOW';
  }
}

/**
 * Protecting these categories can break plugin loading / API dispatch, so they
 * are flagged as compatibility-sensitive — the existing pipeline already keeps
 * plugin.yml/API metadata readable, and this measurement documents why.
 */
export function isCompatibilitySensitive(category: StringCategory): boolean {
  return category === 'MINECRAFT_METADATA';
}

function intersects(a: Set<string>, b: Set<string>): boolean {
  for (const x of a) if (b.has(x)) return true;
  return false;
}

function isScannableClass(path: string): boolean {
  return path.endsWith('.class') && !path.startsWith('META-INF/');
}

/** Redact obvious secrets and truncate for a report-safe sample. */
function sampleValue(value: string, category: StringCategory): string {
  const max = 48;
  let v = value.length > max ? value.slice(0, max) + '…' : value;
  if (category === 'CRYPTOGRAPHIC' || category === 'LICENSE' || category === 'SENSITIVE') {
    // Keep a short recognisable prefix; hide the rest.
    v = value.slice(0, 8) + (value.length > 8 ? '…[redacted]' : '');
  }
  return v;
}

/**
 * Classify every constant string literal referenced in a jar's classes and
 * summarise by category + sensitivity. Distinct string VALUES are counted once
 * (using the strongest classification observed across the methods that use them).
 */
export function classifyPluginStrings(
  entries: Array<{ path: string; data: Buffer }>,
): StringClassificationSummary {
  // value -> strongest category seen (rank by sensitivity, then category order).
  const best = new Map<string, StringCategory>();

  for (const e of entries) {
    if (!isScannableClass(e.path)) continue;
    const pc = parseClassFile(e.data);
    if (!pc) continue;
    for (const m of pc.methods) {
      if (m.referencedStrings.length === 0) continue;
      const calledMethodNames = new Set(m.referencedMethods.map((r) => r.name));
      const ctx: StringContext = { calledMethodNames };
      for (const s of m.referencedStrings) {
        if (s.length === 0) continue;
        const cat = classifyString(s, ctx);
        const prev = best.get(s);
        if (prev === undefined || rank(cat) > rank(prev)) best.set(s, cat);
      }
    }
  }

  const byCategory = emptyCategoryCounts();
  const bySensitivity = { HIGH: 0, MEDIUM: 0, LOW: 0 };
  let compatibilitySensitive = 0;
  const samples: StringClassificationSummary['samples'] = [];
  const sampledCategories = new Set<StringCategory>();

  for (const [value, cat] of best) {
    byCategory[cat]++;
    const sens = sensitivityOf(cat);
    bySensitivity[sens]++;
    if (isCompatibilitySensitive(cat)) compatibilitySensitive++;
    // One illustrative sample per category (HIGH-value first), capped.
    if (samples.length < 12 && !sampledCategories.has(cat) && sens !== 'LOW') {
      sampledCategories.add(cat);
      samples.push({ value: sampleValue(value, cat), category: cat, sensitivity: sens });
    }
  }

  return {
    totalStrings: best.size,
    byCategory,
    bySensitivity,
    compatibilitySensitive,
    samples,
  };
}

/** Ranking so the "strongest" classification wins when a value appears twice. */
function rank(cat: StringCategory): number {
  const s = sensitivityOf(cat);
  const base = s === 'HIGH' ? 200 : s === 'MEDIUM' ? 100 : 0;
  // Within a tier, prefer more specific buckets over NORMAL/UNKNOWN.
  const specificity: Record<StringCategory, number> = {
    CRYPTOGRAPHIC: 9, LICENSE: 8, REFLECTION: 7, CLASS_NAME: 6, SENSITIVE: 5,
    NETWORK: 4, COMMAND: 3, RESOURCE_PATH: 2, MINECRAFT_METADATA: 1, NORMAL: 0, UNKNOWN: 0,
  };
  return base + specificity[cat];
}

function emptyCategoryCounts(): Record<StringCategory, number> {
  return {
    NORMAL: 0, SENSITIVE: 0, REFLECTION: 0, CLASS_NAME: 0, RESOURCE_PATH: 0,
    MINECRAFT_METADATA: 0, NETWORK: 0, COMMAND: 0, LICENSE: 0, CRYPTOGRAPHIC: 0, UNKNOWN: 0,
  };
}
