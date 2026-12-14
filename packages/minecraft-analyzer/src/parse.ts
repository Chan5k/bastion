// js-yaml has no bundled types and we avoid a network @types install; we only
// use load(). Wrap the untyped import behind a typed local function.
// @ts-ignore -- no type declarations for js-yaml in this environment
import { load as yamlLoad } from 'js-yaml';
import type { PluginDescriptor } from './types.js';

const load = (input: string): unknown => (yamlLoad as (s: string) => unknown)(input);

/** Coerce a YAML scalar/sequence into a string array (Bukkit accepts both). */
function toStringArray(v: unknown): string[] {
  if (v == null) return [];
  if (Array.isArray(v)) return v.map((x) => String(x)).filter(Boolean);
  return [String(v)].filter(Boolean);
}

function asRecord(v: unknown): Record<string, unknown> {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

/** The descriptor fields that name a Java entry class Bukkit/Paper load by name. */
const ENTRY_CLASS_FIELDS = ['main', 'bootstrapper', 'loader'] as const;

/**
 * Parse an R8/ProGuard `mapping.txt` into a dotted `original → renamed`
 * class-name map. Only top-level class lines (`orig -> renamed:`, no leading
 * whitespace) are considered; indented member lines are ignored. Identity
 * mappings (a class R8 kept) are omitted, so the map contains only classes that
 * were actually renamed. This is the authoritative source for rewriting any
 * name-based reference (descriptors, service files, resources) after R8.
 */
export function parseR8ClassRenameMap(mappingText: string): Map<string, string> {
  const map = new Map<string, string>();
  for (const raw of mappingText.split(/\r?\n/)) {
    if (!raw || raw[0] === ' ' || raw[0] === '\t' || raw[0] === '#') continue;
    const m = /^([^\s]+) -> ([^\s]+):$/.exec(raw);
    if (!m) continue;
    const from = m[1]!;
    const to = m[2]!;
    if (from !== to) map.set(from, to);
  }
  return map;
}

/**
 * Rewrite the entry-class fields (`main` / `bootstrapper` / `loader`) of a
 * `plugin.yml` / `paper-plugin.yml` to their renamed classes (§18/§43).
 *
 * This is a line-oriented text rewrite (not a YAML round-trip) so comments,
 * ordering and formatting are preserved exactly — only the specific scalar value
 * changes, and only when it exactly matches a key in `renameMap` (dotted FQNs).
 * A value that is not in the map is left untouched, so external/kept entry
 * classes are never disturbed. Returns the new text and the rewrites performed.
 */
export function rewriteDescriptorEntryClasses(
  text: string,
  renameMap: Map<string, string>,
): { text: string; rewrites: Array<{ field: string; from: string; to: string }> } {
  const rewrites: Array<{ field: string; from: string; to: string }> = [];
  if (renameMap.size === 0) return { text, rewrites };
  const fieldAlt = ENTRY_CLASS_FIELDS.join('|');
  // group1 indent, group2 field, group3 ": " incl. spacing, group4 optional
  // quote, group5 the class name, group6 trailing (whitespace/comment).
  const re = new RegExp(`^(\\s*)(${fieldAlt})(\\s*:\\s*)(['"]?)([\\w.$]+)\\4(\\s*(?:#.*)?)$`);
  const lines = text.split(/\r?\n/);
  const out = lines.map((line) => {
    const m = re.exec(line);
    if (!m) return line;
    const from = m[5]!;
    const to = renameMap.get(from);
    if (!to || to === from) return line;
    rewrites.push({ field: m[2]!, from, to });
    return `${m[1]}${m[2]}${m[3]}${m[4]}${to}${m[4]}${m[6]}`;
  });
  return { text: out.join('\n'), rewrites };
}

/**
 * Parse a Bukkit/Spigot `plugin.yml` or a Paper `paper-plugin.yml` into our
 * descriptor model. Returns null if the document is not a mapping (i.e. not a
 * plugin descriptor at all).
 */
export function parsePluginYml(text: string, source: 'plugin.yml' | 'paper-plugin.yml'): PluginDescriptor | null {
  let doc: unknown;
  try {
    doc = load(text);
  } catch {
    return null;
  }
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return null;
  const y = doc as Record<string, unknown>;

  // Commands: a mapping of name → { aliases, permission, ... }. Collect names + aliases.
  const commands: string[] = [];
  const cmdMap = asRecord(y.commands);
  for (const [name, spec] of Object.entries(cmdMap)) {
    commands.push(name);
    commands.push(...toStringArray(asRecord(spec).aliases));
  }

  // Permissions: a mapping of node → { ... }. Collect node names.
  const permissions = Object.keys(asRecord(y.permissions));

  // Paper descriptors nest server dependencies under `dependencies.server`.
  const paperDeps = asRecord(asRecord(y.dependencies).server);
  const depend = source === 'paper-plugin.yml' ? Object.keys(paperDeps) : toStringArray(y.depend);
  const softDepend = source === 'paper-plugin.yml' ? [] : toStringArray(y.softdepend);

  const authors = [...toStringArray(y.author), ...toStringArray(y.authors)];

  return {
    source,
    paperPlugin: source === 'paper-plugin.yml',
    name: y.name != null ? String(y.name) : null,
    version: y.version != null ? String(y.version) : null,
    main: y.main != null ? String(y.main) : null,
    bootstrapper: y.bootstrapper != null ? String(y.bootstrapper) : null,
    loader: y.loader != null ? String(y.loader) : null,
    apiVersion: y['api-version'] != null ? String(y['api-version']) : null,
    authors: [...new Set(authors)],
    description: y.description != null ? String(y.description) : null,
    commands: [...new Set(commands)],
    permissions,
    depend,
    softDepend,
    loadBefore: toStringArray(y.loadbefore),
    libraries: toStringArray(y.libraries),
  };
}
