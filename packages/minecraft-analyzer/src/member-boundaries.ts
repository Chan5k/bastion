import { ACC_PRIVATE, ACC_STATIC, parseClassFile, type ParsedClass } from './classfile-parser.js';
import type { JarEntry } from './types.js';

/** Exact external method declarations are the only sound basis for narrowing a
 * boundary keep. An incomplete library hierarchy returns null, so callers keep
 * the public surface instead of guessing which methods are callbacks. */
export function externalOverrideNames(
  owner: string,
  owned: Map<string, ParsedClass>,
  libraries: Map<string, ParsedClass>,
): Set<string> | null {
  const seen = new Set<string>();
  const names = new Set<string>();
  let incomplete = false;
  const visit = (name: string): void => {
    if (seen.has(name) || name === 'java.lang.Object') return;
    seen.add(name);
    const cls = owned.get(name) ?? libraries.get(name);
    if (!cls) {
      // JDK overrides are handled by R8's Java library. A missing plugin/server
      // type is an unknown ABI boundary and must retain its public names.
      if (!name.startsWith('java.') && !name.startsWith('javax.')) incomplete = true;
      return;
    }
    if (!owned.has(name)) {
      for (const method of cls.methods) {
        if (method.name.startsWith('<') || (method.accessFlags & (ACC_PRIVATE | ACC_STATIC)) !== 0) continue;
        // R8's name rule intentionally covers all overloads of a matched name.
        names.add(method.name);
      }
    }
    if (cls.superName) visit(cls.superName);
    for (const iface of cls.interfaces) visit(iface);
  };
  visit(owner);
  return incomplete ? null : names;
}

export function parsedClassMap(entries: JarEntry[]): Map<string, ParsedClass> {
  const result = new Map<string, ParsedClass>();
  for (const entry of entries) {
    if (!entry.path.endsWith('.class')) continue;
    const cls = parseClassFile(entry.data);
    if (cls) result.set(cls.className, cls);
  }
  return result;
}

/** R8 keeps the name and body of precisely the matching callback overloads. */
export function boundaryMemberRules(owner: string, names: Set<string> | null): string[] {
  if (names === null) return [`-keepclassmembers class ${owner} {`, '    public <methods>;', '    protected <methods>;', '    public <fields>;', '    protected <fields>;', '}'];
  if (names.size === 0) return [];
  return [
    `-keepclassmembers class ${owner} {`,
    ...[...names].sort().map((name) => `    *** ${name}(...);`),
    '}',
  ];
}

/** Reflection APIs use string member names that R8 cannot rewrite once the
 * string pass has converted them to invokedynamic. Retain any owned member name
 * that appears as a constant in a reflection-using method. */
export function reflectionMemberRules(owned: Map<string, ParsedClass>): string[] {
  const methodNames = new Set<string>();
  const fieldNames = new Set<string>();
  let unresolvedMethods = false;
  let unresolvedFields = false;
  for (const cls of owned.values()) {
    for (const method of cls.methods) {
      const calls = method.referencedMethods;
      const methodLookup = calls.some((c) =>
        (c.owner === 'java/lang/Class' && ['getMethod', 'getDeclaredMethod'].includes(c.name)) ||
        (c.owner === 'java/lang/invoke/MethodHandles$Lookup' && ['findVirtual', 'findStatic', 'findSpecial'].includes(c.name)),
      );
      const fieldLookup = calls.some((c) =>
        (c.owner === 'java/lang/Class' && ['getField', 'getDeclaredField'].includes(c.name)) ||
        (c.owner === 'java/lang/invoke/MethodHandles$Lookup' && ['findGetter', 'findSetter', 'findStaticGetter', 'findStaticSetter'].includes(c.name)),
      );
      if (!methodLookup && !fieldLookup) continue;
      const literals = new Set(method.referencedStrings);
      const methodsFound = [...owned.values()].flatMap((c) => c.methods).filter((m) => literals.has(m.name));
      const fieldsFound = [...owned.values()].flatMap((c) => c.fields).filter((f) => literals.has(f.name));
      if (methodLookup) {
        // An unrelated literal in the same method is not evidence that the
        // reflective member name was statically resolved.
        if (methodsFound.length === 0) unresolvedMethods = true;
        for (const m of methodsFound) methodNames.add(m.name);
      }
      if (fieldLookup) {
        if (fieldsFound.length === 0) unresolvedFields = true;
        for (const f of fieldsFound) fieldNames.add(f.name);
      }
    }
  }
  const rules: string[] = [];
  if (unresolvedMethods || unresolvedFields) {
    rules.push('# Dynamic reflection target unresolved: preserve externally visible member names.');
    rules.push('-keepclassmembers class * {');
    if (unresolvedMethods) rules.push('    public <methods>;', '    protected <methods>;');
    if (unresolvedFields) rules.push('    public <fields>;', '    protected <fields>;');
    rules.push('}');
  }
  if (methodNames.size || fieldNames.size) {
    rules.push('# Constant reflection member names: keep names, allow R8 to optimize bodies.');
    rules.push('-keepclassmembers class * {');
    for (const name of [...methodNames].sort()) rules.push(`    *** ${name}(...);`);
    for (const name of [...fieldNames].sort()) rules.push(`    *** ${name};`);
    rules.push('}');
  }
  return rules;
}
