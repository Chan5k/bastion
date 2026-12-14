import { parseClassFile } from './classfile-parser.js';
import { isSensitiveString } from './before-after.js';
import { parseR8ClassRenameMap } from './parse.js';
import type { ClassDisposition, JarEntry } from './types.js';

const SENSITIVE_NAME = /(licen[cs]e|verif|validat|tamper|integrity|fingerprint|purchase|jail|payment|premium|token|secret|manager|handler|service|controller|repository)/i;
const CALLBACK = new Set(['onEnable', 'onDisable', 'onLoad', 'onCommand', 'onTabComplete', 'onPluginMessageReceived', 'run']);

export interface SemanticLeak {
  owner: string;
  symbol: string;
  kind: 'class' | 'method' | 'field';
  reason: string;
}

export interface SemanticLeakReport {
  readableClasses: number;
  readableMethods: number;
  readableFields: number;
  plaintextSensitiveStrings: number;
  lineNumberClasses: number;
  invokedynamicMethods: number;
  unexplained: number;
  samples: SemanticLeak[];
}

/** Inspect only identifiers physically present in the final jar. Reasons are
 * evidence labels; unexplained means the build should investigate, not that a
 * forced rename would be safe. */
export function scanSemanticLeakage(
  entries: JarEntry[],
  mappingText: string,
  dispositions: ClassDisposition[],
  userKeepRules = '',
  automaticKeepRules = '',
): SemanticLeakReport {
  const reverse = new Map([...parseR8ClassRenameMap(mappingText)].map(([before, after]) => [after, before]));
  const disposition = new Map(dispositions.map((d) => [d.className, d]));
  const report: SemanticLeakReport = {
    readableClasses: 0, readableMethods: 0, readableFields: 0,
    plaintextSensitiveStrings: 0, lineNumberClasses: 0, invokedynamicMethods: 0,
    unexplained: 0, samples: [],
  };
  const add = (leak: SemanticLeak) => {
    if (leak.reason === 'unexplained') report.unexplained++;
    if (report.samples.length < 100) report.samples.push(leak);
  };
  for (const entry of entries) {
    if (!entry.path.endsWith('.class')) continue;
    const cls = parseClassFile(entry.data);
    if (!cls) continue;
    const originalOwner = reverse.get(cls.className) ?? cls.className;
    const classReason = disposition.get(originalOwner)?.reason;
    if (SENSITIVE_NAME.test(cls.className.split('.').at(-1) ?? '')) {
      report.readableClasses++;
      add({ owner: cls.className, symbol: cls.className, kind: 'class', reason: classReason ?? 'unexplained' });
    }
    if (cls.allUtf8Constants.includes('LineNumberTable')) report.lineNumberClasses++;
    for (const field of cls.fields) {
      if (!SENSITIVE_NAME.test(field.name)) continue;
      report.readableFields++;
      const reason = userKeepRules.includes(field.name) ? 'user keep rule'
        : automaticKeepRules.includes(` ${field.name};`) ? 'generated compatibility rule'
        : classReason?.includes('library') ? classReason : 'unexplained';
      add({ owner: cls.className, symbol: field.name, kind: 'field', reason });
    }
    for (const method of cls.methods) {
      if (method.hasInvokeDynamic) report.invokedynamicMethods++;
      for (const literal of method.referencedStrings) if (isSensitiveString(literal)) report.plaintextSensitiveStrings++;
      if (!SENSITIVE_NAME.test(method.name)) continue;
      report.readableMethods++;
      const reason = userKeepRules.includes(method.name) ? 'user keep rule'
        : automaticKeepRules.includes(` ${method.name}(`) ? 'generated compatibility rule'
        : CALLBACK.has(method.name) ? 'framework callback'
        : classReason?.includes('library') ? classReason
        : classReason?.includes('runtime API') ? 'external API boundary'
        : 'unexplained';
      add({ owner: cls.className, symbol: method.name, kind: 'method', reason });
    }
  }
  return report;
}
