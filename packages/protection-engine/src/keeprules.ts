import type { ProtectionConfig, TargetRule } from '@bastion/shared';
import { enabledTransforms } from './transforms/index.js';

/** A single generated/user/detected keep-rule block, tagged by origin. */
export interface KeepRuleBlock {
  origin: 'generated' | 'target' | 'user';
  lines: string[];
}

export interface KeepRuleIssue {
  severity: 'warning' | 'error';
  line: number;
  message: string;
}

/** Translate a targeting rule into ProGuard/R8 keep directives. */
export function targetToRules(rule: TargetRule): string[] {
  const spec = classSpec(rule);
  if (rule.level === 'normal') {
    // Explicitly keep untouched.
    return [`-keep class ${spec} { *; }`];
  }
  // 'protected'/'maximum' rely on the global obfuscation config; we only ensure
  // the region is not accidentally kept. We emit a comment marker so the report
  // and worker's targeted passes can find the region.
  return [`# bastion:target level=${rule.level} kind=${rule.kind} ${rule.pattern}`];
}

function classSpec(rule: TargetRule): string {
  switch (rule.kind) {
    case 'package':
      return `${rule.pattern.replace(/\.\*+$/, '')}.**`;
    case 'class':
      return rule.pattern;
    case 'method':
    case 'field':
      // pattern like com.acme.Foo#bar → keep member
      return rule.pattern.split('#')[0] ?? rule.pattern;
    default:
      return rule.pattern;
  }
}

/**
 * Compose the full keep-rule set from transforms, targeting rules and the user's
 * own rules. We always keep the three origins separate so the UI can show
 * exactly what was generated vs. authored — we never silently rewrite user rules.
 */
export function composeKeepRules(config: ProtectionConfig): {
  blocks: KeepRuleBlock[];
  text: string;
} {
  const generated: string[] = [];
  for (const t of enabledTransforms(config)) {
    const rules = t.rules?.(config) ?? [];
    if (rules.length) generated.push(`# ${t.label} (${t.id})`, ...rules, '');
  }

  const targetLines: string[] = [];
  for (const rule of config.targets) targetLines.push(...targetToRules(rule));

  const blocks: KeepRuleBlock[] = [
    { origin: 'generated', lines: generated },
    { origin: 'target', lines: targetLines },
    { origin: 'user', lines: config.keepRules.split(/\r?\n/) },
  ];

  const text = blocks
    .filter((b) => b.lines.some((l) => l.trim() !== ''))
    .map(
      (b) =>
        `# ---- ${b.origin} rules ----\n${b.lines.join('\n')}`.trimEnd(),
    )
    .join('\n\n');

  return { blocks, text };
}

/** Lightweight linter for the keep-rule editor: flags obviously broken lines. */
export function validateKeepRules(text: string): KeepRuleIssue[] {
  const issues: KeepRuleIssue[] = [];
  const known = new Set([
    '-keep',
    '-keepclassmembers',
    '-keepclasseswithmembers',
    '-keepnames',
    '-keepclassmembernames',
    '-dontwarn',
    '-dontnote',
    '-keepattributes',
    '-renamesourcefileattribute',
    '-obfuscationdictionary',
    '-classobfuscationdictionary',
    '-packageobfuscationdictionary',
    '-repackageclasses',
    '-allowaccessmodification',
    '-dontshrink',
    '-dontoptimize',
    '-dontobfuscate',
    '-assumenosideeffects',
    '-if',
  ]);
  const lines = text.split(/\r?\n/);
  let open = 0;
  lines.forEach((raw, i) => {
    const line = raw.trim();
    if (line === '' || line.startsWith('#')) return;
    open += (line.match(/\{/g)?.length ?? 0) - (line.match(/\}/g)?.length ?? 0);
    if (line.startsWith('-')) {
      const directive = line.split(/\s|\{/)[0] ?? line;
      if (!known.has(directive)) {
        issues.push({ severity: 'warning', line: i + 1, message: `Unknown directive "${directive}".` });
      }
    } else if (!line.startsWith('}')) {
      issues.push({
        severity: 'warning',
        line: i + 1,
        message: 'Line does not start with a ProGuard/R8 directive.',
      });
    }
  });
  if (open !== 0) {
    issues.push({ severity: 'error', line: lines.length, message: 'Unbalanced { } braces in keep rules.' });
  }
  return issues;
}
