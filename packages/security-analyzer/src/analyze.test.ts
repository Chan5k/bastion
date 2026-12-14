import { describe, expect, it } from 'vitest';
import { classifyString, entropy, isSemanticName, parseMapping } from './measure.js';
import { analyzeSecurity, compareReports, type AnalyzeInput } from './analyze.js';

describe('measurement primitives', () => {
  it('detects sensitive strings, ignores trivial ones', () => {
    expect(classifyString('https://api.example.com/verify').sensitive).toBe(true);
    expect(classifyString('sk_live_' + '9f3a7c21b8e0d4a6f5c2').sensitive).toBe(true);
    expect(classifyString('eyJhbGciOiJIUzI1NiJ9.abc.def').sensitive).toBe(true);
    expect(classifyString('ok').sensitive).toBe(false);
    expect(classifyString('Hello world').sensitive).toBe(false);
  });

  it('distinguishes semantic names from obfuscated ones', () => {
    expect(isSemanticName('LicenseChecker')).toBe(true);
    expect(isSemanticName('computeHash')).toBe(true);
    expect(isSemanticName('a')).toBe(false);
    expect(isSemanticName('ab')).toBe(false);
    expect(isSemanticName('<init>')).toBe(false);
  });

  it('entropy is higher for random-looking strings', () => {
    expect(entropy('aaaaaaaa')).toBeLessThan(entropy('a8Xk29Lp'));
  });

  it('parses class + member renames with owners', () => {
    const m = parseMapping(
      [
        'com.acme.Foo -> a:',
        '    long fingerprint(long):0:0 -> b',
        '    java.lang.String kept() -> kept',
        '    long secret -> c',
      ].join('\n'),
    );
    expect(m.classes[0]).toMatchObject({ original: 'com.acme.Foo', renamed: 'a' });
    expect(m.members.find((x) => x.original === 'fingerprint')?.renamed).toBe('b');
    expect(m.members.find((x) => x.original === 'kept')?.renamed).toBe('kept');
    expect(m.members.every((x) => x.owner === 'com.acme.Foo')).toBe(true);
  });
});

const baseInput = (over: Partial<AnalyzeInput> = {}): AnalyzeInput => ({
  buildId: 'b1',
  buildNumber: 1,
  profile: 'strong',
  buildSeed: 'seed1',
  originalClasses: [],
  protectedClasses: [],
  mappingText: [
    'com.acme.LicenseChecker -> a:',
    '    java.lang.String endpoint() -> a',
    '    long fingerprint(long) -> b',
    'com.acme.Main -> com.acme.Main:',
    '    void main(java.lang.String[]) -> main',
  ].join('\n'),
  originalBytes: 1000,
  protectedBytes: 1710,
  appliedTransformIds: ['identifier-renaming', 'code-shrinking', 'string-encryption'],
  config: { stringEncryption: true, controlFlow: false, integrity: false },
  ...over,
});

describe('analyzeSecurity', () => {
  it('produces a bounded, honest score and never negative', () => {
    const r = analyzeSecurity(baseInput());
    expect(r.score.value).toBeGreaterThanOrEqual(0);
    expect(r.score.value).toBeLessThanOrEqual(100);
    // LicenseChecker/endpoint/fingerprint renamed; Main+main kept.
    expect(r.identifiers.classesTransformed).toBe(1);
    expect(r.identifiers.methodsTransformed).toBe(2);
    expect(r.beforeAfter.remainingSemanticNames).toContain('Main');
    expect(r.beforeAfter.remainingSemanticNames).not.toContain('LicenseChecker');
  });

  it('never lists an unimplemented layer as evaluated in the score', () => {
    const r = analyzeSecurity(baseInput());
    expect(r.score.notEvaluated).toContain('Control-flow protection');
    const cf = r.layers.find((l) => l.id === 'control-flow');
    expect(cf?.applied).toBe(false);
  });

  it('reports every transform that actually ran as applied', () => {
    const r = analyzeSecurity(baseInput({
      appliedTransformIds: [
        'identifier-renaming',
        'string-encryption',
        'control-flow-flattening',
        'virtualization',
        'integrity-runtime-guard',
        'license-injection',
        'resource-shrinking',
      ],
    }));

    for (const id of ['identifiers', 'strings', 'control-flow', 'virtualization', 'integrity', 'licensing', 'resources']) {
      expect(r.layers.find((layer) => layer.id === id)?.applied, id).toBe(true);
    }
    expect(r.layers.find((layer) => layer.id === 'integrity')?.coverage).toBe(1);
    expect(r.score.notEvaluated).not.toContain('Integrity coverage');
  });

  it('counts only original secrets that survive verbatim (not ciphertexts)', () => {
    // Original has a secret; protected has a different (encrypted) string only.
    const withStrings = baseInput({
      originalClasses: [{ name: 'X', bytes: fakeClassWithStrings(['sk_live_secret_1234567890abcd']) }],
      protectedClasses: [{ name: 'X', bytes: fakeClassWithStrings(['Zm9vYmFyRW5jcnlwdGVkQmxvYg==']) }],
    });
    const r = analyzeSecurity(withStrings);
    expect(r.strings.sensitiveRemaining).toBe(0);
    expect(r.reverseEngineering.plaintextStringExposure).toBe('low');
  });

  it('measures polymorphism between two builds from their fingerprints', () => {
    const a = analyzeSecurity(baseInput({ buildId: 'A', mappingText: 'com.acme.Foo -> a:\ncom.acme.Bar -> b:' }));
    const b = analyzeSecurity(baseInput({ buildId: 'B', mappingText: 'com.acme.Foo -> x:\ncom.acme.Bar -> y:' }));
    const cmp = compareReports(a, b);
    expect(cmp.polymorphism.identifierMappingDifferencePct).toBe(100);
  });

  it('detects a regression when sensitive strings increase', () => {
    const good = analyzeSecurity(baseInput({ buildId: 'g' }));
    const bad = analyzeSecurity(
      baseInput({
        buildId: 'x',
        originalClasses: [{ name: 'X', bytes: fakeClassWithStrings(['https://secret.example.com/api']) }],
        protectedClasses: [{ name: 'X', bytes: fakeClassWithStrings(['https://secret.example.com/api']) }],
      }),
    );
    const cmp = compareReports(good, bad);
    expect(cmp.regression.detected).toBe(true);
  });
});

/**
 * Build a minimal valid .class whose constant pool contains the given string
 * literals (CONSTANT_String → CONSTANT_Utf8). Enough for the parser to extract
 * them; class/field/method tables are empty.
 */
function fakeClassWithStrings(strings: string[]): Buffer {
  const parts: Buffer[] = [];
  const u2 = (n: number) => {
    const b = Buffer.alloc(2);
    b.writeUInt16BE(n);
    return b;
  };
  parts.push(Buffer.from([0xca, 0xfe, 0xba, 0xbe])); // magic
  parts.push(u2(0), u2(52)); // minor, major
  // constant pool: for each string → Utf8 then String; plus a Utf8 class name and Class entry.
  const cpEntries: Buffer[] = [];
  let index = 1;
  const utf8 = (s: string) => {
    const sb = Buffer.from(s, 'utf8');
    cpEntries.push(Buffer.concat([Buffer.from([1]), u2(sb.length), sb]));
    return index++;
  };
  const nameIdx = utf8('X');
  cpEntries.push(Buffer.concat([Buffer.from([7]), u2(nameIdx)])); // Class
  const classIdx = index++;
  for (const s of strings) {
    const ui = utf8(s);
    cpEntries.push(Buffer.concat([Buffer.from([8]), u2(ui)])); // String
    index++;
  }
  parts.push(u2(index)); // cp count
  parts.push(...cpEntries);
  parts.push(u2(0x0001)); // access_flags
  parts.push(u2(classIdx)); // this_class
  parts.push(u2(0)); // super_class
  parts.push(u2(0)); // interfaces
  parts.push(u2(0)); // fields
  parts.push(u2(0)); // methods
  parts.push(u2(0)); // attributes
  return Buffer.concat(parts);
}
