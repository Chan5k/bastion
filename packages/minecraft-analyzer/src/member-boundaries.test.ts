import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { analyzePluginEntries } from './analyze.js';
import { parsedClassMap, reflectionMemberRules } from './member-boundaries.js';
import { scanSemanticLeakage } from './semantic-leak.js';
import type { JarEntry } from './types.js';

const javac = spawnSync('javac', ['-version']);
describe.skipIf(javac.error || javac.status !== 0)('external hierarchy member keeps', () => {
  let dir: string;
  let owned: JarEntry[];
  let external: JarEntry[];

  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), 'bastion-member-'));
    mkdirSync(join(dir, 'external'));
    mkdirSync(join(dir, 'plugin'));
    writeFileSync(join(dir, 'external', 'Api.java'),
      'package external; public abstract class Api { public void onEnable() {} public abstract boolean onCommand(String s); }');
    writeFileSync(join(dir, 'plugin', 'Main.java'),
      'package plugin; public class Main extends external.Api { public void onEnable() {} public boolean onCommand(String s) { return true; } public void jailPlayer() {} public void saveSomething() {} public void reflect() throws Exception { getClass().getDeclaredMethod("jailPlayer"); } }');
    writeFileSync(join(dir, 'plugin', 'Dynamic.java'),
      'package plugin; public class Dynamic { public void helper() {} public void find(String name) throws Exception { String unrelated = "noise"; getClass().getDeclaredMethod(name); } }');
    const result = spawnSync('javac', ['-d', dir, join(dir, 'external', 'Api.java'), join(dir, 'plugin', 'Main.java'), join(dir, 'plugin', 'Dynamic.java')]);
    if (result.status !== 0) throw new Error(result.stderr.toString());
    owned = [
      { path: 'plugin.yml', data: Buffer.from('name: X\nversion: 1\nmain: plugin.Main') },
      { path: 'plugin/Main.class', data: readFileSync(join(dir, 'plugin', 'Main.class')) },
    ];
    external = [{ path: 'external/Api.class', data: readFileSync(join(dir, 'external', 'Api.class')) }];
  });
  afterAll(() => { if (dir) rmSync(dir, { recursive: true, force: true }); });

  it('keeps actual overrides and reflection names but frees ordinary public helpers', () => {
    const analysis = analyzePluginEntries(owned, { externalEntries: external });
    const rules = analysis.keepRules.join('\n');
    expect(rules).toContain('*** onEnable(...);');
    expect(rules).toContain('*** onCommand(...);');
    expect(rules).toContain('*** jailPlayer(...);'); // constant reflection use
    expect(rules).not.toContain('*** saveSomething(...);');
    expect(rules).not.toContain('public <methods>;');
  });

  it('falls back to public member keeps when the external API is unavailable', () => {
    const analysis = analyzePluginEntries(owned);
    expect(analysis.keepRules.join('\n')).toContain('public <methods>;');
  });

  it('treats unrelated literals beside dynamic reflection as unresolved', () => {
    const dynamic: JarEntry = { path: 'plugin/Dynamic.class', data: readFileSync(join(dir, 'plugin', 'Dynamic.class')) };
    const rules = reflectionMemberRules(parsedClassMap([dynamic])).join('\n');
    expect(rules).toContain('public <methods>;');
  });

  it('reports semantic survivors with their generated reflection reason', () => {
    const analysis = analyzePluginEntries(owned, { externalEntries: external });
    const leak = scanSemanticLeakage(owned, '', analysis.dispositions, '', analysis.keepRules.join('\n'));
    expect(leak.readableMethods).toBeGreaterThan(0);
    expect(leak.samples).toContainEqual(expect.objectContaining({
      symbol: 'jailPlayer', reason: 'generated compatibility rule',
    }));
  });
});
