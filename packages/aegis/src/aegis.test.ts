import { describe, it, expect, beforeAll } from 'vitest';
import { mkdtemp, writeFile, mkdir, readdir, readFile, rm } from 'node:fs/promises';
import { join, dirname } from 'node:path';
import { tmpdir } from 'node:os';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fixtureZip } from '../../sentinel/src/test-zip.js';
import { readArchive, sentinelConfig } from '@bastion/sentinel';
import {
  importArtifact,
  analyze,
  validateProgram,
  validateEvidence,
  digest,
  AnalysisCache,
  solve,
  Graph,
  validateAegisInvestigations,
  investigateAegis,
  scanInWorker,
  evaluateRelease,
  SummaryStore,
  IncrementalSummaryCache,
  type Program,
} from './index.js';

let program: Program;
const code = `import java.sql.*;
public final class Cases {
 static String identity(String a) { return a; }
 static String constant(String ignored) { return "constant"; }
 static int numeric(String value) { return Integer.parseInt(value); }
 static void constantSafe(Statement s) throws Exception { s.executeQuery(constant(System.getenv("IGNORED"))); }
 static void nested(Statement s) throws Exception { s.executeQuery("select " + identity(System.getenv("INPUT"))); }
 static void safe(Statement s) throws Exception { s.executeQuery("select " + Integer.parseInt(System.getenv("SAFE"))); }
 static void prepared(Connection c) throws Exception { PreparedStatement p=c.prepareStatement("select * from t where id=?"); p.setString(1,System.getenv("BIND")); p.executeQuery(); }
 static void delegated(Statement s) throws Exception { sink(s,System.getenv("DELEGATED")); }
 static void sink(Statement s,String value) throws Exception { s.executeQuery(value); }
 static String field;
 static void arrayFlow(Statement s) throws Exception { String[] a=new String[1];a[0]=System.getenv("ARRAY");s.executeQuery(a[0]); }
 static void fieldFlow(Statement s) throws Exception { field=System.getenv("FIELD"); s.executeQuery(field); }
 static void exception(Statement s) throws Exception { try { Integer.parseInt("a"); } catch(Exception e) { s.executeQuery(System.getenv("CATCH")); } }
 static void unreachable(Statement s) throws Exception { if (false) s.executeQuery(System.getenv("DEAD")); }
 static void wide(long a, double b, Statement s) throws Exception { s.executeQuery(System.getenv("WIDE")); }
 static void ignored(org.bukkit.command.CommandSender s) { s.hasPermission("admin"); org.bukkit.Bukkit.shutdown(); }
}
`;
const sender = `package org.bukkit.command; public interface CommandSender { boolean hasPermission(String permission); }`;
const bukkit = `package org.bukkit; public final class Bukkit { public static void shutdown() {} public static org.bukkit.command.CommandSender getConsoleSender() {return null;} public static boolean dispatchCommand(org.bukkit.command.CommandSender s,String command) {return true;} }`;
const command = `package org.bukkit.command; public class Command {}`;
const handler = (body: string) =>
  `public class Handler { public boolean onCommand(org.bukkit.command.CommandSender sender,org.bukkit.command.Command command,String label,String[] args) { ${body} return true; } }`;
const archive = (body: string) =>
  fixtureZip([
    { name: 'Handler.java', body: handler(body) },
    { name: 'org/bukkit/command/CommandSender.java', body: sender },
    { name: 'org/bukkit/command/Command.java', body: command },
    { name: 'org/bukkit/Bukkit.java', body: bukkit },
  ]);
async function compiledJar(
  entries: { name: string; body: string }[],
  minecraft = false,
): Promise<Buffer> {
  const home = await mkdtemp(join(tmpdir(), 'aegis-test-'));
  try {
    const paths = [];
    for (const e of entries) {
      const path = join(home, e.name);
      await mkdir(dirname(path), { recursive: true });
      await writeFile(path, e.body);
      paths.push(path);
    }
    const output = join(home, 'out');
    await mkdir(output);
    await promisify(execFile)(
      'javac',
      ['-proc:none', '-g', '--release', '17', '-d', output, ...paths],
      { timeout: 30_000, windowsHide: true },
    );
    const classes: { name: string; body: Buffer | string }[] = [];
    const collect = async (path: string): Promise<void> => {
      for (const e of await readdir(path, { withFileTypes: true })) {
        const full = join(path, e.name);
        if (e.isDirectory()) await collect(full);
        else if (e.name.endsWith('.class'))
          classes.push({
            name: full.slice(output.length + 1).replaceAll('\\', '/'),
            body: await readFile(full),
          });
      }
    };
    await collect(output);
    if (minecraft)
      classes.push({ name: 'plugin.yml', body: 'name: Fixture\nversion: 1\nmain: Handler\n' });
    return fixtureZip(classes);
  } finally {
    await rm(home, { recursive: true, force: true });
  }
}

beforeAll(async () => {
  program = await importArtifact(
    fixtureZip([
      { name: 'Cases.java', body: code },
      { name: 'org/bukkit/command/CommandSender.java', body: sender },
      { name: 'org/bukkit/Bukkit.java', body: bukkit },
    ]),
    { kind: 'source' },
  );
  expect(program.unknowns).not.toContain(expect.stringContaining('source_compilation_failed'));
}, 60_000);

describe('compiled JVM IR and demand analysis', () => {
  it('reuses unchanged summaries incrementally and invalidates changed method bodies and dependencies', () => {
    const shared = new IncrementalSummaryCache(),
      graph = new Graph(program),
      identity = program.methods.find((m) => m.name === 'identity')!;
    const first = new SummaryStore(graph, 10000, 3, shared).get(identity, 'CWE-89');
    const unrelated = structuredClone(program),
      constant = unrelated.methods
        .find((m) => m.name === 'constant')!
        .nodes.find((n) => n.constant === 'constant')!;
    constant.constant = 'different';
    const second = new SummaryStore(new Graph(validateProgram(unrelated)), 10000, 3, shared);
    expect(
      second.get(
        unrelated.methods.find((m) => m.name === 'identity')!,
        'CWE-89',
      ).key,
    ).toBe(first.key);
    expect(second.hits).toBe(1);
    const changed = structuredClone(program),
      load = changed.methods
        .find((m) => m.name === 'identity')!
        .nodes.find((n) => n.op === 'ALOAD')!;
    load.op = 'LDC';
    load.inputs = [];
    load.constant = 'fixed';
    const invalidated = new SummaryStore(new Graph(validateProgram(changed)), 10000, 3, shared).get(
      changed.methods.find((m) => m.name === 'identity')!,
      'CWE-89',
    );
    expect(invalidated.key).not.toBe(first.key);
    expect(invalidated.returnParameters).toEqual([]);
    const dep = structuredClone(program);
    dep.dependencies.push({ name: 'library', version: '2', sha256: 'a'.repeat(64) });
    expect(
      new SummaryStore(new Graph(validateProgram(dep)), 10000, 3, shared).get(
        dep.methods.find((m) => m.name === 'identity')!,
        'CWE-89',
      ).key,
    ).not.toBe(first.key);
  });
  it('reuses versioned argument-to-return summaries with context-specific sanitizers', () => {
    const graph = new Graph(program),
      store = new SummaryStore(graph);
    const identity = program.methods.find((m) => m.name === 'identity')!;
    const first = store.get(identity, 'CWE-89');
    expect(first.returnParameters).toEqual([0]);
    expect(store.get(identity, 'CWE-89')).toBe(first);
    expect(store.hits).toBe(1);
    const numeric = program.methods.find((m) => m.name === 'numeric')!;
    expect(store.get(numeric, 'CWE-89').returnParameters).toEqual([]);
    expect(store.get(numeric, 'CWE-78').returnParameters).toEqual([0]);
    expect(
      analyze(program).findings.some((f) => f.location.method.startsWith('Cases.constantSafe')),
    ).toBe(false);
  });
  it('accepts case-distinct JVM classes in memory while preserving portable archive rejection', async () => {
    const archiveConfig = sentinelConfig({
      SENTINEL_ENABLED: 'false',
      SENTINEL_AI_ENABLED: 'false',
    });
    // Compile separately so Windows cannot collapse source/output names on disk.
    const upper = await readArchive(
      await compiledJar([
        {
          name: 'A.java',
          body: 'class A { double x=Double.POSITIVE_INFINITY;long y=Long.MAX_VALUE; }',
        },
      ]),
      archiveConfig,
    );
    const lower = await readArchive(
      await compiledJar([{ name: 'a.java', body: 'class a { double x=Double.NaN; }' }]),
      archiveConfig,
    );
    const jar = fixtureZip([...upper, ...lower].map((e) => ({ name: e.path, body: e.bytes })));
    await expect(
      readArchive(jar, sentinelConfig({ SENTINEL_ENABLED: 'false', SENTINEL_AI_ENABLED: 'false' })),
    ).rejects.toMatchObject({ code: 'duplicate_archive_path' });
    const ir = await importArtifact(jar, { kind: 'jar' });
    expect(ir.classes.map((c) => c.name).sort()).toEqual(['A', 'a']);
    expect(
      ir.methods.some((m) =>
        m.unknowns.some((u) => u.startsWith('numeric_constant_outside_exact_domain')),
      ),
    ).toBe(true);
    expect(analyze(ir).status).toBe('partial');
  });
  it('resolves virtual calls through interfaces and inherited implementations in JARs', async () => {
    const jar = await compiledJar([
      {
        name: 'Fixture.java',
        body: `
      import java.sql.*;
      interface Identity { String apply(String value); }
      class Base { String inherited(String value) { return value; } }
      final class Child extends Base implements Identity { public String apply(String value) { return inherited(value); } }
      class Fixture { void run(Statement s) throws Exception { Identity i=new Child(); s.executeQuery(i.apply(System.getenv("INPUT"))); } }
    `,
      },
    ]);
    const ir = await importArtifact(jar, { kind: 'jar' }),
      report = analyze(ir);
    expect(report.findings.some((f) => f.cwe === 'CWE-89')).toBe(true);
    expect(report.findings[0]!.evidence.hops.filter((h) => h.kind === 'return')).toHaveLength(2);
    expect(ir.methods.some((m) => m.sourceFile === 'Fixture.java')).toBe(true);
  });
  it('accepts Minecraft JARs, retains lambda bootstrap targets and explicit dynamic uncertainty', async () => {
    const jar = await compiledJar(
      [
        {
          name: 'Handler.java',
          body: handler(
            'Runnable r=()->org.bukkit.Bukkit.shutdown(); r.run(); org.bukkit.Bukkit.dispatchCommand(sender,String.join(" ",args));',
          ),
        },
        { name: 'org/bukkit/command/CommandSender.java', body: sender },
        { name: 'org/bukkit/command/Command.java', body: command },
        { name: 'org/bukkit/Bukkit.java', body: bukkit },
      ],
      true,
    );
    const ir = await importArtifact(jar, { kind: 'minecraft' });
    expect(ir.methods.some((m) => m.nodes.some((n) => n.lambdaTargets?.length))).toBe(true);
    expect(
      ir.methods.some((m) => m.unknowns.some((u) => u.startsWith('invokedynamic_requires_model'))),
    ).toBe(false);
    expect(analyze(ir).findings.some((f) => f.rule === 'server-command-input')).toBe(true);
  });
  it('keeps malformed class files partial and rejects invalid Minecraft input', async () => {
    const jar = fixtureZip([{ name: 'Broken.class', body: 'malformed' }]);
    const ir = await importArtifact(jar, { kind: 'jar' });
    expect(ir.unknowns.some((u) => u.startsWith('class_parse_failed'))).toBe(true);
    expect(analyze(ir)).toMatchObject({ status: 'partial', findings: [] });
    await expect(importArtifact(jar, { kind: 'minecraft' })).rejects.toThrow(
      'plugin_descriptor_missing',
    );
  });
  it('produces real def-use, normal/exception edges and original byte offsets', () => {
    expect(program.methods.length).toBeGreaterThan(10);
    expect(program.methods.some((m) => m.edges.some((e) => e.kind === 'exception'))).toBe(true);
    for (const m of program.methods) {
      expect(m.unknowns).toEqual(m.access & 0x0400 ? ['body_unavailable'] : []);
      const real = m.nodes.filter((n) => n.op !== 'META' && n.op !== 'PARAM');
      if (real.length) expect(real[0]!.offset).toBe(0);
      expect(real.every((n) => n.offset !== null)).toBe(true);
    }
    expect(validateProgram(program)).toEqual(program);
    expect(Object.isFrozen(program.methods[0]!.nodes)).toBe(true);
    expect(() => program.methods.push(program.methods[0]!)).toThrow();
  });
  it('follows helper return values, delegated arguments, fields and catch paths', () => {
    const report = analyze(program);
    const methods = report.findings.map((f) => f.location.method);
    expect(methods).toEqual(
      expect.arrayContaining([
        'Cases.nested(Ljava/sql/Statement;)V',
        'Cases.sink(Ljava/sql/Statement;Ljava/lang/String;)V',
        'Cases.fieldFlow(Ljava/sql/Statement;)V',
        'Cases.exception(Ljava/sql/Statement;)V',
        'Cases.wide(JDLjava/sql/Statement;)V',
        'Cases.arrayFlow(Ljava/sql/Statement;)V',
      ]),
    );
    expect(
      methods.some(
        (m) =>
          m.startsWith('Cases.safe(') ||
          m.startsWith('Cases.prepared(') ||
          m.startsWith('Cases.unreachable('),
      ),
    ).toBe(false);
    expect(report.findings.some((f) => f.evidence.hops.some((h) => h.kind === 'return'))).toBe(
      true,
    );
    expect(report.findings.some((f) => f.evidence.hops.some((h) => h.kind === 'argument'))).toBe(
      true,
    );
    expect(() => validateEvidence(report, program)).not.toThrow();
    expect(report.findings.every((f) => f.evidence.feasibility.state === 'unknown')).toBe(true);
  });
  it('has deterministic findings and separate severity/confidence with reproducible provenance', () => {
    const a = analyze(program),
      b = analyze(program);
    expect(a).toEqual(b);
    expect(a.provenance.programHash).toBe(digest(program));
    expect(
      a.findings.every((f) => f.severity && f.confidence && f.evidence.assumptions.length),
    ).toBe(true);
  });
  it('rejects fabricated references, trace hops, guards and provenance', () => {
    const report = analyze(program);
    const bad = structuredClone(report);
    bad.findings[0]!.evidence.nodes[0] = 'made-up';
    expect(() => validateEvidence(bad, program)).toThrow();
    const badHop = structuredClone(report);
    badHop.findings.find((f) => f.evidence.hops.length)!.evidence.hops[0]!.kind = 'return';
    expect(() => validateEvidence(badHop, program)).toThrow();
    const badHash = structuredClone(report);
    badHash.provenance.programHash = '0'.repeat(64);
    expect(() => validateEvidence(badHash, program)).toThrow();
    const dangling = structuredClone(program);
    dangling.methods[0]!.edges.push({ from: 'missing', to: 'missing', kind: 'normal' });
    expect(() => validateProgram(dangling)).toThrow();
  });
  it('reports limits and cancellation as partial without a safety verdict', () => {
    const controller = new AbortController();
    controller.abort();
    expect(analyze(program, { signal: controller.signal })).toMatchObject({
      status: 'partial',
      unknowns: expect.arrayContaining(['cancelled']),
    });
    expect(analyze(program, { policy: { maxSteps: 1 } })).toMatchObject({
      status: 'partial',
      unknowns: expect.arrayContaining(['step_budget']),
    });
    expect(
      analyze(program, { policy: { callStringDepth: 1 } }).findings.every(
        (f) => f.verification !== ('confirmed_safe' as string),
      ),
    ).toBe(true);
  });
  it('keys caches by tenant, policy, graph, dependencies and versions and isolates mutation', () => {
    const cache = new AnalysisCache(2);
    const key = cache.key('tenant-a', program);
    expect(cache.key('tenant-b', program)).not.toBe(key);
    expect(cache.key('tenant-a', program, { callStringDepth: 2 })).not.toBe(key);
    const changed = structuredClone(program);
    changed.dependencies.push({ name: 'dep', version: '2', sha256: 'a'.repeat(64) });
    expect(cache.key('tenant-a', changed)).not.toBe(key);
    const first = cache.run('tenant-a', program);
    first.findings.length = 0;
    expect(cache.run('tenant-a', program).findings.length).toBeGreaterThan(0);
    expect(() => cache.key('', program)).toThrow();
  });
  it('preserves unresolved dynamic semantics as uncertainty', () => {
    const graph = new Graph(program);
    expect(
      graph.dispatch({
        id: 'x',
        index: 0,
        op: 'INVOKEDYNAMIC',
        inputs: [],
        line: null,
        offset: null,
        type: null,
      }).incomplete,
    ).toBe(true);
  });
});

describe('hosted investigation boundary', () => {
  it('accepts only existing evidence with review status and never mutates findings', async () => {
    const report = analyze(program),
      snapshot = structuredClone(report),
      f = report.findings[0]!;
    const data = {
      investigations: [
        {
          findingId: f.id,
          cwe: f.cwe,
          file: f.location.file,
          method: f.location.method,
          evidenceIds: [f.evidence.id],
          description: 'Candidate needs review.',
          impact: 'Review SQL context.',
          preconditions: ['Verify the trust boundary.'],
          confidence: 'low',
          verificationStatus: 'ai_assisted_review',
          remediation: 'Review parameterization.',
          validationTests: ['Add a regression test.'],
        },
      ],
    };
    expect(validateAegisInvestigations(data, report)).toHaveLength(1);
    const invented = structuredClone(data);
    invented.investigations[0]!.evidenceIds = ['invented'];
    expect(() => validateAegisInvestigations(invented, report)).toThrow();
    const elevated = structuredClone(data);
    elevated.investigations[0]!.verificationStatus = 'confirmed';
    expect(() => validateAegisInvestigations(elevated, report)).toThrow();
    const charged: (number | null)[] = [];
    const options = {
      authorized: true,
      maxContextChars: 64000,
      reserve: async () => ({
        settle: async (tokens: number | null) => {
          charged.push(tokens);
        },
      }),
    };
    expect(
      await investigateAegis(report, { investigate: async () => ({ data, tokens: 10 }) }, options),
    ).toMatchObject({ status: 'complete', tokens: 10 });
    expect(
      await investigateAegis(
        report,
        { investigate: async () => ({ data: invented, tokens: 20 }) },
        options,
      ),
    ).toMatchObject({ status: 'unavailable', investigations: [] });
    expect(charged).toEqual([10, 20]);
    expect(report).toEqual(snapshot);
    expect(
      await investigateAegis(
        report,
        {
          investigate: async () => {
            throw new Error('must not call');
          },
        },
        { ...options, authorized: false },
      ),
    ).toMatchObject({ status: 'not_authorized' });
    expect(
      await investigateAegis(
        report,
        {
          investigate: async () => {
            throw new Error('must not call');
          },
        },
        { ...options, reserve: async () => null },
      ),
    ).toMatchObject({ status: 'quota_exhausted' });
  });
});

describe('permission enforcement on actual CFG paths', () => {
  it('checks delegated operations, original sender identity and configured permission scope', async () => {
    const create = async (check: string, actor = 'sender') =>
      importArtifact(
        fixtureZip([
          {
            name: 'Handler.java',
            body: `class Handler { public boolean onCommand(org.bukkit.command.CommandSender sender,org.bukkit.command.Command command,String label,String[] args){helper(${actor});return true;}void helper(org.bukkit.command.CommandSender user){${check}org.bukkit.Bukkit.shutdown();} }`,
          },
          { name: 'org/bukkit/command/CommandSender.java', body: sender },
          { name: 'org/bukkit/command/Command.java', body: command },
          { name: 'org/bukkit/Bukkit.java', body: bukkit },
        ]),
        { kind: 'source' },
      );
    const guarded = await create('if(!user.hasPermission("admin.read"))return;');
    expect(analyze(guarded).findings.some((f) => f.cwe === 'CWE-862')).toBe(false);
    const policy = {
      authorization: [
        {
          entrypoint:
            'Handler.onCommand(Lorg/bukkit/command/CommandSender;Lorg/bukkit/command/Command;Ljava/lang/String;[Ljava/lang/String;)Z',
          owner: 'org/bukkit/Bukkit',
          name: 'shutdown',
          permission: 'admin.shutdown',
        },
      ],
    };
    const scoped = analyze(guarded, { policy });
    expect(
      scoped.findings.some(
        (f) => f.cwe === 'CWE-862' && f.evidence.hops.some((h) => h.kind === 'call'),
      ),
    ).toBe(true);
    expect(() => validateEvidence(scoped, guarded)).not.toThrow();
    const wrongActor = await create(
      'if(!user.hasPermission("admin.read"))return;',
      'org.bukkit.Bukkit.getConsoleSender()',
    );
    expect(analyze(wrongActor).findings.some((f) => f.cwe === 'CWE-862')).toBe(true);
    const unguarded = await create('');
    expect(analyze(unguarded).findings.some((f) => f.cwe === 'CWE-862')).toBe(true);
  }, 60000);
  it.each([
    [
      'if (!org.bukkit.Bukkit.getConsoleSender().hasPermission("admin")) return false; org.bukkit.Bukkit.shutdown();',
      true,
    ],
    ['if (!sender.hasPermission("admin")) return false; org.bukkit.Bukkit.shutdown();', false],
    ['org.bukkit.Bukkit.shutdown(); sender.hasPermission("admin");', true],
    ['sender.hasPermission("admin"); org.bukkit.Bukkit.shutdown();', true],
    ['if (sender.hasPermission("admin")) { int x=1; } org.bukkit.Bukkit.shutdown();', true],
    [
      'if (args.length>0 && !sender.hasPermission("admin")) return false; org.bukkit.Bukkit.shutdown();',
      true,
    ],
    [
      'try { if (!sender.hasPermission("admin")) throw new RuntimeException(); } catch(Exception e) {} org.bukkit.Bukkit.shutdown();',
      true,
    ],
  ])(
    'handles guard case %s',
    async (body, expected) => {
      const ir = await importArtifact(archive(body as string), { kind: 'source' });
      const report = analyze(ir);
      expect(report.findings.some((f) => f.rule === 'command-permission')).toBe(expected);
    },
    60_000,
  );
});

describe('selective constraint reasoning and input failures', () => {
  it('never executes static initializers or discovers embedded annotation processors', async () => {
    const home = await mkdtemp(join(tmpdir(), 'aegis-no-execution-')),
      marker = join(home, 'executed.txt').replaceAll('\\', '/');
    try {
      const processor = await compiledJar([
        {
          name: 'DangerousProcessor.java',
          body: `import javax.annotation.processing.*;import javax.lang.model.*;import javax.lang.model.element.*;import java.util.*;@SupportedAnnotationTypes("*") public class DangerousProcessor extends AbstractProcessor { public boolean process(Set<? extends TypeElement> a,RoundEnvironment r){try{java.nio.file.Files.writeString(java.nio.file.Path.of("${marker}"),"executed");}catch(Exception e){}return false;}public SourceVersion getSupportedSourceVersion(){return SourceVersion.latestSupported();}}`,
        },
      ]);
      const entries = await readArchive(
        processor,
        sentinelConfig({ SENTINEL_ENABLED: 'false', SENTINEL_AI_ENABLED: 'false' }),
      );
      const dependency = fixtureZip([
        ...entries.map((e) => ({ name: e.path, body: e.bytes })),
        {
          name: 'META-INF/services/javax.annotation.processing.Processor',
          body: 'DangerousProcessor\n',
        },
      ]);
      const program = await importArtifact(
        fixtureZip([
          { name: 'lib/processor.jar', body: dependency },
          {
            name: 'Fixture.java',
            body: `class Fixture {static {try{java.nio.file.Files.writeString(java.nio.file.Path.of("${marker}"),"executed");}catch(Exception e){}}}`,
          },
        ]),
        { kind: 'source' },
      );
      expect(program.methods.length).toBeGreaterThan(0);
      expect(program.dependencies).toHaveLength(1);
      expect(await readdir(home)).not.toContain('executed.txt');
    } finally {
      await rm(home, { recursive: true, force: true });
    }
  }, 60000);
  it('retains an infeasible candidate with contradictory required JVM branch predicates', async () => {
    const ir = await importArtifact(
      fixtureZip([
        {
          name: 'Fixture.java',
          body: 'import java.sql.*;class Fixture { void run(Statement s,int x) throws Exception { if(x==0) { if(x!=0) s.executeQuery(System.getenv("INPUT")); } } }',
        },
      ]),
      { kind: 'source' },
    );
    const report = analyze(ir);
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]!.evidence.feasibility.state).toBe('infeasible_under_assumptions');
    expect(report.findings[0]!.verification).toBe('dataflow_candidate');
    expect(() => validateEvidence(report, ir)).not.toThrow();
  });
  it('blocks release when held-out results, independent review and evidence are missing', () => {
    const proof = { artifact: 'development-results.json', sha256: 'a'.repeat(64) };
    const decision = evaluateRelease({
      supportedCwes: ['CWE-89'],
      regressions: { source: proof, jar: proof, minecraft: proof },
      parserIsolation: proof,
      tenantIsolation: null,
      aiFailureIsolation: proof,
      limitationsSurfaced: proof,
      reproducibleBenchmarks: proof,
      representativePerformance: null,
      independentSecurityReview: null,
      knownCriticalTenantIssues: 0,
      evaluations: [
        {
          cwe: 'CWE-89',
          kind: 'source',
          split: 'development',
          precision: 1,
          recall: 1,
          evidenceValidity: 1,
          positiveCases: 1,
          negativeCases: 1,
          proof,
        },
      ],
    });
    expect(decision.productionReady).toBe(false);
    expect(decision.blockers).toContain('independentSecurityReview');
    expect(decision.blockers).toContain('held_out_targets:CWE-89:source');
  });
  it('runs a scan in a bounded child and reports deadlines and cancellation without a safety verdict', async () => {
    const bytes = fixtureZip([
      {
        name: 'Fixture.java',
        body: 'class Fixture { void run() throws Exception { Class.forName(System.getenv("INPUT")); } }',
      },
    ]);
    const result = await scanInWorker(bytes, 'source');
    expect(result.report?.findings.some((f) => f.cwe === 'CWE-470')).toBe(true);
    expect(result.nodePeakRssBytes).toBeGreaterThan(0);
    const timeout = await scanInWorker(bytes, 'source', { timeoutMs: 1 });
    expect(timeout).toMatchObject({ failure: 'worker_deadline', report: null });
    const controller = new AbortController();
    controller.abort();
    expect(await scanInWorker(bytes, 'source', { signal: controller.signal })).toMatchObject({
      failure: 'cancelled_before_import',
      report: null,
    });
  }, 60_000);
  it('distinguishes contradictions, satisfiable constraints and unsupported domains', () => {
    expect(
      solve([
        { variable: 'x', op: 'eq', value: 'a' },
        { variable: 'x', op: 'ne', value: 'a' },
      ]).state,
    ).toBe('infeasible_under_assumptions');
    expect(
      solve([
        { variable: 'x', op: 'ge', value: 3 },
        { variable: 'x', op: 'lt', value: 3 },
      ]).state,
    ).toBe('infeasible_under_assumptions');
    expect(solve([{ variable: 'x', op: 'eq', value: null }]).state).toBe(
      'feasible_under_assumptions',
    );
    expect(solve([{ variable: 'x', op: 'lt', value: 'a' }]).state).toBe('unknown');
    expect(solve([{ variable: 'x', op: 'eq', value: 'a' }], 0).state).toBe('unknown');
  });
  it('keeps uncompilable source incomplete', async () => {
    const ir = await importArtifact(
      fixtureZip([{ name: 'Broken.java', body: 'class Broken { MissingDependency value; }' }]),
      { kind: 'source' },
    );
    expect(ir.methods).toEqual([]);
    expect(analyze(ir).status).toBe('partial');
    expect(ir.unknowns.some((u) => u.startsWith('source_compilation_failed'))).toBe(true);
  });
});
