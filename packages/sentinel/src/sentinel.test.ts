import { describe, it, expect, vi } from 'vitest';
import { mkdtemp, writeFile, readFile, rm, access } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { promisify } from 'node:util';
import { execFile } from 'node:child_process';
import { fixtureZip } from './test-zip.js';
import {
  sentinelConfig,
  encryptArtifact,
  decryptArtifact,
  readArchive,
  analyzeArtifact,
  identifyDependencies,
  lookupDependencies,
  toSarif,
  validateInvestigations,
  investigationContext,
  GeminiProvider,
} from './index.js';
const config = () => sentinelConfig({ SENTINEL_ENABLED: 'false', SENTINEL_AI_ENABLED: 'false' });
const run = promisify(execFile);
describe('Sentinel ingestion and encryption', () => {
  it('binds ciphertext to tenant and scan, rejects modification and wrong key', () => {
    const key = Buffer.alloc(32, 9).toString('base64');
    const input = Buffer.from('private code');
    const cipher = encryptArtifact(input, key, 'org-a/scan-a');
    expect(decryptArtifact(cipher, key, 'org-a/scan-a')).toEqual(input);
    expect(() => decryptArtifact(cipher, key, 'org-b/scan-a')).toThrow();
    cipher[35] = cipher[35]! ^ 1;
    expect(() => decryptArtifact(cipher, key, 'org-a/scan-a')).toThrow();
  });
  it.each(['../x.java', '/x.java', 'C:\\x.java', 'a/./x.java', 'a//x.java', 'x\u0000.java'])(
    'rejects unsafe archive path %s',
    async (name) => {
      await expect(readArchive(fixtureZip([{ name, body: 'x' }]), config())).rejects.toMatchObject({
        code: 'unsafe_archive_path',
      });
    },
  );
  it('rejects case collisions, symlinks, encrypted archives and empty ZIPs', async () => {
    await expect(
      readArchive(
        fixtureZip([
          { name: 'A.java', body: 'a' },
          { name: 'a.java', body: 'b' },
        ]),
        config(),
      ),
    ).rejects.toMatchObject({ code: 'duplicate_archive_path' });
    await expect(
      readArchive(fixtureZip([{ name: 'link', body: '../../secret', mode: 0xa1ff }]), config()),
    ).rejects.toMatchObject({ code: 'archive_link_or_special_file' });
    await expect(
      readArchive(fixtureZip([{ name: 'A.java', body: 'x', flags: 1 }]), config()),
    ).rejects.toMatchObject({ code: 'encrypted_archive' });
    await expect(readArchive(fixtureZip([]), config())).rejects.toMatchObject({
      code: 'empty_archive',
    });
  });
  it('enforces ratio, cumulative expansion, depth, counts and cancellation', async () => {
    const bomb = fixtureZip([{ name: 'a.java', body: 'a'.repeat(100000) }]);
    await expect(readArchive(bomb, config())).rejects.toMatchObject({
      code: 'archive_ratio_limit',
    });
    const nested = fixtureZip([
      { name: 'inner.jar', body: fixtureZip([{ name: 'A.class', body: '123456789' }]) },
    ]);
    await expect(readArchive(nested, { ...config(), maxDepth: 0 })).rejects.toMatchObject({
      code: 'nested_depth_limit',
    });
    await expect(readArchive(nested, { ...config(), maxExpandedBytes: 10 })).rejects.toMatchObject({
      code: 'archive_expansion_limit',
    });
    await expect(readArchive(nested, { ...config(), maxEntries: 1 })).rejects.toMatchObject({
      code: 'archive_entry_limit',
    });
    const controller = new AbortController();
    controller.abort();
    await expect(readArchive(nested, config(), controller.signal)).rejects.toThrow();
  });
});
describe('real Java analysis', () => {
  it('covers SSRF, deserialization, XML, reflection, TLS identity and Minecraft authorization context', async () => {
    const code = `import javax.servlet.http.HttpServletRequest; import java.net.URL; import java.io.ObjectInputStream; import javax.xml.parsers.*; import javax.net.ssl.*; import org.bukkit.Bukkit;
      class Rules implements HostnameVerifier { public boolean verify(String host, SSLSession session) { return true; }
      void f(HttpServletRequest request) throws Exception { String input=request.getParameter("x"); new URL(input).openConnection(); new ObjectInputStream(request.getInputStream()).readObject(); DocumentBuilder parser=DocumentBuilderFactory.newInstance().newDocumentBuilder(); parser.parse(request.getInputStream()); Class.forName(input); java.io.File.createTempFile("abc","tmp"); }
      boolean onCommand(Object sender,Object command,String label,String[] args) { Bukkit.dispatchCommand(sender,String.join(" ",args)); return true; }
      void safeXml(HttpServletRequest request) throws Exception { DocumentBuilderFactory factory=DocumentBuilderFactory.newInstance(); factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl",true); DocumentBuilder safe=factory.newDocumentBuilder(); safe.parse(request.getInputStream()); }
      void fakeHardening(HttpServletRequest request) throws Exception { String ignored="SafeConstructor"; DocumentBuilder unsafe=DocumentBuilderFactory.newInstance().newDocumentBuilder(); unsafe.parse(request.getInputStream()); }
      }`;
    const report = await analyzeArtifact(
      fixtureZip([{ name: 'Rules.java', body: code }]),
      'source',
      { config: config(), dependencyLookup: false },
    );
    expect(report.findings.map((f) => f.rule)).toEqual(
      expect.arrayContaining([
        'ssrf',
        'xxe',
        'dynamic-loading',
        'tls-identity-bypass',
        'minecraft-command-authorization',
        'minecraft-command-input',
        'unsafe-temp-file',
      ]),
    );
    expect(
      report.findings.some((f) => f.rule === 'xxe' && f.evidence[0]?.method === 'safeXml'),
    ).toBe(false);
    expect(
      report.findings.some((f) => f.rule === 'xxe' && f.evidence[0]?.method === 'fakeHardening'),
    ).toBe(true);
  }, 30000);
  it('parses Java AST, tracks request input to SQL/command/path sinks, suppresses bound SQL', async () => {
    const code = `import javax.servlet.http.HttpServletRequest; import java.sql.*; import java.nio.file.*; import java.security.*;
      class Vulnerable { void run(HttpServletRequest request,Statement st,Connection conn) throws Exception {
      String input=request.getParameter("x"); st.executeQuery("SELECT * FROM users WHERE name='"+input+"'");
      Runtime.getRuntime().exec(input); Paths.get("/data",input); MessageDigest.getInstance("MD5");
      PreparedStatement safe=conn.prepareStatement("SELECT * FROM users WHERE name=?");safe.setString(1,input);safe.executeQuery(); } }`;
    const report = await analyzeArtifact(
      fixtureZip([{ name: 'Vulnerable.java', body: code }]),
      'source',
      { config: config(), dependencyLookup: false },
    );
    expect(report.coverage.sourceFiles).toBe(1);
    expect(report.coverage.failedFiles).toBe(0);
    expect(report.findings.map((f) => f.rule)).toEqual(
      expect.arrayContaining([
        'sql-injection',
        'command-injection',
        'path-traversal',
        'weak-crypto',
      ]),
    );
    expect(report.findings.filter((f) => f.rule === 'sql-injection')).toHaveLength(1);
    expect(
      report.findings.find((f) => f.rule === 'sql-injection')?.evidence[0]?.line,
    ).toBeGreaterThan(0);
    expect(report.methods[0]?.instructions).toEqual([]);
    expect(toSarif(report).runs[0]!.results.length).toBe(report.findings.length);
  }, 30000);
  it('analyzes real compiled plugin bytecode without executing its static initializer', async () => {
    const root = await mkdtemp(join(tmpdir(), 'sentinel-test-'));
    const marker = join(root, 'executed.txt');
    try {
      await writeFile(
        join(root, 'Demo.java'),
        `import java.security.MessageDigest; class Demo { static { try { java.nio.file.Files.writeString(java.nio.file.Path.of("${marker.replaceAll('\\', '\\\\')}"),"executed"); }catch(Exception e){} } public static void main(String[] args) throws Exception { onCommand(args); } public static void onCommand(String[] args) throws Exception { Runtime.getRuntime().exec(args[0]); MessageDigest.getInstance("MD5"); } }`,
      );
      await run('javac', ['--release', '17', join(root, 'Demo.java')]);
      const compiled = await readFile(join(root, 'Demo.class'));
      const nested = fixtureZip([
        {
          name: 'META-INF/maven/org.example/library/pom.properties',
          body: 'groupId=org.example\nartifactId=library\nversion=1.2.3',
        },
      ]);
      const jar = fixtureZip([
        { name: 'Demo.class', body: compiled },
        {
          name: 'plugin.yml',
          body: 'name: Demo\nversion: 1.0\nmain: Demo\napi-version: 1.20\ncommands:\n  demo:\n    description: A command\npermissions:\n  demo.use:\n    default: op\n',
        },
        { name: 'BOOT-INF/lib/library.jar', body: nested },
      ]);
      const report = await analyzeArtifact(jar, 'minecraft', {
        config: config(),
        dependencyLookup: false,
      });
      expect(report.plugin?.commands).toContain('demo');
      expect(report.formats).toContain('spring-boot');
      expect(report.dependencies[0]?.version).toBe('1.2.3');
      expect(report.findings.map((f) => f.rule)).toEqual(
        expect.arrayContaining(['command-injection', 'weak-crypto']),
      );
      expect(
        report.methods.some((m) => m.instructions.some((i) => i.opcode === 'INVOKEVIRTUAL')),
      ).toBe(true);
      expect(report.methods.find((m) => m.name === 'onCommand')?.reachable).toBe(true);
      await expect(access(marker)).rejects.toThrow();
      const broken = Buffer.from(compiled);
      broken.writeUInt16BE(65535, 6);
      const partial = await analyzeArtifact(
        fixtureZip([{ name: 'Demo.class', body: broken }]),
        'jar',
        { config: config(), dependencyLookup: false },
      );
      expect(partial.coverage.failedFiles).toBe(1);
      expect(partial.stages.find((s) => s.name === 'parsing')?.status).toBe('partial');
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  }, 30000);
  it('rejects false classifications and returns explicit parse failures', async () => {
    const zip = fixtureZip([{ name: 'A.java', body: 'class A { invalid java' }]);
    await expect(analyzeArtifact(zip, 'jar', { config: config() })).rejects.toMatchObject({
      code: 'no_java_classes',
    });
    const report = await analyzeArtifact(zip, 'source', {
      config: config(),
      dependencyLookup: false,
    });
    expect(report.coverage.failedFiles).toBeGreaterThan(0);
  }, 30000);
});
describe('dependency and hosted AI contracts', () => {
  it('bounds Gemini 3 thinking without deprecated sampling overrides', async () => {
    let sent: any;
    const provider = new GeminiProvider(
      'test-key',
      'gemini-3.8-flash',
      vi.fn(async (_url, init) => {
        sent = JSON.parse(String(init?.body));
        return new Response(
          JSON.stringify({
            candidates: [{ content: { parts: [{ text: '{"investigations":[]}' }] } }],
            usageMetadata: { totalTokenCount: 10 },
          }),
        );
      }) as typeof fetch,
    );
    await provider.investigate({ findings: [] });
    expect(sent.generationConfig.thinkingConfig.thinkingLevel).toBe('LOW');
    expect(sent.generationConfig.temperature).toBeUndefined();
    expect(sent.generationConfig.maxOutputTokens).toBe(4096);
  });
  it.each([
    [503, 'provider_temporarily_unavailable', true],
    [500, 'provider_temporarily_unavailable', true],
    [401, 'provider_authentication_failed', false],
    [404, 'provider_model_unavailable', false],
    [400, 'provider_request_rejected', false],
  ])(
    'classifies provider HTTP %i without leaking response content',
    async (status, code, retryable) => {
      const provider = new GeminiProvider(
        'test-key',
        'test-model',
        vi.fn(
          async () => new Response('sensitive response', { status: status as number }),
        ) as typeof fetch,
      );
      await expect(provider.investigate({})).rejects.toMatchObject({
        code,
        retryable,
        httpStatus: status,
      });
    },
  );
  it('allows explicitly restricted local test processing but rejects free-tier production or unapproved processing', () => {
    const env = {
      NODE_ENV: 'development',
      SENTINEL_AI_ENABLED: 'true',
      GEMINI_API_KEY: 'test-key',
      SENTINEL_AI_PUBLIC_TEST_ONLY: 'true',
    };
    expect(sentinelConfig(env)).toMatchObject({
      aiEnabled: true,
      aiPublicTestOnly: true,
      aiPaidTerms: false,
    });
    expect(() => sentinelConfig({ ...env, NODE_ENV: 'production' })).toThrow(
      'restricted to local development',
    );
    expect(() => sentinelConfig({ ...env, SENTINEL_AI_PUBLIC_TEST_ONLY: 'false' })).toThrow(
      'approved paid terms',
    );
    expect(
      sentinelConfig({
        ...env,
        SENTINEL_AI_PUBLIC_TEST_ONLY: 'false',
        SENTINEL_AI_PAID_PROCESSING_APPROVED: 'true',
        NODE_ENV: 'production',
      }),
    ).toMatchObject({ aiEnabled: true, aiPaidTerms: true });
  });
  it('requires literal dependency coordinates and distinguishes advisory matching from reachability', async () => {
    const deps = identifyDependencies([
      {
        path: 'pom.xml',
        bytes: Buffer.from(
          '<dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>${revision}</version></dependency></dependencies>',
        ),
      },
      {
        path: 'META-INF/maven/g/a/pom.properties',
        bytes: Buffer.from('groupId=g\nartifactId=a\nversion=1.0'),
      },
    ]);
    expect(deps).toHaveLength(1);
    const findings = await lookupDependencies(deps, {
      enabled: true,
      fetcher: vi.fn(
        async () => new Response(JSON.stringify({ vulns: [{ id: 'TEST-2026-1' }] })),
      ) as typeof fetch,
    });
    expect(findings[0]?.verification).toBe('review_required');
    expect(deps[0]?.reachable).toBe('unknown');
    await lookupDependencies(deps, {
      enabled: true,
      fetcher: vi.fn(async () => new Response('', { status: 503 })) as typeof fetch,
    });
    expect(deps[0]?.lookupStatus).toBe('unavailable');
  });
  it('rejects invented evidence and bounded/redacted context', async () => {
    const report = await analyzeArtifact(
      fixtureZip([
        {
          name: 'A.java',
          body: 'import java.security.*; class A { void f() throws Exception { MessageDigest.getInstance("MD5"); } }',
        },
      ]),
      'source',
      { config: config(), dependencyLookup: false },
    );
    const f = report.findings[0]!,
      e = f.evidence[0]!;
    const item = {
      findingId: f.id,
      cwe: f.cwe,
      description: 'review',
      file: e.file,
      method: e.method ?? null,
      evidenceIds: [e.id],
      impact: 'context dependent',
      preconditions: [],
      confidence: 'medium',
      verificationStatus: 'ai_assisted_review',
      remediation: 'replace',
      validationTests: [],
    };
    expect(validateInvestigations({ investigations: [item] }, report)).toHaveLength(1);
    expect(() =>
      validateInvestigations({ investigations: [{ ...item, file: 'invented.java' }] }, report),
    ).toThrow();
    expect(() =>
      validateInvestigations({ investigations: [{ ...item, evidenceIds: ['invented'] }] }, report),
    ).toThrow();
    expect(JSON.stringify(investigationContext(report, 24000)).length).toBeLessThanOrEqual(24000);
    const provider = new GeminiProvider(
      'test-key',
      'configurable-model',
      vi.fn(
        async () => new Response('{}', { status: 429, headers: { 'retry-after': '123' } }),
      ) as typeof fetch,
    );
    await expect(provider.investigate({})).rejects.toMatchObject({
      code: 'provider_quota',
      retryable: true,
      retryAfterSeconds: 123,
    });
  }, 30000);
});
