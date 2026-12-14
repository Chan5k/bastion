import { createHash } from 'node:crypto';
import { execFile } from 'node:child_process';
import { mkdtemp, writeFile, rm, access } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, delimiter, resolve } from 'node:path';
import { promisify } from 'node:util';
import { load, FAILSAFE_SCHEMA } from 'js-yaml';
import { z } from 'zod';
import { readArchive, ScanInputError } from './archive.js';
import { sentinelConfig } from './config.js';
import {
  Report,
  Finding,
  Method,
  ClassInfo,
  type SentinelReport,
  type SentinelFinding,
} from './model.js';
import { identifyDependencies, lookupDependencies } from './dependencies.js';
import { hasSecret, hasCredentialAssignment, redact } from './redact.js';
import { bastionReach, bastionVerify } from './engines.js';

const run = promisify(execFile);
export async function analyzeArtifact(
  input: Buffer,
  declaredKind: 'source' | 'jar' | 'minecraft',
  options: {
    config?: ReturnType<typeof sentinelConfig>;
    signal?: AbortSignal;
    progress?: (
      stage: string,
      status: 'running' | 'complete' | 'partial',
      detail?: string,
    ) => Promise<void>;
    dependencyLookup?: boolean;
    dependencyCache?: {
      readCache: (key: string) => Promise<unknown | null>;
      writeCache: (key: string, value: unknown) => Promise<void>;
    };
  } = {},
): Promise<SentinelReport> {
  const config = options.config ?? sentinelConfig();
  options = {
    ...options,
    signal: options.signal
      ? AbortSignal.any([options.signal, AbortSignal.timeout(config.timeoutMs)])
      : AbortSignal.timeout(config.timeoutMs),
  };
  const report: SentinelReport = {
    schemaVersion: '1.0',
    toolVersion: '0.1.0',
    sha256: createHash('sha256').update(input).digest('hex'),
    inputKind: declaredKind,
    formats: [],
    coverage: { entries: 0, sourceFiles: 0, classes: 0, methods: 0, failedFiles: 0 },
    stages: [],
    findings: [],
    dependencies: [],
    methods: [],
    classIndex: [],
    limitations: [],
    ai: { status: 'disabled', investigations: [] },
  };
  const stage = async (
    name: string,
    status: 'running' | 'complete' | 'partial',
    detail?: string,
  ) => {
    const old = report.stages.find((s) => s.name === name);
    if (old) {
      old.status = status;
      old.detail = detail;
    } else report.stages.push({ name, status, detail });
    await options.progress?.(name, status, detail);
  };
  await stage('archive-validation', 'running');
  const entries = await readArchive(input, config, options.signal);
  report.coverage.entries = entries.length;
  await stage('archive-validation', 'complete');
  await stage('identification', 'running');
  const source = entries.filter((e) => e.path.endsWith('.java'));
  const classes = entries.filter(
    (e) => e.path.endsWith('.class') && !e.path.endsWith('module-info.class'),
  );
  const plugin = entries.find((e) => /^(?:plugin.yml|paper-plugin.yml)$/.test(e.path));
  if (declaredKind === 'source' && !source.length) throw new ScanInputError('no_java_source');
  if (declaredKind !== 'source' && !classes.length) throw new ScanInputError('no_java_classes');
  if (declaredKind === 'minecraft' && !plugin)
    throw new ScanInputError('plugin_descriptor_missing');
  report.formats.push(source.length ? 'java-source' : 'standard-jar');
  if (entries.some((e) => e.path.startsWith('BOOT-INF/'))) report.formats.push('spring-boot');
  if (entries.some((e) => e.path.includes('!/'))) report.formats.push('nested-dependencies');
  if (
    entries.some(
      (e) =>
        /META-INF\/MANIFEST.MF$/i.test(e.path) && /Main-Class:/i.test(e.bytes.toString('utf8')),
    )
  )
    report.formats.push('executable-jar');
  if (plugin) {
    let data: Record<string, unknown>;
    try {
      const value = load(plugin.bytes.toString('utf8'), { schema: FAILSAFE_SCHEMA });
      if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error();
      data = value as Record<string, unknown>;
    } catch {
      throw new ScanInputError('invalid_plugin_descriptor');
    }
    const scalar = (name: string) =>
      typeof data[name] === 'string' ? redact((data[name] as string).slice(0, 500)) : null;
    const keys = (name: string) =>
      data[name] && typeof data[name] === 'object' && !Array.isArray(data[name])
        ? Object.keys(data[name] as object).slice(0, 1000)
        : [];
    report.plugin = {
      name: scalar('name'),
      version: scalar('version'),
      main: scalar('main'),
      apiVersion: scalar('api-version'),
      commands: keys('commands'),
      permissions: keys('permissions'),
    };
    report.formats.push(
      plugin.path === 'paper-plugin.yml' ? 'paper-plugin' : 'bukkit-spigot-plugin',
    );
    if (declaredKind !== 'source') report.inputKind = 'minecraft';
  }
  await stage('identification', 'complete');
  await stage('parsing', 'running');
  const home = await mkdtemp(join(tmpdir(), 'bastion-sentinel-'));
  try {
    const manifest: string[] = [];
    for (const [i, entry] of [...source, ...classes].entries()) {
      options.signal?.throwIfAborted();
      const kind = entry.path.endsWith('.class') ? 'class' : 'source';
      const path = join(home, `entry-${i}.${kind === 'class' ? 'class' : 'java'}`);
      await writeFile(path, entry.bytes, { mode: 0o600, flag: 'wx' });
      manifest.push(
        [
          kind,
          Buffer.from(entry.path).toString('base64'),
          Buffer.from(path).toString('base64'),
        ].join('\t'),
      );
    }
    const manifestPath = join(home, 'manifest.txt');
    await writeFile(manifestPath, manifest.join('\n'), { mode: 0o600 });
    const tool = join(config.toolHome, 'sentinel-analyzer.jar');
    await access(tool);
    const asm = process.env.SENTINEL_ASM_HOME ?? join(config.toolHome, 'lib', '*');
    const java = process.env.JAVA_HOME
      ? join(process.env.JAVA_HOME, 'bin', process.platform === 'win32' ? 'java.exe' : 'java')
      : 'java';
    const javaArgs = [
      '-Xmx512m',
      '-XX:MaxMetaspaceSize=192m',
      '-cp',
      [tool, asm].join(delimiter),
      'bastion.sentinel.Main',
      manifestPath,
    ];
    let executable = java,
      args = javaArgs;
    const sandbox =
      process.env.SENTINEL_ANALYZER_SANDBOX ??
      (process.env.NODE_ENV === 'production' ? 'bwrap' : 'development');
    if (sandbox === 'bwrap') {
      if (process.platform !== 'linux') throw new ScanInputError('sandbox_linux_required');
      executable = 'bwrap';
      args = [
        '--unshare-all',
        '--die-with-parent',
        '--new-session',
        '--ro-bind',
        '/usr',
        '/usr',
        '--ro-bind',
        '/lib',
        '/lib',
        '--proc',
        '/proc',
        '--dev',
        '/dev',
        '--tmpfs',
        '/tmp',
      ];
      for (const path of ['/lib64', '/etc/ld.so.cache', '/etc/alternatives']) {
        try {
          await access(path);
          args.push('--ro-bind', path, path);
        } catch {}
      }
      if (process.env.JAVA_HOME && !process.env.JAVA_HOME.startsWith('/usr/'))
        args.push('--ro-bind', process.env.JAVA_HOME, process.env.JAVA_HOME);
      const asmHome = resolve(asm.replace(/[\\/]\*$/, ''));
      args.push(
        '--ro-bind',
        config.toolHome,
        config.toolHome,
        '--ro-bind',
        asmHome,
        asmHome,
        '--ro-bind',
        home,
        home,
        '--chdir',
        home,
        '--',
        java,
        ...javaArgs,
      );
    } else if (sandbox === 'container') {
      if (
        process.env.SENTINEL_PARSER_SERVICE !== 'true' ||
        [
          'DATABASE_URL',
          'GEMINI_API_KEY',
          'S3_SECRET_ACCESS_KEY',
          'SENTINEL_WORKER_API_TOKEN',
        ].some((name) => process.env[name])
      )
        throw new ScanInputError('credential_free_parser_required');
    } else if (sandbox !== 'development' || process.env.NODE_ENV === 'production')
      throw new ScanInputError('isolated_analyzer_required');
    const output = await run(executable, args, {
      timeout: config.timeoutMs,
      maxBuffer: 48 * 1024 ** 2,
      windowsHide: true,
      signal: options.signal,
      env: {
        PATH: process.env.PATH,
        TEMP: home,
        TMP: home,
        LANG: 'C.UTF-8',
        ...(process.env.SystemRoot ? { SystemRoot: process.env.SystemRoot } : {}),
      },
    });
    const parsed = z
      .object({
        findings: z.array(Finding).max(4000),
        methods: z.array(Method).max(10000),
        classIndex: z.array(ClassInfo).max(10000),
        classes: z.number().int(),
        sourceFiles: z.number().int(),
        methodCount: z.number().int(),
        failedFiles: z.number().int(),
        limitations: z.array(z.string()).max(200),
      })
      .parse(JSON.parse(output.stdout));
    report.findings = parsed.findings;
    report.methods = parsed.methods;
    report.coverage = {
      ...report.coverage,
      classes: parsed.classes,
      sourceFiles: parsed.sourceFiles,
      methods: parsed.methodCount,
      failedFiles: parsed.failedFiles,
    };
    report.limitations.push(...parsed.limitations);
    report.classIndex = parsed.classIndex;
  } finally {
    await rm(home, { recursive: true, force: true, maxRetries: 3 });
  }
  await stage('parsing', report.coverage.failedFiles ? 'partial' : 'complete');
  await stage('static-analysis', 'running');
  for (const entry of entries) {
    if (entry.bytes.length > 1024 ** 2 || /\.(class|jar|zip)$/i.test(entry.path)) continue;
    const text = entry.bytes.toString('utf8');
    if (
      hasSecret(text) ||
      (/\.(?:properties|yml|yaml|json|cfg)$/i.test(entry.path) && hasCredentialAssignment(text))
    ) {
      const id = createHash('sha256')
        .update(entry.path + 'resource-secret')
        .digest('hex')
        .slice(0, 24);
      report.findings.push({
        id,
        rule: 'resource-secret',
        cwe: 'CWE-798',
        title: 'Credential pattern in resource',
        severity: 'high',
        confidence: hasSecret(text) ? 'high' : 'medium',
        verification: 'observed',
        source: 'resource',
        status: 'open',
        description:
          'A resource contains a credential-like assignment or known token/private-key pattern. The value is withheld; verify whether it is an active credential.',
        remediation:
          'Remove and rotate the credential, and load secrets from a controlled secret manager.',
        evidence: [
          {
            id: id + '-e',
            file: entry.path,
            summary: 'Credential candidate detected; content withheld.',
            sources: [],
          },
        ],
      });
    }
  }
  await stage('static-analysis', 'complete');
  await stage('graph-reachability', 'running');
  const byKey = new Map(report.methods.map((m) => [m.className + '.' + m.name + m.descriptor, m]));
  const pending = report.methods.filter((m) => m.entrypoint);
  let visited = 0;
  while (pending.length && visited++ < 20000) {
    const method = pending.pop()!;
    if (method.reachable) continue;
    method.reachable = true;
    for (const call of method.calls) {
      const target = byKey.get(call);
      if (target && !target.reachable) pending.push(target);
    }
  }
  await stage('graph-reachability', 'complete');
  await stage('dependencies', 'running');
  report.dependencies = identifyDependencies(entries);
  report.findings.push(
    ...(await lookupDependencies(report.dependencies, {
      enabled: options.dependencyLookup !== false,
      signal: options.signal,
      ...options.dependencyCache,
    })),
  );
  if (report.dependencies.some((d) => d.lookupStatus === 'unavailable'))
    report.limitations.push(
      'Some dependency vulnerability lookups were unavailable; dependency coverage is partial.',
    );
  if (!report.dependencies.length)
    report.limitations.push(
      'No exact dependency coordinates/versions were identified. Shaded or metadata-free libraries may be missed.',
    );
  await stage(
    'dependencies',
    report.dependencies.some((d) => d.lookupStatus === 'unavailable') ? 'partial' : 'complete',
  );
  await stage('evidence-correlation', 'running');
  const correlated = new Map<string, SentinelFinding>();
  for (const finding of report.findings) {
    const first = finding.evidence[0]!;
    const key = JSON.stringify([
      finding.rule,
      first.className,
      first.method,
      first.descriptor,
      first.file,
      first.instruction,
      first.line,
    ]);
    finding.id = createHash('sha256').update(key).digest('hex').slice(0, 32);
    for (const [i, evidence] of finding.evidence.entries()) evidence.id = `${finding.id}-${i}`;
    if (!correlated.has(key)) correlated.set(key, finding);
  }
  report.findings = [...correlated.values()].slice(0, 5000);
  await stage('evidence-correlation', 'complete');
  bastionReach(report.methods);
  bastionVerify(report.findings, new Set(entries.map((e) => e.path)), report.methods);
  report.limitations.push(
    'Static analysis is conservative and primarily intraprocedural. Fields, reflection, dynamic loading, external calls and framework dispatch can hide or overapproximate flows. Reachability follows recorded exact bytecode call edges; it is not proof of exploitability.',
    'Source analysis uses JDK syntax trees without type attribution or dependency resolution. Owner inference, branches, aliases and delegated authorization are incomplete. Reports require review; unsupported syntax is reported as partial.',
    'XML/YAML hardening detection is heuristic; the presence of a configuration string is not proof of a correctly configured parser. No application code or uploaded build scripts are executed.',
    'Hardcoded-secret pattern detection is incomplete. Original string contents are withheld from bytecode views and credential evidence; class and method names remain visible.',
    'No claim of complete coverage, interprocedural taint, full obfuscated-code analysis or confirmed exploitability is made. Zero findings is not a guarantee of security.',
  );
  if (
    report.methods.some((m) => m.instructions.length >= 2000) ||
    report.methods.reduce((n, m) => n + m.instructions.length, 0) >= 100000
  )
    report.limitations.push(
      'Bytecode viewer instruction limits were reached; displayed instruction coverage is partial.',
    );
  await stage('report', 'complete');
  return Report.parse(JSON.parse(redact(JSON.stringify(report))));
}
