import { mkdir, rm, readFile, stat } from 'node:fs/promises';
import { dirname, join, resolve, sep } from 'node:path';
import { createWriteStream } from 'node:fs';
import { pipeline } from 'node:stream/promises';
import { Readable, Transform } from 'node:stream';
import { Open } from 'unzipper';
import { request } from 'undici';
import { createHash } from 'node:crypto';
import { ProtectionConfig, type BuildStage } from '@bastion/shared';
import { R8ProtectionEngine, type EngineContext } from '@bastion/protection-engine';
import { getStorage } from '@bastion/storage';
import { AndroidToolchain, sha256File } from './toolchain.js';
import { runSecurityAnalysis } from './run-security-analysis.js';
import type { ApiClient, ClaimedBuild } from './api-client.js';

/**
 * Processes a single claimed build inside a private, per-build workspace that is
 * always destroyed afterwards — no customer source persists on the worker, and
 * no workspace is ever shared between builds or tenants.
 */
export async function processBuild(
  api: ApiClient,
  claimed: Required<ClaimedBuild>,
  opts: { workspaceRoot: string; toolchainEnv: ConstructorParameters<typeof AndroidToolchain>[0] },
): Promise<void> {
  const build = claimed.build!;
  const started = Date.now();
  // Absolute paths throughout: the protection engine spawns external tools
  // (R8, Gradle) with cwd set to the workspace, so every path handed to them
  // must be absolute or it would be resolved against the workspace twice.
  if (!claimed.leaseToken || !/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(claimed.leaseToken)) {
    throw new Error('A valid worker lease is required before creating a workspace.');
  }
  // A timed-out attempt may still be alive. Its cleanup and uploads must never
  // touch a later attempt, even if the API has already reassigned the build.
  const workspaceDir = resolve(opts.workspaceRoot, `build-${build.id}-${claimed.leaseToken}`);
  const artifactName = (name: string) => `attempts/${claimed.leaseToken}/${name}`;
  const inputDir = join(workspaceDir, 'input');
  const outputDir = join(workspaceDir, 'output');

  // Buffered log shipping with fast timer for real-time dashboard display.
  const buffer: Array<{
    stage: string;
    level: 'debug' | 'info' | 'warn' | 'error';
    message: string;
  }> = [];
  const flush = async () => {
    if (buffer.length === 0) return;
    const batch = buffer.splice(0, buffer.length);
    await api.logs(build.id, batch).catch(() => buffer.unshift(...batch));
  };
  const log: EngineContext['log'] = async (stage, level, message) => {
    buffer.push({ stage, level, message });
    if (buffer.length >= 5 || level === 'error' || stage === 'minecraft-server') {
      await flush();
    }
  };
  const logFlushInterval = setInterval(() => void flush(), 500);

  const abortController = new AbortController();
  const heartbeat = setInterval(async () => {
    try {
      const res = await api.heartbeat(build.id);
      if (res?.cancelled) {
        abortController.abort(new Error('Build was cancelled by user.'));
      }
    } catch (error) {
      const status = (error as { statusCode?: number }).statusCode;
      if (status === 401 || status === 403 || status === 404 || status === 409) {
        abortController.abort(new Error('Worker lease is no longer active.'));
      }
    }
  }, 5_000);

  try {
    await mkdir(inputDir, { recursive: true });
    await mkdir(outputDir, { recursive: true });

    // --- fetch + place input (analyzing) -----------------------------------
    await stage(api, build.id, 'analyzing', abortController.signal);
    await log('analyzing', 'info', `Fetching ${claimed.input!.filename}.`);
    const kind = claimed.input!.kind;
    // Legacy uploads can predate basename validation. Never use the supplied
    // name as a filesystem path, including when running on Windows.
    const inputFilename = /^[\p{L}\p{N}_(). -]+\.(zip|jar|aar|apk|aab)$/iu.test(claimed.input!.filename)
      && !/^(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)/i.test(claimed.input!.filename)
      ? claimed.input!.filename
      : `input.${kind}`;
    if (kind === 'zip') {
      const archivePath = join(workspaceDir, inputFilename);
      await downloadTo(claimed.input!.url!, archivePath);
      await verifyInputDigest(archivePath, claimed.input!.sha256);
      await extractZip(archivePath, inputDir);
      await log('analyzing', 'info', 'Android project extracted to isolated workspace.');
    } else if (kind === 'jar' || kind === 'aar') {
      // JVM artifacts go straight into the input dir so R8-direct can find them.
      const dest = join(inputDir, inputFilename);
      await downloadTo(claimed.input!.url!, dest);
      await verifyInputDigest(dest, claimed.input!.sha256);
      await log('analyzing', 'info', `${kind.toUpperCase()} library staged for protection.`);
    } else {
      // apk/aab: staged only; R8 cannot re-process an already-compiled artifact.
      const archivePath = join(workspaceDir, inputFilename);
      await downloadTo(claimed.input!.url!, archivePath);
      await verifyInputDigest(archivePath, claimed.input!.sha256);
      await log('analyzing', 'info', `Prebuilt ${kind.toUpperCase()} staged.`);
    }

    if (abortController.signal.aborted) throw new Error('Build was cancelled by user.');

    const config = ProtectionConfig.parse(build.config_snapshot);
    const licensing = claimed.licensing
      ? {
          ...claimed.licensing,
          signIntegrityPayload: async (payload: string) =>
            (await api.signIntegrity(build.id, claimed.licensing!.keyId, payload)).signature,
          issueWholeJarKey: async () =>
            (await api.issueWholeJarKey(build.id)).keyBase64,
        }
      : null;
    const toolchain = new AndroidToolchain({
      ...opts.toolchainEnv, licensing, requireRealToolchain: build.requires_real_toolchain,
    });
    const engine = new R8ProtectionEngine(toolchain);

    const ctx: EngineContext = {
      workspaceDir,
      inputDir,
      outputDir,
      config,
      seed: build.build_seed ?? undefined,
      log,
      signal: abortController.signal,
    };

    // --- analyze -----------------------------------------------------------
    const analysis = await engine.analyze(ctx);
    if (abortController.signal.aborted) throw new Error('Build was cancelled by user.');

    // --- optimize + protect ------------------------------------------------
    await stage(api, build.id, 'optimizing', abortController.signal);
    await log('optimizing', 'info', 'Optimization configuration prepared.');
    await stage(api, build.id, 'protecting', abortController.signal);
    const outcome = await engine.protect(ctx);
    outcome.warnings.push(...analysis.warnings);
    if (abortController.signal.aborted) throw new Error('Build was cancelled by user.');

    // --- validate ----------------------------------------------------------
    await stage(api, build.id, 'validating', abortController.signal);
    const validation = await engine.validate(ctx, outcome);
    if (!validation.ok) {
      throw Object.assign(new Error('Artifact validation failed.'), {
        code: 'validation_stage_failed',
      });
    }

    // --- package + upload artifacts ----------------------------------------
    await stage(api, build.id, 'packaging', abortController.signal);
    const storage = getStorage();
    const originalName = claimed.input!.filename;
    for (const [kind, path] of Object.entries(outcome.artifacts)) {
      if (!path) continue;
      // Storage key uses the real (unique) output basename; the DISPLAY filename
      // is derived from the uploaded file so downloads are "<original>_protected.<ext>".
      const realBase = path.split(/[\\/]/).pop()!;
      const filename = downloadName(kind, originalName, realBase);
      const key = storage.artifactKey(build.organization_id, build.id, artifactName(realBase));
      const bytes = await readFile(path);
      await storage.putObject('artifacts', key, bytes);
      const sensitive = kind === 'mapping' || kind === 'seeds';
      await api.registerArtifact(build.id, {
        kind,
        filename,
        sizeBytes: (await stat(path)).size,
        sha256: await sha256File(path),
        storageKey: key,
        sensitive,
      });
      await log('packaging', 'info', `Uploaded ${kind} (${filename}).`);
    }

    // --- report ------------------------------------------------------------
    const version = detectVersion(config);
    const report = engine.generateReport({
      buildNumber: build.build_number,
      version,
      config,
      outcome,
      validation,
    });
    if (claimed.licensing && claimed.licensing.enabled) {
      report.licensing = {
        enabled: true,
        signatureAlgorithm: 'Ed25519',
        offlineGraceSeconds: config.wholeJarEncryption.enabled ? 0 : 259200,
        validationMode: config.wholeJarEncryption.enabled
          ? 'online-startup-required' : 'hybrid-offline-grace',
      };
    }
    const reportKey = storage.artifactKey(
      build.organization_id,
      build.id,
      artifactName('protection-report.json'),
    );
    const reportBytes = Buffer.from(JSON.stringify(report, null, 2));
    await storage.putObject('artifacts', reportKey, reportBytes);
    await api.registerArtifact(build.id, {
      kind: 'report',
      filename: 'protection-report.json',
      sizeBytes: reportBytes.length,
      sha256: createHash('sha256').update(reportBytes).digest('hex'),
      storageKey: reportKey,
      sensitive: false,
    });

    // --- security analysis (measure the real artifact) ---------------------
    let securityReport = null;
    try {
      securityReport = await runSecurityAnalysis(outcome, {
        buildId: build.id,
        buildNumber: build.build_number,
        profileName: config.preset,
        config,
      });
      // Attach Minecraft compatibility + load-test to the security report (§23).
      if (securityReport && outcome.minecraft) {
        securityReport.minecraft = outcome.minecraft;
        await log(
          'packaging',
          'info',
          `Minecraft compatibility: load test ${outcome.minecraft.loadTest.status}; ${outcome.minecraft.keptClasses} class(es) kept for compatibility, ${outcome.minecraft.protectedClasses} protected.`,
        );
      }
      if (securityReport) {
        const secKey = storage.artifactKey(build.organization_id, build.id, artifactName('security-report.json'));
        const secBytes = Buffer.from(JSON.stringify(securityReport, null, 2));
        await storage.putObject('artifacts', secKey, secBytes);
        await api.registerArtifact(build.id, {
          kind: 'security_report',
          filename: 'security-report.json',
          sizeBytes: secBytes.length,
          sha256: createHash('sha256').update(secBytes).digest('hex'),
          storageKey: secKey,
          sensitive: false,
        });
        await log(
          'packaging',
          'info',
          `Security analysis: protection score ${securityReport.score.value}/100 (${securityReport.score.band}); ${securityReport.strings.sensitiveRemaining} sensitive string(s) remain.`,
        );
      }
    } catch (err) {
      await log('packaging', 'warn', `Security analysis skipped: ${(err as Error).message}`);
    }

    await log('packaging', 'info', 'Build completed.');
    await flush();
    await api.complete(build.id, {
      status: 'succeeded',
      report,
      securityReport,
      version,
      durationMs: Date.now() - started,
    });
  } catch (err) {
    const e = err as Error & { code?: string };
    if (e.message.includes('cancelled') || abortController.signal.aborted) {
      await log('protecting', 'info', 'Build stopped and cancelled.');
      await flush();
      return;
    }
    await log('protecting', 'error', friendlyError(e));
    await flush();
    await api.complete(build.id, {
      status: 'failed',
      durationMs: Date.now() - started,
      error: { code: e.code ?? 'build_failed', message: friendlyError(e) },
    });
  } finally {
    clearInterval(heartbeat);
    clearInterval(logFlushInterval);
    // Always destroy the workspace — no customer code lingers.
    await rm(workspaceDir, { recursive: true, force: true }).catch(() => {});
  }
}

async function stage(
  api: ApiClient,
  buildId: string,
  s: BuildStage,
  signal?: AbortSignal,
): Promise<void> {
  if (signal?.aborted) throw new Error('Build was cancelled by user.');
  // Do not silently pass a lease rejection (or an unavailable API) at a stage
  // boundary. The worker must establish ownership before publishing results.
  const res = await api.heartbeat(buildId, s);
  if (res?.cancelled) throw new Error('Build was cancelled by user.');
}

/** Network error codes that are transient and worth retrying (not client errors). */
const TRANSIENT_NET_CODES = new Set([
  'ECONNRESET',
  'ETIMEDOUT',
  'ECONNREFUSED',
  'EPIPE',
  'EAI_AGAIN',
  'ENOTFOUND',
  'UND_ERR_SOCKET',
  'UND_ERR_CONNECT_TIMEOUT',
  'UND_ERR_HEADERS_TIMEOUT',
  'UND_ERR_BODY_TIMEOUT',
]);

function netCode(err: unknown): string | undefined {
  const e = err as { code?: string; cause?: { code?: string } };
  return e?.code ?? e?.cause?.code;
}

/**
 * Download `url` to `dest`, retrying transient network failures (e.g. a socket
 * reset — "read ECONNRESET") with exponential backoff. Client errors (4xx other
 * than 429) are NOT retried. Each attempt overwrites `dest`, so a partial file
 * from a reset never corrupts the result.
 */
export async function downloadTo(url: string, dest: string, attempts = 4): Promise<void> {
  const maxBytes = Number(
    process.env.BUILD_MAX_INPUT_BYTES ?? process.env.UPLOAD_MAX_BYTES ?? 256 * 1024 ** 2,
  );
  let lastErr: unknown;
  for (let attempt = 0; attempt < attempts; attempt++) {
    try {
      const res = await request(url, { headersTimeout: 30_000, bodyTimeout: 120_000 });
      if (res.statusCode >= 300) {
        // 5xx / 429 are transient (server-side); other 4xx are permanent.
        const retryable = res.statusCode >= 500 || res.statusCode === 429;
        discardBody(res.body as unknown as Readable);
        throw Object.assign(new Error(`download failed: ${res.statusCode}`), { retryable });
      }
      const declared = Number(res.headers['content-length'] ?? 0);
      if (declared > maxBytes) {
        discardBody(res.body as unknown as Readable);
        throw Object.assign(new Error('Build input exceeds the worker download limit.'), {
          code: 'input_too_large',
        });
      }
      let received = 0;
      const limiter = new Transform({
        transform(chunk, _encoding, callback) {
          const bytes = Buffer.from(chunk as Uint8Array);
          received += bytes.length;
          if (received > maxBytes) {
            callback(
              Object.assign(new Error('Build input exceeds the worker download limit.'), {
                code: 'input_too_large',
              }),
            );
            return;
          }
          callback(null, bytes);
        },
      });
      await pipeline(
        res.body as unknown as Readable,
        limiter,
        createWriteStream(dest, { mode: 0o600 }),
      );
      return;
    } catch (err) {
      lastErr = err;
      const retryable =
        TRANSIENT_NET_CODES.has(netCode(err) ?? '') ||
        (err as { retryable?: boolean }).retryable === true;
      if (!retryable || attempt === attempts - 1) throw err;
      await new Promise((r) => setTimeout(r, 500 * 2 ** attempt)); // 0.5s, 1s, 2s
    }
  }
  throw lastErr;
}

/** Discard a rejected response without an unhandled Undici abort event. */
function discardBody(body: Readable): void {
  body.on('error', () => {
    // The caller already has the actionable HTTP status or size error.
  });
  body.destroy();
}

async function extractZip(archivePath: string, dest: string): Promise<void> {
  const maxEntries = Number(process.env.BUILD_MAX_ARCHIVE_ENTRIES ?? 20_000);
  const maxEntryBytes = Number(process.env.BUILD_MAX_ARCHIVE_ENTRY_BYTES ?? 32 * 1024 ** 2);
  const maxTotalBytes = Number(process.env.BUILD_MAX_ARCHIVE_BYTES ?? 512 * 1024 ** 2);
  const maxRatio = Number(process.env.BUILD_MAX_COMPRESSION_RATIO ?? 200);
  const directory = await Open.file(archivePath);
  if (directory.files.length > maxEntries) {
    throw Object.assign(new Error(`Archive contains more than ${maxEntries} entries.`), {
      code: 'archive_limit_exceeded',
    });
  }

  const root = resolve(dest);
  const seen = new Set<string>();
  let totalBytes = 0;
  for (const entry of directory.files) {
    if (entry.type !== 'File') continue;
    const normalized = entry.path.replace(/\\/g, '/');
    const segments = normalized.split('/');
    if (
      !normalized ||
      normalized.startsWith('/') ||
      /^[A-Za-z]:/.test(normalized) ||
      segments.some((segment) => segment === '..' || segment === '' || segment.includes('\0'))
    ) {
      throw Object.assign(new Error(`Unsafe archive entry path: ${entry.path}`), {
        code: 'archive_path_rejected',
      });
    }
    const target = resolve(root, ...segments);
    if (target !== root && !target.startsWith(root + sep)) {
      throw Object.assign(new Error(`Archive entry escapes workspace: ${entry.path}`), {
        code: 'archive_path_rejected',
      });
    }
    const targetKey = target.toLowerCase();
    if (seen.has(targetKey)) {
      throw Object.assign(new Error(`Duplicate archive entry: ${entry.path}`), {
        code: 'archive_duplicate_entry',
      });
    }
    seen.add(targetKey);

    const declared = entry.uncompressedSize ?? 0;
    const compressed = entry.compressedSize ?? 0;
    if (declared > maxEntryBytes || totalBytes + declared > maxTotalBytes) {
      throw Object.assign(new Error(`Archive extraction limit exceeded by ${entry.path}.`), {
        code: 'archive_limit_exceeded',
      });
    }
    if (compressed > 0 && declared / compressed > maxRatio) {
      throw Object.assign(new Error(`Archive compression ratio is unsafe for ${entry.path}.`), {
        code: 'archive_ratio_rejected',
      });
    }

    await mkdir(dirname(target), { recursive: true });
    let entryBytes = 0;
    const limiter = new Transform({
      transform(chunk, _encoding, callback) {
        const bytes = Buffer.from(chunk as Uint8Array);
        entryBytes += bytes.length;
        totalBytes += bytes.length;
        if (entryBytes > maxEntryBytes || totalBytes > maxTotalBytes) {
          callback(
            Object.assign(new Error(`Archive extraction limit exceeded by ${entry.path}.`), {
              code: 'archive_limit_exceeded',
            }),
          );
          return;
        }
        callback(null, bytes);
      },
    });
    await pipeline(
      entry.stream(),
      limiter,
      createWriteStream(target, { flags: 'wx', mode: 0o600 }),
    );
  }
}

async function verifyInputDigest(path: string, expected: string | null): Promise<void> {
  if (!expected) {
    throw Object.assign(new Error('Upload has no authoritative SHA-256 digest.'), {
      code: 'upload_digest_missing',
    });
  }
  const actual = await sha256File(path);
  if (actual.toLowerCase() !== expected.toLowerCase()) {
    throw Object.assign(
      new Error('Uploaded object changed after analysis; refusing to process it.'),
      {
        code: 'upload_digest_mismatch',
      },
    );
  }
}

/** User-facing download name derived from the uploaded file and artifact kind. */
function downloadName(kind: string, originalFilename: string, realBasename: string): string {
  const base = originalFilename.replace(/\.[^.]+$/, '') || 'artifact';
  const ext = realBasename.includes('.') ? realBasename.slice(realBasename.lastIndexOf('.')) : '';
  if (kind === 'protected_jar' || kind === 'protected_apk' || kind === 'protected_aab') {
    return `${base}_protected${ext}`;
  }
  if (kind === 'mapping') return `${base}_mapping${ext || '.txt'}`;
  return realBasename;
}

function detectVersion(config: ProtectionConfig): string | null {
  void config;
  return null; // Version is read from the manifest during a real Gradle build.
}

function friendlyError(e: Error & { code?: string }): string {
  if (e.code === 'validation_stage_failed') {
    return 'Build failed during validation: the protected artifact did not pass structural checks.';
  }
  return `Build failed: ${e.message}`;
}
