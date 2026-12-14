import { createHash } from 'node:crypto';
import { remoteAegisAnalyze } from '@bastion/aegis';
import {
  analyzeArtifact,
  remoteAnalyze,
  lookupDependencies,
  decryptArtifact,
  ScanInputError,
  type sentinelConfig,
} from '@bastion/sentinel';
export type ClaimedScan = {
  id: string;
  organizationId: string;
  inputKind: 'source' | 'jar' | 'minecraft';
  sha256: string;
  storageKey: string;
  policy: { dependencyLookup: boolean };
  leaseToken: string;
};
export async function processScan(
  scan: ClaimedScan,
  services: {
    api: (path: string, body: unknown) => Promise<any>;
    storage: {
      getObject: (
        bucket: 'uploads',
        key: string,
        max: number,
        signal?: AbortSignal,
      ) => Promise<Buffer>;
    };
    config: ReturnType<typeof sentinelConfig>;
    controller: AbortController;
    cache?: {
      readCache: (key: string) => Promise<unknown | null>;
      writeCache: (key: string, data: unknown) => Promise<void>;
    };
  },
) {
  const { api, storage, config, controller } = services;
  const signal = controller.signal;
  const deadline = setTimeout(
    () => controller.abort(new ScanInputError('scan_timeout')),
    config.timeoutMs,
  );
  let stage = 'ingestion';
  const stages: { name: string; status: string; detail?: string }[] = [];
  const heartbeat = setInterval(() => {
    api(`/internal/sentinel/scans/${scan.id}/heartbeat`, {
      leaseToken: scan.leaseToken,
      stage,
      stages,
    })
      .then((r) => {
        if (!r.active) controller.abort();
      })
      .catch(() => controller.abort());
  }, 10000);
  try {
    const encrypted = await storage.getObject(
      'uploads',
      scan.storageKey,
      config.maxInputBytes + 64,
      signal,
    );
    const bytes = decryptArtifact(
      encrypted,
      config.encryptionKey,
      `${scan.organizationId}/${scan.id}`,
    );
    if (createHash('sha256').update(bytes).digest('hex') !== scan.sha256)
      throw new ScanInputError('digest_mismatch');
    const progress = async (
      name: string,
      status: 'running' | 'complete' | 'partial',
      detail?: string,
    ) => {
      stage = name;
      const old = stages.find((s) => s.name === name);
      if (old) {
        old.status = status;
        old.detail = detail;
      } else stages.push({ name, status, detail });
      const response = await api(`/internal/sentinel/scans/${scan.id}/heartbeat`, {
        leaseToken: scan.leaseToken,
        stage,
        stages,
      });
      if (!response.active) throw new ScanInputError('scan_cancelled');
    };
    const report = process.env.SENTINEL_AEGIS_RUNNER_URL
      ? await remoteAegisAnalyze(
          bytes,
          scan.inputKind,
          { tenantId: scan.organizationId, scanId: scan.id },
          signal,
        )
      : process.env.SENTINEL_PARSER_URL
        ? await remoteAnalyze(
            bytes,
            scan.inputKind,
            config,
            AbortSignal.any([signal, AbortSignal.timeout(config.timeoutMs)]),
          )
        : await analyzeArtifact(bytes, scan.inputKind, {
            config,
            signal,
            dependencyLookup: scan.policy.dependencyLookup,
            progress,
            dependencyCache: services.cache,
          });
    if (process.env.SENTINEL_PARSER_URL || process.env.SENTINEL_AEGIS_RUNNER_URL) {
      stage = 'dependencies';
      await progress(stage, 'running');
      try {
        report.findings.push(
          ...(await lookupDependencies(report.dependencies, {
            enabled: scan.policy.dependencyLookup,
            signal: AbortSignal.any([signal, AbortSignal.timeout(30000)]),
            ...services.cache,
          })),
        );
      } catch {
        report.limitations.push(
          'Dependency lookup budget was exhausted. Static findings remain available.',
        );
        for (const dependency of report.dependencies)
          if (dependency.lookupStatus === 'pending') dependency.lookupStatus = 'unavailable';
      }
      const dependencyStage = report.stages.find((s) => s.name === 'dependencies');
      if (dependencyStage)
        dependencyStage.status = report.dependencies.some((d) => d.lookupStatus === 'unavailable')
          ? 'partial'
          : 'complete';
    }
    signal.throwIfAborted();
    await api(`/internal/sentinel/scans/${scan.id}/result`, {
      leaseToken: scan.leaseToken,
      report,
    });
    return { status: 'succeeded', findings: report.findings.length };
  } catch (error) {
    const code =
      error instanceof ScanInputError
        ? error.code
        : signal.aborted
          ? signal.reason instanceof ScanInputError
            ? signal.reason.code
            : 'scan_cancelled'
          : 'analysis_failed';
    await api(`/internal/sentinel/scans/${scan.id}/result`, {
      leaseToken: scan.leaseToken,
      errorCode: code,
    }).catch(() => {});
    return { status: 'failed', code };
  } finally {
    clearTimeout(deadline);
    clearInterval(heartbeat);
  }
}
