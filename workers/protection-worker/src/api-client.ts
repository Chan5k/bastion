import { request } from 'undici';

/**
 * Thin client for the API's internal worker surface. This is the ONLY way the
 * worker talks to the platform — it never touches the database directly, which
 * is what keeps the worker independently replaceable and the blast radius small.
 */
export interface ClaimedInput {
  url: string | null;
  kind: 'zip' | 'apk' | 'aab' | 'jar' | 'aar';
  filename: string;
  sha256: string | null;
}

export interface ClaimedBuild {
  leaseToken?: string | null;
  build: {
    id: string;
    build_number: number;
    organization_id: string;
    project_id: string;
    config_snapshot: unknown;
    output_format: string;
    env: string;
    build_seed?: string | null;
    requires_real_toolchain?: boolean;
  } | null;
  input: ClaimedInput | null;
  licensing?: {
    enabled: boolean;
    licenseId: string;
    licenseKey: string;
    keyId: string;
    publicKeyRaw: string;
    token: string;
    validationUrl: string;
  } | null;
}

export class ApiClient {
  private readonly leases = new Map<string, string>();
  constructor(
    private readonly baseUrl: string,
    private readonly token: string,
  ) {}

  private async post<T>(path: string, body: unknown): Promise<T> {
    const res = await request(`${this.baseUrl}${path}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${this.token}` },
      body: JSON.stringify(body),
      headersTimeout: 30_000,
      bodyTimeout: 120_000,
    });
    if (res.statusCode >= 300) {
      const text = await res.body.text();
      // Attach the status so callers can branch (e.g. shrink an oversized body).
      throw Object.assign(new Error(`POST ${path} → ${res.statusCode}: ${text}`), { statusCode: res.statusCode });
    }
    return (await res.body.json()) as T;
  }

  /** Transient socket errors worth a quick retry (the request likely never landed). */
  private static readonly TRANSIENT = new Set([
    'ECONNRESET', 'ETIMEDOUT', 'ECONNREFUSED', 'EPIPE', 'EAI_AGAIN',
    'UND_ERR_SOCKET', 'UND_ERR_CONNECT_TIMEOUT', 'UND_ERR_HEADERS_TIMEOUT', 'UND_ERR_BODY_TIMEOUT',
  ]);

  /** post() with exponential-backoff retry on transient NETWORK errors only. */
  private async postRetrying<T>(path: string, body: unknown, attempts = 4): Promise<T> {
    let lastErr: unknown;
    for (let i = 0; i < attempts; i++) {
      try {
        return await this.post<T>(path, body);
      } catch (err) {
        lastErr = err;
        const e = err as { code?: string; cause?: { code?: string }; statusCode?: number };
        const code = e.code ?? e.cause?.code;
        // HTTP responses (statusCode set) are NOT retried here — the caller decides.
        if (e.statusCode !== undefined || !code || !ApiClient.TRANSIENT.has(code) || i === attempts - 1) throw err;
        await new Promise((r) => setTimeout(r, 500 * 2 ** i)); // 0.5s, 1s, 2s, 4s
      }
    }
    throw lastErr;
  }

  async claim(workerId: string): Promise<ClaimedBuild> {
    const claimed = await this.post<ClaimedBuild>('/internal/builds/claim', { workerId });
    if (claimed.build && claimed.leaseToken) this.leases.set(claimed.build.id, claimed.leaseToken);
    return claimed;
  }

  private lease(buildId: string): string {
    const lease = this.leases.get(buildId);
    if (!lease) throw new Error(`No active worker lease for build ${buildId}.`);
    return lease;
  }

  heartbeat(buildId: string, stage?: string): Promise<{ ok: boolean; cancelled?: boolean }> {
    return this.postRetrying<{ ok: boolean; cancelled?: boolean }>(`/internal/builds/${buildId}/heartbeat`, { stage, leaseToken: this.lease(buildId) });
  }

  logs(
    buildId: string,
    lines: Array<{ stage: string; level: 'debug' | 'info' | 'warn' | 'error'; message: string }>,
  ): Promise<unknown> {
    return this.post(`/internal/builds/${buildId}/logs`, { lines, leaseToken: this.lease(buildId) });
  }

  registerArtifact(
    buildId: string,
    artifact: {
      kind: string;
      filename: string;
      sizeBytes: number;
      sha256: string;
      storageKey: string;
      sensitive: boolean;
    },
  ): Promise<unknown> {
    return this.post(`/internal/builds/${buildId}/artifacts`, { ...artifact, leaseToken: this.lease(buildId) });
  }

  signIntegrity(buildId: string, keyId: string, payload: string): Promise<{ signature: string }> {
    return this.post(`/internal/builds/${buildId}/sign-integrity`, {
      keyId,
      payload,
      leaseToken: this.lease(buildId),
    });
  }

  issueWholeJarKey(buildId: string): Promise<{ keyBase64: string }> {
    return this.post(`/internal/builds/${buildId}/wholejar-key`, {
      leaseToken: this.lease(buildId),
    });
  }

  /**
   * Record the build result. Resilient in two ways so a finished build is never
   * lost to a network hiccup or an oversized report:
   *   1. transient socket errors are retried with backoff;
   *   2. if the payload is rejected as too large (413, or a 500 whose message
   *      says so), the largest optional parts are dropped in order —
   *      securityReport first, then report — and the call is retried, so at worst
   *      the build's status/version/error are always persisted.
   */
  async complete(
    buildId: string,
    result: {
      status: 'succeeded' | 'failed';
      report?: unknown;
      securityReport?: unknown;
      version?: string | null;
      durationMs?: number;
      error?: { code: string; message: string };
    },
  ): Promise<unknown> {
    const path = `/internal/builds/${buildId}/complete`;
    const leasedResult = { ...result, leaseToken: this.lease(buildId) };
    const variants: Array<{ label: string; body: typeof leasedResult }> = [
      { label: 'full', body: leasedResult },
      { label: 'without security report', body: { ...leasedResult, securityReport: null } },
      {
        label: 'status only',
        body: { status: result.status, version: result.version, durationMs: result.durationMs, error: result.error, leaseToken: leasedResult.leaseToken },
      },
    ];
    let lastErr: unknown;
    for (const v of variants) {
      try {
        const response = await this.postRetrying(path, v.body);
        this.leases.delete(buildId);
        return response;
      } catch (err) {
        lastErr = err;
        const e = err as { statusCode?: number; message?: string };
        const tooLarge = e.statusCode === 413 || /too large/i.test(e.message ?? '');
        if (tooLarge) continue; // shrink the payload and try the next variant
        throw err; // any other error already exhausted network retries
      }
    }
    throw lastErr;
  }
}
