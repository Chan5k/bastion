export interface ApiErrorEnvelope {
  error?: {
    code?: string;
    message?: string;
    suggestion?: string;
  };
}

export class CliError extends Error {
  constructor(
    message: string,
    readonly exitCode = 1,
    readonly suggestion?: string,
    readonly code?: string,
  ) {
    super(message);
    this.name = 'CliError';
  }
}

export type FetchLike = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

export class ApiClient {
  readonly apiUrl: string;

  constructor(
    apiUrl: string,
    private readonly apiKey: string | undefined,
    private readonly fetchImpl: FetchLike = fetch,
  ) {
    this.apiUrl = apiUrl.replace(/\/+$/, '');
  }

  async request<T>(path: string, init: RequestInit = {}): Promise<T> {
    if (!this.apiKey) {
      throw new CliError(
        'Authentication required.',
        1,
        'Run `bastion login`, or set BASTION_API_KEY.',
        'unauthenticated',
      );
    }
    const headers = new Headers(init.headers);
    headers.set('authorization', `Bearer ${this.apiKey}`);
    if (init.body !== undefined && !headers.has('content-type')) {
      headers.set('content-type', 'application/json');
    }

    let response: Response;
    try {
      response = await this.fetchImpl(`${this.apiUrl}${path}`, {
        ...init,
        headers,
      });
    } catch (error) {
      throw new CliError(
        'Could not reach the Bastion API.',
        1,
        error instanceof Error
          ? error.message
          : 'Check BASTION_API_URL and your network connection.',
      );
    }
    const data = await readResponseBody(response);
    if (!response.ok) throw apiError(response.status, data);
    return data as T;
  }

  async putSigned(url: string, bytes: Uint8Array, contentType: string): Promise<void> {
    const response = await this.fetchImpl(url, {
      method: 'PUT',
      body: bytes,
      headers: { 'content-type': contentType },
    });
    if (!response.ok) {
      throw new CliError(
        `Upload to object storage failed (${response.status}).`,
        1,
        'Retry the command; the signed upload URL may have expired.',
      );
    }
  }

  async getSigned(url: string): Promise<Uint8Array> {
    const response = await this.fetchImpl(url);
    if (!response.ok) {
      throw new CliError(
        `Artifact download failed (${response.status}).`,
        1,
        'Retry the command; the signed download URL may have expired.',
      );
    }
    return new Uint8Array(await response.arrayBuffer());
  }
}

async function readResponseBody(response: Response): Promise<unknown> {
  const text = await response.text();
  if (!text) return {};
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return {};
  }
}

function apiError(status: number, body: unknown): CliError {
  const envelope = body as ApiErrorEnvelope;
  const error = envelope?.error;
  if (status === 429 || error?.code === 'rate_limited') {
    return new CliError(
      `Rate limited: ${error?.message ?? 'too many requests.'}`,
      4,
      error?.suggestion ?? 'Wait briefly, then retry.',
      error?.code ?? 'rate_limited',
    );
  }
  return new CliError(
    error?.message ?? `Bastion API request failed (${status}).`,
    1,
    error?.suggestion,
    error?.code,
  );
}
