/**
 * Browser API client. All calls go through the Next.js /api rewrite so the
 * dashboard and API share an origin (session cookie flows automatically). The
 * active organization is sent via X-Org-Id.
 */
export interface ApiError {
  code: string;
  message: string;
  suggestion?: string;
  details?: unknown;
}

export class ApiRequestError extends Error {
  constructor(
    public readonly status: number,
    public readonly body: ApiError,
  ) {
    super(body.message);
  }
}

function orgId(): string | null {
  if (typeof window === 'undefined') return null;
  try {
    return localStorage.getItem('bastion.orgId');
  } catch {
    return null;
  }
}

export async function api<T = unknown>(
  path: string,
  init: RequestInit & { json?: unknown } = {},
): Promise<T> {
  const headers = new Headers(init.headers);
  const org = orgId();
  if (org) headers.set('x-org-id', org);

  // Only send a JSON content-type when there's actually a body — Fastify rejects
  // an empty body when content-type is application/json (e.g. DELETE, bodyless POST).
  const body = init.json !== undefined ? JSON.stringify(init.json) : init.body;
  if (body != null) headers.set('content-type', 'application/json');

  const res = await fetch(`/api${path}`, {
    ...init,
    headers,
    credentials: 'include',
    body,
  });

  const text = await res.text();
  const data = text ? JSON.parse(text) : {};
  if (!res.ok) {
    throw new ApiRequestError(res.status, data.error ?? { code: 'unknown', message: 'Request failed' });
  }
  return data as T;
}

export const setActiveOrg = (id: string) => {
  try {
    localStorage.setItem('bastion.orgId', id);
  } catch {
    /* ignore */
  }
};
