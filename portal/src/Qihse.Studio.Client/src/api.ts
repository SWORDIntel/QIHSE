export type ApiResponse = { status: number; body: Record<string, unknown> };
export type ApiFailure = { error_class: string; message: string };

export function failure(result: ApiResponse): string | null {
  const body = result.body;
  if (typeof body.error_class === 'string') return `${body.error_class}: ${String(body.message ?? '')}`;
  if (result.status !== 200) return `HTTP ${result.status}`;
  return null;
}

export async function api(path: string, method: 'GET' | 'POST' = 'GET', payload?: object, csrf?: string, signal?: AbortSignal): Promise<ApiResponse> {
  try {
    const deadline = AbortSignal.timeout(method === 'GET' ? 30000 : 90000);
    const bounded = signal ? AbortSignal.any([signal, deadline]) : deadline;
    const res = await fetch(`/api/v1${path}`, {
      method, credentials: 'same-origin', cache: 'no-store', signal: bounded,
      headers: method === 'POST' ? {
        'Content-Type': 'application/json', ...(csrf ? { 'X-QIHSE-CSRF': csrf } : {}),
      } : {},
      ...(method === 'POST' ? { body: JSON.stringify(payload ?? {}) } : {}),
    });
    try {
      const body: unknown = await res.json();
      if (!body || typeof body !== 'object' || Array.isArray(body)) throw new Error('not an object');
      return { status: res.status, body: body as Record<string, unknown> };
    } catch {
      return { status: res.status === 401 ? 401 : 0, body: { error_class: 'PROTOCOL', message: `invalid JSON response (HTTP ${res.status})` } };
    }
  } catch (err) {
    return { status: 0, body: { error_class: 'NETWORK', message: String(err) } };
  }
}
