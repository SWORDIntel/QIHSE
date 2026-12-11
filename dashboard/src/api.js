// Same-origin, principal-bound v1 operations API. The server owns the session cookie.
async function request(path, options, timeoutMs) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const signal = options.signal ? AbortSignal.any([ctrl.signal, options.signal]) : ctrl.signal;
    const res = await fetch(`/api/v1${path}`, {
      credentials: 'same-origin', cache: 'no-store', ...options, signal,
    });
    if (res.status === 401 && typeof window !== 'undefined' && path !== '/whoami' && path !== '/login/password') {
      window.dispatchEvent(new Event('qihse-session-expired'));
    }
    try {
      const body = await res.json();
      if (!body || typeof body !== 'object' || Array.isArray(body)) throw new Error('not an object');
      return { status: res.status, body };
    } catch {
      return { status: 0, body: { error_class: 'PROTOCOL', message: `invalid JSON response (HTTP ${res.status})` } };
    }
  } catch (err) {
    return { status: 0, body: { error_class: 'NETWORK', message: String(err?.message || err) } };
  } finally {
    clearTimeout(timer);
  }
}

export function apiGet(path, timeoutMs = 30000, signal) {
  return request(path, { signal }, timeoutMs);
}

export function apiPost(path, payload, csrf, timeoutMs = 90000) {
  return request(path, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...(csrf ? { 'X-QIHSE-CSRF': csrf } : {}),
    },
    body: JSON.stringify(payload ?? {}),
  }, timeoutMs);
}

export function apiError(body) {
  if (!body) return 'unknown error';
  if (body.error_class) return `${body.error_class}: ${body.message || ''}`;
  if (body.error && body.error.error_class) {
    return `${body.error.error_class}: ${body.error.message || ''}`;
  }
  return null;
}
