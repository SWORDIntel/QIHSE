import { apiGet, apiError } from '../api.js';

// Reschedule only after a response; every poll has a caller-owned abort signal.
export function startPoll(path, intervalMs, update) {
  let cancelled = false;
  let timer;
  const ctrl = new AbortController();
  const tick = async () => {
    const { status, body } = await apiGet(path, 30000, ctrl.signal);
    if (cancelled) return;
    const error = apiError(body) || (status !== 200 ? `HTTP ${status}` : '');
    update({ data: error ? null : body, error });
    if (status === 501 || body?.error_class === 'UNSUPPORTED') return;
    timer = setTimeout(tick, intervalMs);
  };
  void tick();
  return () => { cancelled = true; ctrl.abort(); clearTimeout(timer); };
}
