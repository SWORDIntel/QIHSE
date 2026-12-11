import { api, failure } from './api.ts';

export interface OverviewNode {
  index: number;
  addr: string;
  up: boolean;
  latency_ms: number | null;
  dbsize: number | null;
  error: { error_class: string; message: string } | null;
}
export interface Overview {
  nodes: OverviewNode[];
  cluster: Record<string, unknown>;
  topology: { slots: { start: number; end: number; owner_id: string }[]; error: { error_class: string; message: string } | null };
}

export function startOverviewPolling(
  update: (overview: Overview | null, error: string | null) => void,
  authLost: (reason?: string) => void,
  intervalMs = 5000,
) {
  const ctrl = new AbortController();
  let cancelled = false;
  let timer: ReturnType<typeof setTimeout>;
  const tick = async () => {
    const result = await api('/overview', 'GET', undefined, undefined, ctrl.signal);
    if (cancelled) return;
    if (result.status === 401 || result.status === 403 && result.body.error_class === 'NOAUTH') {
      update(null, 'NOAUTH: session expired');
      authLost(failure(result) || 'NOAUTH: session expired');
      return;
    }
    const problem = failure(result);
    const body = result.body;
    const topology = body.topology as Record<string, unknown> | undefined;
    if (problem || !Array.isArray(body.nodes) || !body.nodes.every(node =>
      node && typeof node.index === 'number' && typeof node.addr === 'string' && typeof node.up === 'boolean') ||
      !topology || !Array.isArray(topology.slots) || !topology.slots.every(slot =>
        slot && typeof slot.start === 'number' && typeof slot.end === 'number' && typeof slot.owner_id === 'string')) {
      update(null, problem || 'PROTOCOL: invalid overview');
    } else {
      update(body as unknown as Overview, null);
    }
    if (result.status === 501 || body.error_class === 'UNSUPPORTED') return;
    // Scheduling only after the request settles guarantees at most one flight.
    timer = setTimeout(tick, intervalMs);
  };
  void tick();
  return () => { cancelled = true; ctrl.abort(); clearTimeout(timer); };
}
