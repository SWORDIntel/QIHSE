import { usePoll } from './usePoll.js';

export function NodeTable({ overview }) {
  const nodes = overview?.nodes || [];
  const cluster = overview?.cluster || {};
  return (
    <>
      <div className="kv-grid wide">
        <div><dt>cluster_state</dt><dd>{cluster.cluster_state ?? '—'}</dd></div>
        <div><dt>slots assigned</dt><dd>{cluster.cluster_slots_assigned ?? '—'}</dd></div>
        <div><dt>slots ok</dt><dd>{cluster.cluster_slots_ok ?? '—'}</dd></div>
        <div><dt>known nodes</dt><dd>{cluster.cluster_known_nodes ?? '—'}</dd></div>
        <div><dt>current epoch</dt><dd>{cluster.cluster_current_epoch ?? '—'}</dd></div>
      </div>
      <table className="data-table">
        <thead>
          <tr>
            <th>node</th><th>id</th><th>addr</th><th>up</th><th>latency</th>
            <th>role</th><th>slots</th><th>dbsize</th><th>clients</th>
            <th>fed</th><th>version</th><th>error</th>
          </tr>
        </thead>
        <tbody>
          {nodes.map((n) => (
            <tr key={n.index} className={n.up ? '' : 'row-down'}>
              <td>#{n.index}</td>
              <td><code>{n.id ? n.id.slice(0, 12) + '…' : '—'}</code></td>
              <td><code>{n.addr}</code></td>
              <td><span className={`dot ${n.up ? 'ok' : 'dn'}`} /></td>
              <td>{n.latency_ms != null ? `${n.latency_ms} ms` : '—'}</td>
              <td>{Array.isArray(n.role) ? (n.role[0] || '—') : (n.role || '—')}</td>
              <td>{n.slots ?? '—'}</td>
              <td>{n.dbsize ?? '—'}</td>
              <td>{n.clients ?? '—'}</td>
              <td>{n.fed_state ?? '—'}</td>
              <td><code>{n.version ?? '—'}</code></td>
              <td style={n.error ? { color: 'var(--coral)' } : undefined}>
                {n.error ? `${n.error.error_class}: ${n.error.message}` : '—'}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

export default function FleetView() {
  const { data, error, loading } = usePoll('/overview', 3000);

  return (
    <>
      <section className="card tab-card">
        <div className="section-heading">
          <div><span className="section-kicker">Fleet</span><h2>Per-node state</h2></div>
          <span className="live-label">
            <span className={`dot ${data ? 'ok' : 'warn'}`} />
            {error ? 'unavailable' : data ? `live · 3s poll${data.nodes ? ` · ${data.nodes.length} nodes` : ''}` : 'connecting…'}
          </span>
        </div>
        {error && <div className="form-error">{error}</div>}
        {data ? <NodeTable overview={data} /> : (
          <p className="muted-copy">{loading ? 'Polling fleet…' : error ? 'Fleet data unavailable' : 'No data'}</p>
        )}
      </section>

    </>
  );
}
