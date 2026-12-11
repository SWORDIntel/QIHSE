import { apiError } from '../api.js';
import { usePoll } from './usePoll.js';

export default function TelemetryView() {
  const { data: metrics, error } = usePoll('/metrics', 5000);
  return <section className="card tab-card">
    <div className="section-heading"><div><span className="section-kicker">Authenticated telemetry</span>
      <h2>METRICS.RENDER / FEDERATION.METRICS</h2></div></div>
    <p className="muted-copy">QPS, latency, and vector residency are unavailable: the operations API does not supply those Studio metrics.</p>
    {error && <div role="alert" className="form-error">{error}</div>}
    {metrics?.node && <pre className="json-block">{metrics.node}</pre>}
    {metrics?.node_error && <div role="alert" className="form-error">{apiError(metrics.node_error)}</div>}
    {metrics?.federation && <pre className="json-block">{metrics.federation}</pre>}
    {metrics?.federation_error && <div role="alert" className="form-error">{apiError(metrics.federation_error)}</div>}
  </section>;
}
