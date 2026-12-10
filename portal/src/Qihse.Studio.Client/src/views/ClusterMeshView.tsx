import { useEffect, useMemo, useRef } from 'react';
import { Server, ArrowLeftRight, Layers, ShieldCheck } from 'lucide-react';
import type { TelemetryFrame } from '../types';
import { inspectSlotMap, ringAngles } from '../lib/slotMap';

interface ClusterMeshViewProps {
  telemetry: TelemetryFrame | null;
}

export const ClusterMeshView: React.FC<ClusterMeshViewProps> = ({ telemetry }) => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  const lanNodes = telemetry?.nodes.filter((n) => n.clusterType === 'lan') || [];
  const remoteNodes = telemetry?.nodes.filter((n) => n.clusterType === 'remote') || [];

  // Observed telemetry is not a durable CT owner certificate.
  // Missing/overlapping/invalid ranges are reported, never filled in.
  const slotMap = useMemo(
    () => inspectSlotMap(telemetry?.nodes ?? []),
    [telemetry?.nodes],
  );
  const slotRanges = slotMap.ranges;

  const colors = ['#00f0ff', '#39ff14', '#a855f7', '#ffb700', '#f43f5e', '#ec4899'];

  // Draw 16,384 Slot Ring on Canvas
  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const width = canvas.width;
    const height = canvas.height;
    const centerX = width / 2;
    const centerY = height / 2;
    const radius = Math.min(centerX, centerY) - 30;
    const innerRadius = radius - 24;

    ctx.clearRect(0, 0, width, height);

    // Draw Shard Segments across 16,384 slots
    slotRanges.forEach((range, idx) => {
      const [startAngle, endAngle] = ringAngles(range);

      ctx.beginPath();
      ctx.arc(centerX, centerY, radius, startAngle, endAngle);
      ctx.arc(centerX, centerY, innerRadius, endAngle, startAngle, true);
      ctx.closePath();
      ctx.fillStyle = colors[idx % colors.length] + 'cc';
      ctx.fill();

      // Border line between shards
      ctx.strokeStyle = '#0a0c10';
      ctx.lineWidth = 2;
      ctx.stroke();
    });

    // Center Display
    ctx.fillStyle = '#f8fafc';
    ctx.font = 'bold 15px monospace';
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText('16,384 SLOTS', centerX, centerY - 10);

    ctx.fillStyle = '#38bdf8';
    ctx.font = '10px monospace';
    ctx.fillText('LAN CLUSTER RING', centerX, centerY + 12);
  }, [slotRanges]);

  const lanTitle = lanNodes.length > 0 ? lanNodes.map((n) => n.name).join(' · ') : 'Local Sovereign Mesh';
  const remoteTitle = remoteNodes.length > 0 ? remoteNodes.map((n) => n.name).join(' · ') : 'Remote Sovereign Mesh';

  return (
    <div className="space-y-6">
      {/* Cluster Mesh Topology & Ring */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Canvas Ring Visualizer */}
        <div className="lg:col-span-5 p-6 rounded-lg bg-[#12151d] border border-slate-800 flex flex-col items-center justify-center">
          <div className="w-full flex items-center justify-between mb-2">
            <div className="flex items-center gap-2">
              <Layers size={16} className="text-cyan-400" />
              <h3 className="text-xs font-bold uppercase tracking-wider text-slate-200">
                LAN Cluster Shard Allocation Ring
              </h3>
            </div>
            <span className="text-[10px] text-emerald-400 font-mono">{slotMap.assignedSlots.toLocaleString()} / 16,384 OBSERVED</span>
          </div>

          <canvas
            ref={canvasRef}
            width={340}
            height={340}
            className="my-2 cursor-pointer hover:scale-[1.02] transition-transform"
          />

          {!slotMap.complete && (
            <p role="status" className="w-full text-[11px] text-amber-300 mt-2">
              Unverified slot map: {slotMap.missingSlots.toLocaleString()} missing,
              {' '}{slotMap.overlappingSlots.toLocaleString()} overlapping,
              {' '}{slotMap.rejectedTokens} invalid range token(s).
              No slot ownership is inferred.
            </p>
          )}
          <div className="grid grid-cols-1 gap-1.5 w-full mt-2 text-[11px] font-mono">
            {slotRanges.map((range, idx) => (
              <div
                key={range.masterNodeId + idx}
                className="p-1.5 rounded bg-slate-900 border border-slate-800 flex items-center justify-between"
              >
                <div className="flex items-center gap-2">
                  <div
                    className="w-2.5 h-2.5 rounded-full"
                    style={{ backgroundColor: colors[idx % colors.length] }}
                  />
                  <span className="text-slate-200 font-semibold">{range.masterNodeId}</span>
                </div>
                <span className="text-slate-400">
                  [{range.start}..{range.end}]
                </span>
              </div>
            ))}
          </div>
        </div>

        {/* Node Mesh Table & Controls */}
        <div className="lg:col-span-7 space-y-4">
          {/* Cluster 1: Local LAN Mesh */}
          <div className="p-5 rounded-lg bg-[#12151d] border border-slate-800">
            <div className="flex items-center justify-between mb-4">
              <div className="flex items-center gap-2">
                <Server size={16} className="text-emerald-400" />
                <h3 className="text-xs font-bold uppercase tracking-wider text-slate-200">
                  Cluster 1: Local LAN Sovereign Mesh ({lanTitle})
                </h3>
              </div>
              <button
                type="button"
                disabled
                title="The authenticated CT2 migration backend is not connected (server returns 501)."
                className="px-2.5 py-1 rounded text-xs bg-slate-800/40 text-slate-400 border border-slate-700 flex items-center gap-1.5 cursor-not-allowed"
              >
                <ArrowLeftRight size={12} />
                MOVESLOTS unavailable
              </button>
            </div>

            <div className="space-y-2.5">
              {lanNodes.map((node, idx) => (
                <div
                  key={node.id}
                  className="p-3 rounded bg-[#0d1017] border border-slate-800 flex items-center justify-between"
                >
                  <div className="flex items-center gap-3">
                    <div
                      className="w-3 h-3 rounded-full"
                      style={{ backgroundColor: colors[idx % colors.length] }}
                    />
                    <div>
                      <div className="text-xs font-bold text-slate-100 flex items-center gap-2">
                        <span className="text-cyan-300 text-sm">{node.name}</span>
                        <span className="text-[10px] px-1.5 py-0.2 rounded bg-slate-800 text-slate-300 font-mono">
                          {node.id}
                        </span>
                        <span className="text-[11px] text-slate-400 font-mono">
                          {node.host}:{node.port}
                        </span>
                      </div>
                      <div className="text-[11px] text-slate-400 mt-0.5">{node.architecture}</div>
                    </div>
                  </div>

                  <div className="flex items-center gap-5 text-xs font-mono">
                    <div>
                      <div className="text-slate-400 text-[10px]">SLOTS</div>
                      <div className="text-slate-200">{node.shardSlots}</div>
                    </div>
                    <div>
                      <div className="text-slate-400 text-[10px]">WIRE RTT</div>
                      <div className="text-emerald-400 font-bold">{node.pingMs !== null && node.pingMs > 0 ? `${node.pingMs.toFixed(2)} ms` : '—'}</div>
                    </div>
                    <div>
                      <div className="text-slate-400 text-[10px]">STATUS</div>
                      <div className={`font-bold ${node.status === 'online' ? 'text-emerald-400' : 'text-slate-500'}`}>
                        {node.status.toUpperCase()}
                      </div>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Cluster 2: Remote Sovereign Fallback Mesh */}
          <div className="p-5 rounded-lg bg-[#12151d] border border-purple-900/60">
            <div className="flex items-center justify-between mb-3">
              <div className="flex items-center gap-2">
                <ShieldCheck size={16} className="text-purple-400" />
                <h3 className="text-xs font-bold uppercase tracking-wider text-purple-200">
                  Cluster 2: Remote Sovereign Fallback Mesh ({remoteTitle})
                </h3>
              </div>
              <span className="text-[10px] px-2 py-0.5 rounded bg-purple-950 border border-purple-700 text-purple-300 font-mono">
                WireGuard Sovereign Overlay
              </span>
            </div>

            <div className="space-y-2.5">
              {remoteNodes.map((node, idx) => (
                <div
                  key={node.id}
                  className="p-3 rounded bg-[#0d1017] border border-slate-800 flex items-center justify-between"
                >
                  <div className="flex items-center gap-3">
                    <div
                      className="w-3 h-3 rounded-full"
                      style={{ backgroundColor: colors[(idx + 3) % colors.length] }}
                    />
                    <div>
                      <div className="text-xs font-bold text-slate-100 flex items-center gap-2">
                        <span className="text-purple-300 text-sm">{node.name}</span>
                        <span className="text-[10px] px-1.5 py-0.2 rounded bg-purple-950/80 border border-purple-800 text-purple-300 font-mono">
                          {node.role.toUpperCase()}
                        </span>
                        <span className="text-[11px] text-slate-400 font-mono">
                          {node.host}
                        </span>
                      </div>
                      <div className="text-[11px] text-slate-400 mt-0.5">{node.architecture}</div>
                    </div>
                  </div>

                  <div className="flex items-center gap-5 text-xs font-mono">
                    <div>
                      <div className="text-slate-400 text-[10px]">CONSENSUS</div>
                      <div className="text-purple-300 font-semibold">{node.shardSlots}</div>
                    </div>
                    <div>
                      <div className="text-slate-400 text-[10px]">WIRE RTT</div>
                      <div className="text-purple-400 font-bold">{node.pingMs !== null && node.pingMs > 0 ? `${node.pingMs.toFixed(2)} ms` : '—'}</div>
                    </div>
                    <div>
                      <div className="text-slate-400 text-[10px]">STATUS</div>
                      <div className={`font-bold ${node.status === 'online' ? 'text-emerald-400' : 'text-slate-500'}`}>
                        {node.status.toUpperCase()}
                      </div>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Wire Speed & Replication Notes */}
          <div className="p-4 rounded-lg bg-[#12151d] border border-slate-800 flex items-center justify-between text-xs text-slate-400">
            <div className="flex items-center gap-2">
              <ShieldCheck size={16} className="text-cyan-400" />
              <span>Historic R730xd benchmark (not live): <strong className="text-slate-200">943 Mbps</strong> (&lt;0.1ms RTT)</span>
            </div>
            <span className="font-mono text-cyan-400">Historic PCLMUL CRC32: 6.018 GiB/s</span>
          </div>
        </div>
      </div>
    </div>
  );
};
