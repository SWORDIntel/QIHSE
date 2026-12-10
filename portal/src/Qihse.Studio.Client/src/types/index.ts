export interface QihseNode {
  id: string;
  name: string;
  cluster: string;
  clusterType: string;
  host: string;
  port: number;
  role: string;
  status: string;
  architecture: string;
  isaCapabilities: string[];
  shardSlots: string;
  pingMs: number | null;
  memoryBytes: number | null;
  qps: number | null;
  networkTier: string;
}

export interface TelemetryFrame {
  timestamp: number;
  qps: number | null;
  latencyP50Us: number | null;
  latencyP95Us: number | null;
  latencyP99Us: number | null;
  activeVectors: number | null;
  totalOperations: number | null;
  nodes: QihseNode[];
  activeSlots: number | null;
  clusterState: string;
}

export interface SlotRange {
  start: number;
  end: number;
  masterNodeId: string;
}

export interface VectorSearchResult {
  id: number;
  distance: number;
  latencyUs: number;
  precisionUsed: string;
  hardwareAccelerated: boolean;
  acceleratorUsed: string;
}
