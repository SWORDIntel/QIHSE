import type { QihseNode, SlotRange } from '../types';

const SLOT_COUNT = 16384;
const RANGE_PATTERN = /^(\d{1,5})-(\d{1,5})$/;

export interface SlotMapReport {
  ranges: SlotRange[];
  assignedSlots: number;
  missingSlots: number;
  overlappingSlots: number;
  rejectedTokens: number;
  complete: boolean;
}

/**
 * A telemetry snapshot is an observation, not a CT receipt or proof of ownership.
 * Never invent "all slots" when the backend has no confirmed ranges.
 */
export function inspectSlotMap(nodes: readonly QihseNode[]): SlotMapReport {
  const ranges: SlotRange[] = [];
  let rejectedTokens = 0;
  for (const node of nodes) {
    if (node.clusterType !== 'lan') continue;
    const value = node.shardSlots.trim();
    if (!value || /^(unassigned|offline)$/i.test(value)) continue;

    for (const part of value.split(/\s+/)) {
      const match = RANGE_PATTERN.exec(part);
      if (!match) {
        rejectedTokens++;
        continue;
      }
      const start = Number(match[1]);
      const end = Number(match[2]);
      if (!Number.isInteger(start) || !Number.isInteger(end) ||
          start < 0 || start > end || end >= SLOT_COUNT) {
        rejectedTokens++;
        continue;
      }
      ranges.push({ start, end, masterNodeId: `${node.name} (${node.id})` });
    }
  }

  ranges.sort((a, b) => a.start - b.start || a.end - b.end ||
    a.masterNodeId.localeCompare(b.masterNodeId));

  let assignedSlots = 0;
  let overlappingSlots = 0;
  let lastCovered = -1;
  for (const range of ranges) {
    if (range.start <= lastCovered) {
      overlappingSlots += Math.max(0, Math.min(lastCovered, range.end) - range.start + 1);
    }
    const unseenStart = Math.max(lastCovered + 1, range.start);
    if (unseenStart <= range.end) assignedSlots += range.end - unseenStart + 1;
    lastCovered = Math.max(lastCovered, range.end);
  }
  const missingSlots = SLOT_COUNT - assignedSlots;
  return {
    ranges, assignedSlots, missingSlots, overlappingSlots, rejectedTokens,
    complete: missingSlots === 0 && overlappingSlots === 0 && rejectedTokens === 0,
  };
}

/** Hash slots use inclusive first-last ranges; a one-slot segment has width 1. */
export function ringAngles(range: SlotRange): [number, number] {
  return [
    (range.start / SLOT_COUNT) * 2 * Math.PI - Math.PI / 2,
    ((range.end + 1) / SLOT_COUNT) * 2 * Math.PI - Math.PI / 2,
  ];
}
