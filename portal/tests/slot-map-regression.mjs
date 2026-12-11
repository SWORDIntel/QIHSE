import assert from 'node:assert/strict';
import test from 'node:test';
import { inspectSlotMap, ringAngles } from '../src/Qihse.Studio.Client/src/lib/slotMap.ts';

function node(id, shardSlots, clusterType = 'lan') {
  return { id, name: id, clusterType, shardSlots };
}

test('absence of telemetry never invents a full owner', () => {
  const report = inspectSlotMap([]);
  assert.equal(report.complete, false);
  assert.equal(report.assignedSlots, 0);
  assert.equal(report.missingSlots, 16384);
  assert.deepEqual(report.ranges, []);
});

test('entire slot map is inclusive and covers exactly 16384 slots', () => {
  const report = inspectSlotMap([node('n1', '0-16383')]);
  assert.equal(report.complete, true);
  assert.equal(report.assignedSlots, 16384);
  assert.equal(report.overlappingSlots, 0);
  const [start, end] = ringAngles(report.ranges[0]);
  assert.ok(Math.abs((end - start) - (2 * Math.PI)) < 1e-12);
});

test('a one-slot range has nonzero angle', () => {
  const report = inspectSlotMap([node('n1', '0-0')]);
  assert.equal(report.assignedSlots, 1);
  const [start, end] = ringAngles(report.ranges[0]);
  assert.ok(end > start);
  assert.ok(Math.abs((end - start) - (2 * Math.PI / 16384)) < 1e-12);
});

test('gaps remain visible and are never painted as ownership', () => {
  const report = inspectSlotMap([node('n1', '0-500'), node('n2', '502-16383')]);
  assert.equal(report.complete, false);
  assert.equal(report.missingSlots, 1);
  assert.equal(report.assignedSlots, 16383);
});

test('overlap is reported and not double-counted', () => {
  const report = inspectSlotMap([node('n1', '0-8000'), node('n2', '8000-16383')]);
  assert.equal(report.overlappingSlots, 1);
  assert.equal(report.assignedSlots, 16384);
  assert.equal(report.complete, false);
});

test('malformed, negative, overflow and partial parses rejected', () => {
  const report = inspectSlotMap([node('n1', '0-20junk 16384-16384 -1-2 800-700 0-20')]);
  assert.equal(report.rejectedTokens, 4);
  assert.equal(report.assignedSlots, 21);
  assert.equal(report.complete, false);
});

test('remote/offline shards cannot become live LAN ownership', () => {
  const report = inspectSlotMap([
    node('remote', '0-16383', 'remote'),
    node('offline', 'Offline'),
    node('unassigned', 'unassigned'),
  ]);
  assert.equal(report.assignedSlots, 0);
  assert.equal(report.missingSlots, 16384);
});
