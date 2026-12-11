import { afterEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { startOverviewPolling } from './poll.ts';

const originalFetch = globalThis.fetch;
const originalTimeout = globalThis.setTimeout;
const originalClear = globalThis.clearTimeout;
afterEach(() => {
  globalThis.fetch = originalFetch;
  globalThis.setTimeout = originalTimeout;
  globalThis.clearTimeout = originalClear;
});
const settle = () => new Promise(resolve => originalTimeout(resolve, 0));

test('single outstanding poll and logout cancels without emitting stale snapshot', async () => {
  let resolveFirst;
  let calls = 0;
  let nextTick;
  let aborted;
  globalThis.setTimeout = fn => { nextTick = fn; return 1; };
  globalThis.clearTimeout = () => { nextTick = undefined; };
  globalThis.fetch = (_url, options) => {
    calls++;
    aborted = options.signal;
    return new Promise(resolve => { resolveFirst = resolve; });
  };
  const updates = [];
  const stop = startOverviewPolling((...args) => updates.push(args), () => assert.fail('not an auth refusal'));
  assert.equal(calls, 1);
  assert.equal(nextTick, undefined, 'no second poll while first pending');
  stop();
  assert.equal(aborted.aborted, true);
  resolveFirst({ status: 200, json: async () => ({ nodes: [], topology: { slots: [] }, cluster: {} }) });
  await settle();
  assert.equal(nextTick, undefined);
  assert.deepEqual(updates, []);
});

test('denial expires session and does not schedule another read', async () => {
  let nextTick;
  let lost = 0;
  const updates = [];
  globalThis.setTimeout = fn => { nextTick = fn; return 1; };
  globalThis.fetch = async () => ({ status: 401, json: async () => ({ error_class: 'NOAUTH', message: 'expired' }) });
  const stop = startOverviewPolling((...args) => updates.push(args), () => { lost++; });
  await settle();
  assert.equal(lost, 1);
  assert.deepEqual(updates, [[null, 'NOAUTH: session expired']]);
  assert.equal(nextTick, undefined);
  stop();
});

test('malformed 401 expires session and preserves protocol error', async () => {
  let reason;
  globalThis.fetch = async () => ({ status: 401, json: async () => { throw Error('bad JSON'); } });
  const stop = startOverviewPolling(() => {}, message => { reason = message; });
  await settle();
  assert.match(reason, /PROTOCOL: invalid JSON response \(HTTP 401\)/);
  stop();
});

test('unsupported overview stops polling after surfacing typed failure', async () => {
  let nextTick;
  let calls = 0;
  let update;
  globalThis.setTimeout = fn => { nextTick = fn; return 1; };
  globalThis.fetch = async () => {
    calls++;
    return { status: 501, json: async () => ({ error_class: 'UNSUPPORTED', message: 'no scoped read' }) };
  };
  const stop = startOverviewPolling((overview, error) => { update = { overview, error }; }, () => assert.fail('not auth loss'));
  await settle();
  assert.deepEqual(update, { overview: null, error: 'UNSUPPORTED: no scoped read' });
  assert.equal(calls, 1);
  assert.equal(nextTick, undefined);
  stop();
});

test('successful snapshot schedules next tick only after first settles', async () => {
  let nextTick;
  let calls = 0;
  let resolveFirst;
  globalThis.setTimeout = fn => { nextTick = fn; return 1; };
  globalThis.fetch = async () => {
    calls++;
    if (calls === 1) await new Promise(resolve => { resolveFirst = resolve; });
    return { status: 200, json: async () => ({ nodes: [], topology: { slots: [] }, cluster: {} }) };
  };
  const updates = [];
  const stop = startOverviewPolling((...args) => updates.push(args), () => assert.fail('not denied'));
  assert.equal(nextTick, undefined);
  resolveFirst();
  await settle();
  assert.equal(updates.length, 1);
  assert.equal(typeof nextTick, 'function');
  const tick = nextTick;
  nextTick = undefined;
  tick();
  await settle();
  assert.equal(calls, 2);
  stop();
});
