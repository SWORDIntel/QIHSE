import { afterEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { startPoll } from './poll.js';

const originalFetch = globalThis.fetch;
const originalTimeout = globalThis.setTimeout;
const originalClear = globalThis.clearTimeout;
const settle = () => new Promise(resolve => originalTimeout(resolve, 0));
afterEach(() => {
  globalThis.fetch = originalFetch;
  globalThis.setTimeout = originalTimeout;
  globalThis.clearTimeout = originalClear;
});

test('dashboard poll is single-flight and aborts pending read on unmount/logout', async () => {
  let finish;
  let nextTick;
  let signal;
  let calls = 0;
  globalThis.setTimeout = fn => { nextTick = fn; return 1; };
  globalThis.clearTimeout = () => { nextTick = undefined; };
  globalThis.fetch = (_url, options) => {
    signal = options.signal;
    calls++;
    return new Promise(resolve => { finish = resolve; });
  };
  const updates = [];
  const stop = startPoll('/overview', 3000, value => updates.push(value));
  assert.equal(calls, 1);
  // The request timeout exists, but the *poll* has no overlapping interval.
  const deadline = nextTick;
  assert.equal(typeof deadline, 'function');
  stop();
  assert.equal(signal.aborted, true);
  finish({ status: 200, json: async () => ({ nodes: ['classified'] }) });
  await settle();
  assert.deepEqual(updates, []);
  assert.equal(nextTick, undefined);
});

test('denial clears old protected snapshot and surfaces typed refusal', async () => {
  let nextTick;
  let fetchCount = 0;
  globalThis.setTimeout = (fn, delay) => {
    if (delay === 3000) nextTick = fn;
    return delay === 3000 ? 'poll' : 'request-timeout';
  };
  globalThis.clearTimeout = id => { if (id === 'poll') nextTick = undefined; };
  globalThis.fetch = async () => {
    fetchCount++;
    return { status: fetchCount === 1 ? 200 : 501, json: async () =>
      fetchCount === 1 ? { nodes: ['old'] } : { error_class: 'UNSUPPORTED', message: 'no scoped read' } };
  };
  const updates = [];
  const stop = startPoll('/overview', 3000, value => updates.push(value));
  await settle();
  assert.equal(updates[0].data.nodes[0], 'old');
  const advance = nextTick;
  nextTick = undefined;
  advance();
  await settle();
  assert.equal(updates[1].data, null);
  assert.equal(updates[1].error, 'UNSUPPORTED: no scoped read');
  assert.equal(nextTick, undefined, 'unsupported routes are not polled repeatedly');
  stop();
});
