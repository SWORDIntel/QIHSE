import { afterEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { api, failure } from './api.ts';

const original = globalThis.fetch;
afterEach(() => { globalThis.fetch = original; });

test('versioned session read and CSRF mutation use only same-origin cookies', async () => {
  const seen = [];
  globalThis.fetch = async (url, options) => {
    seen.push({ url, options });
    return { status: 200, json: async () => ({ ok: true }) };
  };
  await api('/overview');
  await api('/logout', 'POST', {}, 'csrf-token');
  assert.deepEqual(seen.map(item => item.url), ['/api/v1/overview', '/api/v1/logout']);
  assert.ok(seen.every(item => item.options.credentials === 'same-origin'));
  assert.equal(seen[0].options.headers.Authorization, undefined);
  assert.equal(seen[1].options.headers['X-QIHSE-CSRF'], 'csrf-token');
});

test('GET and POST receive finite deadlines and preserve caller cancellation', async () => {
  const originalTimeout = AbortSignal.timeout;
  const durations = [];
  const caller = new AbortController();
  AbortSignal.timeout = duration => { durations.push(duration); return new AbortController().signal; };
  try {
    const signals = [];
    globalThis.fetch = async (_, options) => {
      signals.push(options.signal);
      return { status: 200, json: async () => ({ ok: true }) };
    };
    await api('/overview', 'GET', undefined, undefined, caller.signal);
    await api('/logout', 'POST', {}, 'csrf');
    assert.deepEqual(durations, [30000, 90000]);
    caller.abort();
    assert.equal(signals[0].aborted, true);
    assert.equal(signals[1].aborted, false);
  } finally {
    AbortSignal.timeout = originalTimeout;
  }
});

test('typed refusal, malformed success and network failure stay visible', async () => {
  globalThis.fetch = async () => ({ status: 403, json: async () => ({ error_class: 'NOPERM', message: 'classified' }) });
  assert.equal(failure(await api('/overview')), 'NOPERM: classified');
  globalThis.fetch = async () => ({ status: 200, json: async () => { throw Error('bad JSON'); } });
  assert.match(failure(await api('/overview')), /PROTOCOL/);
  globalThis.fetch = async () => { throw Error('offline'); };
  assert.match(failure(await api('/overview')), /NETWORK/);
});
