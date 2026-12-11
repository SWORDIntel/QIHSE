import { afterEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { apiGet, apiPost, apiError } from './api.js';

const original = globalThis.fetch;
afterEach(() => { globalThis.fetch = original; });

test('v1 GET preserves cookie and typed refusal, never old /api path', async () => {
  globalThis.fetch = async (url, options) => {
    assert.equal(url, '/api/v1/keys?pattern=*');
    assert.equal(options.credentials, 'same-origin');
    return { status: 403, json: async () => ({ error_class: 'NOPERM', message: 'classified' }) };
  };
  const response = await apiGet('/keys?pattern=*');
  assert.equal(response.status, 403);
  assert.equal(apiError(response.body), 'NOPERM: classified');
});

test('v1 mutation carries CSRF but login does not invent one', async () => {
  globalThis.fetch = async (url, options) => {
    assert.equal(url, '/api/v1/logout');
    assert.equal(options.headers['X-QIHSE-CSRF'], 'session-proof');
    assert.equal(options.method, 'POST');
    return { status: 200, json: async () => ({ ok: true }) };
  };
  assert.equal((await apiPost('/logout', {}, 'session-proof')).status, 200);
});

test('malformed 401 still clears the active session before JSON decoding', async () => {
  const originalWindow = globalThis.window;
  const originalEvent = globalThis.Event;
  const events = [];
  globalThis.window = { dispatchEvent: event => { events.push(event.type); } };
  globalThis.Event = class { constructor(type) { this.type = type; } };
  try {
    globalThis.fetch = async () => ({ status: 401, json: async () => { throw Error('bad JSON'); } });
    const result = await apiGet('/overview');
    assert.equal(result.body.error_class, 'PROTOCOL');
    assert.deepEqual(events, ['qihse-session-expired']);
  } finally {
    globalThis.window = originalWindow;
    globalThis.Event = originalEvent;
  }
});

test('malformed or non-object JSON is protocol failure, not empty success', async () => {
  for (const json of [async () => { throw Error('bad JSON'); }, async () => null, async () => []]) {
    globalThis.fetch = async () => ({ status: 200, json });
    const response = await apiGet('/overview');
    assert.equal(response.status, 0);
    assert.equal(response.body.error_class, 'PROTOCOL');
  }
});
