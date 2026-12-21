import test, { afterEach, beforeEach } from 'node:test';
import assert from 'node:assert/strict';

// api.js reads window.*; give it a minimal browser-like global before importing.
globalThis.window = globalThis;
const remote = await import('../web/remote.js');
const { api } = await import('../web/api.js');

const ID = '123456789';
const TOKEN = 'session-token-abcdef';

function makeStorage() {
  const map = new Map();
  return {
    getItem: (k) => (map.has(k) ? map.get(k) : null),
    setItem: (k, v) => map.set(k, String(v)),
    removeItem: (k) => map.delete(k),
    _map: map,
  };
}

let calls;
let replaced;
let respond;
const realFetch = globalThis.fetch;

function jsonResponse(status, body) {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

beforeEach(() => {
  remote.clearRemoteState();
  globalThis.sessionStorage = makeStorage();
  calls = [];
  replaced = [];
  respond = () => jsonResponse(200, {});
  globalThis.location = { replace: (url) => replaced.push(url) };
  globalThis.fetch = async (url, init = {}) => {
    calls.push({ url: String(url), init });
    return respond(String(url), init);
  };
});

afterEach(() => {
  remote.clearRemoteState();
  globalThis.fetch = realFetch;
  delete globalThis.sessionStorage;
  delete globalThis.location;
});

function enterRemote(base = '') {
  remote.setRemoteState({ base, id: ID, token: TOKEN });
}

test('normalizeHostId accepts spaced and dashed IDs and rejects bad ones', () => {
  assert.equal(remote.normalizeHostId('123 456 789'), ID);
  assert.equal(remote.normalizeHostId(' 123-456-789 '), ID);
  for (const bad of ['', null, undefined, '12345678', '1234567890', '023456789', '12345678a']) {
    assert.equal(remote.normalizeHostId(bad), null, String(bad));
  }
});

test('normal mode is a pure passthrough', async () => {
  assert.equal(remote.isRemote(), false);
  assert.equal(remote.remoteUrl('/api/status'), '/api/status');
  const init = { method: 'DELETE', keepalive: true };
  await remote.apiFetch('/api/sessions/abc', init);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, '/api/sessions/abc');
  assert.equal(calls[0].init, init);
  assert.deepEqual(await remote.getIceServers(), []);
  assert.equal(calls.length, 1, 'getIceServers must not fetch in normal mode');
});

test('setRemoteState validates its input', () => {
  assert.throws(() => remote.setRemoteState({ base: '', id: '12', token: TOKEN }));
  assert.throws(() => remote.setRemoteState({ base: '', id: ID, token: 'short' }));
  assert.throws(() => remote.setRemoteState({ base: 'ftp://x', id: ID, token: TOKEN }));
  assert.throws(() => remote.setRemoteState({ base: 'https://x/evil path', id: ID, token: TOKEN }));
  assert.throws(() => remote.setRemoteState(null));
  remote.setRemoteState({ base: 'https://remote.example.com', id: ID, token: TOKEN });
  assert.equal(remote.isRemote(), true);
});

test('remote state survives a page reload via sessionStorage and ignores garbage', () => {
  enterRemote();
  const raw = globalThis.sessionStorage.getItem('tailremote.remote');
  remote.clearRemoteState();
  assert.equal(remote.isRemote(), false);
  globalThis.sessionStorage.setItem('tailremote.remote', raw);
  assert.deepEqual(remote.getRemoteState(), { base: '', id: ID, token: TOKEN });
  globalThis.sessionStorage.setItem('tailremote.remote', '{"id":"1"}');
  assert.equal(remote.getRemoteState(), null);
  globalThis.sessionStorage.setItem('tailremote.remote', 'not json');
  assert.equal(remote.getRemoteState(), null);
});

test('remote mode keeps working when sessionStorage throws', () => {
  globalThis.sessionStorage = {
    getItem() { throw new Error('denied'); },
    setItem() { throw new Error('denied'); },
    removeItem() { throw new Error('denied'); },
  };
  enterRemote();
  assert.equal(remote.isRemote(), true);
  remote.clearRemoteState();
  assert.equal(remote.isRemote(), false);
});

test('apiFetch rewrites the path and adds the bearer token in remote mode', async () => {
  enterRemote('https://remote.example.com');
  await remote.apiFetch('/api/offer', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: '{"sdp":"x"}',
    keepalive: true,
  });
  const { url, init } = calls[0];
  assert.equal(url, `https://remote.example.com/v1/h/${ID}/api/offer`);
  assert.equal(init.method, 'POST');
  assert.equal(init.body, '{"sdp":"x"}');
  assert.equal(init.keepalive, true);
  assert.equal(init.headers.get('Authorization'), `Bearer ${TOKEN}`);
  assert.equal(init.headers.get('Content-Type'), 'application/json');
});

test('remoteConnect stores the session and sends the expected request', async () => {
  respond = () => jsonResponse(200, { token: TOKEN });
  const result = await remote.remoteConnect({ id: '123 456 789', hello: { name: 'Chrome on macOS' } });
  assert.deepEqual(result, { id: ID });
  assert.equal(calls[0].url, '/v1/connect');
  assert.equal(calls[0].init.method, 'POST');
  assert.deepEqual(JSON.parse(calls[0].init.body), { id: ID, hello: { name: 'Chrome on macOS' } });
  assert.deepEqual(remote.getRemoteState(), { base: '', id: ID, token: TOKEN });
});

test('remoteConnect maps server errors to RemoteError with codes', async () => {
  for (const [status, code] of [[403, 'rejected'], [503, 'host-offline'], [504, 'timeout'], [429, 'rate-limited']]) {
    respond = () => jsonResponse(status, { error: `err ${code}`, code });
    await assert.rejects(remote.remoteConnect({ id: ID }), (e) => {
      assert.equal(e.name, 'RemoteError');
      assert.equal(e.status, status);
      assert.equal(e.code, code);
      return true;
    });
    assert.equal(remote.isRemote(), false, 'no session after a failed connect');
  }
});

test('remoteConnect rejects malformed IDs, bases and host replies without storing anything', async () => {
  await assert.rejects(remote.remoteConnect({ id: '12' }), { code: 'bad-id' });
  await assert.rejects(remote.remoteConnect({ id: ID, base: 'javascript:alert(1)' }), { code: 'bad-base' });
  assert.equal(calls.length, 0);
  respond = () => jsonResponse(200, { token: 'x' });
  await assert.rejects(remote.remoteConnect({ id: ID }), { code: 'bad-host-reply' });
  respond = () => jsonResponse(200, {});
  await assert.rejects(remote.remoteConnect({ id: ID }), { code: 'bad-host-reply' });
  assert.equal(remote.isRemote(), false);
});

test('remoteConnect passes the abort signal through', async () => {
  const ctrl = new AbortController();
  globalThis.fetch = (url, init) =>
    new Promise((_, reject) => init.signal.addEventListener('abort', () => reject(init.signal.reason)));
  const pending = remote.remoteConnect({ id: ID, signal: ctrl.signal });
  ctrl.abort();
  await assert.rejects(pending, (e) => e.name === 'AbortError');
});

test('lookupHost reports presence', async () => {
  respond = () => jsonResponse(200, { id: ID, online: true });
  assert.deepEqual(await remote.lookupHost('123 456 789'), { id: ID, online: true });
  assert.equal(calls[0].url, `/v1/hosts/${ID}`);
  await assert.rejects(remote.lookupHost('1'), { code: 'bad-id' });
});

test('getIceServers caches, filters junk and falls back to empty on failure', async () => {
  enterRemote('https://r.example.com');
  respond = () => jsonResponse(200, {
    ttlSeconds: 600,
    iceServers: [
      { urls: ['stun:stun.example.com:3478'] },
      { urls: ['turn:turn.example.com:3478'], username: 'u', credential: 'c' },
      { urls: ['http://evil.example.com'] },
      { urls: [] },
      'nonsense',
    ],
  });
  const first = await remote.getIceServers();
  assert.equal(first.length, 2);
  assert.equal(first[1].username, 'u');
  assert.equal(calls[0].url, `https://r.example.com/v1/ice?id=${ID}`);
  await remote.getIceServers();
  assert.equal(calls.length, 1, 'second call is served from cache');

  remote.clearRemoteState();
  enterRemote('https://r.example.com');
  respond = () => jsonResponse(500, {});
  assert.deepEqual(await remote.getIceServers(), []);
  globalThis.fetch = async () => { throw new TypeError('network down'); };
  remote.clearRemoteState();
  enterRemote('https://r.example.com');
  assert.deepEqual(await remote.getIceServers(), []);
});

test('handleRemoteUnauthorized ends the session and returns to the ID page', () => {
  remote.handleRemoteUnauthorized();
  assert.deepEqual(replaced, [], 'no-op outside remote mode');
  enterRemote();
  remote.handleRemoteUnauthorized();
  assert.deepEqual(replaced, ['/remote.html?reason=expired']);
  assert.equal(remote.isRemote(), false);
});

test('api() in remote mode: 401 ends the session, other errors do not', async () => {
  enterRemote();
  respond = () => jsonResponse(403, { error: 'nope', code: 'not-available-remotely' });
  await assert.rejects(api('/api/files/upload', 'POST', {}), (e) => e.status === 403 && e.code === 'not-available-remotely');
  assert.equal(remote.isRemote(), true);
  assert.deepEqual(replaced, []);

  respond = () => jsonResponse(401, { error: 'bad token', authRequired: true });
  await assert.rejects(api('/api/status'), (e) => e.status === 401 && e.authRequired === true);
  assert.equal(remote.isRemote(), false);
  assert.deepEqual(replaced, ['/remote.html?reason=expired']);
});

test('api() in normal mode never redirects on 401', async () => {
  respond = () => jsonResponse(401, { error: 'token required', authRequired: true });
  await assert.rejects(api('/api/status'), (e) => e.authRequired === true);
  assert.deepEqual(replaced, []);
  assert.equal(calls[0].url, '/api/status');
});

function fakePc(initial = 'gathering') {
  const pc = new EventTarget();
  pc.iceGatheringState = initial;
  pc.finish = () => {
    pc.iceGatheringState = 'complete';
    pc.dispatchEvent(new Event('icegatheringstatechange'));
  };
  return pc;
}

test('waitForIceGathering resolves when gathering completes', async () => {
  assert.equal(await remote.waitForIceGathering(fakePc('complete')), undefined);
  const pc = fakePc();
  const waiting = remote.waitForIceGathering(pc, 5000);
  pc.dispatchEvent(new Event('icegatheringstatechange')); // still gathering: keeps waiting
  let done = false;
  waiting.then(() => { done = true; });
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(done, false);
  pc.finish();
  await waiting;
});

test('waitForIceGathering gives up after the timeout', async () => {
  const started = Date.now();
  await remote.waitForIceGathering(fakePc(), 30);
  assert.ok(Date.now() - started < 1000);
});

test('describeViewer names the browser and OS', () => {
  const cases = [
    ['Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15', 'Safari on macOS'],
    ['Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Version/17.0 Mobile/15E148 Safari/604.1', 'Safari on iOS'],
    ['Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/120.0 Mobile Safari/537.36', 'Chrome on Android'],
    ['Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36 Edg/120.0', 'Edge on Windows'],
    ['Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0', 'Firefox on Windows'],
    ['Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36', 'Chrome on Linux'],
    ['', 'Browser on unknown OS'],
  ];
  for (const [userAgent, expected] of cases) {
    assert.equal(remote.describeViewer({ userAgent }), expected);
  }
});

test('passwordProof matches an independent PBKDF2 + HMAC computation', async () => {
  const { pbkdf2Sync, createHmac } = await import('node:crypto');
  const nonce = '00112233445566778899aabbccddeeff';
  const key = pbkdf2Sync('correct horse battery', `tailremote-rdv-v1:${ID}`, 600000, 32, 'sha256');
  const expected = createHmac('sha256', key).update(`connect|${ID}|1700000000|${nonce}`).digest('hex');
  assert.deepEqual(
    await remote.passwordProof('correct horse battery', ID, { now: 1700000000123, nonce }),
    { ts: 1700000000, nonce, proof: expected },
  );
});
