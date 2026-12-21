// End-to-end check of the web transport layer against the real Go rendezvous
// server (server/) with a fake host. Skipped when the Go toolchain is missing.
import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const hasGo = spawnSync('go', ['version']).status === 0;
const skip = hasGo ? false : 'Go toolchain not installed';

const SESSION_TOKEN = 'e2e-session-token-1234';

let tmp, server, base, hostId, hostToken, hostAbort;
let remote, api;
let replaced = [];
const hostLog = []; // every event the fake host saw
const hostBehavior = { token: SESSION_TOKEN, reject: false, holdConnect: false };

function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.listen(0, '127.0.0.1', () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
    s.on('error', reject);
  });
}

async function waitFor(fn, what, ms = 5000) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    try {
      if (await fn()) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error(`timed out waiting for ${what}`);
}

async function* sseEvents(response) {
  const decoder = new TextDecoder();
  let buffer = '';
  for await (const chunk of response.body) {
    buffer += decoder.decode(chunk, { stream: true });
    let end;
    while ((end = buffer.indexOf('\n\n')) >= 0) {
      const raw = buffer.slice(0, end);
      buffer = buffer.slice(end + 2);
      let name = '';
      let data = '';
      for (const line of raw.split('\n')) {
        if (line.startsWith('event: ')) name = line.slice(7);
        else if (line.startsWith('data: ')) data += line.slice(6);
      }
      if (name) yield { name, data: data ? JSON.parse(data) : {} };
    }
  }
}

function hostAnswer(requestId, answer) {
  return fetch(`${base}/v1/hosts/answer`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${hostToken}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ requestId, answer }),
  });
}

function hostError(requestId, code) {
  return fetch(`${base}/v1/hosts/answer`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${hostToken}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ requestId, error: { code } }),
  });
}

// Minimal stand-in for the host agent: approves connects, checks the token
// itself, and serves a few /api routes.
async function runFakeHost() {
  hostAbort = new AbortController();
  const response = await fetch(`${base}/v1/hosts/events`, {
    headers: { Authorization: `Bearer ${hostToken}` },
    signal: hostAbort.signal,
  });
  (async () => {
    try {
      for await (const ev of sseEvents(response)) {
        hostLog.push(ev);
        if (ev.name === 'connect-request') {
          if (hostBehavior.holdConnect) continue;
          if (hostBehavior.reject) await hostError(ev.data.requestId, 'rejected');
          else await hostAnswer(ev.data.requestId, { token: hostBehavior.token });
        } else if (ev.name === 'http-request') {
          const req = ev.data;
          if (req.token !== hostBehavior.token) {
            await hostAnswer(req.requestId, {
              status: 401, contentType: 'application/json',
              body: JSON.stringify({ error: 'bad token', authRequired: true }),
            });
            continue;
          }
          let status = 404;
          let body = { error: 'unknown route' };
          if (req.method === 'GET' && req.path === '/api/status') {
            status = 200;
            body = { name: 'Test Host', displays: [{ id: 'd1' }] };
          } else if (req.method === 'POST' && req.path === '/api/offer') {
            status = 200;
            body = { sessionID: 'sess_1', sdp: `ANSWER:${JSON.parse(req.body).sdp}` };
          } else if (req.method === 'DELETE' && req.path === '/api/sessions/sess_1') {
            status = 200;
            body = {};
          }
          await hostAnswer(req.requestId, { status, contentType: 'application/json', body: JSON.stringify(body) });
        }
      }
    } catch {}
  })();
  await waitFor(() => hostLog.some((e) => e.name === 'ready'), 'host ready');
}

before(async () => {
  if (!hasGo) return;
  tmp = mkdtempSync(path.join(os.tmpdir(), 'tailremote-e2e-'));
  const bin = path.join(tmp, 'rendezvous');
  execFileSync('go', ['build', '-o', bin, '.'], { cwd: path.join(root, 'server') });
  const port = await freePort();
  base = `http://127.0.0.1:${port}`;
  server = spawn(bin, [
    '-addr', `127.0.0.1:${port}`, '-data', path.join(tmp, 'data'), '-web', path.join(root, 'web'),
    '-accept-timeout', '5s', '-proxy-timeout', '3s',
  ], { stdio: 'ignore' });
  await waitFor(async () => (await fetch(`${base}/healthz`)).ok, 'server');

  const reg = await (await fetch(`${base}/v1/hosts/register`, {
    method: 'POST', body: JSON.stringify({ name: 'e2e host', os: 'linux' }),
  })).json();
  hostId = reg.id;
  hostToken = reg.token;
  await runFakeHost();

  globalThis.window = globalThis;
  const store = new Map();
  globalThis.sessionStorage = {
    getItem: (k) => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: (k) => store.delete(k),
  };
  globalThis.location = { replace: (url) => replaced.push(url) };
  remote = await import('../web/remote.js');
  ({ api } = await import('../web/api.js'));
});

after(() => {
  hostAbort?.abort();
  server?.kill();
  if (tmp) rmSync(tmp, { recursive: true, force: true });
});

test('the server serves the ID page and the viewer assets', { skip }, async () => {
  const landing = await fetch(`${base}/`);
  assert.equal(landing.status, 200);
  assert.match(await landing.text(), /Connect by ID/);
  const viewer = await fetch(`${base}/index.html`, { redirect: 'manual' });
  assert.equal(viewer.status, 200);
  assert.match(await viewer.text(), /id="viewer"/);
  assert.equal((await fetch(`${base}/remote-page.js`)).status, 200);
  assert.equal((await fetch(`${base}/remote.js`)).status, 200);
});

test('lookupHost sees the host online', { skip }, async () => {
  assert.deepEqual(await remote.lookupHost(hostId, { base }), { id: hostId, online: true });
  assert.deepEqual(await remote.lookupHost('999999999', { base }), { id: '999999999', online: false });
});

test('connect, then api() reaches the host through the relay', { skip }, async () => {
  await remote.remoteConnect({ id: hostId, base, hello: { name: 'Node e2e' } });
  assert.equal(remote.isRemote(), true);
  const connect = hostLog.findLast((e) => e.name === 'connect-request');
  assert.equal(connect.data.hello.name, 'Node e2e');

  assert.deepEqual(await api('/api/status'), { name: 'Test Host', displays: [{ id: 'd1' }] });
  assert.deepEqual(await api('/api/offer', 'POST', { sdp: 'OFFER', displayID: 'd1' }), {
    sessionID: 'sess_1', sdp: 'ANSWER:OFFER',
  });
  const del = await remote.apiFetch('/api/sessions/sess_1', { method: 'DELETE' });
  assert.equal(del.status, 200);
});

test('getIceServers returns the server-provided STUN list', { skip }, async () => {
  const servers = await remote.getIceServers();
  assert.ok(servers.length >= 1);
  assert.ok(servers[0].urls.every((u) => u.startsWith('stun:')));
});

test('endpoints that are not allowed remotely are refused', { skip }, async () => {
  for (const [path, method] of [['/api/files/upload', 'POST'], ['/api/update/install', 'POST'], ['/api/auth', 'POST']]) {
    await assert.rejects(api(path, method, {}), (e) => e.status === 403 && e.code === 'not-available-remotely');
  }
  assert.equal(remote.isRemote(), true, 'a refused call does not end the session');
});

test('a host that rejects the request surfaces a rejected error and no session', { skip }, async () => {
  remote.clearRemoteState();
  hostBehavior.reject = true;
  try {
    await assert.rejects(remote.remoteConnect({ id: hostId, base }), { name: 'RemoteError', code: 'rejected' });
  } finally {
    hostBehavior.reject = false;
  }
  assert.equal(remote.isRemote(), false);
});

test('cancelling while waiting closes the prompt on the host', { skip }, async () => {
  hostBehavior.holdConnect = true;
  const before = hostLog.length;
  const ctrl = new AbortController();
  const pending = remote.remoteConnect({ id: hostId, base, signal: ctrl.signal });
  await waitFor(() => hostLog.slice(before).some((e) => e.name === 'connect-request'), 'connect-request');
  ctrl.abort();
  await assert.rejects(pending, (e) => e.name === 'AbortError');
  await waitFor(() => hostLog.slice(before).some((e) => e.name === 'connect-cancel'), 'connect-cancel');
  hostBehavior.holdConnect = false;
});

test('a token the host no longer accepts sends the user back to the ID page', { skip }, async () => {
  await remote.remoteConnect({ id: hostId, base });
  assert.equal((await api('/api/status')).name, 'Test Host');
  hostBehavior.token = 'rotated-token-9999'; // e.g. host restarted
  replaced = [];
  await assert.rejects(api('/api/status'), (e) => e.status === 401 && e.authRequired);
  assert.deepEqual(replaced, ['/remote.html?reason=expired']);
  assert.equal(remote.isRemote(), false);
});
