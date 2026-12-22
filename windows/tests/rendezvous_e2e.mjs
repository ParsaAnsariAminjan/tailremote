// Runs the Windows rendezvous agent against the real server and a stand-in for
// the host's loopback listener.
//   node windows/tests/rendezvous_e2e.mjs <server.exe> <harness.exe>
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync } from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import * as remote from '../../web/remote.js';

const [serverExe, harnessExe] = process.argv.slice(2);
const tmp = mkdtempSync(path.join(os.tmpdir(), 'rdv-'));
const state = path.join(tmp, 'state');
const port = 18093;
const base = `http://127.0.0.1:${port}`;
const AGENT_KEY = 'agent-key-for-tests';
const PASSWORD = 'correct horse battery';

const store = new Map();
globalThis.sessionStorage = {
  getItem: (k) => store.get(k) ?? null,
  setItem: (k, v) => store.set(k, v),
  removeItem: (k) => store.delete(k),
};

const local = http.createServer((req, res) => {
  let body = '';
  req.on('data', (c) => { body += c; });
  req.on('end', () => {
    res.statusCode = req.headers['x-tr-agent-key'] === AGENT_KEY ? 200 : 403;
    res.end(JSON.stringify({ method: req.method, path: req.url, body }));
  });
});
await new Promise((r) => local.listen(0, '127.0.0.1', r));

const server = spawn(serverExe, ['-addr', `127.0.0.1:${port}`, '-data', path.join(tmp, 'data')], { stdio: 'inherit' });

async function until(fn, what) {
  for (let i = 0; i < 200; i++) {
    try {
      const value = await fn();
      if (value) return value;
    } catch {}
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error(`timed out waiting for ${what}`);
}

async function withAgent(mode, run) {
  const agent = spawn(harnessExe, [base, state, String(local.address().port), AGENT_KEY, mode], { stdio: 'inherit' });
  const exited = new Promise((r) => agent.on('exit', r));
  try {
    const id = await until(() => JSON.parse(readFileSync(path.join(state, 'rendezvous.json'))).id, 'identity');
    await until(async () => (await remote.lookupHost(id, { base })).online, 'host online');
    await run(id);
    assert.equal(await exited, 0, 'agent shuts down cleanly');
  } finally {
    agent.kill();
  }
}

try {
  await until(async () => (await fetch(`${base}/healthz`)).ok, 'server');

  await withAgent('accept', async (id) => {
    await remote.remoteConnect({ id, base, hello: { name: 'e2e' } });
    const post = await remote.apiFetch('/api/sessions/abc/stream', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{"fps":30}',
    });
    assert.deepEqual(await post.json(), { method: 'POST', path: '/api/sessions/abc/stream', body: '{"fps":30}' });
    assert.equal((await remote.apiFetch('/api/sessions/abc', { method: 'DELETE' })).status, 200);
    console.log('ok: accept and relay');

    const set = spawnSync(harnessExe, ['cli', state, 'set-password'], { input: `${PASSWORD}\n` });
    assert.equal(set.status, 0, String(set.stderr));
    remote.clearRemoteState();
    await assert.rejects(remote.remoteConnect({ id, base, password: 'wrong-password-1' }), { code: 'auth-failed' });
    await remote.remoteConnect({ id, base, password: PASSWORD });
    assert.equal((await remote.apiFetch('/api/status')).status, 200);
    console.log('ok: unattended password');
  });

  await withAgent('reject', async (id) => {
    remote.clearRemoteState();
    await assert.rejects(remote.remoteConnect({ id, base }), { code: 'rejected' });
    console.log('ok: reject');
  });
} finally {
  server.kill();
  local.close();
}
