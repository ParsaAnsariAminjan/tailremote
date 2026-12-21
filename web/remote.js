// Remote mode lets the viewer reach a host through a TailRemote rendezvous
// server (an AnyDesk-style ID connection) instead of directly over Tailscale
// or a LAN. In normal mode every helper here is a passthrough, so existing
// behaviour is unchanged.
//
// Flow: remote.html calls remoteConnect(), which asks the host's owner for
// permission and keeps {base, id, token} for this tab. From then on api() and
// apiFetch() rewrite /api/... to <base>/v1/h/<id>/api/... and add the Bearer
// token; the host, not the server, validates that token.

const STATE_KEY = 'tailremote.remote';
export const REMOTE_PAGE = '/remote.html';

const ID_RE = /^[1-9]\d{8}$/;
const TOKEN_RE = /^[A-Za-z0-9._~+/=-]{8,256}$/;
const BASE_RE = /^(https?:\/\/[^/?#\s]+)?$/;
const ICE_TIMEOUT_MS = 3000;
const ICE_MAX_AGE_MS = 5 * 60 * 1000;

let memoryState = null;
let iceCache = null;

function store() {
  try {
    return globalThis.sessionStorage ?? null;
  } catch {
    return null;
  }
}

function validState(s) {
  if (!s || typeof s !== 'object') return null;
  if (typeof s.base !== 'string' || !BASE_RE.test(s.base)) return null;
  if (!ID_RE.test(String(s.id)) || !TOKEN_RE.test(String(s.token))) return null;
  return { base: s.base, id: String(s.id), token: String(s.token) };
}

/** "123 456 789" or "123-456-789" -> "123456789", or null if not a valid ID. */
export function normalizeHostId(raw) {
  const id = String(raw ?? '').replace(/[\s-]/g, '');
  return ID_RE.test(id) ? id : null;
}

/** The current remote session {base, id, token}, or null in normal mode. */
export function getRemoteState() {
  if (memoryState) return memoryState;
  const s = store();
  if (!s) return null;
  try {
    return validState(JSON.parse(s.getItem(STATE_KEY) || 'null'));
  } catch {
    return null;
  }
}

export function isRemote() {
  return getRemoteState() !== null;
}

export function setRemoteState(state) {
  const valid = validState(state);
  if (!valid) throw new Error('invalid remote state');
  memoryState = valid;
  try {
    store()?.setItem(STATE_KEY, JSON.stringify(valid));
  } catch {}
  return valid;
}

export function clearRemoteState() {
  memoryState = null;
  iceCache = null;
  try {
    store()?.removeItem(STATE_KEY);
  } catch {}
}

/** Where a host path like "/api/status" should really be fetched from. */
export function remoteUrl(path, state = getRemoteState()) {
  if (!state) return path;
  return `${state.base}/v1/h/${state.id}${path}`;
}

/** fetch() that is transparently routed through the rendezvous server in remote mode. */
export function apiFetch(path, init = {}) {
  const state = getRemoteState();
  if (!state) return fetch(path, init);
  const headers = new Headers(init.headers);
  headers.set('Authorization', `Bearer ${state.token}`);
  return fetch(remoteUrl(path, state), { ...init, headers });
}

/**
 * Called when the host rejects our token (expired, revoked, host restarted).
 * Drops the session and sends the user back to the ID screen.
 */
export function handleRemoteUnauthorized() {
  if (!getRemoteState()) return;
  clearRemoteState();
  try {
    globalThis.location?.replace?.(`${REMOTE_PAGE}?reason=expired`);
  } catch {}
}

export class RemoteError extends Error {
  constructor(message, { status = 0, code = '' } = {}) {
    super(message);
    this.name = 'RemoteError';
    this.status = status;
    this.code = code;
  }
}

async function readJson(response) {
  try {
    return await response.json();
  } catch {
    return {};
  }
}

/** Best-effort label shown in the host's "connection request" prompt. */
export function describeViewer(nav = globalThis.navigator) {
  const ua = String(nav?.userAgent ?? '');
  const browser = /Edg\//.test(ua) ? 'Edge'
    : /OPR\//.test(ua) ? 'Opera'
    : /Firefox\//.test(ua) ? 'Firefox'
    : /Chrome\//.test(ua) ? 'Chrome'
    : /Safari\//.test(ua) ? 'Safari'
    : 'Browser';
  // Android UAs also say "Linux" and iOS UAs also say "Mac OS X", so test them first.
  const os = /Windows/.test(ua) ? 'Windows'
    : /Android/.test(ua) ? 'Android'
    : /iPhone|iPad|iPod/.test(ua) ? 'iOS'
    : /Mac OS X|Macintosh/.test(ua) ? 'macOS'
    : /Linux|X11/.test(ua) ? 'Linux'
    : 'unknown OS';
  return `${browser} on ${os}`;
}

/** Is a host with this ID currently online? Unknown IDs look offline. */
export async function lookupHost(id, { base = '', signal } = {}) {
  const hostId = normalizeHostId(id);
  if (!hostId) throw new RemoteError('ID must be 9 digits', { status: 400, code: 'bad-id' });
  const response = await fetch(`${base}/v1/hosts/${hostId}`, { cache: 'no-store', signal });
  const data = await readJson(response);
  if (!response.ok) {
    throw new RemoteError(data.error || `HTTP ${response.status}`, { status: response.status, code: data.code });
  }
  return { id: hostId, online: Boolean(data.online) };
}

const hex = (bytes) => Array.from(new Uint8Array(bytes), (b) => b.toString(16).padStart(2, '0')).join('');

/**
 * Proof of the unattended-access password. The password never leaves the
 * browser: PBKDF2-SHA256 (salted with the host ID) gives the key the host
 * stored, and an HMAC over a timestamp and nonce proves we have it.
 * Must match password_check() in linux/src/host/tr_rendezvous.c.
 */
export async function passwordProof(password, hostId, { now = Date.now(), nonce } = {}) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw new RemoteError('Passwords need an HTTPS connection', { code: 'insecure-context' });
  const enc = new TextEncoder();
  const base = await subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode(`tailremote-rdv-v1:${hostId}`), iterations: 600000 },
    base,
    256,
  );
  const key = await subtle.importKey('raw', bits, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const ts = Math.floor(now / 1000);
  const n = nonce ?? hex(globalThis.crypto.getRandomValues(new Uint8Array(16)));
  const proof = hex(await subtle.sign('HMAC', key, enc.encode(`connect|${hostId}|${ts}|${n}`)));
  return { ts, nonce: n, proof };
}

/**
 * Ask the host's owner for permission to connect. Resolves once they accept,
 * and stores the session so api()/apiFetch() start using the relay.
 * Rejects with a RemoteError whose code is e.g. host-offline, rejected, timeout.
 * Aborting `signal` makes the server close the prompt on the host.
 */
export async function remoteConnect({ id, base = '', hello, auth, password, signal } = {}) {
  const hostId = normalizeHostId(id);
  if (!hostId) throw new RemoteError('ID must be 9 digits', { status: 400, code: 'bad-id' });
  if (!BASE_RE.test(base)) throw new RemoteError('invalid server address', { code: 'bad-base' });
  const body = { id: hostId };
  if (hello) body.hello = hello;
  if (auth !== undefined) body.auth = auth;
  else if (password) body.auth = await passwordProof(password, hostId);
  const response = await fetch(`${base}/v1/connect`, {
    method: 'POST',
    cache: 'no-store',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    signal,
  });
  const data = await readJson(response);
  if (!response.ok) {
    throw new RemoteError(data.error || `HTTP ${response.status}`, { status: response.status, code: data.code });
  }
  if (typeof data.token !== 'string' || !TOKEN_RE.test(data.token)) {
    throw new RemoteError('The host sent an invalid reply', { status: 502, code: 'bad-host-reply' });
  }
  iceCache = null;
  setRemoteState({ base, id: hostId, token: data.token });
  return { id: hostId };
}

function usableIceServers(list) {
  if (!Array.isArray(list)) return [];
  return list.filter((s) => {
    const urls = Array.isArray(s?.urls) ? s.urls : typeof s?.urls === 'string' ? [s.urls] : [];
    return urls.length > 0 && urls.every((u) => /^(stun|turn|turns):/i.test(String(u)));
  });
}

/**
 * STUN/TURN servers for RTCPeerConnection. Empty in normal mode (host-only
 * candidates, as before). In remote mode a failure also yields [] so the
 * connection can still succeed on reachable networks.
 */
export async function getIceServers() {
  const state = getRemoteState();
  if (!state) return [];
  if (iceCache && Date.now() - iceCache.at < iceCache.maxAge) return iceCache.servers;
  try {
    const response = await fetch(`${state.base}/v1/ice?id=${state.id}`, {
      cache: 'no-store',
      signal: AbortSignal.timeout(ICE_TIMEOUT_MS),
    });
    if (!response.ok) return [];
    const data = await response.json();
    const servers = usableIceServers(data.iceServers);
    const ttlMs = Number.isFinite(data.ttlSeconds) ? data.ttlSeconds * 500 : ICE_MAX_AGE_MS;
    iceCache = { at: Date.now(), servers, maxAge: Math.min(ICE_MAX_AGE_MS, Math.max(0, ttlMs)) };
    return servers;
  } catch {
    return [];
  }
}

/**
 * The viewer sends its offer in one request (no trickle ICE), so in remote
 * mode it must wait for STUN/TURN candidates before reading localDescription.
 * Resolves when gathering completes or after timeoutMs, whichever is first.
 */
export function waitForIceGathering(pc, timeoutMs = 2500) {
  if (pc.iceGatheringState === 'complete') return Promise.resolve();
  return new Promise((resolve) => {
    let timer = null;
    const finish = () => {
      clearTimeout(timer);
      pc.removeEventListener('icegatheringstatechange', onChange);
      resolve();
    };
    const onChange = () => {
      if (pc.iceGatheringState === 'complete') finish();
    };
    timer = setTimeout(finish, timeoutMs);
    pc.addEventListener('icegatheringstatechange', onChange);
  });
}
