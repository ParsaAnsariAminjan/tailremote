// Behaviour of remote.html: pick an ID, ask the host's owner for permission,
// then open the normal viewer. All network logic lives in remote.js.
import { clearRemoteState, describeViewer, getRemoteState, lookupHost, normalizeHostId, remoteConnect } from './remote.js';

const $ = (id) => document.getElementById(id);
const input = $('hostId');
const password = $('password');
const connectBtn = $('connect');
const cancelBtn = $('cancel');
const presence = $('presence');
const message = $('message');
const VIEWER_PAGE = '/index.html';

const MESSAGES = {
  'host-offline': 'That ID is offline or does not exist.',
  rejected: 'The owner declined the connection.',
  timeout: 'The other computer did not answer in time. Try again.',
  'rate-limited': 'Too many attempts. Wait a moment and try again.',
  'host-busy': 'That computer is handling other requests. Try again shortly.',
  'bad-id': 'The ID must be 9 digits.',
  'auth-failed': 'Wrong password, or unattended access is off on that computer.',
};
const REASONS = {
  expired: 'The session ended. Enter the ID to connect again.',
};

let connecting = null; // AbortController while waiting for the host
let lookupTimer = null;
let lookupSeq = 0;

function show(text, kind = '') {
  message.textContent = text;
  message.dataset.kind = kind;
}

function setPresence(state, text) {
  presence.dataset.state = state;
  presence.textContent = text;
}

function formatId(digits) {
  return digits.replace(/(\d{3})(?=\d)/g, '$1 ').trim();
}

function setBusy(busy) {
  input.disabled = busy;
  password.disabled = busy;
  connectBtn.hidden = busy;
  cancelBtn.hidden = !busy;
}

function refreshButtons() {
  connectBtn.disabled = !normalizeHostId(input.value);
}

async function checkPresence() {
  const id = normalizeHostId(input.value);
  const seq = ++lookupSeq;
  if (!id) {
    setPresence('', '');
    return;
  }
  setPresence('', 'Checking…');
  try {
    const { online } = await lookupHost(id);
    if (seq !== lookupSeq) return;
    setPresence(online ? 'online' : 'offline', online ? 'Online' : 'Offline or unknown ID');
  } catch {
    if (seq === lookupSeq) setPresence('', '');
  }
}

input.addEventListener('input', () => {
  const digits = input.value.replace(/\D/g, '').slice(0, 9);
  input.value = formatId(digits);
  refreshButtons();
  clearTimeout(lookupTimer);
  lookupTimer = setTimeout(checkPresence, 400);
  show('');
});

cancelBtn.addEventListener('click', () => connecting?.abort());

$('form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const id = normalizeHostId(input.value);
  if (!id || connecting) return;
  connecting = new AbortController();
  setBusy(true);
  show(password.value ? 'Checking password…' : 'Waiting for the owner to accept…');
  try {
    await remoteConnect({
      id, hello: { name: describeViewer() }, password: password.value, signal: connecting.signal,
    });
    password.value = '';
    show('Connected. Opening…');
    location.replace(VIEWER_PAGE);
  } catch (error) {
    if (error?.name === 'AbortError') {
      show('Cancelled.');
    } else if (error?.name === 'RemoteError') {
      show(MESSAGES[error.code] || error.message, 'error');
    } else {
      show('Could not reach the server.', 'error');
    }
    setBusy(false);
    input.focus();
  } finally {
    connecting = null;
  }
});

// Landing: a live session goes straight to the viewer; otherwise start fresh.
const params = new URLSearchParams(location.search);
if (getRemoteState() && !params.get('reason')) {
  location.replace(VIEWER_PAGE);
} else {
  clearRemoteState();
  const prefill = normalizeHostId(params.get('id'));
  if (prefill) {
    input.value = formatId(prefill);
    checkPresence();
  }
  const reason = REASONS[params.get('reason')];
  if (reason) show(reason);
  refreshButtons();
  input.focus();
}
