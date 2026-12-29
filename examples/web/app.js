// The page follows `next` from the server. Only status 200 means signed in.
const $ = (id) => document.getElementById(id);
const text = new TextEncoder();
let ticket = '';

function base64url(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
}

// --- The key of this browser. It can't be exported, not even by a script on this page. ---

function store(mode, use) {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open('shinkai', 1);
    open.onupgradeneeded = () => open.result.createObjectStore('keys');
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const db = open.result;
      const tx = db.transaction('keys', mode);
      const request = use(tx.objectStore('keys'));
      tx.oncomplete = () => { db.close(); resolve(request.result); };
      tx.onabort = () => { db.close(); reject(tx.error); };
    };
  });
}

async function makeKey() {
  const saved = await store('readonly', (s) => s.get('device'));
  if (saved) return saved;
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  await store('readwrite', (s) => s.put(pair, 'device'));
  return pair;
}

let pair; // one promise, so two clicks don't make two keys
const deviceKey = () => (pair ??= makeKey());

async function sign(...lines) {
  const { privateKey } = await deviceKey();
  return base64url(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, text.encode(lines.join('\n'))));
}

// --- Calls ---

async function send(path, body, headers = {}) {
  const res = await fetch(path, { method: 'POST', body, headers: { 'Content-Type': 'application/json', ...headers } });
  const answer = await res.text();
  return { status: res.status, body: answer ? JSON.parse(answer) : null };
}

async function firstStep(identifier, password) {
  const method = 'identifier_password';
  const type = 'web';
  const signedAt = new Date().toISOString();
  const key = base64url(await crypto.subtle.exportKey('raw', (await deviceKey()).publicKey));
  const signature = await sign('shinkai/v1/login', method, identifier, type, signedAt);
  return send('/v1/login', JSON.stringify({
    method, identifier, password, device: { type, key, signed_at: signedAt, signature },
  }));
}

// Every call with a ticket is signed over the body exactly as it is sent.
async function withTicket(call, fields) {
  const body = JSON.stringify({ ticket, ...fields });
  const hash = base64url(await crypto.subtle.digest('SHA-256', text.encode(body)));
  return send(`/v1/login/${call}`, body, { 'Device-Signature': await sign(`shinkai/v1/login/${call}`, hash) });
}

// --- Page ---

function show(id, title) {
  for (const part of ['password-form', 'pin-form', 'done']) $(part).hidden = part !== id;
  $('title').textContent = title;
  document.title = title;
  ($(id).querySelector('input') ?? $('title')).focus();
}

function problem(answer) {
  const error = answer.body?.errors?.[0];
  const wait = error?.meta?.retry_after;
  $('problem').textContent = (error?.title ?? 'Something went wrong') + (wait ? `. Wait ${wait} seconds.` : '');
  return error?.code;
}

function startAgain() {
  ticket = '';
  show('password-form', 'Log in');
}

async function follow(answer) {
  if (answer.status === 200) {
    if (!await signedIn()) $('problem').textContent = 'Signed in, but this browser did not keep the cookies.';
    return;
  }
  if (answer.status !== 202) {
    const code = problem(answer);
    if (ticket && (code === 'LOGIN-EXPIRED' || code === 'PIN-LOCKED')) startAgain();
    return;
  }
  ticket = answer.body.ticket;
  const { action, methods } = answer.body.next;
  if (!methods.includes('pin')) {
    startAgain();
    $('problem').textContent = `This example can't do the next step: ${methods.join(', ')}`;
    return;
  }
  if (action === 'setup') {
    const setup = await withTicket('setup', { method: 'pin' });
    if (setup.status !== 204) {
      problem(setup);
      startAgain();
      return;
    }
  }
  $('pin-hint').textContent = action === 'setup' ? 'Choose a new PIN with 6 digits.' : 'Type your PIN with 6 digits.';
  show('pin-form', action === 'setup' ? 'New PIN' : 'PIN');
}

// The tokens are in cookies that this script can't read, so the server says who is signed in.
async function signedIn() {
  const res = await fetch('/v1/session');
  if (res.status !== 200) return false;
  const session = await res.json();
  ticket = '';
  $('done').textContent = `Account ${session.account_id}, until ${new Date(session.expires_at).toLocaleString()}.`;
  show('done', 'You are signed in');
  return true;
}

function onSubmit(form, act) {
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const button = form.querySelector('button');
    if (button.disabled) return;
    button.disabled = true;
    $('problem').textContent = '';
    try {
      await follow(await act());
    } catch {
      $('problem').textContent = 'The server or the key of this browser can\'t be reached. Please try again.';
    } finally {
      button.disabled = false;
      $('password').value = '';
      $('pin').value = '';
    }
  });
}

onSubmit($('password-form'), () => firstStep($('identifier').value, $('password').value));
onSubmit($('pin-form'), () => withTicket('step', { method: 'pin', pin: $('pin').value }));
signedIn().catch(() => {}); // already signed in?
