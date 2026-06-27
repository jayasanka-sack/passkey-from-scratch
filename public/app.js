// ===========================================================================
// Browser-side logic. Vanilla JS, ES modules, no frameworks.
//
// It does three kinds of work, repeated for register and login:
//   - talk to our server (fetch JSON)
//   - convert between base64url (JSON-safe) and ArrayBuffers (what the
//     WebAuthn API needs), and back again
//   - call the browser's native navigator.credentials API
// Everything is rendered to the page so nothing is hidden.
// ===========================================================================

// --- base64url helpers (browser) ----------------------------------------
// The server speaks base64url; the WebAuthn API speaks ArrayBuffer. These two
// functions bridge that gap, and they are where most WebAuthn bugs hide.
function b64urlToBuffer(b64url) {
  const b64 = b64url.replace(/-/g, '+').replace(/_/g, '/');
  const padded = b64 + '==='.slice((b64.length + 3) % 4);
  const bin = atob(padded);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes.buffer;
}

function bufferToB64url(buf) {
  const bytes = new Uint8Array(buf);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

// --- tiny rendering helpers ---------------------------------------------
const $ = (sel) => document.querySelector(sel);
const username = () => $('#username').value.trim();

function clear(id) { $(id).innerHTML = ''; }

function card(title, obj, opts = {}) {
  const el = document.createElement('div');
  el.className = 'card' + (opts.note ? ' note' : '');
  const pre = typeof obj === 'string' ? obj : JSON.stringify(obj, null, 2);
  el.innerHTML = `<h4>${title}</h4><pre></pre>`;
  el.querySelector('pre').textContent = pre;
  return el;
}

function explainList(explain) {
  if (!explain) return null;
  const el = document.createElement('div');
  el.className = 'card';
  el.innerHTML = '<h4>Field by field</h4>';
  const ul = document.createElement('ul');
  ul.className = 'explain';
  for (const [k, v] of Object.entries(explain)) {
    const li = document.createElement('li');
    li.innerHTML = `<code>${k}</code> — ${v}`;
    ul.appendChild(li);
  }
  el.appendChild(ul);
  return el;
}

function append(id, ...nodes) {
  const host = $(id);
  for (const n of nodes) if (n) host.appendChild(n);
}

function errorTo(id, msg) {
  const el = document.createElement('div');
  el.className = 'card';
  el.innerHTML = `<h4>Error</h4><div class="error"></div>`;
  el.querySelector('.error').textContent = msg;
  $(id).appendChild(el);
}

async function postJSON(path, body) {
  const res = await fetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

// Pretty-print clientDataJSON (it's base64url of UTF-8 JSON).
function decodeClientData(b64url) {
  const text = new TextDecoder().decode(b64urlToBuffer(b64url));
  return JSON.parse(text);
}

// --- shared state between steps -----------------------------------------
const state = {
  regOptions: null,   // creation options from server
  regCredential: null, // serialized credential to send to server
  logOptions: null,
  logAssertion: null,
};

function enable(sel) { $(sel).disabled = false; }

// ===========================================================================
// REGISTER
// ===========================================================================

// Step 1 — get the challenge / creation options from the server.
async function reg1() {
  clear('#out-reg1');
  try {
    const { options, _explain } = await postJSON('/register/challenge', { username: username() });
    state.regOptions = options;
    append('#out-reg1',
      card('Server → browser: PublicKeyCredentialCreationOptions', options),
      explainList(_explain),
    );
    enable('[data-step="reg2"]');
  } catch (e) { errorTo('#out-reg1', e.message); }
}

// Step 2 — convert fields and call navigator.credentials.create().
async function reg2() {
  clear('#out-reg2');
  try {
    const o = state.regOptions;

    // Convert the base64url fields the server sent into ArrayBuffers, because
    // that is what the WebAuthn API requires.
    const publicKey = {
      ...o,
      challenge: b64urlToBuffer(o.challenge),
      user: { ...o.user, id: b64urlToBuffer(o.user.id) },
      excludeCredentials: (o.excludeCredentials || []).map((c) => ({
        ...c, id: b64urlToBuffer(c.id),
      })),
    };

    append('#out-reg2', card(
      'What we pass to navigator.credentials.create() (base64url fields now ArrayBuffers)',
      {
        ...o,
        challenge: `«ArrayBuffer» (was base64url: ${o.challenge})`,
        user: { ...o.user, id: `«ArrayBuffer» (was: ${o.user.id})` },
      },
    ));

    // *** The actual browser/authenticator call. Touch ID will prompt now. ***
    const cred = await navigator.credentials.create({ publicKey });

    // Serialize the PublicKeyCredential for transport (ArrayBuffers → base64url).
    const serialized = {
      id: cred.id,
      rawId: bufferToB64url(cred.rawId),
      type: cred.type,
      response: {
        clientDataJSON: bufferToB64url(cred.response.clientDataJSON),
        attestationObject: bufferToB64url(cred.response.attestationObject),
        transports: cred.response.getTransports ? cred.response.getTransports() : [],
      },
    };
    state.regCredential = serialized;

    append('#out-reg2',
      card('Authenticator → browser: PublicKeyCredential (serialized to base64url)', serialized),
      card('clientDataJSON decoded (it is just UTF-8 JSON)', decodeClientData(serialized.response.clientDataJSON)),
      explainList({
        id: 'The new credential ID (base64url). The same handle you store and later list in allowCredentials.',
        rawId: 'Binary form of id.',
        clientDataJSON: 'What the browser saw: type, the challenge it received, and the origin. The authenticator signs a hash of this.',
        attestationObject: 'CBOR-encoded. Contains fmt, attStmt, and authData (which holds the new public key). The server decodes this in step 3.',
        transports: 'How this authenticator can be reached next time (e.g. "internal" = platform/biometric).',
      }),
    );
    enable('[data-step="reg3"]');
  } catch (e) { errorTo('#out-reg2', e.message); }
}

// Step 3 — send the credential to the server, which stores it.
async function reg3() {
  clear('#out-reg3');
  try {
    const result = await postJSON('/register/verify', {
      username: username(),
      credential: state.regCredential,
    });
    append('#out-reg3',
      card('Server validation checks', result.checks),
      card('💾 Stored "database" record (data/credentials.json)', result.storedRecord),
      card('Server-decoded clientData + authenticator data', result.decoded),
      explainList(result._explain),
      card('What you do NOT store', 'The private key never leaves the authenticator, so the server never sees it. The challenge is single-use — discard it after verifying.', { note: true }),
    );
  } catch (e) { errorTo('#out-reg3', e.message); }
}

// ===========================================================================
// SIGN IN
// ===========================================================================

// Step 4 — get a fresh challenge / request options.
async function log1() {
  clear('#out-log1');
  try {
    const { options, _explain } = await postJSON('/login/challenge', { username: username() });
    state.logOptions = options;
    append('#out-log1',
      card('Server → browser: PublicKeyCredentialRequestOptions', options),
      explainList(_explain),
    );
    enable('[data-step="log2"]');
  } catch (e) { errorTo('#out-log1', e.message); }
}

// Step 5 — convert fields and call navigator.credentials.get().
async function log2() {
  clear('#out-log2');
  try {
    const o = state.logOptions;
    const publicKey = {
      ...o,
      challenge: b64urlToBuffer(o.challenge),
      allowCredentials: (o.allowCredentials || []).map((c) => ({
        ...c, id: b64urlToBuffer(c.id),
      })),
    };

    append('#out-log2', card(
      'What we pass to navigator.credentials.get()',
      { ...o, challenge: `«ArrayBuffer» (was base64url: ${o.challenge})` },
    ));

    // *** The actual login call. Touch ID prompts; the authenticator signs. ***
    const assertion = await navigator.credentials.get({ publicKey });

    const serialized = {
      id: assertion.id,
      rawId: bufferToB64url(assertion.rawId),
      type: assertion.type,
      response: {
        clientDataJSON: bufferToB64url(assertion.response.clientDataJSON),
        authenticatorData: bufferToB64url(assertion.response.authenticatorData),
        signature: bufferToB64url(assertion.response.signature),
        userHandle: assertion.response.userHandle ? bufferToB64url(assertion.response.userHandle) : null,
      },
    };
    state.logAssertion = serialized;

    append('#out-log2',
      card('Authenticator → browser: assertion (serialized to base64url)', serialized),
      card('clientDataJSON decoded', decodeClientData(serialized.response.clientDataJSON)),
      explainList({
        authenticatorData: 'Bytes describing this authentication: rpIdHash, flags, and the sign counter. The first half of what gets signed.',
        clientDataJSON: 'type ("webauthn.get"), the challenge, and origin. The server hashes this; the hash is the second half of the signed data.',
        signature: 'The authenticator\'s ECDSA signature over authenticatorData + SHA-256(clientDataJSON). The server verifies this with the stored public key.',
        userHandle: 'The user.id you set at registration, returned for discoverable credentials.',
      }),
    );
    enable('[data-step="log3"]');
  } catch (e) { errorTo('#out-log2', e.message); }
}

// Step 6 — send the assertion to the server, which verifies the signature.
async function log3() {
  clear('#out-log3');
  try {
    const result = await postJSON('/login/verify', {
      username: username(),
      assertion: state.logAssertion,
    });

    const pill = document.createElement('div');
    pill.innerHTML = `<span class="result-pill ${result.verified ? 'ok' : 'bad'}">${result.verified ? '✓ Authenticated' : '✗ Rejected'}</span>`;
    $('#out-log3').appendChild(pill);

    const checks = document.createElement('div');
    checks.className = 'card';
    checks.innerHTML = '<h4>Verification checks</h4>';
    const ul = document.createElement('ul');
    ul.className = 'checks';
    for (const [k, v] of Object.entries(result.checks)) {
      const li = document.createElement('li');
      li.className = v ? 'yes' : 'no';
      li.textContent = k;
      ul.appendChild(li);
    }
    checks.appendChild(ul);
    $('#out-log3').appendChild(checks);

    append('#out-log3',
      card('The exact bytes that were verified', result.crypto),
      card('Authenticator sign counter (replay / clone detection)', result.counter),
      card('Our app-side bookkeeping (updated every login)', result.appBookkeeping, { note: true }),
      card('Server-decoded clientData + authenticator data', result.decoded),
      explainList(result._explain),
    );
  } catch (e) { errorTo('#out-log3', e.message); }
}

// ===========================================================================
// Wire up buttons
// ===========================================================================
const handlers = { reg1, reg2, reg3, log1, log2, log3 };
document.querySelectorAll('button[data-step]').forEach((btn) => {
  btn.addEventListener('click', () => handlers[btn.dataset.step]());
});

$('#reset').addEventListener('click', async () => {
  await postJSON('/reset', {});
  ['#out-reg1', '#out-reg2', '#out-reg3', '#out-log1', '#out-log2', '#out-log3'].forEach(clear);
  ['reg2', 'reg3', 'log2', 'log3'].forEach((s) => { $(`[data-step="${s}"]`).disabled = true; });
  alert('Database cleared. Start again at step 1.');
});
