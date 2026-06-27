// ===========================================================================
// Passkey teaching demo — zero-dependency server.
//
// Uses ONLY Node built-ins (http, crypto, fs). No express, no @simplewebauthn,
// no cbor package. The point is to expose every payload and every step.
//
//   GET  /                      -> static files in public/
//   POST /register/challenge    -> creation options (the challenge)
//   POST /register/verify       -> parse + store the new credential
//   POST /login/challenge       -> request options (a fresh challenge)
//   POST /login/verify          -> verify the signature, bump the counter
//   POST /reset                 -> wipe the "database" so the demo can re-run
// ===========================================================================

import http from 'node:http';
import { randomBytes } from 'node:crypto';
import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join, extname } from 'node:path';

import { toB64url, fromB64url } from './lib/base64url.js';
import { decodeCbor } from './lib/cbor.js';
import {
  parseAuthData,
  coseToJwk,
  verifyAssertion,
  sha256,
} from './lib/webauthn.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = join(__dirname, 'public');
const DATA_FILE = join(__dirname, 'data', 'credentials.json');

// --- Relying Party (your website) identity ------------------------------
// On localhost the browser treats http as a secure context, so no TLS needed.
const PORT = Number(process.env.PORT) || 3000;
const RP_ID = 'localhost';
const RP_NAME = 'Passkey Teaching Demo';
const ORIGIN = `http://localhost:${PORT}`;

// --- In-memory challenge store ------------------------------------------
// A challenge is single-use: we hand it out, then expect it back. Real apps
// keep this in the user's server-side session; here a Map keyed by username is
// enough to demonstrate the idea.
const pendingChallenges = new Map(); // username -> base64url challenge

// ===========================================================================
// "Database" helpers — a flat JSON file so students can read what we store.
// ===========================================================================
async function loadCredentials() {
  if (!existsSync(DATA_FILE)) return [];
  const raw = await readFile(DATA_FILE, 'utf8');
  return raw.trim() ? JSON.parse(raw) : [];
}

async function saveCredentials(list) {
  await mkdir(dirname(DATA_FILE), { recursive: true });
  await writeFile(DATA_FILE, JSON.stringify(list, null, 2));
}

// ===========================================================================
// Route handlers
// ===========================================================================

// --- Step 1: registration challenge -------------------------------------
async function registerChallenge(body) {
  const username = (body.username || '').trim();
  if (!username) throw httpError(400, 'username is required');

  const challenge = toB64url(randomBytes(32));
  const userId = toB64url(randomBytes(16)); // the user handle
  pendingChallenges.set(username, challenge);

  // Don't let the same authenticator register twice for this user.
  const existing = (await loadCredentials()).filter((c) => c.username === username);

  const options = {
    challenge,
    rp: { id: RP_ID, name: RP_NAME },
    user: {
      id: userId,
      name: username,
      displayName: username,
    },
    // Tell the authenticator which signature algorithms we accept.
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }], // -7 = ES256
    authenticatorSelection: {
      residentKey: 'preferred',
      userVerification: 'preferred',
    },
    timeout: 60000,
    attestation: 'none',
    excludeCredentials: existing.map((c) => ({
      type: 'public-key',
      id: c.credentialId,
      transports: c.transports,
    })),
  };

  return {
    options,
    _explain: {
      challenge: 'Random bytes the authenticator must sign. Proves this registration is fresh (anti-replay). We remember it server-side and check it in step 3.',
      'rp.id': 'The Relying Party ID — your site\'s domain ("localhost" here). A passkey is bound to this and can never be used on another domain.',
      'user.id': 'An opaque "user handle" (NOT the username/email). Stored in the authenticator and returned on login. Should be random & stable per user.',
      pubKeyCredParams: 'Signature algorithms you accept, best first. -7 is ES256 (ECDSA P-256) — the common one.',
      authenticatorSelection: 'Preferences: residentKey=preferred asks for a discoverable passkey; userVerification=preferred asks for biometric/PIN.',
      attestation: '"none" = we are not asking the authenticator to prove its make/model. Simplest and most private; fine for most sites.',
      excludeCredentials: 'Credentials this user already has, so the authenticator won\'t create a duplicate.',
    },
  };
}

// --- Step 3: verify & store registration --------------------------------
async function registerVerify(body) {
  const { username, credential } = body;
  if (!username || !credential) throw httpError(400, 'username and credential are required');

  const expectedChallenge = pendingChallenges.get(username);
  if (!expectedChallenge) throw httpError(400, 'No pending challenge — run step 1 first.');

  // 1) clientDataJSON is plain UTF-8 JSON (base64url for transport).
  const clientDataBytes = fromB64url(credential.response.clientDataJSON);
  const clientData = JSON.parse(clientDataBytes.toString('utf8'));

  const checks = {};
  checks.typeIsCreate = clientData.type === 'webauthn.create';
  checks.challengeMatches = clientData.challenge === expectedChallenge;
  checks.originMatches = clientData.origin === ORIGIN;
  if (!checks.typeIsCreate) throw httpError(400, 'clientData.type is not webauthn.create');
  if (!checks.challengeMatches) throw httpError(400, 'Challenge mismatch (possible replay).');
  if (!checks.originMatches) throw httpError(400, `Origin mismatch: ${clientData.origin}`);

  // 2) attestationObject is CBOR: { fmt, attStmt, authData }.
  const attestationObject = decodeCbor(fromB64url(credential.response.attestationObject));
  const fmt = attestationObject.get('fmt');
  const authData = attestationObject.get('authData');

  // 3) Parse the authenticator data to extract the new public key.
  const parsed = parseAuthData(authData);

  // 4) The rpIdHash inside authData must equal SHA-256("localhost").
  const expectedRpIdHash = (await sha256(Buffer.from(RP_ID))).toString('hex');
  checks.rpIdHashMatches = parsed.rpIdHashHex === expectedRpIdHash;
  if (!checks.rpIdHashMatches) throw httpError(400, 'rpIdHash mismatch.');

  // 5) Convert the COSE public key to a JWK we can store and later verify with.
  const publicKeyJwk = coseToJwk(parsed.cosePublicKey);

  // 6) Build & persist the record. THIS is your "database row".
  const record = {
    username,
    credentialId: parsed.credentialId,
    publicKeyJwk,
    signCount: parsed.signCount,        // reported by the authenticator (often 0)
    transports: credential.response.transports || [],
    aaguidHex: parsed.aaguidHex,
    createdAt: new Date().toISOString(),
    // --- our own app-side bookkeeping (NOT part of WebAuthn) ---
    timesUsed: 0,
    lastUsedAt: null,
  };

  const all = await loadCredentials();
  // Replace any existing record with the same credentialId.
  const filtered = all.filter((c) => c.credentialId !== record.credentialId);
  filtered.push(record);
  await saveCredentials(filtered);

  pendingChallenges.delete(username); // challenge is single-use

  return {
    storedRecord: record,
    decoded: {
      clientData,
      attestation: { fmt, authDataParsed: redactBuffers(parsed) },
    },
    checks,
    _explain: {
      storedRecord: 'Exactly what a real database keeps. Note what is NOT here: the private key (it never leaves the authenticator) and the challenge (single-use, discard it).',
      credentialId: 'The handle for this passkey. You send it back in allowCredentials at login.',
      publicKeyJwk: 'The public half of the key pair. Used to verify every future login signature.',
      signCount: 'A counter the authenticator increments each use. Lets you detect cloned authenticators. Synced passkeys often leave it at 0.',
      'attestation.fmt': '"none" because we asked for no attestation. Other values (e.g. "packed") carry a certificate chain proving the authenticator model.',
      authDataParsed: 'The decoded authenticator data: rpIdHash, flags (UP/UV/BE/BS), the sign counter, the AAGUID, the credential id, and the public key.',
    },
  };
}

// --- Step 4: login challenge --------------------------------------------
async function loginChallenge(body) {
  const username = (body.username || '').trim();
  if (!username) throw httpError(400, 'username is required');

  const creds = (await loadCredentials()).filter((c) => c.username === username);
  if (creds.length === 0) throw httpError(400, `No passkeys registered for "${username}". Register first.`);

  const challenge = toB64url(randomBytes(32));
  pendingChallenges.set(username, challenge);

  const options = {
    challenge,
    rpId: RP_ID,
    timeout: 60000,
    userVerification: 'preferred',
    allowCredentials: creds.map((c) => ({
      type: 'public-key',
      id: c.credentialId,
      transports: c.transports,
    })),
  };

  return {
    options,
    _explain: {
      challenge: 'A brand-new random challenge. The authenticator will sign it so we know the login is fresh.',
      rpId: 'Must match the RP ID the passkey was registered with, or the browser refuses to use it.',
      allowCredentials: 'Which credential IDs this user may use. The browser/authenticator picks a matching passkey.',
      userVerification: 'preferred = ask for biometric/PIN if available.',
    },
  };
}

// --- Step 6: verify login -----------------------------------------------
async function loginVerify(body) {
  const { username, assertion } = body;
  if (!username || !assertion) throw httpError(400, 'username and assertion are required');

  const expectedChallenge = pendingChallenges.get(username);
  if (!expectedChallenge) throw httpError(400, 'No pending challenge — run step 4 first.');

  const all = await loadCredentials();
  const record = all.find((c) => c.credentialId === assertion.id);
  if (!record) throw httpError(400, 'Unknown credential id — not in our database.');

  // 1) Verify clientDataJSON.
  const clientDataBytes = fromB64url(assertion.response.clientDataJSON);
  const clientData = JSON.parse(clientDataBytes.toString('utf8'));

  const checks = {};
  checks.typeIsGet = clientData.type === 'webauthn.get';
  checks.challengeMatches = clientData.challenge === expectedChallenge;
  checks.originMatches = clientData.origin === ORIGIN;
  if (!checks.typeIsGet) throw httpError(400, 'clientData.type is not webauthn.get');
  if (!checks.challengeMatches) throw httpError(400, 'Challenge mismatch (possible replay).');
  if (!checks.originMatches) throw httpError(400, `Origin mismatch: ${clientData.origin}`);

  // 2) Verify the signature over authenticatorData || SHA-256(clientDataJSON).
  const authDataBytes = fromB64url(assertion.response.authenticatorData);
  const signatureBytes = fromB64url(assertion.response.signature);

  const verifyResult = await verifyAssertion({
    jwk: record.publicKeyJwk,
    authData: authDataBytes,
    clientDataJSON: clientDataBytes,
    signature: signatureBytes,
  });
  checks.signatureValid = verifyResult.verified;

  // 3) Sign-counter check. New count should be greater than stored (unless 0).
  const parsed = parseAuthData(authDataBytes);
  const newCount = parsed.signCount;
  checks.counterOk = newCount === 0 || newCount > record.signCount;

  const oldCount = record.signCount;
  if (verifyResult.verified && checks.counterOk) {
    record.signCount = newCount;                  // persist the authenticator's counter
    record.timesUsed = (record.timesUsed || 0) + 1; // our own login counter
    record.lastUsedAt = new Date().toISOString();   // our own bookkeeping
    await saveCredentials(all);
  }

  pendingChallenges.delete(username);

  const verified = checks.signatureValid && checks.counterOk;

  return {
    verified,
    checks,
    decoded: {
      clientData,
      authDataParsed: parsed,
    },
    crypto: {
      clientDataHashHex: verifyResult.clientDataHashHex,
      signedDataHex: verifyResult.signedDataHex,
      rawSignatureHex: verifyResult.rawSignatureHex,
    },
    counter: { stored: oldCount, received: newCount, updatedTo: record.signCount },
    appBookkeeping: { timesUsed: record.timesUsed, lastUsedAt: record.lastUsedAt },
    _explain: {
      verified: 'true only if the signature checks out AND the counter looks sane. This is the moment the user is authenticated.',
      'crypto.clientDataHashHex': 'SHA-256 of the clientDataJSON bytes.',
      'crypto.signedDataHex': 'The exact bytes the authenticator signed: authenticatorData concatenated with the clientData hash.',
      'crypto.rawSignatureHex': 'The signature converted from DER to raw r||s so WebCrypto can verify it.',
      counter: 'The AUTHENTICATOR\'s sign counter: stored vs received. A received count lower than stored would suggest a cloned authenticator. Synced passkeys (Touch ID, etc.) always report 0 — that means "no counter", which is allowed. We do NOT increment this ourselves.',
      appBookkeeping: 'OUR OWN fields, not part of WebAuthn. We bump timesUsed and lastUsedAt on every successful login, so the database visibly changes each time even when the authenticator\'s signCount stays 0.',
    },
  };
}

async function resetDatabase() {
  await saveCredentials([]);
  pendingChallenges.clear();
  return { ok: true, message: 'Database cleared.' };
}

// ===========================================================================
// Plumbing: tiny http router + static file server
// ===========================================================================

function httpError(status, message) {
  const e = new Error(message);
  e.status = status;
  return e;
}

// authData parsing returns Buffers in cosePublicKey; turn them into hex so they
// serialize nicely as JSON for the UI.
function redactBuffers(parsed) {
  const out = { ...parsed };
  if (out.cosePublicKey instanceof Map) {
    const obj = {};
    for (const [k, v] of out.cosePublicKey.entries()) {
      obj[k] = Buffer.isBuffer(v) ? `0x${v.toString('hex')}` : v;
    }
    out.cosePublicKey = obj;
  }
  return out;
}

const ROUTES = {
  '/register/challenge': registerChallenge,
  '/register/verify': registerVerify,
  '/login/challenge': loginChallenge,
  '/login/verify': loginVerify,
  '/reset': resetDatabase,
};

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
};

function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', (chunk) => { data += chunk; });
    req.on('end', () => {
      try {
        resolve(data ? JSON.parse(data) : {});
      } catch {
        reject(httpError(400, 'Invalid JSON body'));
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, status, obj) {
  const payload = JSON.stringify(obj, null, 2);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(payload);
}

function serveStatic(req, res) {
  let urlPath = req.url.split('?')[0];
  if (urlPath === '/') urlPath = '/index.html';
  const filePath = join(PUBLIC_DIR, urlPath);

  // Prevent path traversal outside public/.
  if (!filePath.startsWith(PUBLIC_DIR)) {
    res.writeHead(403); res.end('Forbidden'); return;
  }
  if (!existsSync(filePath)) {
    res.writeHead(404); res.end('Not found'); return;
  }
  const body = readFileSync(filePath);
  res.writeHead(200, { 'Content-Type': MIME[extname(filePath)] || 'application/octet-stream' });
  res.end(body);
}

const server = http.createServer(async (req, res) => {
  const urlPath = req.url.split('?')[0];

  if (req.method === 'POST' && ROUTES[urlPath]) {
    try {
      const body = await readBody(req);
      const result = await ROUTES[urlPath](body);
      sendJson(res, 200, result);
    } catch (err) {
      sendJson(res, err.status || 500, { error: err.message });
    }
    return;
  }

  if (req.method === 'GET') {
    serveStatic(req, res);
    return;
  }

  res.writeHead(405); res.end('Method not allowed');
});

server.listen(PORT, () => {
  console.log(`\n  Passkey teaching demo running at ${ORIGIN}`);
  console.log(`  Open that URL in a browser that supports passkeys (Touch ID / Windows Hello).\n`);
});
