# 🔑 How Passkeys Work: a step-by-step, library-free demo

A teaching tool for understanding **passkeys / WebAuthn** from the bytes up. Every
payload that crosses between the browser, the authenticator (Touch ID / Windows
Hello / Android), and the server is shown on the page and explained field by
field. Click the buttons in order and watch what happens.

> There are **no WebAuthn libraries**. The server uses only Node built-ins
> (`http`, `crypto`, `fs`). CBOR decoding, COSE→JWK conversion, DER→raw signature
> conversion, and signature verification are all hand-written in `lib/` so you
> can read exactly what a library would otherwise hide. The frontend uses the
> browser's *native* `navigator.credentials` API (a browser built-in, not a
> library) and vanilla JS.
<img width="1797" height="613" alt="image" src="https://github.com/user-attachments/assets/ae6fa7ba-a448-41e3-ab26-af267d00ffb3" />

<img width="1797" height="1033" alt="image" src="https://github.com/user-attachments/assets/6cf357c5-3be6-4a55-b66a-31c0d6431569" />


## Run it

```bash
node server.js
# then open http://localhost:3000
```

Requires Node 18+ (developed on Node 23). Use a browser/device with a passkey
authenticator (a Mac with Touch ID, Windows Hello, or a phone).

> **Why no HTTPS?** WebAuthn requires a "secure context", but browsers treat
> `http://localhost` as secure. So `rpId = "localhost"` and
> `origin = "http://localhost:3000"` work with no TLS setup.

## What each step shows

### Register a passkey
1. **Request challenge** — server returns `PublicKeyCredentialCreationOptions`
   (random challenge, relying-party id, user info, accepted algorithms).
2. **`navigator.credentials.create()`** — the browser asks the authenticator to
   make a new key pair. You see what was *passed in* and what came *back*
   (`clientDataJSON`, the CBOR `attestationObject`, transports).
3. **Send to server** — the server decodes the CBOR, parses the authenticator
   data, extracts the public key, validates challenge/origin, and **writes the
   record it would store in a database** to `data/credentials.json`.

### Sign in with a passkey
4. **Request challenge** — server returns `PublicKeyCredentialRequestOptions`
   with a fresh challenge and the list of allowed credential IDs.
5. **`navigator.credentials.get()`** — the authenticator signs the challenge.
   You see the returned `authenticatorData`, `clientDataJSON`, and `signature`.
6. **Send to server** — the server rebuilds the signed bytes
   (`authenticatorData || SHA-256(clientDataJSON)`), **verifies the signature**
   with the stored public key, and checks the sign counter. It shows the exact
   bytes that were verified.

## What the server stores (and what it must NOT)

The "database" is `data/credentials.json`. Each record looks like:

```json
{
  "username": "alice",
  "credentialId": "<base64url>",
  "publicKeyJwk": { "kty": "EC", "crv": "P-256", "x": "…", "y": "…" },
  "signCount": 0,
  "transports": ["internal"],
  "aaguidHex": "…",
  "createdAt": "…",
  "timesUsed": 3,
  "lastUsedAt": "…"
}
```

- ✅ Store: the **credential ID**, the **public key**, the **sign counter**, and
  the transports/metadata.
- ❌ Never store: the **private key** (it never leaves the authenticator — the
  server never even sees it) or the **challenge** (single-use; discard after
  verifying).

### Two different "counts" — an important distinction

- **`signCount`** comes *from the authenticator*. We store whatever it reports
  and we must **never** increment it ourselves — it exists so the server can
  detect a *cloned* authenticator (a count that goes backwards). Modern **synced
  passkeys** (iCloud Keychain / Touch ID, most Android & Windows Hello) always
  report `0`, meaning "no counter". Only some hardware keys (e.g. YubiKey)
  actually increment it. So with Touch ID this value legitimately stays `0`.
- **`timesUsed` / `lastUsedAt`** are *our own* application bookkeeping, **not**
  part of WebAuthn. We bump them on every successful login, so the database
  record visibly changes each time — even when `signCount` stays `0`.

## Project layout

```
server.js          zero-dependency HTTP server + the 6 endpoints
lib/base64url.js   base64url <-> bytes
lib/cbor.js        minimal CBOR decoder (just what attestationObject needs)
lib/webauthn.js    parse authData, COSE->JWK, DER->raw sig, verify
public/            the step-by-step UI (index.html, app.js, styles.css)
data/credentials.json   the JSON "database"
```

## Optional classroom exercise: prove the check is real

Before clicking **Step 6**, open DevTools and tamper with the signature, e.g.:

```js
// in the console, after step 5
// (flip a character in the stored assertion the page is about to send)
```

…or edit a byte of the stored `publicKeyJwk` in `data/credentials.json`. The
server will return `verified: false`. This demonstrates that the signature
verification is genuinely cryptographic, not a rubber stamp.

## Scope (kept intentionally small)

- **ES256 only** (ECDSA P-256, COSE alg `-7`) — what platform authenticators use.
- **Attestation is `none`** — we parse and explain `fmt`/`attStmt` but don't
  verify an attestation certificate chain.
- Challenges live in an in-memory map keyed by username; a real app uses the
  server-side session.
- No account system, no multi-device sync logic — just the WebAuthn mechanics.
