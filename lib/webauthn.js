// ---------------------------------------------------------------------------
// The WebAuthn "engine", written by hand with only Node built-ins.
//
// This file is the heart of the demo. It contains the four things a real
// WebAuthn library does for you and that we instead do in the open:
//   1. parseAuthData()   - turn the raw authenticator-data bytes into fields
//   2. coseToJwk()       - turn the authenticator's COSE public key into a JWK
//   3. derToRaw()        - convert an ECDSA signature from DER to raw r||s
//   4. verifyAssertion() - check the signature with WebCrypto
//
// We only support ES256 (ECDSA on the P-256 curve), which is what Touch ID,
// Windows Hello and Android passkeys use.
// ---------------------------------------------------------------------------

import { webcrypto } from 'node:crypto';
import { decodeCbor } from './cbor.js';
import { toB64url } from './base64url.js';

const subtle = webcrypto.subtle;

/** SHA-256 of a buffer -> Buffer. */
export async function sha256(buf) {
  const digest = await subtle.digest('SHA-256', buf);
  return Buffer.from(digest);
}

// ---------------------------------------------------------------------------
// 1. Authenticator data
//
// Layout (https://w3c.github.io/webauthn/#authenticator-data):
//   rpIdHash          32 bytes   SHA-256 of the RP ID ("localhost")
//   flags              1 byte    bit field (see below)
//   signCount          4 bytes   big-endian counter
//   --- only present when the AT flag is set (i.e. during registration) ---
//   aaguid            16 bytes   authenticator model id
//   credentialIdLen    2 bytes   big-endian
//   credentialId       N bytes
//   credentialPublicKey         COSE key, CBOR encoded (variable length)
// ---------------------------------------------------------------------------
export function parseAuthData(authData) {
  const buf = Buffer.from(authData);

  const rpIdHash = buf.subarray(0, 32);
  const flagsByte = buf[32];
  const signCount = buf.readUInt32BE(33);

  const flags = {
    up: !!(flagsByte & 0x01), // User Present (touched the authenticator)
    uv: !!(flagsByte & 0x04), // User Verified (biometric / PIN)
    be: !!(flagsByte & 0x08), // Backup Eligible (can be synced)
    bs: !!(flagsByte & 0x10), // Backup State (is currently synced)
    at: !!(flagsByte & 0x40), // Attested credential data present
    ed: !!(flagsByte & 0x80), // Extension data present
  };

  const result = {
    rpIdHashHex: rpIdHash.toString('hex'),
    flagsByte,
    flags,
    signCount,
  };

  // Attested credential data is only included on registration (create), not
  // on assertions (get). The AT flag tells us whether it's there.
  if (flags.at) {
    let offset = 37;
    const aaguid = buf.subarray(offset, offset + 16);
    offset += 16;

    const credIdLen = buf.readUInt16BE(offset);
    offset += 2;

    const credentialId = buf.subarray(offset, offset + credIdLen);
    offset += credIdLen;

    // Everything left is the COSE public key (CBOR).
    const cosePublicKey = decodeCbor(buf.subarray(offset));

    result.aaguidHex = aaguid.toString('hex');
    result.credentialId = toB64url(credentialId);
    result.cosePublicKey = cosePublicKey;
  }

  return result;
}

// ---------------------------------------------------------------------------
// 2. COSE key -> JWK
//
// The public key inside authenticator data is a COSE_Key (a CBOR map keyed by
// integers). For an EC2 (elliptic curve) key the labels are:
//   1  -> kty  (2  = EC2)
//   3  -> alg  (-7 = ES256)
//  -1  -> crv  (1  = P-256)
//  -2  -> x    (32-byte coordinate)
//  -3  -> y    (32-byte coordinate)
// WebCrypto can't import COSE directly, so we translate to a JWK, which it can.
// ---------------------------------------------------------------------------
export function coseToJwk(cose) {
  const kty = cose.get(1);
  const alg = cose.get(3);

  if (kty !== 2) {
    throw new Error(`Unsupported key type (kty=${kty}); this demo only handles EC2.`);
  }
  if (alg !== -7) {
    throw new Error(`Unsupported algorithm (alg=${alg}); this demo only handles ES256 (-7).`);
  }

  const crv = cose.get(-1);
  if (crv !== 1) {
    throw new Error(`Unsupported curve (crv=${crv}); this demo only handles P-256.`);
  }

  const x = cose.get(-2);
  const y = cose.get(-3);

  return {
    kty: 'EC',
    crv: 'P-256',
    x: toB64url(x),
    y: toB64url(y),
  };
}

// ---------------------------------------------------------------------------
// 3. ECDSA signature: DER -> raw (IEEE P1363)
//
// Authenticators return the signature in ASN.1 DER:
//   30 LEN 02 RLEN <r> 02 SLEN <s>
// WebCrypto's ECDSA verify wants the raw form instead: r and s each left-padded
// to 32 bytes and concatenated (64 bytes total). So we parse the DER and
// repack it.
// ---------------------------------------------------------------------------
export function derToRaw(derSig) {
  const der = Buffer.from(derSig);
  let offset = 0;

  if (der[offset++] !== 0x30) throw new Error('Invalid DER: expected SEQUENCE');
  offset++; // total sequence length (we don't need it)

  if (der[offset++] !== 0x02) throw new Error('Invalid DER: expected INTEGER (r)');
  let rLen = der[offset++];
  let r = der.subarray(offset, offset + rLen);
  offset += rLen;

  if (der[offset++] !== 0x02) throw new Error('Invalid DER: expected INTEGER (s)');
  let sLen = der[offset++];
  let s = der.subarray(offset, offset + sLen);
  offset += sLen;

  // DER integers may have a leading 0x00 (to keep them positive) or be shorter
  // than 32 bytes. Normalise both to exactly 32 bytes.
  r = normalizeTo32(r);
  s = normalizeTo32(s);

  return Buffer.concat([r, s]); // 64 bytes
}

function normalizeTo32(b) {
  // Strip any leading zero bytes.
  let start = 0;
  while (start < b.length - 1 && b[start] === 0x00) start++;
  b = b.subarray(start);
  // Left-pad with zeros up to 32 bytes.
  if (b.length > 32) throw new Error('Signature integer longer than 32 bytes');
  const out = Buffer.alloc(32);
  b.copy(out, 32 - b.length);
  return out;
}

// ---------------------------------------------------------------------------
// 4. Verify an assertion signature.
//
// The authenticator signs:  authenticatorData || SHA-256(clientDataJSON)
// We rebuild those exact bytes and ask WebCrypto to verify them against the
// stored public key.
// ---------------------------------------------------------------------------
export async function verifyAssertion({ jwk, authData, clientDataJSON, signature }) {
  const key = await subtle.importKey(
    'jwk',
    jwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['verify'],
  );

  const clientDataHash = await sha256(clientDataJSON);
  const signedData = Buffer.concat([Buffer.from(authData), clientDataHash]);
  const rawSig = derToRaw(signature);

  const verified = await subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    key,
    rawSig,
    signedData,
  );

  return {
    verified,
    clientDataHashHex: clientDataHash.toString('hex'),
    signedDataHex: signedData.toString('hex'),
    rawSignatureHex: rawSig.toString('hex'),
  };
}
