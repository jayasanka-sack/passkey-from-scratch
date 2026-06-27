// ---------------------------------------------------------------------------
// base64url helpers (server side, Node.js)
//
// WebAuthn deals in binary (ArrayBuffers). JSON can't carry binary, so every
// binary value that travels between browser and server is encoded as
// "base64url": like base64 but using '-' and '_' instead of '+' and '/', and
// with the trailing '=' padding stripped. This is the single most common
// source of confusion when learning WebAuthn, so we keep it explicit.
// ---------------------------------------------------------------------------

/** Buffer/Uint8Array -> base64url string */
export function toB64url(buf) {
  return Buffer.from(buf).toString('base64url');
}

/** base64url string -> Buffer (a Node Buffer is also a Uint8Array) */
export function fromB64url(str) {
  return Buffer.from(str, 'base64url');
}
