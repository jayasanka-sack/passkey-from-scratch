// ---------------------------------------------------------------------------
// Minimal CBOR decoder (RFC 8949) — JUST enough for WebAuthn.
//
// The `attestationObject` returned by navigator.credentials.create() is CBOR
// encoded, and the credential public key inside it (a "COSE key") is CBOR too.
// Rather than pull in an npm package, we decode it by hand so students can see
// exactly how the bytes map to a structure.
//
// We only implement the major types that actually appear in these payloads:
//   0 = unsigned int   1 = negative int   2 = byte string
//   3 = text string    4 = array          5 = map
// (Tags, floats, and indefinite-length items are not used here.)
// ---------------------------------------------------------------------------

// Read the "argument" of an item: the low 5 bits of the initial byte tell us
// either the value directly (0-23) or how many following bytes hold it.
function readArgument(buf, info, offset) {
  if (info < 24) return { value: info, offset };
  if (info === 24) return { value: buf[offset], offset: offset + 1 };
  if (info === 25) return { value: buf.readUInt16BE(offset), offset: offset + 2 };
  if (info === 26) return { value: buf.readUInt32BE(offset), offset: offset + 4 };
  if (info === 27) {
    // 64-bit. Sign counts etc. are tiny, so Number is safe here.
    return { value: Number(buf.readBigUInt64BE(offset)), offset: offset + 8 };
  }
  throw new Error(`Unsupported CBOR additional info: ${info}`);
}

// Decode one CBOR item starting at `offset`. Returns { value, offset } where
// offset points just past the item we consumed.
function decodeItem(buf, offset) {
  const initialByte = buf[offset++];
  const majorType = initialByte >> 5;      // top 3 bits
  const info = initialByte & 0x1f;         // bottom 5 bits

  const arg = readArgument(buf, info, offset);
  offset = arg.offset;
  const length = arg.value;

  switch (majorType) {
    case 0: // unsigned integer
      return { value: length, offset };

    case 1: // negative integer: encoded value n represents -1 - n
      return { value: -1 - length, offset };

    case 2: { // byte string
      const value = buf.subarray(offset, offset + length);
      return { value, offset: offset + length };
    }

    case 3: { // text string (UTF-8)
      const value = buf.toString('utf8', offset, offset + length);
      return { value, offset: offset + length };
    }

    case 4: { // array of `length` items
      const value = [];
      for (let i = 0; i < length; i++) {
        const item = decodeItem(buf, offset);
        value.push(item.value);
        offset = item.offset;
      }
      return { value, offset };
    }

    case 5: { // map of `length` key/value pairs
      const value = new Map();
      for (let i = 0; i < length; i++) {
        const k = decodeItem(buf, offset);
        offset = k.offset;
        const v = decodeItem(buf, offset);
        offset = v.offset;
        value.set(k.value, v.value);
      }
      return { value, offset };
    }

    default:
      throw new Error(`Unsupported CBOR major type: ${majorType}`);
  }
}

/** Decode the first CBOR item in `buf`. Returns its value. */
export function decodeCbor(buf) {
  return decodeItem(buf, 0).value;
}
