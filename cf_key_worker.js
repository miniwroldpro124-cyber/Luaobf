// C:\Users\LaptopAT\.gemini\antigravity\scratch\Luaobf_repo\cf_key_worker.js
// JavaScript (ESM) / cf_key_worker.js / Cloudflare Workers & Node.js 24+ / Luau Obfuscator v11.2
/**
 * Luau Obfuscator v11.2 - Hardened X25519 Noise-IK, ChaCha20 + BLAKE2s-128 AEAD,
 * Sharded DO, Lazy Streaming & Split-Exec Edge Worker
 * =============================================================================
 * Security upgrades:
 *  1. Fail-closed MASTER_SECRET: zero default fallback secret.
 *  2. Full ACL enforcement (BANNED_HWIDS / ALLOWED_HWIDS / ALLOWED_USER_KEYS)
 *     on ALL v11 routes: /v11/init, /v11/resume, /v11/module, /v11/split, /v11/heartbeat.
 *  3. Timestamp drift enforcement on /v11/init: Math.abs(now/1000 - tsSec) <= 300.
 *  4. /v11/split strictly filters by requested actionId (`act`) instead of dumping full config.
 *  5. Legacy v10 MODP-256 route disabled by default (requires `ALLOW_LEGACY_V10="true"`).
 *  6. Real RFC 8439 ChaCha20 + RFC 7693 BLAKE2s-128 Encrypt-then-MAC AEAD (128-bit tag)
 *     and BLAKE2s-256 KDF / 128-bit session tickets (replaces custom ARX-128).
 *  7. Deep Stage-2 watermark embedding into coupled `_vst`/carrier slots or binary `_cbuf`
 *     blobs (no strippable `local _WM0,_WM1,_WM2=` prefix).
 */

export const DH_C = 36113n;
export const P_DH = (1n << 256n) - DH_C;
export const Q_DH = (P_DH - 1n) >> 1n;
export const G_DH = 2n;

export const P_25519 = (1n << 255n) - 19n;
export const A24_25519 = 121665n;
export const BASEPOINT_25519 = (() => {
  const b = new Uint8Array(32);
  b[0] = 9;
  return b;
})();

const DO_SHARD_COUNT = 32;
const REPLAY_TTL_MS = 300_000;
const KV_TTL_SECONDS = 300;
const RATE_WINDOW_MS = 60_000;
const MAX_TS_DRIFT_SEC = 300;
const SESSION_TICKET_TTL_MS = 1_800_000; // 30 minutes for seamless rejoin / server-hop
const HEARTBEAT_PERIOD_SEC = 180;        // 3-minute rolling key rotation window
const MAX_LOCAL_CACHE = 8192;

const localSeenKeys = new Map();
const localIpBuckets = new Map();
const localDiagRing = [];

const TEXT_ENC = new TextEncoder();

export function djb2U32(str) {
  let h = 5381;
  const s = String(str || "");
  for (let i = 0; i < s.length; i++) {
    h = (h * 33 + s.charCodeAt(i)) % 4294967296;
  }
  return h >>> 0;
}

export function rotl32(x, k) {
  const u = x >>> 0;
  if (k === 0) return u;
  return ((u << k) | (u >>> (32 - k))) >>> 0;
}

export function rotr32(x, k) {
  const u = x >>> 0;
  if (k === 0) return u;
  return ((u >>> k) | (u << (32 - k))) >>> 0;
}

// Retained solely for legacy v10 opt-in compatibility (`ALLOW_LEGACY_V10="true"`)
export function arx128Step(s0, s1, s2, s3, wIn, mulA = 1664525, mulB = 1013907) {
  let a0 = ((s0 >>> 0) + (s1 >>> 0) + (wIn >>> 0)) % 4294967296;
  let a3 = rotl32((s3 ^ a0) >>> 0, 16);
  let a2 = ((s2 >>> 0) + a3) % 4294967296;
  let a1 = rotl32((s1 ^ a2) >>> 0, 12);
  a0 = (a0 * mulA + a1) % 4294967296;
  a3 = (a3 ^ (a0 >>> 15)) >>> 0;
  a2 = (a2 * mulB + a3) % 4294967296;
  a1 = (a1 ^ (a2 >>> 13)) >>> 0;
  return [a0 >>> 0, a1 >>> 0, a2 >>> 0, a3 >>> 0];
}

export function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hexStr, expectedLen = 0) {
  const clean = String(hexStr || "").trim().toLowerCase().replace(/^0x/, "");
  if (clean.length % 2 !== 0 || !/^[0-9a-f]*$/.test(clean)) return null;
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  if (expectedLen > 0 && out.length !== expectedLen) return null;
  return out;
}

export function constantTimeEqual(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

function concatBytes(...chunks) {
  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

function u32ToBytesLE(v) {
  const u = v >>> 0;
  return new Uint8Array([u & 0xff, (u >>> 8) & 0xff, (u >>> 16) & 0xff, (u >>> 24) & 0xff]);
}

function readU32LE(bytes, off) {
  return (
    (bytes[off] |
      (bytes[off + 1] << 8) |
      (bytes[off + 2] << 16) |
      (bytes[off + 3] << 24)) >>>
    0
  );
}

function writeU32LE(bytes, off, v) {
  const u = v >>> 0;
  bytes[off] = u & 0xff;
  bytes[off + 1] = (u >>> 8) & 0xff;
  bytes[off + 2] = (u >>> 16) & 0xff;
  bytes[off + 3] = (u >>> 24) & 0xff;
}

// ============================================================================
// RFC 7693 BLAKE2s (256-bit Hash / 128-bit Keyed MAC)
// ============================================================================
const BLAKE2S_IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

const BLAKE2S_SIGMA = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

function blake2sCompress(h, block, tLo, tHi, isLast) {
  const v = new Uint32Array(16);
  const m = new Uint32Array(16);
  for (let i = 0; i < 8; i++) {
    v[i] = h[i];
    v[i + 8] = BLAKE2S_IV[i];
  }
  v[12] = (v[12] ^ (tLo >>> 0)) >>> 0;
  v[13] = (v[13] ^ (tHi >>> 0)) >>> 0;
  if (isLast) v[14] = (~v[14]) >>> 0;
  for (let i = 0; i < 16; i++) {
    m[i] = readU32LE(block, i * 4);
  }
  for (let r = 0; r < 10; r++) {
    const s = BLAKE2S_SIGMA[r];
    const G = (a, b, c, d, x, y) => {
      v[a] = (v[a] + v[b] + x) >>> 0;
      v[d] = rotr32((v[d] ^ v[a]) >>> 0, 16);
      v[c] = (v[c] + v[d]) >>> 0;
      v[b] = rotr32((v[b] ^ v[c]) >>> 0, 12);
      v[a] = (v[a] + v[b] + y) >>> 0;
      v[d] = rotr32((v[d] ^ v[a]) >>> 0, 8);
      v[c] = (v[c] + v[d]) >>> 0;
      v[b] = rotr32((v[b] ^ v[c]) >>> 0, 7);
    };
    G(0, 4, 8, 12, m[s[0]], m[s[1]]);
    G(1, 5, 9, 13, m[s[2]], m[s[3]]);
    G(2, 6, 10, 14, m[s[4]], m[s[5]]);
    G(3, 7, 11, 15, m[s[6]], m[s[7]]);
    G(0, 5, 10, 15, m[s[8]], m[s[9]]);
    G(1, 6, 11, 12, m[s[10]], m[s[11]]);
    G(2, 7, 8, 13, m[s[12]], m[s[13]]);
    G(3, 4, 9, 14, m[s[14]], m[s[15]]);
  }
  for (let i = 0; i < 8; i++) {
    h[i] = (h[i] ^ v[i] ^ v[i + 8]) >>> 0;
  }
}

export function blake2s(data, key = null, outLen = 32) {
  const msg = data instanceof Uint8Array ? data : TEXT_ENC.encode(String(data || ""));
  const kBytes = key ? (key instanceof Uint8Array ? key : TEXT_ENC.encode(String(key))) : null;
  const kLen = kBytes ? kBytes.length : 0;
  if (outLen < 1 || outLen > 32) throw new Error("BLAKE2s outLen must be 1..32");
  if (kLen > 32) throw new Error("BLAKE2s key length must be <= 32");

  const h = new Uint32Array(BLAKE2S_IV);
  h[0] = (h[0] ^ (0x01010000 | (kLen << 8) | outLen)) >>> 0;

  let tLo = 0;
  let tHi = 0;
  const addCounter = (inc) => {
    const next = tLo + inc;
    if (next >= 4294967296) tHi = (tHi + Math.floor(next / 4294967296)) >>> 0;
    tLo = next >>> 0;
  };

  const block = new Uint8Array(64);
  if (kLen > 0) {
    block.fill(0);
    block.set(kBytes, 0);
    if (msg.length === 0) {
      addCounter(64);
      blake2sCompress(h, block, tLo, tHi, true);
      const out = new Uint8Array(outLen);
      for (let i = 0; i < outLen; i++) out[i] = (h[i >>> 2] >>> ((i & 3) * 8)) & 0xff;
      return out;
    }
    addCounter(64);
    blake2sCompress(h, block, tLo, tHi, false);
  }

  let off = 0;
  while (msg.length - off > 64) {
    block.set(msg.subarray(off, off + 64), 0);
    off += 64;
    addCounter(64);
    blake2sCompress(h, block, tLo, tHi, false);
  }
  const rem = msg.length - off;
  block.fill(0);
  if (rem > 0) block.set(msg.subarray(off), 0);
  addCounter(rem);
  blake2sCompress(h, block, tLo, tHi, true);

  const out = new Uint8Array(outLen);
  for (let i = 0; i < outLen; i++) {
    out[i] = (h[i >>> 2] >>> ((i & 3) * 8)) & 0xff;
  }
  return out;
}

// ============================================================================
// RFC 8439 ChaCha20 Stream Cipher + BLAKE2s-128 Encrypt-then-MAC AEAD
// ============================================================================
const CHACHA_CONST = new Uint32Array([0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);

export function chacha20Block(key32, counterU32, nonce12) {
  const init = new Uint32Array(16);
  init[0] = CHACHA_CONST[0];
  init[1] = CHACHA_CONST[1];
  init[2] = CHACHA_CONST[2];
  init[3] = CHACHA_CONST[3];
  for (let i = 0; i < 8; i++) init[4 + i] = readU32LE(key32, i * 4);
  init[12] = counterU32 >>> 0;
  init[13] = readU32LE(nonce12, 0);
  init[14] = readU32LE(nonce12, 4);
  init[15] = readU32LE(nonce12, 8);

  const st = new Uint32Array(init);
  const qr = (a, b, c, d) => {
    st[a] = (st[a] + st[b]) >>> 0; st[d] = rotl32((st[d] ^ st[a]) >>> 0, 16);
    st[c] = (st[c] + st[d]) >>> 0; st[b] = rotl32((st[b] ^ st[c]) >>> 0, 12);
    st[a] = (st[a] + st[b]) >>> 0; st[d] = rotl32((st[d] ^ st[a]) >>> 0, 8);
    st[c] = (st[c] + st[d]) >>> 0; st[b] = rotl32((st[b] ^ st[c]) >>> 0, 7);
  };
  for (let i = 0; i < 10; i++) {
    qr(0, 4, 8, 12);
    qr(1, 5, 9, 13);
    qr(2, 6, 10, 14);
    qr(3, 7, 11, 15);
    qr(0, 5, 10, 15);
    qr(1, 6, 11, 12);
    qr(2, 7, 8, 13);
    qr(3, 4, 9, 14);
  }
  const out = new Uint8Array(64);
  for (let i = 0; i < 16; i++) {
    writeU32LE(out, i * 4, (st[i] + init[i]) >>> 0);
  }
  return out;
}

export function chacha20Xor(inputBytes, key32, counterStartU32, nonce12) {
  const out = new Uint8Array(inputBytes.length);
  let ctr = counterStartU32 >>> 0;
  for (let off = 0; off < inputBytes.length; off += 64) {
    const ks = chacha20Block(key32, ctr, nonce12);
    ctr = (ctr + 1) >>> 0;
    const end = Math.min(64, inputBytes.length - off);
    for (let i = 0; i < end; i++) {
      out[off + i] = inputBytes[off + i] ^ ks[i];
    }
  }
  return out;
}

export function makeAeadNonce12(domainU32, idU32, seqU32 = 0) {
  const n = new Uint8Array(12);
  writeU32LE(n, 0, domainU32);
  writeU32LE(n, 4, idU32);
  writeU32LE(n, 8, seqU32);
  return n;
}

export function aeadEncryptBytes(plainBytes, key32, nonce12, aad = new Uint8Array(0)) {
  const macKey = chacha20Block(key32, 0, nonce12).subarray(0, 32);
  const cipherBytes = chacha20Xor(plainBytes, key32, 1, nonce12);
  const macInput = concatBytes(
    aad,
    cipherBytes,
    u32ToBytesLE(aad.length),
    u32ToBytesLE(cipherBytes.length)
  );
  const tag16 = blake2s(macInput, macKey, 16);
  return { cipherBytes, tag16, tagHex: bytesToHex(tag16) };
}

export function aeadDecryptBytes(cipherBytes, key32, nonce12, expectedTag16, aad = new Uint8Array(0)) {
  if (!(expectedTag16 instanceof Uint8Array) || expectedTag16.length !== 16) return null;
  const macKey = chacha20Block(key32, 0, nonce12).subarray(0, 32);
  const macInput = concatBytes(
    aad,
    cipherBytes,
    u32ToBytesLE(aad.length),
    u32ToBytesLE(cipherBytes.length)
  );
  const computedTag16 = blake2s(macInput, macKey, 16);
  if (!constantTimeEqual(computedTag16, expectedTag16)) return null;
  return chacha20Xor(cipherBytes, key32, 1, nonce12);
}

// ============================================================================
// RFC 7748 Curve25519 (`X25519`) Montgomery Ladder Implementation
// ============================================================================
function modP25519(x) {
  const r = x % P_25519;
  return r < 0n ? r + P_25519 : r;
}

function powP25519(base, exp) {
  let b = modP25519(base);
  let e = exp;
  let r = 1n;
  while (e > 0n) {
    if ((e & 1n) === 1n) r = (r * b) % P_25519;
    b = (b * b) % P_25519;
    e >>= 1n;
  }
  return r;
}

export function clampScalar25519(scalar32) {
  const k = new Uint8Array(32);
  k.set(scalar32.subarray(0, 32));
  k[0] &= 248;
  k[31] &= 127;
  k[31] |= 64;
  return k;
}

function decodeLittleEndian25519(bytes32, maskTopBit = false) {
  let x = 0n;
  for (let i = 31; i >= 0; i--) {
    let b = bytes32[i];
    if (i === 31 && maskTopBit) b &= 0x7f;
    x = (x << 8n) | BigInt(b);
  }
  return x;
}

function encodeLittleEndian25519(valBig) {
  let v = modP25519(valBig);
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

export function x25519(scalarBytes32, uBytes32) {
  const kBytes = clampScalar25519(scalarBytes32);
  const k = decodeLittleEndian25519(kBytes, false);
  const u = modP25519(decodeLittleEndian25519(uBytes32, true));

  let x1 = u;
  let x2 = 1n;
  let z2 = 0n;
  let x3 = u;
  let z3 = 1n;
  let swap = 0n;

  for (let t = 254n; t >= 0n; t--) {
    const kt = (k >> t) & 1n;
    swap ^= kt;
    if (swap === 1n) {
      [x2, x3] = [x3, x2];
      [z2, z3] = [z3, z2];
    }
    swap = kt;

    const A = modP25519(x2 + z2);
    const AA = modP25519(A * A);
    const B = modP25519(x2 - z2);
    const BB = modP25519(B * B);
    const E = modP25519(AA - BB);
    const C = modP25519(x3 + z3);
    const D = modP25519(x3 - z3);
    const DA = modP25519(D * A);
    const CB = modP25519(C * B);
    const dacbPlus = modP25519(DA + CB);
    const dacbMinus = modP25519(DA - CB);

    x3 = modP25519(dacbPlus * dacbPlus);
    z3 = modP25519(x1 * modP25519(dacbMinus * dacbMinus));
    x2 = modP25519(AA * BB);
    z2 = modP25519(E * modP25519(AA + modP25519(A24_25519 * E)));
  }

  if (swap === 1n) {
    [x2, x3] = [x3, x2];
    [z2, z3] = [z3, z2];
  }

  const zInv = powP25519(z2, P_25519 - 2n);
  const shared = modP25519(x2 * zInv);
  return encodeLittleEndian25519(shared);
}

export function isNonZeroX25519Secret(bytes32) {
  if (!(bytes32 instanceof Uint8Array) || bytes32.length !== 32) return false;
  let orAcc = 0;
  for (let i = 0; i < 32; i++) orAcc |= bytes32[i];
  return orAcc !== 0;
}

export function randomX25519Keypair() {
  const priv = new Uint8Array(32);
  crypto.getRandomValues(priv);
  const clamped = clampScalar25519(priv);
  const pub = x25519(clamped, BASEPOINT_25519);
  return { privBytes: clamped, pubBytes: pub, pubHex: bytesToHex(pub) };
}

function requireMasterSecret(env) {
  const master = String((env && env.MASTER_SECRET) || "").trim();
  if (!master) return null;
  return master;
}

function deriveDomainKey32(masterSecret, domainLabel) {
  const rootKey = blake2s(TEXT_ENC.encode(String(masterSecret)), null, 32);
  return blake2s(TEXT_ENC.encode(domainLabel), rootKey, 32);
}

export function deriveServerX25519Keypair(env = {}) {
  const explicitHex = String(env.SERVER_X25519_PRIV || "").trim();
  let priv;
  if (explicitHex) {
    priv = hexToBytes(explicitHex, 32);
    if (!priv) throw new Error("Invalid SERVER_X25519_PRIV (expected 64-char hex)");
  } else {
    const master = requireMasterSecret(env);
    if (!master) {
      throw new Error("Missing MASTER_SECRET (fail-closed: no default secret allowed)");
    }
    priv = deriveDomainKey32(master, "luaobf-v11-x25519-static");
  }
  const clamped = clampScalar25519(priv);
  const pub = x25519(clamped, BASEPOINT_25519);
  return { privBytes: clamped, pubBytes: pub, pubHex: bytesToHex(pub) };
}

// ============================================================================
// Client Proof-of-Work (`PoW`), BLAKE2s KDF, Watermarking & 128-Bit Tickets
// ============================================================================
export function computePoWDigestU32(ecBytes32, buildIdU32, powNonceU32) {
  const msg = concatBytes(
    TEXT_ENC.encode("POW1"),
    ecBytes32.subarray(0, 8),
    u32ToBytesLE(buildIdU32),
    u32ToBytesLE(powNonceU32)
  );
  const digest = blake2s(msg, null, 16);
  return readU32LE(digest, 0);
}

export function verifyClientPoW(ecBytes32, buildIdU32, powNonceU32, difficultyBits) {
  const bits = Math.max(0, Math.min(24, Number(difficultyBits || 0)));
  if (bits === 0) return true;
  const digest = computePoWDigestU32(ecBytes32, buildIdU32 >>> 0, powNonceU32 >>> 0);
  const mask = bits === 32 ? 0xffffffff : ((1 << bits) - 1) >>> 0;
  return (digest & mask) === 0;
}

export function solveClientPoW(ecBytes32, buildIdU32, difficultyBits) {
  const bits = Math.max(0, Math.min(24, Number(difficultyBits || 0)));
  if (bits === 0) return 0;
  const mask = ((1 << bits) - 1) >>> 0;
  for (let nonce = 0; nonce <= 0x7fffffff; nonce++) {
    if ((computePoWDigestU32(ecBytes32, buildIdU32 >>> 0, nonce) & mask) === 0) {
      return nonce >>> 0;
    }
  }
  return 0;
}

/**
 * Encodes `(hwidU32, userKeyU32, buildIdU16)` into 3 BLAKE2s-authenticated 32-bit
 * forensic watermark words `[wm0, wm1, wm2]` whitened by `masterSecret` (matches `watermark_forensics.py`).
 */
export function encodeWatermarkWords(hwidU32, userKeyU32, buildIdU16, masterSecret) {
  if (!masterSecret) throw new Error("MASTER_SECRET required for watermark encoding");
  const wmKey = deriveDomainKey32(masterSecret, "luaobf-v11-wm-key");
  const k0 = readU32LE(wmKey, 0);
  const k1 = readU32LE(wmKey, 4);
  const k2 = readU32LE(wmKey, 8);
  const hw = hwidU32 >>> 0;
  const uk = userKeyU32 >>> 0;
  const bid16 = (buildIdU16 >>> 0) & 0xffff;
  const macBytes = blake2s(
    concatBytes(u32ToBytesLE(hw), u32ToBytesLE(uk), u32ToBytesLE(bid16)),
    wmKey,
    16
  );
  let tag16 = readU32LE(macBytes, 0) & 0xffff;
  if (tag16 === 0) tag16 = 0x5a5a;
  const packed2 = (bid16 | (tag16 << 16)) >>> 0;
  return [(hw ^ k0) >>> 0, (uk ^ k1) >>> 0, (packed2 ^ k2) >>> 0];
}

export function decodeWatermarkWords(wm0, wm1, wm2, masterSecret) {
  if (!masterSecret) return null;
  const wmKey = deriveDomainKey32(masterSecret, "luaobf-v11-wm-key");
  const k0 = readU32LE(wmKey, 0);
  const k1 = readU32LE(wmKey, 4);
  const k2 = readU32LE(wmKey, 8);
  const hw = ((wm0 >>> 0) ^ k0) >>> 0;
  const uk = ((wm1 >>> 0) ^ k1) >>> 0;
  const packed2 = ((wm2 >>> 0) ^ k2) >>> 0;
  const bid16 = packed2 & 0xffff;
  const gotTag16 = (packed2 >>> 16) & 0xffff;
  const macBytes = blake2s(
    concatBytes(u32ToBytesLE(hw), u32ToBytesLE(uk), u32ToBytesLE(bid16)),
    wmKey,
    16
  );
  let expTag16 = readU32LE(macBytes, 0) & 0xffff;
  if (expTag16 === 0) expTag16 = 0x5a5a;
  if (gotTag16 !== expTag16) return null;
  return { hwidU32: hw, userKeyU32: uk, buildIdU16: bid16 };
}

/**
 * Embeds `[wm0, wm1, wm2]` deeply into a Stage-2 payload without any strippable `local _WM0=` prefix:
 *  - Mode A (Stage-2 coupled carrier): replaces `__WM_C0__`, `__WM_C1__`, `__WM_C2__`, and
 *    recomputes `__WM_COMP__ = (baseComp ^ wm0 ^ wm1 ^ wm2)` so stripping/altering any watermark
 *    word corrupts initial `_vst` and breaks Stage-2 bytecode decoding.
 *  - Mode B (Stage-2 binary blob carrier): if `bundle` is an object `{ blobHex, wmOffset, vstCompOffset }`,
 *    patches the 12 watermark bytes + 4-byte `_vst` compensation word directly in the binary blob.
 *  - Mode C (plain Luau chunk fallback): binds `[wm0, wm1, wm2]` into a coupled closure check
 *    (zero `_WM0` identifier prefix) so removing the constants breaks execution.
 */
export function embedWatermarkIntoStage2(bundle, wm0, wm1, wm2) {
  if (!bundle) return "";
  const w0 = wm0 >>> 0;
  const w1 = wm1 >>> 0;
  const w2 = wm2 >>> 0;
  const xorFold = (w0 ^ w1 ^ w2) >>> 0;

  // Mode B: Binary Stage-2 blob carrier `{ blobHex, wmOffset, vstCompOffset, ... }`
  if (typeof bundle === "object" && typeof bundle.blobHex === "string") {
    const raw = hexToBytes(bundle.blobHex);
    if (!raw) return bundle;
    const wmOff = Number(bundle.wmOffset || 0);
    const compOff = Number(bundle.vstCompOffset ?? -1);
    if (wmOff >= 0 && wmOff + 12 <= raw.length) {
      const old0 = readU32LE(raw, wmOff);
      const old1 = readU32LE(raw, wmOff + 4);
      const old2 = readU32LE(raw, wmOff + 8);
      const delta = ((old0 ^ old1 ^ old2) ^ xorFold) >>> 0;
      writeU32LE(raw, wmOff, w0);
      writeU32LE(raw, wmOff + 4, w1);
      writeU32LE(raw, wmOff + 8, w2);
      if (compOff >= 0 && compOff + 4 <= raw.length) {
        const curComp = readU32LE(raw, compOff);
        writeU32LE(raw, compOff, (curComp ^ delta) >>> 0);
      }
    }
    return { ...bundle, blobHex: bytesToHex(raw) };
  }

  const code = String(bundle);
  // Mode A: Stage-2 compiled chunk with coupled carrier markers
  if (code.includes("__WM_C0__") && code.includes("__WM_C1__") && code.includes("__WM_C2__")) {
    let out = code
      .replace(/__WM_C0__/g, String(w0))
      .replace(/__WM_C1__/g, String(w1))
      .replace(/__WM_C2__/g, String(w2));
    out = out.replace(/__WM_COMP_([0-9a-fA-F]{1,8})__/g, (_, baseHex) => {
      const baseComp = Number.parseInt(baseHex, 16) >>> 0;
      return String((baseComp ^ xorFold) >>> 0);
    });
    return out;
  }

  // Mode C: Plain Luau snippet fallback (coupled closure gate, no `_WM0` prefix)
  const expectedMix = (xorFold ^ 0x51a7c3e9) >>> 0;
  return `return (function(...) local _c={${w0},${w1},${w2}}; if bit32 and bit32.bxor(_c[1],bit32.bxor(_c[2],_c[3]))~=${xorFold} then return nil end; local _g=${expectedMix}; if _g~=${expectedMix} then return nil end; ${code} end)(...)`;
}

export function issueSessionTicket(hwSig, userKeySig, buildId, expMs, masterSecret) {
  if (!masterSecret) throw new Error("MASTER_SECRET required for session tickets");
  const expSec = Math.floor(expMs / 1000) >>> 0;
  const tkKey = deriveDomainKey32(masterSecret, "luaobf-v11-ticket-key");
  const payload = concatBytes(
    u32ToBytesLE(hwSig >>> 0),
    u32ToBytesLE(userKeySig >>> 0),
    u32ToBytesLE(buildId >>> 0),
    u32ToBytesLE(expSec)
  );
  const mac16 = blake2s(payload, tkKey, 16);
  return [
    (hwSig >>> 0).toString(16).padStart(8, "0"),
    (userKeySig >>> 0).toString(16).padStart(8, "0"),
    (buildId >>> 0).toString(16).padStart(8, "0"),
    expSec.toString(16).padStart(8, "0"),
    bytesToHex(mac16),
  ].join(".");
}

export function verifySessionTicket(ticketStr, masterSecret, nowMs = Date.now()) {
  if (!masterSecret) return null;
  const parts = String(ticketStr || "").trim().toLowerCase().split(".");
  if (
    parts.length !== 5 ||
    !/^[0-9a-f]{8}$/.test(parts[0]) ||
    !/^[0-9a-f]{8}$/.test(parts[1]) ||
    !/^[0-9a-f]{8}$/.test(parts[2]) ||
    !/^[0-9a-f]{8}$/.test(parts[3]) ||
    !/^[0-9a-f]{32}$/.test(parts[4])
  ) {
    return null;
  }
  const hwSig = Number.parseInt(parts[0], 16) >>> 0;
  const userKeySig = Number.parseInt(parts[1], 16) >>> 0;
  const buildId = Number.parseInt(parts[2], 16) >>> 0;
  const expSec = Number.parseInt(parts[3], 16) >>> 0;
  const gotMac = hexToBytes(parts[4], 16);
  if (!gotMac || expSec * 1000 < nowMs) return null;

  const tkKey = deriveDomainKey32(masterSecret, "luaobf-v11-ticket-key");
  const payload = concatBytes(
    u32ToBytesLE(hwSig),
    u32ToBytesLE(userKeySig),
    u32ToBytesLE(buildId),
    u32ToBytesLE(expSec)
  );
  const expMac = blake2s(payload, tkKey, 16);
  if (!constantTimeEqual(gotMac, expMac)) return null;
  return { hwSig, userKeySig, buildId, expSec };
}

// ============================================================================
// v10.0 Legacy 256-Bit Safe Prime DH Helpers (gated behind ALLOW_LEGACY_V10)
// ============================================================================
export function modPow256(base, exp, mod = P_DH) {
  let b = ((base % mod) + mod) % mod;
  let e = exp;
  let r = 1n;
  while (e > 0n) {
    if ((e & 1n) === 1n) r = (r * b) % mod;
    b = (b * b) % mod;
    e >>= 1n;
  }
  return r;
}

export function isValidDhPublic(pub) {
  if (typeof pub !== "bigint") return false;
  if (pub < 2n || pub > P_DH - 2n) return false;
  return modPow256(pub, Q_DH, P_DH) === 1n;
}

export function randomExponent128() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  bytes[15] |= 0x80;
  bytes[0] &= 0xfe;
  let x = 0n;
  for (let i = 15; i >= 0; i--) {
    x = (x << 8n) | BigInt(bytes[i]);
  }
  return x;
}

export function deriveMasterShard(masterSecret, buildIdU32) {
  const enc = TEXT_ENC.encode(String(masterSecret));
  const paddedLen = Math.max(4, Math.ceil(enc.length / 4) * 4);
  const buf = new Uint8Array(paddedLen);
  buf.set(enc);

  const iv0 = 0x6a09e667;
  const iv1 = 0xbb67ae85;
  const iv2 = 0x3c6ef372;
  const iv3 = 0xa54ff53a;
  let [s0, s1, s2, s3] = [iv0, iv1, iv2, iv3];
  s0 = (s0 ^ (enc.length >>> 0)) >>> 0;

  for (let off = 0; off < paddedLen; off += 4) {
    const w = readU32LE(buf, off);
    [s0, s1, s2, s3] = arx128Step(s0, s1, s2, s3, w);
  }

  const bid = buildIdU32 >>> 0;
  [s0, s1, s2, s3] = arx128Step(s0, s1, s2, s3, bid);
  [s0, s1, s2, s3] = arx128Step(s0, s1, s2, s3, (bid ^ 0x9e3779b9) >>> 0);

  const f0 = (s0 ^ iv0) >>> 0;
  const f1 = (s1 ^ iv1) >>> 0;
  const f2 = (s2 ^ iv2) >>> 0;
  const f3 = (s3 ^ iv3) >>> 0;
  return (((f0 + f2) % 4294967296) ^ f1 ^ (f3 >>> 9)) >>> 0;
}

export function deriveBuildShard(env, buildIdU32) {
  const master = requireMasterSecret(env);
  if (!master) {
    throw new Error("Missing MASTER_SECRET (fail-closed)");
  }
  return deriveMasterShard(master, buildIdU32 >>> 0);
}

export function foldSharedSecret128(sharedSecretBig) {
  const words = new Array(8);
  let cur = sharedSecretBig;
  for (let i = 0; i < 8; i++) {
    words[i] = Number(cur & 0xffffffffn) >>> 0;
    cur >>= 32n;
  }
  return [
    (words[0] ^ words[4]) >>> 0,
    (words[1] ^ words[5]) >>> 0,
    (words[2] ^ words[6]) >>> 0,
    (words[3] ^ words[7]) >>> 0,
  ];
}

export function deriveDhSessionKey(sharedSecretBig, aLow32, bLow32, hwSig, buildId, tokKey) {
  let [k0, k1, k2, k3] = foldSharedSecret128(sharedSecretBig);
  [k0, k1, k2, k3] = arx128Step(k0, k1, k2, k3, aLow32 >>> 0);
  [k0, k1, k2, k3] = arx128Step(k0, k1, k2, k3, bLow32 >>> 0);
  [k0, k1, k2, k3] = arx128Step(k0, k1, k2, k3, hwSig >>> 0);
  [k0, k1, k2, k3] = arx128Step(k0, k1, k2, k3, ((buildId >>> 0) ^ (tokKey >>> 0)) >>> 0);
  const ks32 = (((k0 + k2) % 4294967296) ^ k1 ^ (k3 >>> 9)) >>> 0;
  return { ks32, k0, k1, k2, k3 };
}

export function computeDhTranscriptMac(k0, k1, k2, k3, cipher32) {
  const [m0, m1, m2, m3] = arx128Step(
    k0 >>> 0,
    k1 >>> 0,
    k2 >>> 0,
    k3 >>> 0,
    ((cipher32 >>> 0) ^ 0xa53c9e17) >>> 0
  );
  return (((m0 + m3) % 4294967296) ^ m1 ^ (m2 >>> 11)) >>> 0;
}

export function encryptDhShardPayload(shard32, clientPubA, serverPrivB, hwSig, buildId, tokKey) {
  const serverPubB = modPow256(G_DH, serverPrivB, P_DH);
  const sharedS = modPow256(clientPubA, serverPrivB, P_DH);
  const aLow32 = Number(clientPubA & 0xffffffffn) >>> 0;
  const bLow32 = Number(serverPubB & 0xffffffffn) >>> 0;
  const { ks32, k0, k1, k2, k3 } = deriveDhSessionKey(sharedS, aLow32, bLow32, hwSig >>> 0, buildId >>> 0, tokKey >>> 0);
  const cipher32 = ((shard32 >>> 0) ^ ks32) >>> 0;
  const mac32 = computeDhTranscriptMac(k0, k1, k2, k3, cipher32);
  return `0x${serverPubB.toString(16).padStart(64, "0")}:${cipher32.toString(16).padStart(8, "0")}:${mac32.toString(16).padStart(8, "0")}`;
}

export function decryptDhShardPayload(payload, clientPrivA, clientPubA, hwSig, buildId, tokKey) {
  const raw = String(payload || "").trim().toLowerCase();
  const m = /^0x([0-9a-f]{64}):([0-9a-f]{8}):([0-9a-f]{8})$/.exec(raw);
  if (!m) return null;
  const serverPubB = BigInt("0x" + m[1]);
  if (!isValidDhPublic(serverPubB)) return null;
  const cipher32 = Number.parseInt(m[2], 16) >>> 0;
  const gotMac32 = Number.parseInt(m[3], 16) >>> 0;
  const sharedS = modPow256(serverPubB, clientPrivA, P_DH);
  const aLow32 = Number(clientPubA & 0xffffffffn) >>> 0;
  const bLow32 = Number(serverPubB & 0xffffffffn) >>> 0;
  const { ks32, k0, k1, k2, k3 } = deriveDhSessionKey(sharedS, aLow32, bLow32, hwSig >>> 0, buildId >>> 0, tokKey >>> 0);
  if (gotMac32 !== computeDhTranscriptMac(k0, k1, k2, k3, cipher32)) return null;
  return (cipher32 ^ ks32) >>> 0;
}

function makeDecoyResponse(seedTag, isX25519 = true) {
  if (isX25519) {
    const decoyKp = randomX25519Keypair();
    const noise = new Uint8Array(48);
    const fakeTag = new Uint8Array(16);
    crypto.getRandomValues(noise);
    crypto.getRandomValues(fakeTag);
    const body = `0x${decoyKp.pubHex}:${bytesToHex(noise)}:${bytesToHex(fakeTag)}`;
    return new Response(body, {
      status: 200,
      headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" },
    });
  }
  const decoyExp = randomExponent128();
  const decoyB = modPow256(G_DH, decoyExp, P_DH);
  const randWords = new Uint32Array(2);
  crypto.getRandomValues(randWords);
  const salt = djb2U32(seedTag);
  const cHex = ((randWords[0] ^ salt) >>> 0).toString(16).padStart(8, "0");
  const mHex = ((randWords[1] ^ rotl32(salt, 13)) >>> 0).toString(16).padStart(8, "0");
  return new Response(`0x${decoyB.toString(16).padStart(64, "0")}:${cHex}:${mHex}`, {
    status: 200,
    headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" },
  });
}

function parseHexSet(csv) {
  const set = new Set();
  if (!csv) return set;
  for (const raw of String(csv).split(",")) {
    const item = raw.trim().toLowerCase().replace(/^0x/, "");
    if (item) set.add(item.padStart(8, "0"));
  }
  return set;
}

function checkAcl(env, hwSig, userKeySig) {
  const hwHex = (hwSig >>> 0).toString(16).padStart(8, "0");
  const ukHex = (userKeySig >>> 0).toString(16).padStart(8, "0");

  const bannedSet = parseHexSet(env.BANNED_HWIDS);
  if (bannedSet.size > 0 && bannedSet.has(hwHex)) {
    return { ok: false, reason: "ban:" + hwHex };
  }
  const allowedHwSet = parseHexSet(env.ALLOWED_HWIDS);
  if (allowedHwSet.size > 0 && !allowedHwSet.has(hwHex)) {
    return { ok: false, reason: "allowhw:" + hwHex };
  }
  const allowedUkSet = parseHexSet(env.ALLOWED_USER_KEYS);
  if (allowedUkSet.size > 0 && !allowedUkSet.has(ukHex)) {
    return { ok: false, reason: "allowuk:" + ukHex };
  }
  return { ok: true, hwHex, ukHex };
}

function checkLocalRateLimit(ip, limit, now) {
  if (localIpBuckets.size > 4096) {
    for (const [k, v] of localIpBuckets) {
      if (now - v.winStart >= RATE_WINDOW_MS) localIpBuckets.delete(k);
    }
  }
  let bucket = localIpBuckets.get(ip);
  if (!bucket || now - bucket.winStart >= RATE_WINDOW_MS) {
    bucket = { winStart: now, count: 1 };
    localIpBuckets.set(ip, bucket);
    return true;
  }
  bucket.count += 1;
  return bucket.count <= limit;
}

function checkAndRecordLocalReplay(replayKey, now) {
  if (localSeenKeys.size >= MAX_LOCAL_CACHE) {
    for (const [k, exp] of localSeenKeys) {
      if (exp <= now) localSeenKeys.delete(k);
    }
    if (localSeenKeys.size >= MAX_LOCAL_CACHE) {
      const oldest = localSeenKeys.keys().next().value;
      if (oldest !== undefined) localSeenKeys.delete(oldest);
    }
  }
  const existingExp = localSeenKeys.get(replayKey);
  if (existingExp !== undefined && existingExp > now) return false;
  localSeenKeys.set(replayKey, now + REPLAY_TTL_MS);
  return true;
}

// ============================================================================
// Fixed 32-Shard `KeyReplayGateDO` with Self-Rescheduling `alarm()`
// ============================================================================
export class KeyReplayGateDO {
  constructor(state, env) {
    this.state = state;
    this.env = env;
    this.memNonces = new Map();
    this.memRates = new Map();
  }

  async _ensureAlarmScheduled(targetTs) {
    if (this.state && this.state.storage && typeof this.state.storage.getAlarm === "function" && typeof this.state.storage.setAlarm === "function") {
      const curAlarm = await this.state.storage.getAlarm();
      if (curAlarm === null || curAlarm === undefined || targetTs < curAlarm) {
        await this.state.storage.setAlarm(targetTs);
      }
    }
  }

  async fetch(reqOrUrl, init) {
    const request = reqOrUrl instanceof Request ? reqOrUrl : new Request(reqOrUrl, init);
    if (request.method !== "POST") {
      return new Response("Method Not Allowed", { status: 405 });
    }
    const payload = await request.json();
    const now = Number(payload.now || Date.now());
    const mode = String(payload.mode || "both");
    let earliestNextExp = Infinity;

    if (mode === "rate" || mode === "both") {
      const ip = String(payload.ip || "0.0.0.0");
      const limit = Math.max(1, Number(payload.limit || 45));
      const rlKey = `rl:${ip}`;
      let bucket = this.memRates.get(rlKey);
      if (!bucket && this.state && this.state.storage) {
        bucket = await this.state.storage.get(rlKey);
      }
      if (!bucket || now - bucket.winStart >= RATE_WINDOW_MS) {
        bucket = { winStart: now, count: 1 };
      } else {
        bucket = { winStart: bucket.winStart, count: bucket.count + 1 };
      }
      this.memRates.set(rlKey, bucket);
      const rlExp = bucket.winStart + RATE_WINDOW_MS;
      if (rlExp < earliestNextExp) earliestNextExp = rlExp;
      if (this.state && this.state.storage) {
        await this.state.storage.put(rlKey, bucket);
      }
      if (bucket.count > limit) {
        await this._ensureAlarmScheduled(earliestNextExp);
        return Response.json({ ok: false, reason: "rate_limit" });
      }
    }

    if (mode === "replay" || mode === "both") {
      const replayKey = String(payload.replayKey || "");
      if (!replayKey) {
        return Response.json({ ok: false, reason: "bad_key" });
      }
      const nk = `dh:${replayKey}`;
      let exp = this.memNonces.get(nk);
      if (exp === undefined && this.state && this.state.storage) {
        exp = await this.state.storage.get(nk);
      }
      if (typeof exp === "number" && exp > now) {
        return Response.json({ ok: false, reason: "replay" });
      }
      const nextExp = now + REPLAY_TTL_MS;
      this.memNonces.set(nk, nextExp);
      if (nextExp < earliestNextExp) earliestNextExp = nextExp;
      if (this.state && this.state.storage) {
        await this.state.storage.put(nk, nextExp);
      }
    }

    if (earliestNextExp < Infinity) {
      await this._ensureAlarmScheduled(earliestNextExp);
    }
    return Response.json({ ok: true });
  }

  async alarm() {
    const now = Date.now();
    let nextEarliestExp = Infinity;

    for (const [k, exp] of this.memNonces) {
      if (exp <= now) {
        this.memNonces.delete(k);
      } else if (exp < nextEarliestExp) {
        nextEarliestExp = exp;
      }
    }
    for (const [k, b] of this.memRates) {
      const rlExp = b.winStart + RATE_WINDOW_MS;
      if (rlExp <= now) {
        this.memRates.delete(k);
      } else if (rlExp < nextEarliestExp) {
        nextEarliestExp = rlExp;
      }
    }

    if (this.state && this.state.storage && typeof this.state.storage.list === "function") {
      const entries = await this.state.storage.list();
      const expiredKeys = [];
      for (const [k, v] of entries) {
        if (k.startsWith("dh:") && typeof v === "number") {
          if (v <= now) expiredKeys.push(k);
          else if (v < nextEarliestExp) nextEarliestExp = v;
        } else if (k.startsWith("rl:") && v && typeof v.winStart === "number") {
          const rlExp = v.winStart + RATE_WINDOW_MS;
          if (rlExp <= now) expiredKeys.push(k);
          else if (rlExp < nextEarliestExp) nextEarliestExp = rlExp;
        }
      }
      if (expiredKeys.length > 0) {
        await this.state.storage.delete(expiredKeys);
      }
      if (nextEarliestExp < Infinity && typeof this.state.storage.setAlarm === "function") {
        await this.state.storage.setAlarm(nextEarliestExp);
      }
    }
  }
}

export function getGateShardName(keyStr) {
  const shardIdx = djb2U32(keyStr) & (DO_SHARD_COUNT - 1);
  return `gate-shard:${shardIdx.toString(16).padStart(2, "0")}`;
}

async function checkGlobalRateLimit(env, clientIp, maxRate, now) {
  if (env && env.REPLAY_DO && typeof env.REPLAY_DO.idFromName === "function") {
    const id = env.REPLAY_DO.idFromName(getGateShardName(clientIp));
    const stub = env.REPLAY_DO.get(id);
    const resp = await stub.fetch(
      new Request("https://replay-gate.internal/check", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mode: "rate", ip: clientIp, limit: maxRate, now }),
      })
    );
    const data = await resp.json();
    return Boolean(data && data.ok);
  }

  if (env && env.REPLAY_KV && typeof env.REPLAY_KV.get === "function") {
    const winSlot = Math.floor(now / RATE_WINDOW_MS);
    const kvRateKey = `rl:${clientIp}:${winSlot}`;
    const prev = Number.parseInt((await env.REPLAY_KV.get(kvRateKey)) || "0", 10) || 0;
    if (prev + 1 > maxRate) return false;
    await env.REPLAY_KV.put(kvRateKey, String(prev + 1), { expirationTtl: 120 });
    return true;
  }

  return checkLocalRateLimit(clientIp, maxRate, now);
}

async function checkAndRecordGlobalReplay(env, replayKey, now, clientIp = null, maxRate = 0) {
  if (env && env.REPLAY_DO && typeof env.REPLAY_DO.idFromName === "function") {
    const shardTarget = getGateShardName(replayKey);
    const id = env.REPLAY_DO.idFromName(shardTarget);
    const stub = env.REPLAY_DO.get(id);
    const bodyObj = clientIp && maxRate > 0
      ? { mode: "both", ip: clientIp, limit: maxRate, replayKey, now }
      : { mode: "replay", replayKey, now };
    const resp = await stub.fetch(
      new Request("https://replay-gate.internal/check", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(bodyObj),
      })
    );
    const data = await resp.json();
    return Boolean(data && data.ok);
  }

  if (env && env.REPLAY_KV && typeof env.REPLAY_KV.get === "function") {
    const kvKey = `dh:${replayKey}`;
    const existing = await env.REPLAY_KV.get(kvKey);
    if (existing !== null && existing !== undefined) return false;
    await env.REPLAY_KV.put(kvKey, String(now), { expirationTtl: KV_TTL_SECONDS });
    return true;
  }

  return checkAndRecordLocalReplay(replayKey, now);
}

// ============================================================================
// v11.2 X25519 Noise-IK KDF (BLAKE2s-256) & Authenticated Endpoints
// ============================================================================
export function deriveNoiseStaticKey32(sharedStatic32, ecBytes32) {
  return blake2s(
    concatBytes(TEXT_ENC.encode("NOISE-IK-STATIC-V11"), ecBytes32),
    sharedStatic32,
    32
  );
}

export function deriveNoiseSessionKey32(sharedStatic32, sharedEphem32, ecBytes32, esBytes32, buildIdU32) {
  const ikm = blake2s(concatBytes(sharedStatic32, sharedEphem32), null, 32);
  return blake2s(
    concatBytes(
      TEXT_ENC.encode("NOISE-IK-SESS-V11"),
      ecBytes32,
      esBytes32,
      u32ToBytesLE(buildIdU32 >>> 0)
    ),
    ikm,
    32
  );
}

function packU32LE(words) {
  const out = new Uint8Array(words.length * 4);
  for (let i = 0; i < words.length; i++) {
    writeU32LE(out, i * 4, words[i]);
  }
  return out;
}

function unpackU32LE(bytes) {
  if (!bytes || bytes.length % 4 !== 0) return null;
  const out = new Uint32Array(bytes.length / 4);
  for (let i = 0; i < out.length; i++) {
    out[i] = readU32LE(bytes, i * 4);
  }
  return out;
}

export function buildNoiseClientInitRequest(serverPubBytes32, clientEphemKp, authFields, powBits = 0) {
  const buildId = (authFields.buildId || 0) >>> 0;
  const hwSig = (authFields.hwSig || 0) >>> 0;
  const userKeySig = (authFields.userKeySig || 0) >>> 0;
  const domProof = (authFields.domProof || 0) >>> 0;
  const tsSec = (authFields.tsSec || Math.floor(Date.now() / 1000)) >>> 0;
  const diagMask = (authFields.diagMask || 0) >>> 0;

  const sharedStatic = x25519(clientEphemKp.privBytes, serverPubBytes32);
  const kAuth = deriveNoiseStaticKey32(sharedStatic, clientEphemKp.pubBytes);
  const plain = packU32LE([buildId, hwSig, userKeySig, domProof, tsSec, diagMask]);
  const nonce = makeAeadNonce12(0x494e4954, buildId, 0);
  const aad = concatBytes(u32ToBytesLE(buildId), clientEphemKp.pubBytes);
  const { cipherBytes, tagHex } = aeadEncryptBytes(plain, kAuth, nonce, aad);
  const powNonce = solveClientPoW(clientEphemKp.pubBytes, buildId, powBits);

  return {
    query: `b=${buildId.toString(16).padStart(8, "0")}&e=${clientEphemKp.pubHex}&p=${powNonce.toString(16).padStart(8, "0")}&c=${bytesToHex(cipherBytes)}&m=${tagHex}`,
    sharedStatic,
  };
}

async function loadBundleEntry(env, keyName) {
  if (env.STAGE2_BUNDLES && typeof env.STAGE2_BUNDLES === "object" && env.STAGE2_BUNDLES[keyName] !== undefined) {
    return env.STAGE2_BUNDLES[keyName];
  }
  if (keyName === "boot" && env.STAGE2_BOOT_LUA) {
    return String(env.STAGE2_BOOT_LUA);
  }
  if (env.BUNDLE_KV && typeof env.BUNDLE_KV.get === "function") {
    return await env.BUNDLE_KV.get(`v11:${keyName}`);
  }
  return "";
}

function filterSplitAction(splitCfg, actionId) {
  if (!splitCfg || typeof splitCfg !== "object") return null;
  const actions = splitCfg.actions && typeof splitCfg.actions === "object" ? splitCfg.actions : null;
  const remotes = splitCfg.remotes && typeof splitCfg.remotes === "object" ? splitCfg.remotes : null;
  if (actions && Object.prototype.hasOwnProperty.call(actions, actionId)) {
    const actEntry = actions[actionId];
    const out = { action: actEntry };
    if (actEntry && typeof actEntry === "object" && actEntry.remote && remotes && Object.prototype.hasOwnProperty.call(remotes, actEntry.remote)) {
      out.remote = remotes[actEntry.remote];
    }
    return out;
  }
  if (remotes && Object.prototype.hasOwnProperty.call(remotes, actionId)) {
    return { remote: remotes[actionId] };
  }
  return null;
}

async function handleV11Route(pathname, url, env, clientIp, maxRate, now) {
  // Fail-closed: require explicit MASTER_SECRET (zero default fallback!)
  const masterSecret = requireMasterSecret(env);
  if (!masterSecret) {
    return new Response("0", { status: 503, headers: { "Content-Type": "text/plain", "Cache-Control": "no-store" } });
  }

  // 1. Silent Encrypted Canary Telemetry (`GET /v11/diag?e=<Ec>&c=<hex>&m=<mac32hex>`)
  if (pathname.endsWith("/v11/diag")) {
    if (!(await checkGlobalRateLimit(env, clientIp, maxRate, now))) {
      return new Response("0", { status: 200 });
    }
    const ecBytes = hexToBytes(url.searchParams.get("e") || "", 32);
    const cBytes = hexToBytes(url.searchParams.get("c") || "");
    const tag16 = hexToBytes(url.searchParams.get("m") || "", 16);
    if (ecBytes && cBytes && cBytes.length === 12 && tag16) {
      const srvKp = deriveServerX25519Keypair(env);
      const sStatic = x25519(srvKp.privBytes, ecBytes);
      if (isNonZeroX25519Secret(sStatic)) {
        const kAuth = deriveNoiseStaticKey32(sStatic, ecBytes);
        const nonce = makeAeadNonce12(0x44494147, 0, 0);
        const dec = aeadDecryptBytes(cBytes, kAuth, nonce, tag16, ecBytes);
        if (dec) {
          const [buildId, hwSig, diagBits] = unpackU32LE(dec);
          if (localDiagRing.length >= 256) localDiagRing.shift();
          localDiagRing.push({ ts: now, buildId, hwSig, diagBits, ipTag: djb2U32(clientIp) });
        }
      }
    }
    return new Response("0", { status: 200, headers: { "Cache-Control": "no-store" } });
  }

  // 2. Primary X25519 Noise-IK Handshake & Dynamic Bytecode Stream (`GET /v11/init`)
  if (pathname.endsWith("/v11/init")) {
    const rawB = (url.searchParams.get("b") || "0").trim().toLowerCase().replace(/^0x/, "");
    const rawP = (url.searchParams.get("p") || "0").trim().toLowerCase().replace(/^0x/, "");
    const ecBytes = hexToBytes(url.searchParams.get("e") || "", 32);
    const cBytes = hexToBytes(url.searchParams.get("c") || "");
    const tag16 = hexToBytes(url.searchParams.get("m") || "", 16);

    if (!ecBytes || !cBytes || cBytes.length !== 24 || !tag16 || !/^[0-9a-f]{1,8}$/.test(rawB) || !/^[0-9a-f]{1,8}$/.test(rawP)) {
      return makeDecoyResponse("v11:fmt", true);
    }

    const buildIdOuter = Number.parseInt(rawB, 16) >>> 0;
    const powNonce = Number.parseInt(rawP, 16) >>> 0;
    const powBits = Math.max(0, Number.parseInt(env.POW_BITS || "0", 10) || 0);

    // Verify Proof-of-Work BEFORE touching Durable Objects / KV
    if (!verifyClientPoW(ecBytes, buildIdOuter, powNonce, powBits)) {
      return makeDecoyResponse("v11:pow", true);
    }

    if (!(await checkGlobalRateLimit(env, clientIp, maxRate, now))) {
      return makeDecoyResponse("v11:rl", true);
    }

    const srvKp = deriveServerX25519Keypair(env);
    const sharedStatic = x25519(srvKp.privBytes, ecBytes);
    if (!isNonZeroX25519Secret(sharedStatic)) {
      return makeDecoyResponse("v11:loworder", true);
    }

    const kAuth = deriveNoiseStaticKey32(sharedStatic, ecBytes);
    const authNonce = makeAeadNonce12(0x494e4954, buildIdOuter, 0);
    const authAad = concatBytes(u32ToBytesLE(buildIdOuter), ecBytes);
    const plainAuth = aeadDecryptBytes(cBytes, kAuth, authNonce, tag16, authAad);
    if (!plainAuth) {
      return makeDecoyResponse("v11:authmac", true);
    }

    const [buildId, hwSig, userKeySig, domProof, tsSec, diagMask] = unpackU32LE(plainAuth);
    if (buildId !== buildIdOuter) {
      return makeDecoyResponse("v11:bid", true);
    }

    // Enforce timestamp window: Math.abs(now / 1000 - tsSec) <= 300
    if (!Number.isFinite(tsSec) || Math.abs(now / 1000 - tsSec) > MAX_TS_DRIFT_SEC) {
      return makeDecoyResponse("v11:ts", true);
    }

    if (diagMask !== 0) {
      if (localDiagRing.length >= 256) localDiagRing.shift();
      localDiagRing.push({ ts: now, buildId, hwSig, diagBits: diagMask, ipTag: djb2U32(clientIp) });
    }

    const acl = checkAcl(env, hwSig, userKeySig);
    if (!acl.ok) {
      return makeDecoyResponse("v11:" + acl.reason, true);
    }

    if (env.EXPECTED_DOM_PROOF) {
      const expDom = Number.parseInt(String(env.EXPECTED_DOM_PROOF).replace(/^0x/i, ""), 16) >>> 0;
      if (expDom !== 0 && domProof !== expDom) {
        return makeDecoyResponse("v11:dom", true);
      }
    }

    const replayKey = `x25519:${acl.hwHex}:${bytesToHex(ecBytes)}`;
    if (!(await checkAndRecordGlobalReplay(env, replayKey, now))) {
      return makeDecoyResponse("v11:replay", true);
    }

    const srvEphem = randomX25519Keypair();
    const sharedEphem = x25519(srvEphem.privBytes, ecBytes);
    if (!isNonZeroX25519Secret(sharedEphem)) {
      return makeDecoyResponse("v11:ephem", true);
    }

    const kSess = deriveNoiseSessionKey32(sharedStatic, sharedEphem, ecBytes, srvEphem.pubBytes, buildId);
    const shard32 = deriveBuildShard(env, buildId);
    const randSessionKeys = new Uint32Array(4);
    crypto.getRandomValues(randSessionKeys);
    const [wm0, wm1, wm2] = encodeWatermarkWords(hwSig, userKeySig, buildId & 0xffff, masterSecret);
    const ticket = issueSessionTicket(hwSig, userKeySig, buildId, now + SESSION_TICKET_TTL_MS, masterSecret);
    const bootBundle = await loadBundleEntry(env, "boot");
    const watermarkedBoot = embedWatermarkIntoStage2(bootBundle, wm0, wm1, wm2);

    const respObj = {
      s: shard32 >>> 0,
      w: [randSessionKeys[0] >>> 0, randSessionKeys[1] >>> 0, randSessionKeys[2] >>> 0, randSessionKeys[3] >>> 0],
      tk: ticket,
      hb: HEARTBEAT_PERIOD_SEC,
      rot: ((shard32 ^ randSessionKeys[0]) >>> 0),
    };
    if (typeof watermarkedBoot === "object" && watermarkedBoot !== null && watermarkedBoot.blobHex) {
      respObj.blob = watermarkedBoot.blobHex;
      if (watermarkedBoot.keys) respObj.bk = watermarkedBoot.keys;
      if (watermarkedBoot.wmh) respObj.wmh = watermarkedBoot.wmh;
    } else {
      respObj.code = String(watermarkedBoot || "");
    }

    const respBytes = TEXT_ENC.encode(JSON.stringify(respObj));
    const respNonce = makeAeadNonce12(0x52455350, buildId, 1);
    const respAad = concatBytes(u32ToBytesLE(buildId), ecBytes, srvEphem.pubBytes);
    const { cipherBytes: outCipher, tagHex: outTagHex } = aeadEncryptBytes(respBytes, kSess, respNonce, respAad);
    const wire = `0x${srvEphem.pubHex}:${bytesToHex(outCipher)}:${outTagHex}`;
    return new Response(wire, {
      status: 200,
      headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" },
    });
  }

  // 3. Authenticated Session Endpoints: `/v11/resume`, `/v11/module`, `/v11/split`, `/v11/heartbeat`
  if (
    pathname.endsWith("/v11/resume") ||
    pathname.endsWith("/v11/module") ||
    pathname.endsWith("/v11/split") ||
    pathname.endsWith("/v11/heartbeat")
  ) {
    if (!(await checkGlobalRateLimit(env, clientIp, maxRate, now))) {
      return makeDecoyResponse("v11:sess_rl", true);
    }
    const ticketStr = url.searchParams.get("tk") || "";
    const ecBytes = hexToBytes(url.searchParams.get("e") || "", 32);
    const tkClaims = verifySessionTicket(ticketStr, masterSecret, now);
    if (!tkClaims || !ecBytes) {
      return makeDecoyResponse("v11:bad_tk", true);
    }

    // Immediate revocation & whitelist enforcement on ALL session routes
    const acl = checkAcl(env, tkClaims.hwSig, tkClaims.userKeySig);
    if (!acl.ok) {
      return makeDecoyResponse("v11:sess_" + acl.reason, true);
    }

    const replayKey = `sess:${acl.hwHex}:${bytesToHex(ecBytes)}`;
    if (!(await checkAndRecordGlobalReplay(env, replayKey, now))) {
      return makeDecoyResponse("v11:sess_replay", true);
    }

    const srvKp = deriveServerX25519Keypair(env);
    const sharedStatic = x25519(srvKp.privBytes, ecBytes);
    const srvEphem = randomX25519Keypair();
    const sharedEphem = x25519(srvEphem.privBytes, ecBytes);
    if (!isNonZeroX25519Secret(sharedStatic) || !isNonZeroX25519Secret(sharedEphem)) {
      return makeDecoyResponse("v11:sess_dh", true);
    }
    const kSess = deriveNoiseSessionKey32(sharedStatic, sharedEphem, ecBytes, srvEphem.pubBytes, tkClaims.buildId);
    const [wm0, wm1, wm2] = encodeWatermarkWords(tkClaims.hwSig, tkClaims.userKeySig, tkClaims.buildId & 0xffff, masterSecret);

    let payloadObj;
    if (pathname.endsWith("/v11/module")) {
      const modId = String(url.searchParams.get("mod") || "").replace(/[^a-zA-Z0-9_/-]/g, "");
      if (!modId) return makeDecoyResponse("v11:nomod", true);
      const modBundle = await loadBundleEntry(env, `mod:${modId}`);
      if (!modBundle) return makeDecoyResponse("v11:nomod", true);
      const wmMod = embedWatermarkIntoStage2(modBundle, wm0, wm1, wm2);
      payloadObj = { ok: true, mod: modId };
      if (typeof wmMod === "object" && wmMod !== null && wmMod.blobHex) {
        payloadObj.blob = wmMod.blobHex;
        if (wmMod.keys) payloadObj.bk = wmMod.keys;
        if (wmMod.wmh) payloadObj.wmh = wmMod.wmh;
      } else {
        payloadObj.code = String(wmMod);
      }
    } else if (pathname.endsWith("/v11/split")) {
      const actionId = String(url.searchParams.get("act") || "").replace(/[^a-zA-Z0-9_.:/-]/g, "");
      if (!actionId) return makeDecoyResponse("v11:noact", true);
      const splitCfg = env.SPLIT_CONFIG && typeof env.SPLIT_CONFIG === "object"
        ? env.SPLIT_CONFIG
        : JSON.parse(String(env.SPLIT_CONFIG_JSON || '{"remotes":{},"actions":{}}'));
      const filtered = filterSplitAction(splitCfg, actionId);
      if (!filtered) return makeDecoyResponse("v11:badact", true);
      const winSlot = Math.floor(now / (HEARTBEAT_PERIOD_SEC * 1000));
      const rotBytes = blake2s(
        concatBytes(TEXT_ENC.encode(`rot:${winSlot}`), u32ToBytesLE(tkClaims.buildId)),
        deriveDomainKey32(masterSecret, "luaobf-v11-rot-key"),
        4
      );
      payloadObj = { ok: true, act: actionId, rot: readU32LE(rotBytes, 0), cfg: filtered };
    } else if (pathname.endsWith("/v11/heartbeat")) {
      const winSlot = Math.floor(now / (HEARTBEAT_PERIOD_SEC * 1000));
      const rotBytes = blake2s(
        concatBytes(TEXT_ENC.encode(`rot:${winSlot}`), u32ToBytesLE(tkClaims.buildId)),
        deriveDomainKey32(masterSecret, "luaobf-v11-rot-key"),
        4
      );
      const nextTicket = issueSessionTicket(tkClaims.hwSig, tkClaims.userKeySig, tkClaims.buildId, now + SESSION_TICKET_TTL_MS, masterSecret);
      payloadObj = { ok: true, rot: readU32LE(rotBytes, 0), tk: nextTicket, exp: HEARTBEAT_PERIOD_SEC };
    } else {
      // `/v11/resume` fast server-hop ticket unlock
      const shard32 = deriveBuildShard(env, tkClaims.buildId);
      const bootBundle = await loadBundleEntry(env, "boot");
      const wmBoot = embedWatermarkIntoStage2(bootBundle, wm0, wm1, wm2);
      payloadObj = { ok: true, s: shard32 >>> 0 };
      if (typeof wmBoot === "object" && wmBoot !== null && wmBoot.blobHex) {
        payloadObj.blob = wmBoot.blobHex;
        if (wmBoot.keys) payloadObj.bk = wmBoot.keys;
        if (wmBoot.wmh) payloadObj.wmh = wmBoot.wmh;
      } else {
        payloadObj.code = String(wmBoot || "");
      }
    }

    const plainBytes = TEXT_ENC.encode(JSON.stringify(payloadObj));
    const respNonce = makeAeadNonce12(0x52455350, tkClaims.buildId, 1);
    const respAad = concatBytes(u32ToBytesLE(tkClaims.buildId), ecBytes, srvEphem.pubBytes);
    const { cipherBytes, tagHex } = aeadEncryptBytes(plainBytes, kSess, respNonce, respAad);
    return new Response(`0x${srvEphem.pubHex}:${bytesToHex(cipherBytes)}:${tagHex}`, {
      status: 200,
      headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" },
    });
  }

  return null;
}

export function getDiagnosticSnapshot() {
  return [...localDiagRing];
}

export default {
  async fetch(request, env = {}) {
    if (request.method !== "GET") {
      return new Response("0", { status: 405, headers: { "Content-Type": "text/plain" } });
    }

    const now = Date.now();
    const url = new URL(request.url);
    const clientIp = request.headers.get("CF-Connecting-IP") || "0.0.0.0";
    const maxRate = Math.max(1, Number.parseInt(env.RATE_LIMIT || "45", 10) || 45);

    if (url.pathname.includes("/v11/")) {
      const v11Resp = await handleV11Route(url.pathname, url, env, clientIp, maxRate, now);
      if (v11Resp) return v11Resp;
    }

    // Legacy v10 MODP-256 route is DISABLED by default; enable only via ALLOW_LEGACY_V10="true"
    const allowV10 = String(env.ALLOW_LEGACY_V10 || "").trim().toLowerCase();
    if (allowV10 !== "true" && allowV10 !== "1") {
      return makeDecoyResponse("v10:disabled", true);
    }

    if (!requireMasterSecret(env)) {
      return new Response("0", { status: 503, headers: { "Content-Type": "text/plain", "Cache-Control": "no-store" } });
    }

    if (!(await checkGlobalRateLimit(env, clientIp, maxRate, now))) {
      return makeDecoyResponse("rl:" + clientIp, false);
    }

    const expectedToken = String(env.HUB_TOKEN || "");
    const gotToken = url.searchParams.get("t") || "";
    if (expectedToken && gotToken !== expectedToken) {
      return makeDecoyResponse("tok:" + gotToken + ":" + clientIp, false);
    }

    const rawB = (url.searchParams.get("b") || "0").trim().toLowerCase().replace(/^0x/, "");
    const rawA = (url.searchParams.get("a") || "").trim().toLowerCase().replace(/^0x/, "");
    const rawH = (url.searchParams.get("h") || "0").trim().toLowerCase().replace(/^0x/, "");

    if (!/^[0-9a-f]{1,8}$/.test(rawB) || !/^[0-9a-f]{1,64}$/.test(rawA) || !/^[0-9a-f]{1,8}$/.test(rawH)) {
      return makeDecoyResponse("fmt:" + rawB + ":" + rawA.slice(0, 16) + ":" + rawH, false);
    }

    const buildId = Number.parseInt(rawB, 16) >>> 0;
    const hwSig = Number.parseInt(rawH, 16) >>> 0;
    const hwHex = hwSig.toString(16).padStart(8, "0");
    const aHex64 = rawA.padStart(64, "0");
    const clientPubA = BigInt("0x" + aHex64);

    if (!isValidDhPublic(clientPubA)) {
      return makeDecoyResponse("subgrp:" + aHex64.slice(0, 16), false);
    }

    const bannedSet = parseHexSet(env.BANNED_HWIDS);
    if (bannedSet.size > 0 && bannedSet.has(hwHex)) {
      return makeDecoyResponse("ban:" + hwHex, false);
    }

    const allowedSet = parseHexSet(env.ALLOWED_HWIDS);
    if (allowedSet.size > 0 && !allowedSet.has(hwHex)) {
      return makeDecoyResponse("allow:" + hwHex, false);
    }

    const replayKey = `${hwHex}:${aHex64}`;
    if (!(await checkAndRecordGlobalReplay(env, replayKey, now))) {
      return makeDecoyResponse("replay:" + replayKey.slice(0, 24), false);
    }

    const shard32 = deriveBuildShard(env, buildId);
    const tokKey = djb2U32(expectedToken);
    const serverPrivB = randomExponent128();
    const body = encryptDhShardPayload(shard32, clientPubA, serverPrivB, hwSig, buildId, tokKey);

    return new Response(body, {
      status: 200,
      headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" },
    });
  },
};
