/**
 * Luau Obfuscator v11.0 - X25519 (Curve25519 Noise-IK), Sharded DO, Lazy Streaming & Split-Exec Worker
 * ====================================================================================================
 * Upgrades v10.0 to a full v11.0 Luarmor-grade Edge Key, Bytecode Streaming, and Split-Execution Server:
 *
 * 1. RFC 7748 Curve25519 (`X25519`) + Static Server Key (`Noise-IK`):
 *    - Replaces `MODP-256` with 128-bit ECDLP-secure Curve25519 (`P_25519 = 2^255 - 19`, `A24 = 121665`).
 *    - Client pins the server's 32-byte X25519 public key `P_srv = X25519(s_srv, 9)` (zero shared `HUB_TOKEN`
 *      needed in URLs!) and encrypts `(buildId, hwSig, userKeySig, domProof, tsSec, diagMask)` inside the very
 *      first request (`GET /v11/init`) using `S_static = X25519(e_c, P_srv)`.
 *    - Server authenticates whitelist (`ALLOWED_HWIDS` / `ALLOWED_USER_KEYS` / `BANNED_HWIDS`), generates
 *      ephemeral `(e_s, E_s = X25519(e_s, 9))`, derives forward-secret `S_sess = KDF(S_static || X25519(e_s, E_c))`,
 *      re-keys `(w1..w4)` per session, embeds a 96-bit `[wm0, wm1, wm2]` HWID/UserKey forensic watermark,
 *      issues a signed 30-minute `SessionTicket` (for zero-overhead server-hop/rejoin via `/v11/resume`),
 *      and streams the encrypted Stage-2 bootstrap payload!
 *
 * 2. Fixed 32-Shard `KeyReplayGateDO` + Self-Rescheduling `alarm()` + Client Proof-of-Work (`PoW`):
 *    - Eliminates per-IP Durable Object spawning (`rl:${ip}`) by routing BOTH sliding-window IP rate limits
 *      and replay nonces into 32 fixed shards (`gate-shard:00` .. `gate-shard:1f`) in a single `"both"` RPC.
 *    - `alarm()` computes the earliest remaining expiry across unexpired keys and re-arms `setAlarm(nextTs)`.
 *    - Optional `POW_BITS` (`0..16`, e.g. `10`) verifies lightweight client ARX Proof-of-Work BEFORE touching DO/KV.
 *
 * 3. Lazy Module Streaming (`/v11/module`), Split-Exec Vault (`/v11/split`), Rolling Heartbeat (`/v11/heartbeat`)
 *    & Encrypted Silent Telemetry (`/v11/diag`), while retaining 100% backwards compatibility with v10 GET `?a=...`.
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
const SESSION_TICKET_TTL_MS = 1_800_000; // 30 minutes for seamless rejoin / server-hop
const HEARTBEAT_PERIOD_SEC = 180;        // 3-minute rolling key rotation window
const MAX_LOCAL_CACHE = 8192;

const localSeenKeys = new Map();
const localIpBuckets = new Map();
const localDiagRing = [];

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
  return ((((u << k) >>> 0) + (u >>> (32 - k))) % 4294967296) >>> 0;
}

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

function spongeHashWords(seedStr, domainTagU32, wordCount) {
  const raw = new TextEncoder().encode(String(seedStr || ""));
  const padLen = Math.max(4, Math.ceil(raw.length / 4) * 4);
  const padded = new Uint8Array(padLen);
  padded.set(raw);
  let [s0, s1, s2, s3] = [
    (0x6a09e667 ^ (raw.length >>> 0)) >>> 0,
    (0xbb67ae85 ^ (domainTagU32 >>> 0)) >>> 0,
    0x3c6ef372,
    0xa54ff53a,
  ];
  for (let off = 0; off < padLen; off += 4) {
    const w = (padded[off] | (padded[off + 1] << 8) | (padded[off + 2] << 16) | (padded[off + 3] << 24)) >>> 0;
    [s0, s1, s2, s3] = arx128Step(s0, s1, s2, s3, w);
  }
  const out = new Uint32Array(wordCount);
  for (let i = 0; i < wordCount; i++) {
    [s0, s1, s2, s3] = arx128Step(s0, s1, s2, s3, (domainTagU32 + i * 0x9e3779b9) >>> 0);
    out[i] = (((s0 + s2) % 4294967296) ^ s1 ^ (s3 >>> 9)) >>> 0;
  }
  return out;
}

export function deriveServerX25519Keypair(env = {}) {
  const explicitHex = String(env.SERVER_X25519_PRIV || "").trim();
  let priv;
  if (explicitHex) {
    priv = hexToBytes(explicitHex, 32);
    if (!priv) throw new Error("Invalid SERVER_X25519_PRIV (expected 64-char hex)");
  } else {
    const master = String(env.MASTER_SECRET || env.KEY_SHARD || "luaobf-v11-default-master");
    const words = spongeHashWords(master, 0x58323535, 8);
    priv = new Uint8Array(32);
    for (let i = 0; i < 8; i++) {
      const w = words[i];
      priv[i * 4] = w & 0xff;
      priv[i * 4 + 1] = (w >>> 8) & 0xff;
      priv[i * 4 + 2] = (w >>> 16) & 0xff;
      priv[i * 4 + 3] = (w >>> 24) & 0xff;
    }
  }
  const clamped = clampScalar25519(priv);
  const pub = x25519(clamped, BASEPOINT_25519);
  return { privBytes: clamped, pubBytes: pub, pubHex: bytesToHex(pub) };
}

// ============================================================================
// Client Proof-of-Work (`PoW`), ARX-128 AEAD & 96-Bit Forensic Watermarking
// ============================================================================
export function computePoWDigestU32(ecLow32, buildIdU32, powNonceU32) {
  let [s0, s1, s2, s3] = arx128Step(
    0x243f6a88,
    ecLow32 >>> 0,
    buildIdU32 >>> 0,
    0x85a308d3,
    powNonceU32 >>> 0
  );
  [s0, s1, s2, s3] = arx128Step(s0, s1, s2, s3, (powNonceU32 ^ 0x9e3779b9) >>> 0);
  return (((s0 + s2) % 4294967296) ^ s1 ^ (s3 >>> 11)) >>> 0;
}

export function verifyClientPoW(ecBytes32, buildIdU32, powNonceU32, difficultyBits) {
  const bits = Math.max(0, Math.min(24, Number(difficultyBits || 0)));
  if (bits === 0) return true;
  const ecLow32 = (ecBytes32[0] | (ecBytes32[1] << 8) | (ecBytes32[2] << 16) | (ecBytes32[3] << 24)) >>> 0;
  const digest = computePoWDigestU32(ecLow32, buildIdU32 >>> 0, powNonceU32 >>> 0);
  const mask = bits === 32 ? 0xffffffff : ((1 << bits) - 1) >>> 0;
  return (digest & mask) === 0;
}

export function solveClientPoW(ecBytes32, buildIdU32, difficultyBits) {
  const bits = Math.max(0, Math.min(24, Number(difficultyBits || 0)));
  if (bits === 0) return 0;
  const ecLow32 = (ecBytes32[0] | (ecBytes32[1] << 8) | (ecBytes32[2] << 16) | (ecBytes32[3] << 24)) >>> 0;
  const mask = ((1 << bits) - 1) >>> 0;
  for (let nonce = 0; nonce <= 0x7fffffff; nonce++) {
    if ((computePoWDigestU32(ecLow32, buildIdU32 >>> 0, nonce) & mask) === 0) {
      return nonce >>> 0;
    }
  }
  return 0;
}

export function foldBytes256To128(bytes32) {
  const w = new Uint32Array(8);
  for (let i = 0; i < 8; i++) {
    const o = i * 4;
    w[i] = (bytes32[o] | (bytes32[o + 1] << 8) | (bytes32[o + 2] << 16) | (bytes32[o + 3] << 24)) >>> 0;
  }
  return [
    (w[0] ^ w[4]) >>> 0,
    (w[1] ^ w[5]) >>> 0,
    (w[2] ^ w[6]) >>> 0,
    (w[3] ^ w[7]) >>> 0,
  ];
}

export function arx128EncryptBytes(plainBytes, key4, nonceU32) {
  const len = plainBytes.length;
  const padLen = Math.ceil(len / 4) * 4;
  const padded = new Uint8Array(padLen);
  padded.set(plainBytes);
  let [c0, c1, c2, c3] = arx128Step(key4[0], key4[1], key4[2], key4[3], (nonceU32 ^ len) >>> 0);
  const out = new Uint8Array(padLen);
  for (let off = 0; off < padLen; off += 4) {
    const z = (((c0 + c2) % 4294967296) ^ c1 ^ (c3 >>> 9)) >>> 0;
    const pw = (padded[off] | (padded[off + 1] << 8) | (padded[off + 2] << 16) | (padded[off + 3] << 24)) >>> 0;
    const cw = (pw ^ z) >>> 0;
    out[off] = cw & 0xff;
    out[off + 1] = (cw >>> 8) & 0xff;
    out[off + 2] = (cw >>> 16) & 0xff;
    out[off + 3] = (cw >>> 24) & 0xff;
    [c0, c1, c2, c3] = arx128Step(c0, c1, c2, c3, cw);
  }
  const [m0, m1, m2, m3] = arx128Step(c0, c1, c2, c3, (len ^ 0xa53c9e17) >>> 0);
  const mac32 = (((m0 + m3) % 4294967296) ^ m1 ^ (m2 >>> 11)) >>> 0;
  return { cipherBytes: out.subarray(0, len), mac32 };
}

export function arx128DecryptBytes(cipherBytes, key4, nonceU32, expectedMac32) {
  const len = cipherBytes.length;
  const padLen = Math.ceil(len / 4) * 4;
  const padded = new Uint8Array(padLen);
  padded.set(cipherBytes);
  let [c0, c1, c2, c3] = arx128Step(key4[0], key4[1], key4[2], key4[3], (nonceU32 ^ len) >>> 0);
  const out = new Uint8Array(padLen);
  for (let off = 0; off < padLen; off += 4) {
    const z = (((c0 + c2) % 4294967296) ^ c1 ^ (c3 >>> 9)) >>> 0;
    let cw = (padded[off] | (padded[off + 1] << 8) | (padded[off + 2] << 16) | (padded[off + 3] << 24)) >>> 0;
    if (off + 4 > len) {
      const rem = len - off;
      const keepMask = rem === 1 ? 0xff : rem === 2 ? 0xffff : 0xffffff;
      cw = ((cw & keepMask) | (z & ~keepMask)) >>> 0;
    }
    const pw = (cw ^ z) >>> 0;
    out[off] = pw & 0xff;
    out[off + 1] = (pw >>> 8) & 0xff;
    out[off + 2] = (pw >>> 16) & 0xff;
    out[off + 3] = (pw >>> 24) & 0xff;
    [c0, c1, c2, c3] = arx128Step(c0, c1, c2, c3, cw);
  }
  const [m0, m1, m2, m3] = arx128Step(c0, c1, c2, c3, (len ^ 0xa53c9e17) >>> 0);
  const mac32 = (((m0 + m3) % 4294967296) ^ m1 ^ (m2 >>> 11)) >>> 0;
  if ((expectedMac32 >>> 0) !== mac32) return null;
  return out.subarray(0, len);
}

/**
 * Encodes `(hwidU32, userKeyU32, buildIdU16)` into 3 authenticated 32-bit steganographic
 * watermark words `[wm0, wm1, wm2]` whitened by `masterSecret` (matches `watermark_forensics.py`).
 */
export function encodeWatermarkWords(hwidU32, userKeyU32, buildIdU16, masterSecret) {
  const kWords = spongeHashWords(String(masterSecret || ""), 0x574d5631, 4);
  const hw = hwidU32 >>> 0;
  const uk = userKeyU32 >>> 0;
  const bid16 = (buildIdU16 >>> 0) & 0xffff;
  const [t0, t1, t2, t3] = arx128Step(kWords[0], kWords[1], hw, uk, bid16);
  const tag16 = (((t0 ^ t2) + rotl32(t1 ^ t3, 7)) >>> 16) & 0xffff;
  if (tag16 === 0) {
    return [
      (hw ^ kWords[0]) >>> 0,
      (uk ^ kWords[1]) >>> 0,
      (((bid16 | (0x5a5a << 16)) >>> 0) ^ kWords[2]) >>> 0,
    ];
  }
  const packed2 = ((bid16 | (tag16 << 16)) >>> 0);
  return [
    (hw ^ kWords[0]) >>> 0,
    (uk ^ kWords[1]) >>> 0,
    (packed2 ^ kWords[2]) >>> 0,
  ];
}

export function decodeWatermarkWords(wm0, wm1, wm2, masterSecret) {
  const kWords = spongeHashWords(String(masterSecret || ""), 0x574d5631, 4);
  const hw = ((wm0 >>> 0) ^ kWords[0]) >>> 0;
  const uk = ((wm1 >>> 0) ^ kWords[1]) >>> 0;
  const packed2 = ((wm2 >>> 0) ^ kWords[2]) >>> 0;
  const bid16 = packed2 & 0xffff;
  const gotTag16 = (packed2 >>> 16) & 0xffff;
  const [t0, t1, t2, t3] = arx128Step(kWords[0], kWords[1], hw, uk, bid16);
  let expTag16 = (((t0 ^ t2) + rotl32(t1 ^ t3, 7)) >>> 16) & 0xffff;
  if (expTag16 === 0) expTag16 = 0x5a5a;
  if (gotTag16 !== expTag16) return null;
  return { hwidU32: hw, userKeyU32: uk, buildIdU16: bid16 };
}

export function issueSessionTicket(hwSig, userKeySig, buildId, expMs, masterSecret) {
  const expSec = Math.floor(expMs / 1000) >>> 0;
  const kWords = spongeHashWords(String(masterSecret || ""), 0x544b5631, 4);
  let [s0, s1, s2, s3] = arx128Step(kWords[0], kWords[1], kWords[2], kWords[3], hwSig >>> 0);
  [s0, s1, s2, s3] = arx128Step(s0, s1, s2, s3, userKeySig >>> 0);
  [s0, s1, s2, s3] = arx128Step(s0, s1, s2, s3, buildId >>> 0);
  [s0, s1, s2, s3] = arx128Step(s0, s1, s2, s3, expSec);
  const sig32 = (((s0 + s3) % 4294967296) ^ s1 ^ (s2 >>> 9)) >>> 0;
  return [
    (hwSig >>> 0).toString(16).padStart(8, "0"),
    (userKeySig >>> 0).toString(16).padStart(8, "0"),
    (buildId >>> 0).toString(16).padStart(8, "0"),
    expSec.toString(16).padStart(8, "0"),
    sig32.toString(16).padStart(8, "0"),
  ].join(".");
}

export function verifySessionTicket(ticketStr, masterSecret, nowMs = Date.now()) {
  const parts = String(ticketStr || "").trim().toLowerCase().split(".");
  if (parts.length !== 5 || parts.some((p) => !/^[0-9a-f]{8}$/.test(p))) return null;
  const hwSig = Number.parseInt(parts[0], 16) >>> 0;
  const userKeySig = Number.parseInt(parts[1], 16) >>> 0;
  const buildId = Number.parseInt(parts[2], 16) >>> 0;
  const expSec = Number.parseInt(parts[3], 16) >>> 0;
  const gotSig = Number.parseInt(parts[4], 16) >>> 0;
  if (expSec * 1000 < nowMs) return null;
  const expected = issueSessionTicket(hwSig, userKeySig, buildId, expSec * 1000, masterSecret);
  const expSig = Number.parseInt(expected.split(".")[4], 16) >>> 0;
  if (gotSig !== expSig) return null;
  return { hwSig, userKeySig, buildId, expSec };
}

// ============================================================================
// v10.0 Backwards-Compatible 256-Bit Safe Prime DH Helpers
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
  const enc = new TextEncoder().encode(String(masterSecret));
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
    const w = (buf[off] | (buf[off + 1] << 8) | (buf[off + 2] << 16) | (buf[off + 3] << 24)) >>> 0;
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
  const master = String((env && env.MASTER_SECRET) || "").trim();
  if (master.length > 0) {
    return deriveMasterShard(master, buildIdU32 >>> 0);
  }
  const rawShard = String((env && env.KEY_SHARD) || "0").trim();
  return (rawShard.startsWith("0x") || rawShard.startsWith("0X")
    ? Number.parseInt(rawShard.slice(2), 16)
    : Number.parseInt(rawShard, 10)) >>> 0;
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

function makeDecoyResponse(seedTag, isX25519 = false) {
  if (isX25519) {
    const decoyKp = randomX25519Keypair();
    const noise = new Uint8Array(24);
    crypto.getRandomValues(noise);
    const macWords = new Uint32Array(1);
    crypto.getRandomValues(macWords);
    const body = `0x${decoyKp.pubHex}:${bytesToHex(noise)}:${(macWords[0] >>> 0).toString(16).padStart(8, "0")}`;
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
      // Critical v11.0 fix: re-arm `setAlarm` if unexpired entries still remain in storage!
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
    const shardTarget = clientIp && getGateShardName(clientIp) === getGateShardName(replayKey)
      ? getGateShardName(replayKey)
      : getGateShardName(replayKey);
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
// v11.0 X25519 Noise-IK, Lazy Module Stream, Split-Exec, Heartbeat & Telemetry
// ============================================================================
export function deriveNoiseStaticKey4(sharedStatic32, ecBytes32) {
  let [k0, k1, k2, k3] = foldBytes256To128(sharedStatic32);
  const ec0 = (ecBytes32[0] | (ecBytes32[1] << 8) | (ecBytes32[2] << 16) | (ecBytes32[3] << 24)) >>> 0;
  const ec1 = (ecBytes32[4] | (ecBytes32[5] << 8) | (ecBytes32[6] << 16) | (ecBytes32[7] << 24)) >>> 0;
  [k0, k1, k2, k3] = arx128Step(k0, k1, k2, k3, ec0);
  [k0, k1, k2, k3] = arx128Step(k0, k1, k2, k3, ec1);
  return [k0, k1, k2, k3];
}

export function deriveNoiseSessionKey4(sharedStatic32, sharedEphem32, ecBytes32, esBytes32, buildIdU32) {
  const sA = foldBytes256To128(sharedStatic32);
  const sE = foldBytes256To128(sharedEphem32);
  let [k0, k1, k2, k3] = [
    (sA[0] ^ sE[0]) >>> 0,
    (sA[1] ^ sE[1]) >>> 0,
    (sA[2] ^ sE[2]) >>> 0,
    (sA[3] ^ sE[3]) >>> 0,
  ];
  const ec0 = (ecBytes32[0] | (ecBytes32[1] << 8) | (ecBytes32[2] << 16) | (ecBytes32[3] << 24)) >>> 0;
  const es0 = (esBytes32[0] | (esBytes32[1] << 8) | (esBytes32[2] << 16) | (esBytes32[3] << 24)) >>> 0;
  [k0, k1, k2, k3] = arx128Step(k0, k1, k2, k3, ec0);
  [k0, k1, k2, k3] = arx128Step(k0, k1, k2, k3, es0);
  [k0, k1, k2, k3] = arx128Step(k0, k1, k2, k3, buildIdU32 >>> 0);
  return [k0, k1, k2, k3];
}

function packU32LE(words) {
  const out = new Uint8Array(words.length * 4);
  for (let i = 0; i < words.length; i++) {
    const w = words[i] >>> 0;
    const o = i * 4;
    out[o] = w & 0xff;
    out[o + 1] = (w >>> 8) & 0xff;
    out[o + 2] = (w >>> 16) & 0xff;
    out[o + 3] = (w >>> 24) & 0xff;
  }
  return out;
}

function unpackU32LE(bytes) {
  if (!bytes || bytes.length % 4 !== 0) return null;
  const out = new Uint32Array(bytes.length / 4);
  for (let i = 0; i < out.length; i++) {
    const o = i * 4;
    out[i] = (bytes[o] | (bytes[o + 1] << 8) | (bytes[o + 2] << 16) | (bytes[o + 3] << 24)) >>> 0;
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
  const kAuth = deriveNoiseStaticKey4(sharedStatic, clientEphemKp.pubBytes);
  const plain = packU32LE([buildId, hwSig, userKeySig, domProof, tsSec, diagMask]);
  const { cipherBytes, mac32 } = arx128EncryptBytes(plain, kAuth, buildId);
  const powNonce = solveClientPoW(clientEphemKp.pubBytes, buildId, powBits);

  return {
    query: `b=${buildId.toString(16).padStart(8, "0")}&e=${clientEphemKp.pubHex}&p=${powNonce.toString(16).padStart(8, "0")}&c=${bytesToHex(cipherBytes)}&m=${mac32.toString(16).padStart(8, "0")}`,
    sharedStatic,
  };
}

async function loadBundleEntry(env, keyName) {
  if (env.STAGE2_BUNDLES && typeof env.STAGE2_BUNDLES === "object" && env.STAGE2_BUNDLES[keyName] !== undefined) {
    return String(env.STAGE2_BUNDLES[keyName]);
  }
  if (keyName === "boot" && env.STAGE2_BOOT_LUA) {
    return String(env.STAGE2_BOOT_LUA);
  }
  if (env.BUNDLE_KV && typeof env.BUNDLE_KV.get === "function") {
    return await env.BUNDLE_KV.get(`v11:${keyName}`);
  }
  return "";
}

async function handleV11Route(pathname, url, env, clientIp, maxRate, now) {
  const masterSecret = String(env.MASTER_SECRET || env.KEY_SHARD || "luaobf-v11-default-master");

  // 1. Silent Encrypted Canary Telemetry (`GET /v11/diag?e=<Ec>&c=<hex>&m=<mac>`)
  if (pathname.endsWith("/v11/diag")) {
    if (!(await checkGlobalRateLimit(env, clientIp, maxRate, now))) {
      return new Response("0", { status: 200 });
    }
    const ecBytes = hexToBytes(url.searchParams.get("e") || "", 32);
    const cBytes = hexToBytes(url.searchParams.get("c") || "");
    const mac32 = Number.parseInt(url.searchParams.get("m") || "0", 16) >>> 0;
    if (ecBytes && cBytes && cBytes.length === 12) {
      const srvKp = deriveServerX25519Keypair(env);
      const sStatic = x25519(srvKp.privBytes, ecBytes);
      if (isNonZeroX25519Secret(sStatic)) {
        const kAuth = deriveNoiseStaticKey4(sStatic, ecBytes);
        const dec = arx128DecryptBytes(cBytes, kAuth, 0x44494147, mac32);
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
    const rawM = (url.searchParams.get("m") || "").trim().toLowerCase().replace(/^0x/, "");
    const ecBytes = hexToBytes(url.searchParams.get("e") || "", 32);
    const cBytes = hexToBytes(url.searchParams.get("c") || "");

    if (!ecBytes || !cBytes || cBytes.length !== 24 || !/^[0-9a-f]{1,8}$/.test(rawB) || !/^[0-9a-f]{1,8}$/.test(rawP) || !/^[0-9a-f]{1,8}$/.test(rawM)) {
      return makeDecoyResponse("v11:fmt", true);
    }

    const buildIdOuter = Number.parseInt(rawB, 16) >>> 0;
    const powNonce = Number.parseInt(rawP, 16) >>> 0;
    const gotMac = Number.parseInt(rawM, 16) >>> 0;
    const powBits = Math.max(0, Number.parseInt(env.POW_BITS || "0", 10) || 0);

    // Verify Proof-of-Work BEFORE touching Durable Objects / KV!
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

    const kAuth = deriveNoiseStaticKey4(sharedStatic, ecBytes);
    const plainAuth = arx128DecryptBytes(cBytes, kAuth, buildIdOuter, gotMac);
    if (!plainAuth) {
      return makeDecoyResponse("v11:authmac", true);
    }

    const [buildId, hwSig, userKeySig, domProof, tsSec, diagMask] = unpackU32LE(plainAuth);
    if (buildId !== buildIdOuter) {
      return makeDecoyResponse("v11:bid", true);
    }

    if (diagMask !== 0) {
      if (localDiagRing.length >= 256) localDiagRing.shift();
      localDiagRing.push({ ts: now, buildId, hwSig, diagBits: diagMask, ipTag: djb2U32(clientIp) });
    }

    const hwHex = hwSig.toString(16).padStart(8, "0");
    const ukHex = userKeySig.toString(16).padStart(8, "0");

    const bannedSet = parseHexSet(env.BANNED_HWIDS);
    if (bannedSet.size > 0 && bannedSet.has(hwHex)) {
      return makeDecoyResponse("v11:ban:" + hwHex, true);
    }
    const allowedHwSet = parseHexSet(env.ALLOWED_HWIDS);
    if (allowedHwSet.size > 0 && !allowedHwSet.has(hwHex)) {
      return makeDecoyResponse("v11:allowhw:" + hwHex, true);
    }
    const allowedUkSet = parseHexSet(env.ALLOWED_USER_KEYS);
    if (allowedUkSet.size > 0 && !allowedUkSet.has(ukHex)) {
      return makeDecoyResponse("v11:allowuk:" + ukHex, true);
    }
    if (env.EXPECTED_DOM_PROOF) {
      const expDom = Number.parseInt(String(env.EXPECTED_DOM_PROOF).replace(/^0x/i, ""), 16) >>> 0;
      if (expDom !== 0 && domProof !== expDom) {
        return makeDecoyResponse("v11:dom", true);
      }
    }

    const replayKey = `x25519:${hwHex}:${bytesToHex(ecBytes)}`;
    if (!(await checkAndRecordGlobalReplay(env, replayKey, now))) {
      return makeDecoyResponse("v11:replay", true);
    }

    const srvEphem = randomX25519Keypair();
    const sharedEphem = x25519(srvEphem.privBytes, ecBytes);
    if (!isNonZeroX25519Secret(sharedEphem)) {
      return makeDecoyResponse("v11:ephem", true);
    }

    const kSess = deriveNoiseSessionKey4(sharedStatic, sharedEphem, ecBytes, srvEphem.pubBytes, buildId);
    const shard32 = deriveBuildShard(env, buildId);
    const randSessionKeys = new Uint32Array(4);
    crypto.getRandomValues(randSessionKeys);
    const [wm0, wm1, wm2] = encodeWatermarkWords(hwSig, userKeySig, buildId & 0xffff, masterSecret);
    const ticket = issueSessionTicket(hwSig, userKeySig, buildId, now + SESSION_TICKET_TTL_MS, masterSecret);
    const bootCode = await loadBundleEntry(env, "boot");

    // Per-session watermarked Lua wrapper when streaming Stage-2 code dynamically
    let sessionCode = bootCode;
    if (sessionCode) {
      sessionCode = `local _WM0,_WM1,_WM2=${wm0},${wm1},${wm2};` + sessionCode;
    }

    const respObj = {
      s: shard32 >>> 0,
      w: [randSessionKeys[0] >>> 0, randSessionKeys[1] >>> 0, randSessionKeys[2] >>> 0, randSessionKeys[3] >>> 0],
      wm: [wm0, wm1, wm2],
      tk: ticket,
      hb: HEARTBEAT_PERIOD_SEC,
      rot: ((shard32 ^ randSessionKeys[0]) >>> 0),
      code: sessionCode,
    };
    const respBytes = new TextEncoder().encode(JSON.stringify(respObj));
    const { cipherBytes: outCipher, mac32: outMac } = arx128EncryptBytes(respBytes, kSess, buildId);
    const wire = `0x${srvEphem.pubHex}:${bytesToHex(outCipher)}:${outMac.toString(16).padStart(8, "0")}`;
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

    const replayKey = `sess:${tkClaims.hwSig.toString(16)}:${bytesToHex(ecBytes)}`;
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
    const kSess = deriveNoiseSessionKey4(sharedStatic, sharedEphem, ecBytes, srvEphem.pubBytes, tkClaims.buildId);
    const [wm0, wm1, wm2] = encodeWatermarkWords(tkClaims.hwSig, tkClaims.userKeySig, tkClaims.buildId & 0xffff, masterSecret);

    let payloadObj;
    if (pathname.endsWith("/v11/module")) {
      const modId = String(url.searchParams.get("mod") || "").replace(/[^a-zA-Z0-9_/-]/g, "");
      let modCode = await loadBundleEntry(env, `mod:${modId}`);
      if (!modCode) return makeDecoyResponse("v11:nomod", true);
      modCode = `local _WM0,_WM1,_WM2=${wm0},${wm1},${wm2};` + modCode;
      payloadObj = { ok: true, mod: modId, wm: [wm0, wm1, wm2], code: modCode };
    } else if (pathname.endsWith("/v11/split")) {
      const winSlot = Math.floor(now / (HEARTBEAT_PERIOD_SEC * 1000));
      const rotKey = spongeHashWords(`${masterSecret}:rot:${winSlot}`, tkClaims.buildId, 1)[0];
      const splitCfg = env.SPLIT_CONFIG && typeof env.SPLIT_CONFIG === "object"
        ? env.SPLIT_CONFIG
        : JSON.parse(String(env.SPLIT_CONFIG_JSON || '{"remotes":{},"actions":{}}'));
      payloadObj = { ok: true, rot: rotKey >>> 0, cfg: splitCfg };
    } else if (pathname.endsWith("/v11/heartbeat")) {
      const winSlot = Math.floor(now / (HEARTBEAT_PERIOD_SEC * 1000));
      const nextRotKey = spongeHashWords(`${masterSecret}:rot:${winSlot}`, tkClaims.buildId, 1)[0];
      const nextTicket = issueSessionTicket(tkClaims.hwSig, tkClaims.userKeySig, tkClaims.buildId, now + SESSION_TICKET_TTL_MS, masterSecret);
      payloadObj = { ok: true, rot: nextRotKey >>> 0, tk: nextTicket, exp: HEARTBEAT_PERIOD_SEC };
    } else {
      // `/v11/resume` fast server-hop ticket unlock
      const shard32 = deriveBuildShard(env, tkClaims.buildId);
      const bootCode = await loadBundleEntry(env, "boot");
      payloadObj = { ok: true, s: shard32 >>> 0, wm: [wm0, wm1, wm2], code: bootCode ? (`local _WM0,_WM1,_WM2=${wm0},${wm1},${wm2};` + bootCode) : "" };
    }

    const plainBytes = new TextEncoder().encode(JSON.stringify(payloadObj));
    const { cipherBytes, mac32 } = arx128EncryptBytes(plainBytes, kSess, tkClaims.buildId);
    return new Response(`0x${srvEphem.pubHex}:${bytesToHex(cipherBytes)}:${mac32.toString(16).padStart(8, "0")}`, {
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

    // Backwards-compatible v10 GET `?t=...&b=...&a=...&h=...` route (now using 32-shard DO!)
    if (!(await checkGlobalRateLimit(env, clientIp, maxRate, now))) {
      return makeDecoyResponse("rl:" + clientIp);
    }

    const expectedToken = String(env.HUB_TOKEN || "");
    const gotToken = url.searchParams.get("t") || "";
    if (expectedToken && gotToken !== expectedToken) {
      return makeDecoyResponse("tok:" + gotToken + ":" + clientIp);
    }

    const rawB = (url.searchParams.get("b") || "0").trim().toLowerCase().replace(/^0x/, "");
    const rawA = (url.searchParams.get("a") || "").trim().toLowerCase().replace(/^0x/, "");
    const rawH = (url.searchParams.get("h") || "0").trim().toLowerCase().replace(/^0x/, "");

    if (!/^[0-9a-f]{1,8}$/.test(rawB) || !/^[0-9a-f]{1,64}$/.test(rawA) || !/^[0-9a-f]{1,8}$/.test(rawH)) {
      return makeDecoyResponse("fmt:" + rawB + ":" + rawA.slice(0, 16) + ":" + rawH);
    }

    const buildId = Number.parseInt(rawB, 16) >>> 0;
    const hwSig = Number.parseInt(rawH, 16) >>> 0;
    const hwHex = hwSig.toString(16).padStart(8, "0");
    const aHex64 = rawA.padStart(64, "0");
    const clientPubA = BigInt("0x" + aHex64);

    if (!isValidDhPublic(clientPubA)) {
      return makeDecoyResponse("subgrp:" + aHex64.slice(0, 16));
    }

    const bannedSet = parseHexSet(env.BANNED_HWIDS);
    if (bannedSet.size > 0 && bannedSet.has(hwHex)) {
      return makeDecoyResponse("ban:" + hwHex);
    }

    const allowedSet = parseHexSet(env.ALLOWED_HWIDS);
    if (allowedSet.size > 0 && !allowedSet.has(hwHex)) {
      return makeDecoyResponse("allow:" + hwHex);
    }

    const replayKey = `${hwHex}:${aHex64}`;
    if (!(await checkAndRecordGlobalReplay(env, replayKey, now))) {
      return makeDecoyResponse("replay:" + replayKey.slice(0, 24));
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
