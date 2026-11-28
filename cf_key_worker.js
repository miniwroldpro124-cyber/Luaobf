/**
 * Luau Obfuscator v10.0 - 256-Bit Ephemeral Diffie-Hellman + Server KDF + DO/KV Key Worker
 * =========================================================================================
 * Eliminates 1-packet HTTP spy / MITM inversion by replacing reversible Feistel transport
 * with 256-bit Ephemeral Diffie-Hellman over a verified Safe Prime (`MODP-256`), server-only
 * `MASTER_SECRET` per-build KDF, Encrypt-then-MAC (`ARX-128`), and global multi-PoP replay
 * & sliding-window rate-limit enforcement via Cloudflare Durable Objects (`KeyReplayGateDO`)
 * with automatic fallback to Cloudflare KV (`REPLAY_KV`) and per-isolate `Map` state.
 *
 * Mathematical Parameters:
 *   - Safe Prime `P_DH = 2^256 - 36113` (`P_DH = 2 * Q_DH + 1`, `Q_DH` 255-bit prime, `P_DH === 7 mod 8`)
 *   - Generator  `G_DH = 2` (exact generator of the 255-bit prime-order subgroup `Q_DH`)
 *   - Ephemeral private exponents: 128-bit `a` (client, local registers only) & 128-bit `b` (server CSPRNG)
 *
 * Deploy & Configure:
 *   1. Secrets / Environment Variables:
 *        MASTER_SECRET = "high-entropy-server-master-secret" (recommended: derives per-build shards via KDF)
 *        KEY_SHARD     = "0xA1B2C3D4"                        (optional explicit 32-bit shard fallback)
 *        HUB_TOKEN     = "your-secret"                       (optional query token `?t=your-secret`)
 *        ALLOWED_HWIDS = ""                                  (optional CSV of 8-hex HWIDs)
 *        BANNED_HWIDS  = ""                                  (optional CSV of 8-hex HWIDs)
 *        RATE_LIMIT    = "45"                                (max requests / 60s window / IP; default 45)
 *   2. Optional Global State Bindings (`wrangler.toml`):
 *        [[durable_objects.bindings]]
 *        name = "REPLAY_DO"
 *        class_name = "KeyReplayGateDO"
 *        # or KV fallback:
 *        [[kv_namespaces]]
 *        binding = "REPLAY_KV"
 *        id = "<kv-namespace-id>"
 *
 * Wire Protocol:
 *   Client -> GET ?t=<tok>&b=<build_id_hex8>&a=<A_hex64>&h=<hwid_hex8>
 *   Worker -> 200 text/plain "0x<B_hex64>:<cipher_hex8>:<mac_hex8>"
 *     - Rejects replays, rate limits, bad tokens, banned HWIDs, and non-subgroup `A` values
 *       with prime-subgroup decoy transcripts indistinguishable from valid handshakes.
 */

export const DH_C = 36113n;
export const P_DH = (1n << 256n) - DH_C;
export const Q_DH = (P_DH - 1n) >> 1n;
export const G_DH = 2n;

const REPLAY_TTL_MS = 300_000;
const KV_TTL_SECONDS = 300;
const RATE_WINDOW_MS = 60_000;
const MAX_LOCAL_CACHE = 8192;

const localSeenKeys = new Map();
const localIpBuckets = new Map();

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

export function modPow256(base, exp, mod = P_DH) {
  let b = ((base % mod) + mod) % mod;
  let e = exp;
  let r = 1n;
  while (e > 0n) {
    if ((e & 1n) === 1n) {
      r = (r * b) % mod;
    }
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
  bytes[0] &= 0xFE;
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

  const iv0 = 0x6A09E667;
  const iv1 = 0xBB67AE85;
  const iv2 = 0x3C6EF372;
  const iv3 = 0xA54FF53A;
  let [s0, s1, s2, s3] = [iv0, iv1, iv2, iv3];
  s0 = (s0 ^ (enc.length >>> 0)) >>> 0;

  for (let off = 0; off < paddedLen; off += 4) {
    const w = (
      buf[off] |
      (buf[off + 1] << 8) |
      (buf[off + 2] << 16) |
      (buf[off + 3] << 24)
    ) >>> 0;
    [s0, s1, s2, s3] = arx128Step(s0, s1, s2, s3, w);
  }

  const bid = buildIdU32 >>> 0;
  [s0, s1, s2, s3] = arx128Step(s0, s1, s2, s3, bid);
  [s0, s1, s2, s3] = arx128Step(s0, s1, s2, s3, (bid ^ 0x9E3779B9) >>> 0);

  const f0 = (s0 ^ iv0) >>> 0;
  const f1 = (s1 ^ iv1) >>> 0;
  const f2 = (s2 ^ iv2) >>> 0;
  const f3 = (s3 ^ iv3) >>> 0;
  return ((((f0 + f2) % 4294967296) ^ f1 ^ (f3 >>> 9)) >>> 0);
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
    words[i] = Number(cur & 0xFFFFFFFFn) >>> 0;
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
  const ks32 = ((((k0 + k2) % 4294967296) ^ k1 ^ (k3 >>> 9)) >>> 0);
  return { ks32, k0, k1, k2, k3 };
}

export function computeDhTranscriptMac(k0, k1, k2, k3, cipher32) {
  const [m0, m1, m2, m3] = arx128Step(
    k0 >>> 0,
    k1 >>> 0,
    k2 >>> 0,
    k3 >>> 0,
    ((cipher32 >>> 0) ^ 0xA53C9E17) >>> 0
  );
  return ((((m0 + m3) % 4294967296) ^ m1 ^ (m2 >>> 11)) >>> 0);
}

export function encryptDhShardPayload(shard32, clientPubA, serverPrivB, hwSig, buildId, tokKey) {
  const serverPubB = modPow256(G_DH, serverPrivB, P_DH);
  const sharedS = modPow256(clientPubA, serverPrivB, P_DH);
  const aLow32 = Number(clientPubA & 0xFFFFFFFFn) >>> 0;
  const bLow32 = Number(serverPubB & 0xFFFFFFFFn) >>> 0;
  const { ks32, k0, k1, k2, k3 } = deriveDhSessionKey(
    sharedS,
    aLow32,
    bLow32,
    hwSig >>> 0,
    buildId >>> 0,
    tokKey >>> 0
  );
  const cipher32 = ((shard32 >>> 0) ^ ks32) >>> 0;
  const mac32 = computeDhTranscriptMac(k0, k1, k2, k3, cipher32);
  const bHex = serverPubB.toString(16).padStart(64, "0");
  const cHex = cipher32.toString(16).padStart(8, "0");
  const mHex = mac32.toString(16).padStart(8, "0");
  return `0x${bHex}:${cHex}:${mHex}`;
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
  const aLow32 = Number(clientPubA & 0xFFFFFFFFn) >>> 0;
  const bLow32 = Number(serverPubB & 0xFFFFFFFFn) >>> 0;
  const { ks32, k0, k1, k2, k3 } = deriveDhSessionKey(
    sharedS,
    aLow32,
    bLow32,
    hwSig >>> 0,
    buildId >>> 0,
    tokKey >>> 0
  );
  const expMac32 = computeDhTranscriptMac(k0, k1, k2, k3, cipher32);
  if (gotMac32 !== expMac32) return null;
  return (cipher32 ^ ks32) >>> 0;
}

function makeDecoyResponse(seedTag) {
  const decoyExp = randomExponent128();
  const decoyB = modPow256(G_DH, decoyExp, P_DH);
  const randWords = new Uint32Array(2);
  crypto.getRandomValues(randWords);
  const salt = djb2U32(seedTag);
  const cHex = ((randWords[0] ^ salt) >>> 0).toString(16).padStart(8, "0");
  const mHex = ((randWords[1] ^ rotl32(salt, 13)) >>> 0).toString(16).padStart(8, "0");
  const body = `0x${decoyB.toString(16).padStart(64, "0")}:${cHex}:${mHex}`;
  return new Response(body, {
    status: 200,
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
    },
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
  if (existingExp !== undefined && existingExp > now) {
    return false;
  }
  localSeenKeys.set(replayKey, now + REPLAY_TTL_MS);
  return true;
}

/**
 * Cloudflare Durable Object for strongly-consistent global multi-PoP replay
 * rejection and sliding-window per-IP rate limiting.
 */
export class KeyReplayGateDO {
  constructor(state, env) {
    this.state = state;
    this.env = env;
    this.memNonces = new Map();
    this.memRates = new Map();
  }

  async fetch(reqOrUrl, init) {
    const request = reqOrUrl instanceof Request ? reqOrUrl : new Request(reqOrUrl, init);
    if (request.method !== "POST") {
      return new Response("Method Not Allowed", { status: 405 });
    }
    const payload = await request.json();
    const now = Number(payload.now || Date.now());
    const mode = String(payload.mode || "both");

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
      if (this.state && this.state.storage) {
        await this.state.storage.put(rlKey, bucket);
      }
      if (bucket.count > limit) {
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
      if (this.state && this.state.storage) {
        await this.state.storage.put(nk, nextExp);
        if (typeof this.state.storage.getAlarm === "function" && typeof this.state.storage.setAlarm === "function") {
          const curAlarm = await this.state.storage.getAlarm();
          if (curAlarm === null) {
            await this.state.storage.setAlarm(now + REPLAY_TTL_MS);
          }
        }
      }
    }

    return Response.json({ ok: true });
  }

  async alarm() {
    const now = Date.now();
    for (const [k, exp] of this.memNonces) {
      if (exp <= now) this.memNonces.delete(k);
    }
    for (const [k, b] of this.memRates) {
      if (now - b.winStart >= RATE_WINDOW_MS) this.memRates.delete(k);
    }
    if (this.state && this.state.storage && typeof this.state.storage.list === "function") {
      const entries = await this.state.storage.list();
      const expiredKeys = [];
      for (const [k, v] of entries) {
        if (k.startsWith("dh:") && typeof v === "number" && v <= now) {
          expiredKeys.push(k);
        } else if (k.startsWith("rl:") && v && now - v.winStart >= RATE_WINDOW_MS) {
          expiredKeys.push(k);
        }
      }
      if (expiredKeys.length > 0) {
        await this.state.storage.delete(expiredKeys);
      }
    }
  }
}

async function checkGlobalRateLimit(env, clientIp, maxRate, now) {
  if (env && env.REPLAY_DO && typeof env.REPLAY_DO.idFromName === "function") {
    const id = env.REPLAY_DO.idFromName(`rl:${clientIp}`);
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

async function checkAndRecordGlobalReplay(env, replayKey, now) {
  if (env && env.REPLAY_DO && typeof env.REPLAY_DO.idFromName === "function") {
    const shard = (djb2U32(replayKey) & 31).toString(16);
    const id = env.REPLAY_DO.idFromName(`dh-shard:${shard}`);
    const stub = env.REPLAY_DO.get(id);
    const resp = await stub.fetch(
      new Request("https://replay-gate.internal/check", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mode: "replay", replayKey, now }),
      })
    );
    const data = await resp.json();
    return Boolean(data && data.ok);
  }

  if (env && env.REPLAY_KV && typeof env.REPLAY_KV.get === "function") {
    const kvKey = `dh:${replayKey}`;
    const existing = await env.REPLAY_KV.get(kvKey);
    if (existing !== null && existing !== undefined) {
      return false;
    }
    await env.REPLAY_KV.put(kvKey, String(now), { expirationTtl: KV_TTL_SECONDS });
    return true;
  }

  return checkAndRecordLocalReplay(replayKey, now);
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

    if (
      !/^[0-9a-f]{1,8}$/.test(rawB) ||
      !/^[0-9a-f]{1,64}$/.test(rawA) ||
      !/^[0-9a-f]{1,8}$/.test(rawH)
    ) {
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

    if (env.ENABLE_TRACE_LOG === "1") {
      const ipTag = djb2U32(clientIp).toString(16).padStart(8, "0");
      console.log(
        JSON.stringify({
          ev: "dh_key_exchange",
          build: buildId.toString(16).padStart(8, "0"),
          hwid: hwHex,
          ip_tag: ipTag,
          ts: now,
        })
      );
    }

    const body = encryptDhShardPayload(
      shard32,
      clientPubA,
      serverPrivB,
      hwSig,
      buildId,
      tokKey
    );

    return new Response(body, {
      status: 200,
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-store",
      },
    });
  },
};
