/**
 * Luaobf v9.0 — Ephemeral Nonce + HWID Challenge-Response Key-Shard Cloudflare Worker
 * ====================================================================================
 * Replaces static plaintext HTTP key-shard responses with a per-run dynamic 4-round
 * balanced Feistel PRF challenge-response bound to:
 *   1. `env.HUB_TOKEN`        — Shared token (`?t=<tok>`) + query nonce whitening key
 *   2. `?n=<enc_nonce_hex8>`  — Ephemeral per-run 32-bit client nonce (XOR-masked in URL;
 *                               rejected if replayed within TTL window -> anti-HTTP-replay!)
 *   3. `?h=<hwid_sig_hex8>`   — Optional 32-bit executor HWID digest (`gethwid` / `GetClientId`)
 *                               for per-device binding, leak tracing, and allow/blocklists
 *   4. Per-IP sliding-window rate limiting + deterministic wrong-shard decoy responses
 *      (never reveals HTTP 403/429 error strings to automated probers; VM fails closed).
 *
 * Deployment:
 *   wrangler secret put KEY_SHARD      # e.g. "0xA1B2C3D4" (32-bit non-zero uint32)
 *   wrangler secret put HUB_TOKEN      # optional shared token matching `?t=...`
 *   wrangler secret put ALLOWED_HWIDS  # optional comma-separated 8-hex HWID digests
 *   wrangler secret put BANNED_HWIDS   # optional comma-separated 8-hex HWID digests
 *
 * Build script with remote ephemeral shard:
 *   python luaobf.py input.lua -o output.obf.lua \
 *     --remote-key-url "https://your-worker.workers.dev/k?t=<HUB_TOKEN>" \
 *     --remote-key-shard 0xA1B2C3D4
 */

const RATE_WINDOW_MS = 60_000;
const MAX_REQ_PER_WINDOW = 25;
const NONCE_TTL_MS = 300_000;
const MAX_TRACKED_IPS = 4096;
const MAX_TRACKED_NONCES = 8192;

const ipBuckets = new Map();
const seenNonces = new Map();

function djb2U32(str) {
  let h = 5381 >>> 0;
  for (let i = 0; i < str.length; i++) {
    h = (Math.imul(h, 33) + str.charCodeAt(i)) >>> 0;
  }
  return h >>> 0;
}

function xorshiftLcgStep(st, addU32) {
  let x = st >>> 0;
  if (x === 0) x = 0x6d2b79f5;
  x = (x ^ ((x << 13) >>> 0)) >>> 0;
  x = (x ^ (x >>> 17)) >>> 0;
  x = (x ^ ((x << 5) >>> 0)) >>> 0;
  return (Math.imul(x, 1664525) + (addU32 >>> 0) + 1013904223) >>> 0;
}

function computeQueryMask(tokKey, hwSig) {
  let qSeed = (tokKey ^ 0x9e3779b9) >>> 0;
  if (qSeed === 0) qSeed = 0x6d2b79f5;
  const s1 = xorshiftLcgStep(qSeed, hwSig >>> 0);
  return xorshiftLcgStep(s1, tokKey >>> 0);
}

function feistelF16(x16, rk16) {
  const x = x16 & 0xffff;
  const rk = rk16 & 0xffff;
  const u = (Math.imul(x ^ rk, 40503) + 29713) >>> 0;
  const v = (Math.imul((x + rk) & 0xffff, 25165) + 17) & 0xffff;
  return (((u >>> 9) ^ u ^ v) & 0xffff) >>> 0;
}

function deriveRoundKeys(nonce, tokKey, hwSig) {
  let st = (nonce ^ tokKey ^ 0xa53c9e17) >>> 0;
  if (st === 0) st = 0x6d2b79f5;
  st = xorshiftLcgStep(st, hwSig);
  const rk1 = (st ^ (st >>> 16)) & 0xffff;
  st = xorshiftLcgStep(st, nonce);
  const rk2 = (st ^ (st >>> 16)) & 0xffff;
  st = xorshiftLcgStep(st, tokKey);
  const rk3 = (st ^ (st >>> 16)) & 0xffff;
  st = xorshiftLcgStep(st, (hwSig ^ nonce) >>> 0);
  const rk4 = (st ^ (st >>> 16)) & 0xffff;
  return [rk1, rk2, rk3, rk4];
}

function encryptShardFeistel32(shard32, nonce, tokKey, hwSig) {
  const rks = deriveRoundKeys(nonce, tokKey, hwSig);
  let L = (shard32 >>> 16) & 0xffff;
  let R = shard32 & 0xffff;
  for (let i = 0; i < 4; i++) {
    const F = feistelF16(R, rks[i]);
    const nextL = R;
    const nextR = (L ^ F) & 0xffff;
    L = nextL;
    R = nextR;
  }
  return (((L << 16) | R) >>> 0);
}

function hex8(u32) {
  return "0x" + (u32 >>> 0).toString(16).padStart(8, "0");
}

function decoyResponse(seedStr, saltU32) {
  const d = xorshiftLcgStep(djb2U32(seedStr) ^ (saltU32 >>> 0), 0x5bd1e995);
  return new Response(hex8(d || 0x19f3a7c1), {
    status: 200,
    headers: {
      "content-type": "text/plain; charset=utf-8",
      "cache-control": "no-store, no-cache, must-revalidate",
    },
  });
}

function parseHexSet(csv) {
  const out = new Set();
  if (!csv) return out;
  for (const part of String(csv).split(",")) {
    const s = part.trim().toLowerCase().replace(/^0x/, "");
    if (/^[0-9a-f]{1,8}$/.test(s)) {
      out.add(s.padStart(8, "0"));
    }
  }
  return out;
}

function pruneMaps(now) {
  if (ipBuckets.size > MAX_TRACKED_IPS) {
    for (const [k, v] of ipBuckets) {
      if (now - v.start >= RATE_WINDOW_MS) ipBuckets.delete(k);
      if (ipBuckets.size <= (MAX_TRACKED_IPS >> 1)) break;
    }
  }
  if (seenNonces.size > MAX_TRACKED_NONCES) {
    for (const [k, exp] of seenNonces) {
      if (now >= exp) seenNonces.delete(k);
      if (seenNonces.size <= (MAX_TRACKED_NONCES >> 1)) break;
    }
  }
}

export default {
  async fetch(request, env) {
    if (request.method !== "GET") {
      return new Response("", { status: 405 });
    }

    const url = new URL(request.url);
    if (url.pathname !== "/k") {
      return new Response("", { status: 404 });
    }

    const now = Date.now();
    pruneMaps(now);

    const ip = request.headers.get("CF-Connecting-IP") || "0.0.0.0";
    let bucket = ipBuckets.get(ip);
    if (!bucket || now - bucket.start >= RATE_WINDOW_MS) {
      bucket = { start: now, count: 0 };
      ipBuckets.set(ip, bucket);
    }
    bucket.count += 1;
    if (bucket.count > MAX_REQ_PER_WINDOW) {
      return decoyResponse(ip + ":rate:" + bucket.count, 0x9e3779b9);
    }

    const ua = request.headers.get("User-Agent") || "";
    if (/^(curl|python-requests|Wget|Go-http-client)/i.test(ua)) {
      return decoyResponse(ip + ":" + ua, 0x85ebca6b);
    }

    const expectedTok = env.HUB_TOKEN ? String(env.HUB_TOKEN) : "";
    const gotTok = url.searchParams.get("t") || "";
    if (expectedTok && gotTok !== expectedTok) {
      return decoyResponse(ip + ":tok:" + gotTok, 0xc2b2ae35);
    }

    const rawN = (url.searchParams.get("n") || "").trim().toLowerCase().replace(/^0x/, "");
    const rawH = (url.searchParams.get("h") || "0").trim().toLowerCase().replace(/^0x/, "");
    if (!/^[0-9a-f]{1,8}$/.test(rawN) || !/^[0-9a-f]{1,8}$/.test(rawH)) {
      return decoyResponse(ip + ":fmt:" + rawN, 0x27d4eb2f);
    }

    const encN = parseInt(rawN, 16) >>> 0;
    const hwSig = parseInt(rawH, 16) >>> 0;
    const hwHex = hwSig.toString(16).padStart(8, "0");

    const banned = parseHexSet(env.BANNED_HWIDS);
    if (banned.size > 0 && banned.has(hwHex)) {
      return decoyResponse(ip + ":ban:" + hwHex, 0x165667b1);
    }
    const allowed = parseHexSet(env.ALLOWED_HWIDS);
    if (allowed.size > 0 && !allowed.has(hwHex)) {
      return decoyResponse(ip + ":alw:" + hwHex, 0xd3a2646c);
    }

    const tokKey = djb2U32(expectedTok);
    const qMask = computeQueryMask(tokKey, hwSig);
    const nonce = (encN ^ qMask) >>> 0;
    if (nonce === 0) {
      return decoyResponse(ip + ":zero", 0xfd7046c5);
    }

    const nonceKey = ip + ":" + hwHex + ":" + rawN.padStart(8, "0");
    const prevExp = seenNonces.get(nonceKey);
    if (prevExp && now < prevExp) {
      return decoyResponse(nonceKey + ":replay", 0xb55a4f09);
    }
    seenNonces.set(nonceKey, now + NONCE_TTL_MS);

    const rawShard = String(env.KEY_SHARD || "0xA1B2C3D4").trim();
    const keyShard = (rawShard.startsWith("0x") || rawShard.startsWith("0X")
      ? parseInt(rawShard, 16)
      : parseInt(rawShard, 10)) >>> 0;

    const respWord = encryptShardFeistel32(keyShard, nonce, tokKey, hwSig);
    return new Response(hex8(respWord), {
      status: 200,
      headers: {
        "content-type": "text/plain; charset=utf-8",
        "cache-control": "no-store, no-cache, must-revalidate",
      },
    });
  },
};

export {
  djb2U32,
  xorshiftLcgStep,
  computeQueryMask,
  feistelF16,
  deriveRoundKeys,
  encryptShardFeistel32,
};
