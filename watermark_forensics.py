# C:\Users\LaptopAT\.gemini\antigravity\scratch\Luaobf_repo\watermark_forensics.py
# Python 3.10+ / watermark_forensics.py / CPython / Luau Obfuscator v11.2
#!/usr/bin/env python3
"""
Luaobf v11.2 — Leak Forensics Watermark Decoder, X25519 Keygen & Cloudflare ACL CLI (`watermark_forensics.py`)
==============================================================================================================
Provides:
  1. Exact RFC 7748 Curve25519 (`X25519`), RFC 7693 `BLAKE2s`, and RFC 8439 `ChaCha20` parity
     with `cf_key_worker.js` and the Luau thin loader stub.
  2. Authenticated 96-bit (`3 x uint32`) Steganographic Watermark Encoder, Decoder & Dump Scanner:
     - Recovers `(HWID_hex8, UserKey_hex8, BuildId_u16)` from leaked Stage-2 Lua dumps,
       coupled Stage-2 `_cbuf`/carrier binary blobs, JSON Worker payloads, or raw memory dumps
       using `MASTER_SECRET` + BLAKE2s-128 keyed MAC tag verification.
  3. Productization Admin CLI:
     - `gen-keypair`: Generates a static server X25519 private/public keypair (`SERVER_X25519_PRIV`, `P_srv`).
     - `extract <dump_file> --secret <MASTER_SECRET>`: Scans any leaked script/binary/memory dump.
     - `cf-secret`: Updates `ALLOWED_HWIDS`, `BANNED_HWIDS`, or rotates `MASTER_SECRET` on Cloudflare Workers.
     - `--self-test`: Verifies RFC 7748, RFC 7693, RFC 8439, watermark parity, and hardened `cf_key_worker.js` routes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import struct
import subprocess
import sys
import urllib.request
from typing import Dict, List, Optional, Tuple

THIS_DIR = os.path.dirname(os.path.abspath(__file__))

P_25519 = (1 << 255) - 19
A24_25519 = 121665
BASEPOINT_25519 = b"\x09" + b"\x00" * 31


def blake2s(data: bytes, key: Optional[bytes] = None, out_len: int = 32) -> bytes:
    if not (1 <= out_len <= 32):
        raise ValueError("BLAKE2s out_len must be 1..32")
    if key:
        return hashlib.blake2s(data, digest_size=out_len, key=key).digest()
    return hashlib.blake2s(data, digest_size=out_len).digest()


def derive_domain_key32(master_secret: str, domain_label: str) -> bytes:
    if not master_secret:
        raise ValueError("MASTER_SECRET is required (fail-closed)")
    root_key = blake2s(master_secret.encode("utf-8"), None, 32)
    return blake2s(domain_label.encode("utf-8"), root_key, 32)


# =============================================================================
# RFC 7748 Curve25519 (`X25519`) Implementation
# =============================================================================
def clamp_scalar_25519(scalar32: bytes) -> bytes:
    if len(scalar32) != 32:
        raise ValueError("X25519 scalar must be 32 bytes")
    b = bytearray(scalar32)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return bytes(b)


def x25519(scalar32: bytes, u32: bytes) -> bytes:
    if len(u32) != 32:
        raise ValueError("X25519 u-coordinate must be 32 bytes")
    k_bytes = clamp_scalar_25519(scalar32)
    k = int.from_bytes(k_bytes, "little")
    u_arr = bytearray(u32)
    u_arr[31] &= 0x7F
    u = int.from_bytes(u_arr, "little") % P_25519

    x1 = u
    x2, z2 = 1, 0
    x3, z3 = u, 1
    swap = 0

    for t in range(254, -1, -1):
        kt = (k >> t) & 1
        swap ^= kt
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = kt

        a = (x2 + z2) % P_25519
        aa = (a * a) % P_25519
        b = (x2 - z2) % P_25519
        bb = (b * b) % P_25519
        e = (aa - bb) % P_25519
        c = (x3 + z3) % P_25519
        d = (x3 - z3) % P_25519
        da = (d * a) % P_25519
        cb = (c * b) % P_25519
        x3 = pow(da + cb, 2, P_25519)
        z3 = (x1 * pow(da - cb, 2, P_25519)) % P_25519
        x2 = (aa * bb) % P_25519
        z2 = (e * (aa + A24_25519 * e)) % P_25519

    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2

    shared = (x2 * pow(z2, P_25519 - 2, P_25519)) % P_25519
    return shared.to_bytes(32, "little")


def derive_server_x25519_keypair(master_secret: str = "", explicit_priv_hex: str = "") -> Tuple[bytes, bytes]:
    if explicit_priv_hex.strip():
        priv = clamp_scalar_25519(bytes.fromhex(explicit_priv_hex.strip().removeprefix("0x")))
    else:
        if not master_secret.strip():
            raise ValueError("MASTER_SECRET or explicit_priv_hex is required (fail-closed)")
        priv = clamp_scalar_25519(derive_domain_key32(master_secret.strip(), "luaobf-v11-x25519-static"))
    pub = x25519(priv, BASEPOINT_25519)
    return priv, pub


# =============================================================================
# 96-Bit BLAKE2s-Authenticated Forensic Watermark (`[wm0, wm1, wm2]`)
# =============================================================================
def encode_watermark_words(hwid_u32: int, user_key_u32: int, build_id_u16: int, master_secret: str) -> Tuple[int, int, int]:
    wm_key = derive_domain_key32(master_secret, "luaobf-v11-wm-key")
    k0, k1, k2 = struct.unpack_from("<III", wm_key, 0)
    hw = hwid_u32 & 0xFFFFFFFF
    uk = user_key_u32 & 0xFFFFFFFF
    bid16 = build_id_u16 & 0xFFFF
    mac_bytes = blake2s(struct.pack("<III", hw, uk, bid16), wm_key, 16)
    tag16 = struct.unpack_from("<I", mac_bytes, 0)[0] & 0xFFFF
    if tag16 == 0:
        tag16 = 0x5A5A
    packed2 = (bid16 | (tag16 << 16)) & 0xFFFFFFFF
    return (hw ^ k0) & 0xFFFFFFFF, (uk ^ k1) & 0xFFFFFFFF, (packed2 ^ k2) & 0xFFFFFFFF


def decode_watermark_words(wm0: int, wm1: int, wm2: int, master_secret: str) -> Optional[Dict[str, object]]:
    if not master_secret:
        return None
    wm_key = derive_domain_key32(master_secret, "luaobf-v11-wm-key")
    k0, k1, k2 = struct.unpack_from("<III", wm_key, 0)
    hw = ((wm0 & 0xFFFFFFFF) ^ k0) & 0xFFFFFFFF
    uk = ((wm1 & 0xFFFFFFFF) ^ k1) & 0xFFFFFFFF
    packed2 = ((wm2 & 0xFFFFFFFF) ^ k2) & 0xFFFFFFFF
    bid16 = packed2 & 0xFFFF
    got_tag16 = (packed2 >> 16) & 0xFFFF
    mac_bytes = blake2s(struct.pack("<III", hw, uk, bid16), wm_key, 16)
    exp_tag16 = struct.unpack_from("<I", mac_bytes, 0)[0] & 0xFFFF
    if exp_tag16 == 0:
        exp_tag16 = 0x5A5A
    if got_tag16 != exp_tag16:
        return None
    return {
        "hwid_u32": hw,
        "hwid_hex": f"{hw:08x}",
        "user_key_u32": uk,
        "user_key_hex": f"{uk:08x}",
        "build_id_u16": bid16,
        "build_id_hex": f"0x{bid16:04x}",
        "mac_tag16": f"0x{got_tag16:04x}",
    }


def scan_binary_blob_for_watermarks(blob: bytes, master_secret: str) -> List[Dict[str, object]]:
    """Scans a raw Stage-2 binary `_cbuf` / carrier blob for 12-byte little-endian `(wm0, wm1, wm2)` triples."""
    results: List[Dict[str, object]] = []
    seen = set()
    if len(blob) < 12:
        return results
    for off in range(0, len(blob) - 11, 4):
        w0, w1, w2 = struct.unpack_from("<III", blob, off)
        if (w0, w1, w2) not in seen:
            dec = decode_watermark_words(w0, w1, w2, master_secret)
            if dec:
                seen.add((w0, w1, w2))
                dec["source"] = f"binary_blob@0x{off:x}"
                results.append(dec)
    return results


def scan_dump_for_watermarks(text: str, master_secret: str, raw_bytes: Optional[bytes] = None) -> List[Dict[str, object]]:
    """
    Scans any leaked Lua file, memory table dump, JSON response, or binary Stage-2 blob
    for valid 3-tuple BLAKE2s-authenticated watermarks `(wm0, wm1, wm2)`.
    """
    results: List[Dict[str, object]] = []
    seen = set()

    # 1. Explicit JSON `"wm":[<a>,<b>,<c>]` or coupled carrier `{w0,w1,w2}`
    explicit_patterns = [
        re.compile(r'"wm"\s*:\s*\[\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*\]'),
        re.compile(r"\{\s*(\d{6,10})\s*,\s*(\d{6,10})\s*,\s*(\d{6,10})\s*\}"),
    ]
    for pat in explicit_patterns:
        for m in pat.finditer(text):
            w0, w1, w2 = int(m.group(1)), int(m.group(2)), int(m.group(3))
            dec = decode_watermark_words(w0, w1, w2, master_secret)
            if dec and (w0, w1, w2) not in seen:
                seen.add((w0, w1, w2))
                dec["source"] = "embedded_carrier"
                results.append(dec)

    # 2. Sliding window across contiguous integer literals in `dummyFields` / Stage-2 dumps
    nums = [int(m.group(0), 0) for m in re.finditer(r"\b(?:0x[0-9a-fA-F]{5,8}|\d{6,10})\b", text)]
    for i in range(len(nums) - 2):
        w0, w1, w2 = nums[i], nums[i + 1], nums[i + 2]
        if w0 <= 0xFFFFFFFF and w1 <= 0xFFFFFFFF and w2 <= 0xFFFFFFFF and (w0, w1, w2) not in seen:
            dec = decode_watermark_words(w0, w1, w2, master_secret)
            if dec:
                seen.add((w0, w1, w2))
                dec["source"] = f"contiguous_triple@{i}"
                results.append(dec)

    # 3. Raw binary blob scan when bytes are provided
    if raw_bytes:
        for item in scan_binary_blob_for_watermarks(raw_bytes, master_secret):
            key = (item["hwid_u32"], item["user_key_u32"], item["build_id_u16"])
            if key not in seen:
                seen.add(key)
                results.append(item)

    return results


def update_cloudflare_worker_secret(
    account_id: str,
    script_name: str,
    api_token: str,
    secret_name: str,
    secret_value: str,
) -> Dict[str, object]:
    url = f"https://api.cloudflare.com/client/v4/accounts/{account_id}/workers/scripts/{script_name}/secrets"
    body = json.dumps({"name": secret_name, "text": secret_value, "type": "secret_text"}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        method="PUT",
        headers={
            "Authorization": f"Bearer {api_token}",
            "Content-Type": "application/json",
        },
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def run_self_test() -> int:
    print("[Watermark & X25519 Forensics v11.2] Running RFC 7748 + BLAKE2s/ChaCha20 + Node Worker self-tests...", flush=True)

    # 1. Official RFC 7748 Section 6.1 Curve25519 Test Vector #1 & ECDH Symmetry
    alice_priv = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    expected_alice_pub = bytes.fromhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    bob_priv = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    expected_bob_pub = bytes.fromhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    expected_shared = bytes.fromhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")

    assert x25519(alice_priv, BASEPOINT_25519) == expected_alice_pub, "RFC 7748 Alice pubkey mismatch"
    assert x25519(bob_priv, BASEPOINT_25519) == expected_bob_pub, "RFC 7748 Bob pubkey mismatch"
    assert x25519(alice_priv, expected_bob_pub) == expected_shared, "RFC 7748 Alice->Bob shared secret mismatch"
    assert x25519(bob_priv, expected_alice_pub) == expected_shared, "RFC 7748 Bob->Alice shared secret mismatch"
    # RFC 7693 BLAKE2s("abc") test vector
    assert blake2s(b"abc", None, 32).hex() == "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
    print("  [PASS] 1/3 RFC 7748 X25519 & RFC 7693 BLAKE2s vectors verified bit-exact", flush=True)

    # 2. Watermark encode / decode / leak dump & binary blob scanner
    secret = "MasterSecret_Forensics_v11_2"
    wm0, wm1, wm2 = encode_watermark_words(0xDEADBEEF, 0xCAFE1234, 0x1105, secret)
    dec = decode_watermark_words(wm0, wm1, wm2, secret)
    assert dec is not None and dec["hwid_u32"] == 0xDEADBEEF and dec["user_key_u32"] == 0xCAFE1234 and dec["build_id_u16"] == 0x1105
    assert decode_watermark_words(wm0 ^ 1, wm1, wm2, secret) is None

    simulated_leak = f"-- Leaked dump\nlocal _p = {{ [9] = {wm0}, [10] = {wm1}, [11] = {wm2} }}\nreturn _p\n"
    found = scan_dump_for_watermarks(simulated_leak, secret)
    assert any(r["hwid_hex"] == "deadbeef" and r["user_key_hex"] == "cafe1234" for r in found)

    fake_blob = b"\x00\x01\x02\x03" + struct.pack("<III", wm0, wm1, wm2) + b"\x99\x88\x77\x66"
    found_bin = scan_binary_blob_for_watermarks(fake_blob, secret)
    assert any(r["hwid_hex"] == "deadbeef" and r["source"] == "binary_blob@0x4" for r in found_bin)
    print("  [PASS] 2/3 BLAKE2s-authenticated 96-bit watermark & binary blob leak scanner verified", flush=True)

    # 3. Cross-language parity & hardened v11.2 Worker security checks in Node.js
    worker_candidates = [
        os.path.join(THIS_DIR, "cf_key_worker.js"),
        os.path.join(os.path.dirname(THIS_DIR), "cf_key_worker.js"),
    ]
    worker_path = next((p for p in worker_candidates if os.path.isfile(p)), None)
    node_bin = shutil.which("node")
    if worker_path and node_bin:
        srv_priv, srv_pub = derive_server_x25519_keypair(master_secret=secret)
        worker_url = "file:///" + worker_path.replace("\\", "/")
        node_test = f"""
import workerMod, {{
  KeyReplayGateDO,
  blake2s,
  chacha20Block,
  aeadDecryptBytes,
  makeAeadNonce12,
  x25519,
  hexToBytes,
  bytesToHex,
  deriveServerX25519Keypair,
  randomX25519Keypair,
  buildNoiseClientInitRequest,
  deriveNoiseSessionKey32,
  encodeWatermarkWords,
  embedWatermarkIntoStage2,
  getGateShardName,
  getDiagnosticSnapshot,
}} from "{worker_url}";

// 3a. RFC 7693 BLAKE2s("abc") + RFC 8439 ChaCha20 Section 2.3.2 vector
if (bytesToHex(blake2s("abc", null, 32)) !== "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982") {{
  throw new Error("JS BLAKE2s RFC 7693 vector mismatch");
}}
const ccKey = new Uint8Array(32); for (let i = 0; i < 32; i++) ccKey[i] = i;
const ccNonce = hexToBytes("000000090000004a00000000", 12);
const ccBlk = chacha20Block(ccKey, 1, ccNonce);
if (bytesToHex(ccBlk.subarray(0, 8)) !== "10f1e7e4d13b5915") {{
  throw new Error("JS ChaCha20 RFC 8439 vector mismatch: " + bytesToHex(ccBlk.subarray(0, 8)));
}}

const secret = {json.dumps(secret)};
const kp = deriveServerX25519Keypair({{ MASTER_SECRET: secret }});
if (kp.pubHex !== {json.dumps(srv_pub.hex())}) {{
  throw new Error("Python/JS server X25519 pubkey mismatch: " + kp.pubHex);
}}
const [jWm0, jWm1, jWm2] = encodeWatermarkWords(0xDEADBEEF, 0xCAFE1234, 0x1105, secret);
if (jWm0 !== {wm0} || jWm1 !== {wm1} || jWm2 !== {wm2}) {{
  throw new Error("Python/JS watermark mismatch");
}}

// 3b. Fail-closed when MASTER_SECRET is missing
const rNoSecret = await workerMod.fetch(new Request("https://edge.example/v11/init?b=1"), {{}});
if (rNoSecret.status !== 503) throw new Error("Expected 503 when MASTER_SECRET missing, got " + rNoSecret.status);

// 3c. Legacy v10 route disabled by default
const rV10Off = await (await workerMod.fetch(new Request("https://edge.example/k?b=1&a=02&h=1"), {{ MASTER_SECRET: secret }})).text();
if (rV10Off.split(":")[2].length !== 32) throw new Error("Expected v11 decoy for disabled v10 route");

// Helper to decrypt v11.2 wire responses
function decWire(wire, clientKp, sStatic, buildId) {{
  const parts = wire.trim().split(":");
  if (parts.length !== 3 || !parts[0].startsWith("0x") || parts[2].length !== 32) return null;
  const esBytes = hexToBytes(parts[0].slice(2), 32);
  const cBytes = hexToBytes(parts[1]);
  const tag16 = hexToBytes(parts[2], 16);
  const sEphem = x25519(clientKp.privBytes, esBytes);
  const kSess = deriveNoiseSessionKey32(sStatic, sEphem, clientKp.pubBytes, esBytes, buildId);
  const nonce = makeAeadNonce12(0x52455350, buildId, 1);
  const aad = new Uint8Array(4 + 32 + 32);
  new DataView(aad.buffer).setUint32(0, buildId >>> 0, true);
  aad.set(clientKp.pubBytes, 4);
  aad.set(esBytes, 36);
  const pt = aeadDecryptBytes(cBytes, kSess, nonce, tag16, aad);
  return pt ? JSON.parse(new TextDecoder().decode(pt)) : null;
}}

let scheduledAlarm = null;
const doMap = new Map();
const doState = {{
  storage: {{
    async get(k) {{ return doMap.get(k); }},
    async put(k, v) {{ doMap.set(k, v); }},
    async delete(keys) {{ for (const k of keys) doMap.delete(k); }},
    async list() {{ return doMap.entries(); }},
    async getAlarm() {{ return scheduledAlarm; }},
    async setAlarm(ts) {{ scheduledAlarm = ts; }},
  }}
}};
const doInst = new KeyReplayGateDO(doState, {{}});
const env = {{
  MASTER_SECRET: secret,
  POW_BITS: "6",
  ALLOWED_HWIDS: "deadbeef",
  ALLOWED_USER_KEYS: "cafe1234",
  STAGE2_BOOT_LUA: "local _wm={{__WM_C0__,__WM_C1__,__WM_C2__}}; local _comp=__WM_COMP_12345678__; return 'STREAMED_STAGE2_OK'",
  STAGE2_BUNDLES: {{
    "mod:farm": {{ blobHex: "0000000011111111222222223333333344444444", wmOffset: 4, vstCompOffset: 16 }},
  }},
  SPLIT_CONFIG: {{
    remotes: {{ tap: "TapRemote_v11", secret: "OtherSecretRemote" }},
    actions: {{ auto_tap: {{ remote: "tap", cooldown: 0.2 }}, admin_nuke: {{ remote: "secret" }} }},
  }},
  REPLAY_DO: {{
    idFromName: (name) => name,
    get: () => ({{ fetch: (req, init) => doInst.fetch(req, init) }}),
  }},
}};

// 3d. Timestamp drift > 300s MUST fail closed
const staleKp = randomX25519Keypair();
const staleReq = buildNoiseClientInitRequest(kp.pubBytes, staleKp, {{
  buildId: 0x20261105, hwSig: 0xDEADBEEF, userKeySig: 0xCAFE1234, tsSec: Math.floor(Date.now() / 1000) - 600,
}}, 6);
const rStale = await (await workerMod.fetch(new Request("https://edge.example/v11/init?" + staleReq.query), env)).text();
if (decWire(rStale, staleKp, staleReq.sharedStatic, 0x20261105) !== null) {{
  throw new Error("Stale timestamp >300s was accepted!");
}}

// 3e. Valid /v11/init -> coupled watermark (no _WM0 prefix!) + 128-bit MAC
const clientKp = randomX25519Keypair();
const initReq = buildNoiseClientInitRequest(kp.pubBytes, clientKp, {{
  buildId: 0x20261105, hwSig: 0xDEADBEEF, userKeySig: 0xCAFE1234, domProof: 0x12345678, diagMask: 0x04,
}}, 6);
const r1 = await (await workerMod.fetch(new Request("https://edge.example/v11/init?" + initReq.query), env)).text();
const sessionObj = decWire(r1, clientKp, initReq.sharedStatic, 0x20261105);
if (!sessionObj || !sessionObj.code.includes("STREAMED_STAGE2_OK") || sessionObj.code.includes("_WM0") || sessionObj.wm !== undefined) {{
  throw new Error("Invalid watermarked boot code or leaked plaintext wm field: " + JSON.stringify(sessionObj));
}}
const expComp = ((0x12345678 ^ jWm0 ^ jWm1 ^ jWm2) >>> 0).toString();
if (!sessionObj.code.includes(String(jWm0)) || !sessionObj.code.includes(expComp)) {{
  throw new Error("Coupled watermark carrier compensation mismatch");
}}

// 3f. /v11/split strictly filters by actionId
const spKp = randomX25519Keypair();
const spStatic = x25519(spKp.privBytes, kp.pubBytes);
const rSp = await (await workerMod.fetch(new Request("https://edge.example/v11/split?act=auto_tap&tk=" + encodeURIComponent(sessionObj.tk) + "&e=" + spKp.pubHex), env)).text();
const spObj = decWire(rSp, spKp, spStatic, 0x20261105);
if (!spObj || spObj.cfg.remote !== "TapRemote_v11" || JSON.stringify(spObj).includes("OtherSecretRemote")) {{
  throw new Error("/v11/split leaked unfiltered config: " + JSON.stringify(spObj));
}}

// 3g. /v11/module binary blob watermark patching (zero plaintext wm field in JSON!)
const modKp = randomX25519Keypair();
const modStatic = x25519(modKp.privBytes, kp.pubBytes);
const rMod = await (await workerMod.fetch(new Request("https://edge.example/v11/module?mod=farm&tk=" + encodeURIComponent(sessionObj.tk) + "&e=" + modKp.pubHex), env)).text();
const mDec = decWire(rMod, modKp, modStatic, 0x20261105);
if (!mDec || !mDec.blob || mDec.blob.length !== 40 || mDec.wm !== undefined) throw new Error("Binary blob module stream failed");

// 3h. Revocation: banning HWID immediately blocks /v11/resume, /v11/module, /v11/split, /v11/heartbeat!
const bannedEnv = {{ ...env, BANNED_HWIDS: "deadbeef" }};
for (const ep of ["/v11/resume?tk=", "/v11/module?mod=farm&tk=", "/v11/split?act=auto_tap&tk=", "/v11/heartbeat?tk="]) {{
  const bKp = randomX25519Keypair();
  const bStatic = x25519(bKp.privBytes, kp.pubBytes);
  const rBan = await (await workerMod.fetch(new Request("https://edge.example" + ep + encodeURIComponent(sessionObj.tk) + "&e=" + bKp.pubHex), bannedEnv)).text();
  if (decWire(rBan, bKp, bStatic, 0x20261105) !== null) {{
    throw new Error("Banned HWID bypassed ACL on " + ep);
  }}
}}

scheduledAlarm = null;
await doInst.alarm();
if (scheduledAlarm === null) throw new Error("DO alarm() failed to reschedule!");
if (getDiagnosticSnapshot().length < 1) throw new Error("Silent telemetry bitmask was not recorded!");
console.log("NODE_V11_2_WORKER_OK");
"""
        proc = subprocess.run(
            [node_bin, "--input-type=module", "-e", node_test],
            capture_output=True,
            text=True,
            timeout=20,
        )
        if proc.returncode != 0 or "NODE_V11_2_WORKER_OK" not in proc.stdout:
            raise RuntimeError(f"Node v11.2 Worker self-test failed:\nstdout={proc.stdout}\nstderr={proc.stderr}")
        print(
            "  [PASS] 3/3 Hardened Node.js `cf_key_worker.js` v11.2 (ChaCha20+BLAKE2s-128, ACL on all routes, ts<=300s, split filter, fail-closed secret, v10 gated, blob watermark) verified!",
            flush=True,
        )

    print("[PASS] ALL WATERMARK FORENSICS & X25519 v11.2 SELF-TESTS PASSED.", flush=True)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Luaobf v11.2 Leak Forensics, X25519 Keygen & Cloudflare ACL CLI")
    parser.add_argument("--self-test", action="store_true", help="Run RFC 7748, BLAKE2s/ChaCha20, watermark, and Node Worker self-tests")
    sub = parser.add_subparsers(dest="cmd")

    p_gen = sub.add_parser("gen-keypair", help="Generate or derive static server X25519 keypair")
    p_gen.add_argument("--secret", default="", help="Optional MASTER_SECRET for deterministic key derivation")

    p_ext = sub.add_parser("extract", help="Extract authenticated HWID/UserKey watermark from a leaked dump or binary blob")
    p_ext.add_argument("file", help="Path to leaked .lua / .json / .bin / memory dump file")
    p_ext.add_argument("--secret", required=True, help="Server MASTER_SECRET used when issuing builds/sessions")

    p_cf = sub.add_parser("cf-secret", help="Push ALLOWED_HWIDS / BANNED_HWIDS / MASTER_SECRET to Cloudflare Workers")
    p_cf.add_argument("--account-id", required=True, help="Cloudflare Account ID")
    p_cf.add_argument("--script", required=True, help="Cloudflare Worker script name")
    p_cf.add_argument("--token", default=os.environ.get("CF_API_TOKEN", ""), help="Cloudflare API Bearer token")
    p_cf.add_argument("--name", required=True, help="Secret name (e.g. BANNED_HWIDS, ALLOWED_HWIDS, MASTER_SECRET)")
    p_cf.add_argument("--value", required=True, help="Secret value")

    args = parser.parse_args()
    if args.self_test:
        return run_self_test()

    if args.cmd == "gen-keypair":
        priv = clamp_scalar_25519(secrets.token_bytes(32)) if not args.secret else derive_server_x25519_keypair(args.secret)[0]
        pub = x25519(priv, BASEPOINT_25519)
        print(json.dumps({"SERVER_X25519_PRIV": priv.hex(), "SERVER_X25519_PUB": pub.hex()}, indent=2))
        return 0

    if args.cmd == "extract":
        with open(args.file, "rb") as f:
            raw_bytes = f.read()
        raw_text = raw_bytes.decode("utf-8", errors="ignore")
        matches = scan_dump_for_watermarks(raw_text, args.secret, raw_bytes=raw_bytes)
        print(json.dumps({"file": args.file, "matches": matches}, indent=2))
        return 0 if matches else 1

    if args.cmd == "cf-secret":
        if not args.token:
            raise SystemExit("Missing --token or CF_API_TOKEN environment variable")
        res = update_cloudflare_worker_secret(args.account_id, args.script, args.token, args.name, args.value)
        print(json.dumps(res, indent=2))
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
