#!/usr/bin/env python3
"""
Luaobf v9.0 — Polymorphic Luau / Lua 5.1 Dual-VM Obfuscator & Module Bundler
=============================================================================
Architecture highlights:
  1. Stage-1 Outer VM & 128-Bit Anti-Tamper Sponge:
     - 4-word (128-bit) IEEE-754-exact ARX sponge `(K0, K1, K2, K3)` with Miyaguchi-Preneel
       feedforward (`K_i = S_i ^ IV_i`), positive behavioral C-primitive test vectors,
       `debug.info` C-closure / stack / arity verification, metatable lock canaries,
       and whitened binary header (`inner_len ^ K2`, `s1_count ^ K3`, `s2_len ^ K1`).
     - 128-bit ARX + Ciphertext-Feedback (CFB) stream cipher over 4-byte blocks and
       PRNG-permuted Base85 payload slices with randomized 85-character alphabets.
     - Flattened Stage-1 bytecode VM with algebraic opaque-predicate decoy states and
       full 4-word `(w1, w2, w3, w4)` Stage-2 key derivation + FNV/ARX slice MACs.
  2. Stage-2 Prometheus Vmify CFG-Scrambled Register VM:
     - Selective 3-tier basic-block CFG permutation + number-theoretic opaque predicates.
     - Non-linear ARX per-basic-block rolling `_vst` (`(vst * 1664525 + 1013904223) ^ (vst >> 13)`)
       with join-only `VSTMIX` / jump-target edge convergence and `_vst`-encrypted `tag==3` arrays.
     - Per-prototype 128-bit ARX stream cipher over `root` and every lazy `_rproto` child slice,
       IEEE-754 binary64 float packing (zero ASCII `tonumber` oracle), 7-bit ARX integer masks,
       precomputed 16-bit one-way `_ktbl` constant tags, and `t_ref` split-string deduplication.
     - Dense `0..255` encrypted `_hm_enc`, 9 unified AST-identical handler clusters, 10 hot-loop
       super-instructions, 100% inline MBA operand unmasking (`max_scope_locals < 35`), and
       weak-keyed `_reg_closures` (`__mode = "k"`) for flat heap memory across long sessions.
     - Built-in `LPH_NO_VIRTUALIZE`, `LPH_JIT`, `LPH_JIT_MAX`, and `LPH_OBFUSCATED` macro support.
  3. Optional Roblox Universe + Fault-Tolerant k-of-n Quorum DOM + Ephemeral CF Worker Lock:
     - Configurable `k-of-n` Shamir/Lagrange threshold secret recovery over
       `F_67108859 x F_67108837 x F_67108819` (~78-bit) with `GameId`-keyed ARX-encrypted
       DOM anchor names + 4-prime (~100-bit) `(G1..G4)` polynomial lock.
     - Optional per-run 32-bit client nonce + executor HWID 4-round nonlinear Feistel
       challenge-response paired with `cf_key_worker.js` (anti-HTTP-replay + rate limiting).
"""

from __future__ import annotations

import argparse
import itertools
import os
import random
import re
import struct
import sys
import time
import urllib.parse
from typing import Dict, List, Optional, Sequence, Set, Tuple

from lupa import lua51

THIS_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = THIS_DIR if os.path.isdir(os.path.join(THIS_DIR, "tools")) else os.path.dirname(THIS_DIR)

PROMETHEUS_DIRS = [
    os.path.join(ROOT_DIR, "tools", "Prometheus", "src"),
    os.path.join(ROOT_DIR, "Prometheus", "src"),
    os.path.join(THIS_DIR, "Prometheus", "src"),
]

STATIC_CONST_ARITH_RE = re.compile(r"\(-?\d+[\+\-%]-?\d+\)")
FORBIDDEN_MAGIC_NUMS = {23575, 3257, 3008093, 8314969, 5441028}
MAX_MONOLITH_BYTES = int(1.75 * 1024 * 1024)

# Four largest 26-bit primes (< 2^26, P_i^2 < 2^53 IEEE-754 exact; ~100-bit combined field security)
PRIME_P = 67108859
PRIME_P2 = 67108837
PRIME_P3 = 67108819
PRIME_P4 = 67108777
GAME_PRIMES: Tuple[int, int, int, int] = (PRIME_P, PRIME_P2, PRIME_P3, PRIME_P4)

MARSAGLIA_TRIPLES: Tuple[Tuple[int, int, int], ...] = (
    (6, 21, 7),
    (5, 17, 13),
    (11, 21, 13),
    (7, 25, 12),
    (3, 25, 24),
    (5, 9, 7),
    (5, 13, 6),
    (7, 17, 21),
    (15, 17, 13),
)

BASE85_SAFE_ASCII_POOL = "".join(
    chr(c) for c in range(33, 127) if chr(c) not in ('"', "'", "\\", "`")
)

# Generic Lua / Luau / Roblox engine reflection symbols (ZERO application-specific strings)
PROBE_SYMBOLS = [
    "dump",                 # 1
    "debug",                # 2
    "info",                 # 3
    "getinfo",              # 4
    "iscclosure",           # 5
    "islclosure",           # 6
    "ishooked",             # 7
    "isfunctionhooked",     # 8
    "loadstring",           # 9
    "load",                 # 10
    "short_src",            # 11
    "what",                 # 12
    "linedefined",          # 13
    "concat",               # 14
    "game",                 # 15
    "userdata",             # 16
    "workspace",            # 17
    "typeof",               # 18
    "Instance",             # 19
    "ClassName",            # 20
    "DataModel",            # 21
    "Workspace",            # 22
    "GameId",               # 23
    "Enum",                 # 24
    "KeyCode",              # 25
    "RightControl",         # 26
    "RightShift",           # 27
    "X",                    # 28
    "Value",                # 29
    "Vector3",              # 30
    "new",                  # 31
    "Magnitude",            # 32
    "UDim2",                # 33
    "fromOffset",           # 34
    "Offset",               # 35
    "task",                 # 36
    "wait",                 # 37
    "os",                   # 38
    "clock",                # 39
    "GetService",           # 40
    "ReplicatedStorage",    # 41
    "FindFirstChild",       # 42
    "HttpGet",              # 43
    "Name",                 # 44
    "IsLoaded",             # 45
    "gethwid",              # 46
    "RbxAnalyticsService",  # 47
    "GetClientId",          # 48
    "tostring",             # 49
]


def _shash24(s: str) -> int:
    h = 5381
    for b in s.encode("utf-8"):
        h = (h * 33 + b) % 16777216
    return h


def compute_expected_rb_sig() -> int:
    hg = _shash24("DataModel")
    hw = _shash24("Workspace")
    vrc, vrs, vkx, vmg, vud = 305, 303, 120, 13, 390
    p1 = (hg * 257 + hw) % 4294967296
    p2 = ((vrc * 1021 + vrs) * 521 + vkx * 131 + vmg * 4099 + vud * 17) % 4294967296
    return (p1 ^ p2) & 0xFFFFFFFF


EXPECTED_RB_SIG = compute_expected_rb_sig()


# =============================================================================
# 128-Bit (4x uint32) IEEE-754 Exact ARX Sponge & Stream Cipher Primitives
# =============================================================================
def _rotl32(x: int, k: int) -> int:
    x &= 0xFFFFFFFF
    return (((x << k) & 0xFFFFFFFF) + (x >> (32 - k))) & 0xFFFFFFFF


def arx128_step(
    s0: int,
    s1: int,
    s2: int,
    s3: int,
    w_in: int,
    mul_a: int = 1664525,
    mul_b: int = 1013907,
) -> Tuple[int, int, int, int]:
    s0 = (s0 + s1 + (w_in & 0xFFFFFFFF)) % 4294967296
    s3 = _rotl32(s3 ^ s0, 16)
    s2 = (s2 + s3) % 4294967296
    s1 = _rotl32(s1 ^ s2, 12)
    s0 = (s0 * mul_a + s1) % 4294967296
    s3 = (s3 ^ (s0 >> 15)) & 0xFFFFFFFF
    s2 = (s2 * mul_b + s3) % 4294967296
    s1 = (s1 ^ (s2 >> 13)) & 0xFFFFFFFF
    return s0, s1, s2, s3


def encrypt_arx128_stream(
    plaintext: bytes,
    key4: Tuple[int, int, int, int],
    nonce_word: int,
    mul_a: int = 1664525,
    mul_b: int = 1013907,
) -> bytes:
    rem = len(plaintext) % 4
    padded = plaintext + (b"\x00" * (4 - rem) if rem else b"")
    c0, c1, c2, c3 = arx128_step(key4[0], key4[1], key4[2], key4[3], nonce_word, mul_a, mul_b)
    out = bytearray(len(padded))
    for off in range(0, len(padded), 4):
        z = (((c0 + c2) % 4294967296) ^ c1 ^ (c3 >> 9)) & 0xFFFFFFFF
        p_w = (
            padded[off]
            | (padded[off + 1] << 8)
            | (padded[off + 2] << 16)
            | (padded[off + 3] << 24)
        )
        c_w = (p_w ^ z) & 0xFFFFFFFF
        out[off] = c_w & 0xFF
        out[off + 1] = (c_w >> 8) & 0xFF
        out[off + 2] = (c_w >> 16) & 0xFF
        out[off + 3] = (c_w >> 24) & 0xFF
        c0, c1, c2, c3 = arx128_step(c0, c1, c2, c3, c_w, mul_a, mul_b)
    return bytes(out[: len(plaintext)])


def decrypt_arx128_stream(
    ciphertext: bytes,
    key4: Tuple[int, int, int, int],
    nonce_word: int,
    mul_a: int = 1664525,
    mul_b: int = 1013907,
) -> bytes:
    rem = len(ciphertext) % 4
    padded = ciphertext + (b"\x00" * (4 - rem) if rem else b"")
    c0, c1, c2, c3 = arx128_step(key4[0], key4[1], key4[2], key4[3], nonce_word, mul_a, mul_b)
    out = bytearray(len(padded))
    for off in range(0, len(padded), 4):
        z = (((c0 + c2) % 4294967296) ^ c1 ^ (c3 >> 9)) & 0xFFFFFFFF
        c_w = (
            padded[off]
            | (padded[off + 1] << 8)
            | (padded[off + 2] << 16)
            | (padded[off + 3] << 24)
        )
        p_w = (c_w ^ z) & 0xFFFFFFFF
        out[off] = p_w & 0xFF
        out[off + 1] = (p_w >> 8) & 0xFF
        out[off + 2] = (p_w >> 16) & 0xFF
        out[off + 3] = (p_w >> 24) & 0xFF
        c0, c1, c2, c3 = arx128_step(c0, c1, c2, c3, c_w, mul_a, mul_b)
    return bytes(out[: len(ciphertext)])


def compute_payload_mac32(
    s2_blob: bytes,
    key4: Tuple[int, int, int, int],
    s1_count: int,
) -> int:
    m0, m1, m2, m3 = arx128_step(key4[0], key4[1], key4[2], key4[3], len(s2_blob) ^ (s1_count * 65537))
    acc = (m0 ^ m2 ^ 0x811C9DC5) & 0xFFFFFFFF
    for b in s2_blob:
        acc = (((acc ^ b) * 16777619) % 4294967296) & 0xFFFFFFFF
    m0, m1, m2, m3 = arx128_step(m0, m1, m2, m3, acc)
    return (m0 ^ m1 ^ m2 ^ m3) & 0xFFFFFFFF


# =============================================================================
# Shamir / Lagrange k-of-n Quorum DOM Secret Sharing & Encrypted Anchor Blobs
# =============================================================================
def encrypt_game_dom_blob(
    entries: Sequence[Tuple[str, str]],
    gid: int,
    rb_sig: int,
    sponge_mix: int,
    mul_a: int,
    mul_b: int,
) -> Tuple[List[int], int]:
    """
    Encrypts `(root_tag, child_name)` descriptors (`"R:<name>"` for ReplicatedStorage,
    `"W:<name>"` for Workspace) under a 128-bit ARX stream keyed by `(53-bit GameId, rb_sig, sponge_mix)`.
    """
    tokens = [(("W:" if root.lower().startswith("w") else "R:") + nm) for root, nm in entries]
    raw = ("\0".join(tokens) + "\0").encode("utf-8")
    glo = gid % 67108864
    ghi = (gid // 67108864) % 134217728
    s0, s1, s2, s3 = arx128_step(glo, ghi, rb_sig, sponge_mix, 0x9E3779B9, mul_a, mul_b)
    s0, s1, s2, s3 = arx128_step(s0, s1, s2, s3, glo ^ ghi, mul_a, mul_b)
    enc: List[int] = []
    mac = 5381
    ks_buf: List[int] = []
    for b in raw:
        if not ks_buf:
            s0, s1, s2, s3 = arx128_step(s0, s1, s2, s3, len(enc) + 1, mul_a, mul_b)
            z = (((s0 + s2) % 4294967296) ^ s1 ^ (s3 >> 9)) & 0xFFFFFFFF
            ks_buf = [z & 0xFF, (z >> 8) & 0xFF, (z >> 16) & 0xFF, (z >> 24) & 0xFF]
        kb = ks_buf.pop(0)
        enc.append((b ^ kb) & 0xFF)
        mac = (mac * 33 + b) % 4294967296
    return enc, mac


def lagrange_interpolate_zero_fp(
    xs: Sequence[int],
    ys: Sequence[int],
    prime: int = PRIME_P,
) -> int:
    k = len(xs)
    if k == 0:
        return 0
    total = 0
    for j in range(k):
        num = 1
        den = 1
        xj = xs[j] % prime
        for m in range(k):
            if m != j:
                xm = xs[m] % prime
                num = (num * ((prime - xm) % prime)) % prime
                den = (den * ((xj - xm) % prime)) % prime
        inv_den = pow(den, prime - 2, prime)
        term = (((ys[j] % prime) * num) % prime * inv_den) % prime
        total = (total + term) % prime
    return total


def generate_quorum_dom_shares(
    secret: int,
    names: Sequence[str],
    threshold: int,
    dom_m1: int,
    dom_m2: int,
    id_offset: int,
    rb_sig: int,
    forbidden_vals: Sequence[int] = (),
    rng: Optional[random.Random] = None,
    prime: int = PRIME_P,
) -> List[int]:
    r = rng or random.Random()
    n = len(names)
    if not (2 <= threshold <= n):
        raise ValueError(f"Invalid quorum threshold {threshold} for n={n} (require 2 <= k <= n)")
    forb = {0, secret % prime, *(v % prime for v in forbidden_vals)}
    masks = [
        (_shash24(nm) * dom_m1 + rb_sig + (idx + 1 + id_offset) * dom_m2) % prime
        for idx, nm in enumerate(names)
    ]
    while True:
        coeffs = [secret % prime] + [r.randint(1, prime - 1) for _ in range(threshold - 1)]
        ys_raw = []
        for x in range(1, n + 1):
            val = 0
            xp = 1
            for c in coeffs:
                val = (val + c * xp) % prime
                xp = (xp * x) % prime
            ys_raw.append(val)

        bad_sub = False
        for sz in range(1, threshold):
            for comb in itertools.combinations(range(n), sz):
                sub_x = [i + 1 for i in comb]
                sub_y = [ys_raw[i] for i in comb]
                if lagrange_interpolate_zero_fp(sub_x, sub_y, prime) in forb:
                    bad_sub = True
                    break
            if bad_sub:
                break
        if bad_sub:
            continue

        for sz in range(threshold, n + 1):
            for comb in itertools.combinations(range(n), sz):
                sub_x = [i + 1 for i in comb]
                sub_y = [ys_raw[i] for i in comb]
                assert lagrange_interpolate_zero_fp(sub_x, sub_y, prime) == (secret % prime)

        return [(ys_raw[i] - masks[i]) % prime for i in range(n)]


def hash_game_u(
    gid: int,
    rb_sig: int,
    g_salt: int,
    g_shifts: Tuple[int, int, int],
    g_lcg_m: int,
    g_lcg_c: int,
    prime: int = PRIME_P,
    gh_nz: int = 1831565813,
) -> int:
    glo = gid % 67108864
    ghi = (gid // 67108864) % 134217728
    gh = (((glo * 65537 + ghi * 257) % 4294967296) ^ ((rb_sig ^ g_salt) & 0xFFFFFFFF)) & 0xFFFFFFFF
    if gh == 0:
        gh = gh_nz & 0xFFFFFFFF
    sh1, sh2, sh3 = g_shifts
    for add_term in (rb_sig, ghi):
        gh = (gh ^ ((gh << sh1) & 0xFFFFFFFF)) & 0xFFFFFFFF
        gh = (gh ^ (gh >> sh2)) & 0xFFFFFFFF
        gh = (gh ^ ((gh << sh3) & 0xFFFFFFFF)) & 0xFFFFFFFF
        gh = (gh * g_lcg_m + add_term + g_lcg_c) % 4294967296
    return gh % prime


# =============================================================================
# Ephemeral Nonce + HWID 4-Round Nonlinear Feistel Challenge-Response Helpers
# =============================================================================
def cf_djb2_u32(s: str) -> int:
    h = 5381
    for ch in s:
        h = (h * 33 + ord(ch)) % 4294967296
    return h & 0xFFFFFFFF


def cf_xorshift_lcg_step(st: int, add_u32: int) -> int:
    x = st & 0xFFFFFFFF
    if x == 0:
        x = 0x6D2B79F5
    x = (x ^ ((x << 13) & 0xFFFFFFFF)) & 0xFFFFFFFF
    x = (x ^ (x >> 17)) & 0xFFFFFFFF
    x = (x ^ ((x << 5) & 0xFFFFFFFF)) & 0xFFFFFFFF
    return (x * 1664525 + (add_u32 & 0xFFFFFFFF) + 1013904223) % 4294967296


def cf_compute_query_mask(tok_key: int, hw_sig: int) -> int:
    q_seed = (tok_key ^ 0x9E3779B9) & 0xFFFFFFFF
    if q_seed == 0:
        q_seed = 0x6D2B79F5
    s1 = cf_xorshift_lcg_step(q_seed, hw_sig & 0xFFFFFFFF)
    return cf_xorshift_lcg_step(s1, tok_key & 0xFFFFFFFF)


def cf_feistel_f16(x16: int, rk16: int) -> int:
    x = x16 & 0xFFFF
    rk = rk16 & 0xFFFF
    u = ((x ^ rk) * 40503 + 29713) % 4294967296
    v = ((x + rk) * 25165 + 17) % 65536
    return (((u >> 9) ^ u ^ v) & 0xFFFF)


def cf_derive_round_keys(nonce: int, tok_key: int, hw_sig: int) -> Tuple[int, int, int, int]:
    st = (nonce ^ tok_key ^ 0xA53C9E17) & 0xFFFFFFFF
    if st == 0:
        st = 0x6D2B79F5
    st = cf_xorshift_lcg_step(st, hw_sig)
    rk1 = (st ^ (st >> 16)) & 0xFFFF
    st = cf_xorshift_lcg_step(st, nonce)
    rk2 = (st ^ (st >> 16)) & 0xFFFF
    st = cf_xorshift_lcg_step(st, tok_key)
    rk3 = (st ^ (st >> 16)) & 0xFFFF
    st = cf_xorshift_lcg_step(st, (hw_sig ^ nonce) & 0xFFFFFFFF)
    rk4 = (st ^ (st >> 16)) & 0xFFFF
    return rk1, rk2, rk3, rk4


def cf_encrypt_shard_feistel32(shard32: int, nonce: int, tok_key: int, hw_sig: int) -> int:
    rks = cf_derive_round_keys(nonce, tok_key, hw_sig)
    L = (shard32 >> 16) & 0xFFFF
    R = shard32 & 0xFFFF
    for rk in rks:
        L, R = R, (L ^ cf_feistel_f16(R, rk)) & 0xFFFF
    return ((L << 16) | R) & 0xFFFFFFFF


def cf_decrypt_shard_feistel32(cipher32: int, nonce: int, tok_key: int, hw_sig: int) -> int:
    rks = cf_derive_round_keys(nonce, tok_key, hw_sig)
    L = (cipher32 >> 16) & 0xFFFF
    R = cipher32 & 0xFFFF
    for rk in reversed(rks):
        L, R = (R ^ cf_feistel_f16(L, rk)) & 0xFFFF, L
    return ((L << 16) | R) & 0xFFFFFFFF


def cf_worker_simulate_http(
    req_url: str,
    key_shard: int,
    hub_token: str = "",
    seen_nonces: Optional[Set[str]] = None,
    allowed_hwids: Optional[Set[str]] = None,
    banned_hwids: Optional[Set[str]] = None,
) -> str:
    parsed = urllib.parse.urlsplit(req_url)
    qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    got_tok = qs.get("t", [""])[0]
    if hub_token and got_tok != hub_token:
        d = cf_xorshift_lcg_step(cf_djb2_u32("tok:" + got_tok) ^ 0x19F3A7C1, 0xBEEF)
        return f"0x{d:08x}"

    raw_n = qs.get("n", [""])[0].strip().lower().removeprefix("0x")
    raw_h = qs.get("h", ["0"])[0].strip().lower().removeprefix("0x")
    if not re.fullmatch(r"[0-9a-f]{1,8}", raw_n) or not re.fullmatch(r"[0-9a-f]{1,8}", raw_h):
        d = cf_xorshift_lcg_step(cf_djb2_u32("fmt:" + raw_n) ^ 0x19F3A7C1, 0xCAFE)
        return f"0x{d:08x}"

    enc_n = int(raw_n, 16) & 0xFFFFFFFF
    hw_sig = int(raw_h, 16) & 0xFFFFFFFF
    hw_hex = f"{hw_sig:08x}"

    if banned_hwids and hw_hex in {x.lower().removeprefix("0x").zfill(8) for x in banned_hwids}:
        return f"0x{cf_xorshift_lcg_step(hw_sig ^ 0xBAD00001, 1):08x}"
    if allowed_hwids and hw_hex not in {x.lower().removeprefix("0x").zfill(8) for x in allowed_hwids}:
        return f"0x{cf_xorshift_lcg_step(hw_sig ^ 0xBAD00002, 2):08x}"

    tok_key = cf_djb2_u32(hub_token)
    q_mask = cf_compute_query_mask(tok_key, hw_sig)
    nonce = (enc_n ^ q_mask) & 0xFFFFFFFF
    if nonce == 0:
        return "0x19f3a7c1"

    n_key = f"{hw_hex}:{enc_n:08x}"
    if seen_nonces is not None:
        if n_key in seen_nonces:
            return f"0x{cf_xorshift_lcg_step(enc_n ^ 0xDEAD10CC, 99):08x}"
        seen_nonces.add(n_key)

    resp = cf_encrypt_shard_feistel32(key_shard & 0xFFFFFFFF, nonce, tok_key, hw_sig)
    return f"0x{resp:08x}"


# =============================================================================
# Pre-VM Bundled Module Path Obfuscation (String Paths -> 30-Bit Integer IDs)
# =============================================================================
def _normalize_mod_key(raw: str) -> str:
    k = raw.strip().replace("\\", "/")
    while k.startswith("./"):
        k = k[2:]
    k = k.lstrip("/")
    q = k.find("?")
    if q != -1:
        k = k[:q]
    if k.endswith(".luau"):
        k = k[:-5]
    elif k.endswith(".lua"):
        k = k[:-4]
    return k


def obfuscate_bundled_module_keys(bundled_lua: str, rng: random.Random) -> str:
    if not bundled_lua.startswith("local __modules = {"):
        return bundled_lua

    mod_headers = re.findall(r'^    \["([^"]+)"\] = function\(require', bundled_lua, flags=re.M)
    if not mod_headers:
        return bundled_lua

    used_ids: Set[int] = set()
    mod_id_map: Dict[str, int] = {}
    for mk in mod_headers:
        while True:
            cid = rng.randint(0x100001, 0x3EFFFFFF)
            if cid not in used_ids and cid not in FORBIDDEN_MAGIC_NUMS:
                used_ids.add(cid)
                mod_id_map[mk] = cid
                break

    while True:
        hsalt = rng.randint(1009, 999983)
        hmap: Dict[int, int] = {}
        collision = False
        for mk, mid in mod_id_map.items():
            h = hsalt
            for b in mk.encode("utf-8"):
                h = (h * 33 + b) % 16777216
            if h in hmap:
                collision = True
                break
            hmap[h] = mid
        if not collision:
            break

    hmap_literal = "{" + ", ".join(f"[{hk}] = {mid}" for hk, mid in sorted(hmap.items())) + "}"

    out = re.sub(
        r'^    \["([^"]+)"\] = function\(require',
        lambda m: f"    [{mod_id_map[m.group(1)]}] = function(require" if m.group(1) in mod_id_map else m.group(0),
        bundled_lua,
        flags=re.M,
    )

    out = re.sub(
        r'(\bpcall\s*\(\s*require\s*,\s*)"([^"]+)"(\s*\))',
        lambda m: (
            f"{m.group(1)}{mod_id_map[_normalize_mod_key(m.group(2))]}{m.group(3)}"
            if _normalize_mod_key(m.group(2)) in mod_id_map
            else m.group(0)
        ),
        out,
    )
    out = re.sub(
        r'(\b(?:__)?require\s*\(\s*)"([^"]+)"',
        lambda m: (
            f"{m.group(1)}{mod_id_map[_normalize_mod_key(m.group(2))]}"
            if _normalize_mod_key(m.group(2)) in mod_id_map
            else m.group(0)
        ),
        out,
    )

    footer_pattern = re.compile(
        r"local __cache = \{\}\nlocal __nil_sentinel = \{\}\nlocal function __require\(name, \.\.\.\).*?\nend\n\nreturn __require\([^\n]+\)\s*$",
        flags=re.S,
    )
    entry_m = re.search(r"return __require\(([^\n\)]+)\)\s*$", out)
    entry_arg = entry_m.group(1) if entry_m else f"{mod_id_map.get('main', 0)}, ..."
    footer_replacement = (
        f"local __BUNDLED_MAP = {hmap_literal}\n"
        f"local function __hm(s)\n"
        f"    local h = {hsalt}\n"
        f"    for i = 1, #s do h = (h * 33 + string.byte(s, i)) % 16777216 end\n"
        f"    return h\n"
        f"end\n"
        "local __cache = {}\n"
        "local __nil_sentinel = {}\n"
        "local function __require(name, ...)\n"
        "    local key = nil\n"
        '    if type(name) == "number" and __modules[name] ~= nil then\n'
        "        key = name\n"
        '    elseif type(name) == "string" then\n'
        '        local k = name:gsub("\\\\", "/"):gsub("^%./", ""):gsub("^/+", ""):gsub("%?.*$", "")\n'
        "        key = __BUNDLED_MAP[__hm(k)]\n"
        "        if key == nil then\n"
        '            if k:sub(-4) == ".lua" then k = k:sub(1, -5) elseif k:sub(-5) == ".luau" then k = k:sub(1, -6) end\n'
        "            key = __BUNDLED_MAP[__hm(k)]\n"
        "            if key == nil then\n"
        '                local d = k:gsub("%.", "/")\n'
        '                key = __BUNDLED_MAP[__hm(d)] or __BUNDLED_MAP[__hm(k .. "/init")] or __BUNDLED_MAP[__hm(d .. "/init")]\n'
        "            end\n"
        "        end\n"
        "    else\n"
        '        if type(require) == "function" then return require(name, ...) end\n'
        '        error("native require is unavailable", 2)\n'
        "    end\n"
        "    local loader = key ~= nil and __modules[key] or nil\n"
        "    if loader == nil then\n"
        '        if type(require) == "function" then return require(name, ...) end\n'
        '        error("module not found", 2)\n'
        "    end\n"
        "    if __cache[key] == nil then\n"
        "        local res = loader(__require, ...)\n"
        "        __cache[key] = (res == nil) and __nil_sentinel or res\n"
        "    end\n"
        "    if __cache[key] == __nil_sentinel then return nil end\n"
        "    return __cache[key]\n"
        "end\n\n"
        f"return __require({entry_arg})\n"
    )
    return footer_pattern.sub(lambda _m: footer_replacement, out, count=1)


def base85_encode(data: bytes, alpha85: str) -> str:
    if len(alpha85) != 85 or len(set(alpha85)) != 85:
        raise ValueError("alpha85 must contain exactly 85 unique ASCII characters")
    rem = len(data) % 4
    padded = data + (b"\x00" * (4 - rem) if rem else b"")
    out: List[str] = []
    blk_idx = 0
    for i in range(0, len(padded), 4):
        w = (padded[i] << 24) | (padded[i + 1] << 16) | (padded[i + 2] << 8) | padded[i + 3]
        d4 = w % 85; w //= 85
        d3 = w % 85; w //= 85
        d2 = w % 85; w //= 85
        d1 = w % 85; d0 = w // 85
        shift = blk_idx % 85
        out.append(
            alpha85[(d0 + shift) % 85]
            + alpha85[(d1 + shift) % 85]
            + alpha85[(d2 + shift) % 85]
            + alpha85[(d3 + shift) % 85]
            + alpha85[(d4 + shift) % 85]
        )
        blk_idx += 1
    return "".join(out)


def base85_decode(text: str, alpha85: str) -> bytes:
    if len(text) % 5 != 0:
        raise ValueError("Base85 text length must be a multiple of 5")
    rev = {ch: idx for idx, ch in enumerate(alpha85)}
    out = bytearray()
    blk_idx = 0
    for i in range(0, len(text), 5):
        shift = blk_idx % 85
        d0 = (rev[text[i]] - shift) % 85
        d1 = (rev[text[i + 1]] - shift) % 85
        d2 = (rev[text[i + 2]] - shift) % 85
        d3 = (rev[text[i + 3]] - shift) % 85
        d4 = (rev[text[i + 4]] - shift) % 85
        w = ((((d0 * 85 + d1) * 85 + d2) * 85 + d3) * 85 + d4) & 0xFFFFFFFF
        out.extend(((w >> 24) & 0xFF, (w >> 16) & 0xFF, (w >> 8) & 0xFF, w & 0xFF))
        blk_idx += 1
    return bytes(out)


def _slice_base85_random_segments(b85: str, rng: random.Random) -> List[str]:
    total = len(b85)
    if total == 0:
        return [""]
    target_slices = rng.randint(6, 11) if total >= 120 else max(2, min(5, total // 5))
    if target_slices <= 1:
        return [b85]
    slices: List[str] = []
    pos = 0
    for idx in range(target_slices - 1):
        rem = total - pos
        rem_slices = target_slices - idx
        if rem <= rem_slices * 5:
            break
        avg = max(5, (rem // rem_slices // 5) * 5)
        jitter = max(5, (avg // 3 // 5) * 5)
        chunk = max(5, min(rem - (rem_slices - 1) * 5, avg + rng.choice((-jitter, 0, jitter))))
        chunk = (chunk // 5) * 5 or 5
        slices.append(b85[pos : pos + chunk])
        pos += chunk
    if pos < total:
        slices.append(b85[pos:])
    return slices


# =============================================================================
# Mock Luau + Roblox Environment Harness for `lupa` Verification & Testing
# =============================================================================
TEST_LUAU_ENV_LUA = r"""
local function _install_luau_test_env(default_gid, dom_spec_map)
    _ENV = _G
    local orig_debug = debug
    local orig_getinfo = debug and debug.getinfo
    local orig_dump = string.dump
    local orig_byte = string.byte
    local orig_sub = string.sub
    local orig_floor = math.floor
    local orig_sqrt = math.sqrt
    local orig_select = select
    local orig_unpack = unpack or table.unpack
    local orig_type = type
    local orig_pcall = pcall
    local orig_newproxy = newproxy
    local orig_gmt = getmetatable
    local orig_pairs = pairs
    local orig_os_clock = os and os.clock or function() return 1.0 end

    local MOD32 = 4294967296
    local XOR8 = {}
    for i = 0, 255 do
        local row = {}
        XOR8[i] = row
        for j = 0, 255 do
            local r, p, a, b = 0, 1, i, j
            while a > 0 or b > 0 do
                local ra, rb = a % 2, b % 2
                if ra ~= rb then r = r + p end
                a = (a - ra) / 2; b = (b - rb) / 2; p = p * 2
            end
            row[j] = r
        end
    end
    local AND8 = {}
    for i = 0, 255 do
        local row = {}
        AND8[i] = row
        for j = 0, 255 do row[j] = ((i + j) - XOR8[i][j]) / 2 end
    end
    local POW2 = {}
    for k = 0, 31 do POW2[k] = 2 ^ k end

    local function bxor2(a, b)
        a = orig_floor(a % MOD32); b = orig_floor(b % MOD32)
        local a0 = a % 256; a = (a - a0) / 256
        local a1 = a % 256; a = (a - a1) / 256
        local a2 = a % 256; local a3 = (a - a2) / 256
        local b0 = b % 256; b = (b - b0) / 256
        local b1 = b % 256; b = (b - b1) / 256
        local b2 = b % 256; local b3 = (b - b2) / 256
        return XOR8[a0][b0] + XOR8[a1][b1] * 256 + XOR8[a2][b2] * 65536 + XOR8[a3][b3] * 16777216
    end
    local function band2(a, b)
        a = orig_floor(a % MOD32); b = orig_floor(b % MOD32)
        local a0 = a % 256; a = (a - a0) / 256
        local a1 = a % 256; a = (a - a1) / 256
        local a2 = a % 256; local a3 = (a - a2) / 256
        local b0 = b % 256; b = (b - b0) / 256
        local b1 = b % 256; b = (b - b1) / 256
        local b2 = b % 256; local b3 = (b - b2) / 256
        return AND8[a0][b0] + AND8[a1][b1] * 256 + AND8[a2][b2] * 65536 + AND8[a3][b3] * 16777216
    end
    local function bor2(a, b)
        return (orig_floor(a % MOD32) + orig_floor(b % MOD32)) - band2(a, b)
    end
    bit32 = {
        bxor = function(a, b, ...)
            if b == nil then return a == nil and 0 or orig_floor(a % MOD32) end
            local r = bxor2(a, b)
            for i = 1, orig_select("#", ...) do r = bxor2(r, orig_select(i, ...)) end
            return r
        end,
        band = function(a, b, ...)
            if b == nil then return a == nil and 4294967295 or orig_floor(a % MOD32) end
            local r = band2(a, b)
            for i = 1, orig_select("#", ...) do r = band2(r, orig_select(i, ...)) end
            return r
        end,
        bor = function(a, b, ...)
            if b == nil then return 0 end
            local r = bor2(a, b)
            for i = 1, orig_select("#", ...) do r = bor2(r, orig_select(i, ...)) end
            return r
        end,
        bnot = function(a) return 4294967295 - orig_floor(a % MOD32) end,
        lshift = function(a, d)
            a = orig_floor(a % MOD32); d = orig_floor(d)
            if d < 0 then d = -d; return d >= 32 and 0 or orig_floor(a / POW2[d]) end
            return d >= 32 and 0 or (a * POW2[d]) % MOD32
        end,
        rshift = function(a, d)
            a = orig_floor(a % MOD32); d = orig_floor(d)
            if d < 0 then d = -d; return d >= 32 and 0 or (a * POW2[d]) % MOD32 end
            return d >= 32 and 0 or orig_floor(a / POW2[d])
        end,
    }

    local buf_store = {}
    buffer = {
        create = function(n)
            local u = orig_newproxy(true)
            buf_store[u] = { len = orig_floor(n or 0), d = {} }
            return u
        end,
        len = function(u) return buf_store[u].len end,
        readu8 = function(u, off)
            local b = buf_store[u]
            if not b or off < 0 or off >= b.len then error("oob", 0) end
            return b.d[orig_floor(off)] or 0
        end,
        writeu8 = function(u, off, v)
            local b = buf_store[u]
            if not b or off < 0 or off >= b.len then error("oob", 0) end
            b.d[orig_floor(off)] = orig_floor(v % 256)
        end,
        readu32 = function(u, off)
            local b = buf_store[u]; off = orig_floor(off)
            if not b or off < 0 or off + 3 >= b.len then error("oob", 0) end
            local d = b.d
            return (d[off] or 0) + (d[off + 1] or 0) * 256 + (d[off + 2] or 0) * 65536 + (d[off + 3] or 0) * 16777216
        end,
    }

    if not coroutine then coroutine = {} end
    coroutine.isyieldable = function() return false end

    local rbx_types = {}
    _G.typeof = function(v) return rbx_types[v] or orig_type(v) end
    _G.Enum = { KeyCode = { RightControl = { Value = 305 }, RightShift = { Value = 303 }, X = { Value = 120 } } }
    _G.Vector3 = { new = function(x, y, z) return { X = x or 0, Y = y or 0, Z = z or 0, Magnitude = orig_sqrt((x or 0)^2 + (y or 0)^2 + (z or 0)^2) } end }
    _G.UDim2 = { fromOffset = function(x, y) return { X = { Scale = 0, Offset = x or 0 }, Y = { Scale = 0, Offset = y or 0 } } end }
    _G.task = { wait = function() return 0.05 end }
    if not _G.os then _G.os = {} end
    _G.os.clock = orig_os_clock

    local host_c_set = {
        [type] = true, [pcall] = true, [error] = true, [tonumber] = true, [tostring] = true,
        [select] = true, [orig_unpack] = true, [setmetatable] = true, [getmetatable] = true,
        [rawset] = true, [rawget] = true, [math.floor] = true, [string.byte] = true,
        [string.char] = true, [string.sub] = true, [string.gsub] = true, [table.concat] = true,
        [bit32.bxor] = true, [bit32.band] = true, [bit32.bor] = true, [bit32.bnot] = true,
        [bit32.lshift] = true, [bit32.rshift] = true, [buffer.create] = true, [buffer.len] = true,
        [buffer.readu8] = true, [buffer.writeu8] = true, [buffer.readu32] = true,
        [coroutine.isyieldable] = true, [_G.typeof] = true, [_G.Vector3.new] = true,
        [_G.UDim2.fromOffset] = true, [_G.task.wait] = true, [_G.os.clock] = true,
    }

    local function make_inst(cls, name, children, on_hit)
        local u = orig_newproxy(true)
        rbx_types[u] = "Instance"
        local cmap = children or {}
        local ffc
        ffc = function(_, cname, rec)
            if cmap[cname] ~= nil then return cmap[cname] end
            if rec then
                for _, ch in orig_pairs(cmap) do
                    local f = ffc(ch, cname, true)
                    if f ~= nil then return f end
                end
            end
            return nil
        end
        orig_gmt(u).__index = function(_, k)
            if k == "ClassName" then return cls end
            if k == "Name" then return name end
            if k == "FindFirstChild" then return ffc end
            if cmap[k] ~= nil then return cmap[k] end
            if on_hit then on_hit(k) end
            error("STAGE2_INST_" .. tostring(k), 0)
        end
        return u
    end

    local function make_rbx_env(gid, on_stage2_hit, opts)
        opts = opts or {}
        local ren = opts.rename_dom or {}
        local function rn(nm) return ren[nm] or nm end
        local rs_ch, ws_ch = {}, {}
        if not opts.no_dom and dom_spec_map and dom_spec_map[gid] then
            for _, item in ipairs(dom_spec_map[gid]) do
                local rtag, nm = item[1], rn(item[2])
                if rtag == "W" then
                    ws_ch[nm] = make_inst("Folder", nm, nil, on_stage2_hit)
                else
                    rs_ch[nm] = make_inst("Folder", nm, nil, on_stage2_hit)
                end
            end
        end
        local rs_obj = make_inst("ReplicatedStorage", "ReplicatedStorage", rs_ch, on_stage2_hit)
        local ws = make_inst("Workspace", "Workspace", ws_ch, on_stage2_hit)
        local gm = orig_newproxy(true)
        rbx_types[gm] = "Instance"
        local get_svc = function(_, svc)
            if svc == "ReplicatedStorage" then return rs_obj end
            if svc == "Workspace" then return ws end
            if svc == "RbxAnalyticsService" then
                local a = orig_newproxy(true); rbx_types[a] = "Instance"
                orig_gmt(a).__index = { GetClientId = function() return opts.hwid or "HWID-DEFAULT-01" end }
                return a
            end
            if on_stage2_hit then on_stage2_hit("GetService:" .. tostring(svc)) end
            error("STAGE2_SVC_" .. tostring(svc), 0)
        end
        local is_loaded = function() return true end
        local http_get = function(_, url)
            if opts.http_get_fn then return opts.http_get_fn(url) end
            if on_stage2_hit then on_stage2_hit("HttpGet") end
            error("STAGE2_HTTP_" .. tostring(url), 0)
        end
        orig_gmt(gm).__index = function(_, k)
            if k == "ClassName" then return "DataModel" end
            if k == "GameId" then return gid end
            if k == "GetService" then return get_svc end
            if k == "IsLoaded" then return is_loaded end
            if k == "HttpGet" then return http_get end
            if on_stage2_hit then on_stage2_hit(k) end
            error("STAGE2_GAME_" .. tostring(k), 0)
        end
        _G.workspace = ws
        _G.game = gm
        return gm, ws
    end

    if default_gid ~= nil then make_rbx_env(default_gid, nil, nil) end

    local function parse_lua51_arity(fn)
        if not orig_dump then return 0, true end
        local ok, bin = orig_pcall(orig_dump, fn)
        if not ok or orig_type(bin) ~= "string" or #bin < 28 then
            return 0, true
        end
        local sz_int = orig_byte(bin, 8)
        local sz_size_t = orig_byte(bin, 9)
        local pos = 13
        local str_len, mult = 0, 1
        for i = 0, sz_size_t - 1 do
            str_len = str_len + orig_byte(bin, pos + i) * mult
            mult = mult * 256
        end
        pos = pos + sz_size_t + str_len + 2 * sz_int
        if pos + 2 > #bin then return 0, true end
        local numparams = orig_byte(bin, pos + 1)
        local is_vararg = (orig_byte(bin, pos + 2) ~= 0)
        return numparams, is_vararg
    end

    local sim_dump = function(fn, ...)
        if host_c_set[fn] then error("unable to dump given function", 0) end
        return orig_dump(fn, ...)
    end
    host_c_set[sim_dump] = true
    string.dump = sim_dump

    local sim_debug_info = function(target, what)
        local gi, is_c, fn_ref = nil, false, nil
        if orig_type(target) == "number" then
            if orig_type(what) ~= "string" or target < 0 then return nil end
            gi = orig_getinfo and orig_getinfo(target + 1, "Snluf") or nil
            if not gi then return nil end
            fn_ref = gi.func
            is_c = (fn_ref and host_c_set[fn_ref]) or (gi.what == "C")
        elseif orig_type(target) == "function" then
            fn_ref = target
            if host_c_set[target] then is_c = true
            elseif orig_getinfo then gi = orig_getinfo(target, "Snlu"); is_c = (gi and gi.what == "C") or false end
        else
            error("invalid argument #1 to 'info'", 0)
        end
        local s, l, a, va, n
        if is_c then
            s, l, a, va, n = "[C]", -1, 0, true, (gi and gi.name) or ""
        else
            s = (gi and gi.short_src and gi.short_src ~= "[C]") and gi.short_src or "[string]"
            if orig_type(target) == "number" then
                l = (gi and gi.currentline and gi.currentline > 0) and gi.currentline or ((gi and gi.linedefined and gi.linedefined > 0) and gi.linedefined or 1)
            else
                l = (gi and gi.linedefined and gi.linedefined > 0) and gi.linedefined or 1
            end
            a, va = parse_lua51_arity(fn_ref)
            n = (gi and gi.name) or ""
        end
        local out, k = {}, 0
        for i = 1, #what do
            local ch = orig_sub(what, i, i)
            if ch == "s" then k = k + 1; out[k] = s
            elseif ch == "l" then k = k + 1; out[k] = l
            elseif ch == "n" then k = k + 1; out[k] = n
            elseif ch == "f" then k = k + 1; out[k] = fn_ref
            elseif ch == "a" then k = k + 1; out[k] = a; k = k + 1; out[k] = va end
        end
        return orig_unpack(out, 1, k)
    end
    host_c_set[sim_debug_info] = true
    debug = { info = sim_debug_info, traceback = orig_debug and orig_debug.traceback or nil }
    return host_c_set, orig_debug, make_rbx_env
end
"""


def compute_untampered_sponge128(
    iv0: int,
    iv1: int,
    iv2: int,
    iv3: int,
    num_funcs: int,
    behav: int,
    can_val: int,
    can_mul: int,
    stack_val: int,
    stack_mul: int,
    beh_vec: int,
    w_cclosure: int,
    sp_m1: int,
    sp_m2: int,
    sp_idx_m1: int,
    sp_idx_m2: int,
    g_shares: Tuple[int, int, int, int],
) -> Tuple[Tuple[int, int, int, int], Tuple[int, int, int, int]]:
    tsig = 816
    s0 = (iv0 ^ behav) & 0xFFFFFFFF
    s1 = (iv1 + can_val * can_mul) % 4294967296
    s2 = (iv2 + stack_val * stack_mul) % 4294967296
    s3 = (iv3 ^ ((behav * 4099) % 4294967296)) & 0xFFFFFFFF
    s0, s1, s2, s3 = arx128_step(s0, s1, s2, s3, beh_vec, sp_m1, sp_m2)
    for i in range(1, num_funcs + 1):
        mix = (w_cclosure + tsig + i * sp_idx_m1) & 0xFFFFFF
        w_in = (mix + i * sp_idx_m2) % 4294967296
        s0, s1, s2, s3 = arx128_step(s0, s1, s2, s3, w_in, sp_m1, sp_m2)
    pre_game = (s0, s1, s2, s3)
    for g_val in g_shares:
        s0, s1, s2, s3 = arx128_step(s0, s1, s2, s3, g_val, sp_m1, sp_m2)
    return pre_game, (
        (s0 ^ iv0) & 0xFFFFFFFF,
        (s1 ^ iv1) & 0xFFFFFFFF,
        (s2 ^ iv2) & 0xFFFFFFFF,
        (s3 ^ iv3) & 0xFFFFFFFF,
    )


# =============================================================================
# Stage-2 Prometheus Vmify Bridge (v9.0)
# =============================================================================
class PrometheusBridge:
    def __init__(self, prom_src_override: Optional[str] = None) -> None:
        prom_src = prom_src_override
        if not prom_src:
            for d in PROMETHEUS_DIRS:
                if os.path.isfile(os.path.join(d, "prometheus.lua")):
                    prom_src = d
                    break
        if not prom_src or not os.path.isfile(os.path.join(prom_src, "prometheus.lua")):
            raise RuntimeError("Prometheus src directory not found!")

        self.prom_src = prom_src
        self.rt = lua51.LuaRuntime()
        self.rt.globals()._py_pack_f64 = lambda v: list(struct.pack("<d", float(v)))
        escaped_path = prom_src.replace("\\", "\\\\")
        self.rt.execute(
            f"""
            arg = {{}}
            package.path = "{escaped_path}\\\\?.lua;" .. package.path
            Prometheus = require("prometheus")
            Parser = require("prometheus.parser")
            Ast = require("prometheus.ast")
            visitast = require("prometheus.visitast")
            Enums = require("prometheus.enums")
            analyzeBindings = require("prometheus.bindinganalysis")
            Compiler = require("prometheus.vm.compiler")
            Layout = require("prometheus.vm.layout")
            Runtime = require("prometheus.vm.runtime")
            Unparser = require("prometheus.unparser")
            renameVariables = require("prometheus.names")
            NameGenerators = require("prometheus.namegenerators")
            Prometheus.Logger.logLevel = Prometheus.Logger.LogLevel.Error

            local MOD32 = 4294967296
            local XOR8 = {{}}
            for i = 0, 255 do
                local row = {{}}
                XOR8[i] = row
                for j = 0, 255 do
                    local r, p, a, b = 0, 1, i, j
                    while a > 0 or b > 0 do
                        local ra, rb = a % 2, b % 2
                        if ra ~= rb then r = r + p end
                        a = (a - ra) / 2; b = (b - rb) / 2; p = p * 2
                    end
                    row[j] = r
                end
            end

            local function bxor32(a, b)
                a = math.floor(a % MOD32); b = math.floor(b % MOD32)
                local a0 = a % 256; a = (a - a0) / 256
                local a1 = a % 256; a = (a - a1) / 256
                local a2 = a % 256; local a3 = (a - a2) / 256
                local b0 = b % 256; b = (b - b0) / 256
                local b1 = b % 256; b = (b - b1) / 256
                local b2 = b % 256; local b3 = (b - b2) / 256
                return XOR8[a0][b0] + XOR8[a1][b1] * 256 + XOR8[a2][b2] * 65536 + XOR8[a3][b3] * 16777216
            end
            local function lshift32(a, k) return (math.floor(a % MOD32) * (2 ^ k)) % MOD32 end
            local function rshift32(a, k) return math.floor(math.floor(a % MOD32) / (2 ^ k)) end
            local function rotl32(a, k) return (lshift32(a, k) + rshift32(a, 32 - k)) % MOD32 end

            local function arxStep(s0, s1, s2, s3, win, ma, mb)
                s0 = (s0 + s1 + (win % MOD32)) % MOD32
                s3 = rotl32(bxor32(s3, s0), 16)
                s2 = (s2 + s3) % MOD32
                s1 = rotl32(bxor32(s1, s2), 12)
                s0 = (s0 * ma + s1) % MOD32
                s3 = bxor32(s3, rshift32(s0, 15))
                s2 = (s2 * mb + s3) % MOD32
                s1 = bxor32(s1, rshift32(s2, 13))
                return s0, s1, s2, s3
            end

            local SENSITIVE_PATS = {{
                "https?://", "github", "raw%.", "discord", "webhook", "worker",
                "remote", "bearer", "network", "token", "secret", "apikey",
                "private", "credential", "pass", "auth",
            }}
            local function isSensitiveStr(s)
                if #s >= 48 then return true end
                local low = string.lower(s)
                for i = 1, #SENSITIVE_PATS do
                    if string.find(low, SENSITIVE_PATS[i]) then return true end
                end
                return false
            end

            local function encryptConstStream(rawStr, ss, idx, cfg, authMix)
                local k2_24 = math.floor(cfg.k2 % 16777216)
                local lin = (ss * cfg.st_m1 + k2_24 * cfg.st_m2 + idx * cfg.st_m3 + cfg.st_inc) % MOD32
                local st = bxor32(lin, authMix)
                if st == 0 then st = cfg.st_nz end
                local sh1, sh2, sh3 = cfg.sh1, cfg.sh2, cfg.sh3
                local lmul, linc = cfg.lcg_mul, cfg.lcg_inc
                local sChars = {{}}
                for j = 1, #rawStr do
                    local b = string.byte(rawStr, j)
                    st = bxor32(st, lshift32(st, sh1))
                    st = bxor32(st, rshift32(st, sh2))
                    st = bxor32(st, lshift32(st, sh3))
                    local encB = bxor32(b, st) % 256
                    st = (st * lmul + encB + linc) % MOD32
                    sChars[j] = string.char(encB)
                end
                return table.concat(sChars)
            end

            local function computeOneWayKTag(eq1, eq2, idx, cfg)
                local h = (eq1 * cfg.tag_m1 + eq2 * cfg.tag_m2 + idx * cfg.tag_m3) % MOD32
                h = bxor32(h, rshift32(h, 15))
                h = (h * 1664525 + eq2 + cfg.tag_inc) % MOD32
                return bxor32(h, rshift32(h, 13)) % 65536
            end

            local function computeIntMask7(pseed, k3, k4, idx, m1, m2)
                local h = (bxor32(pseed, k3) * m1 + (k4 % 16777216) + idx * m2) % MOD32
                h = bxor32(h, rshift32(h, 15))
                h = (h * 1664525 + 1013904223) % MOD32
                return bxor32(h, rshift32(h, 12)) % 128
            end

            local function serializeProto(proto, layout, out, strSalt, opSalt, cfg, isChild)
                strSalt = (strSalt + 1 * cfg.rp_lmul1) % 16777216
                opSalt = (opSalt + 1 * cfg.rp_lmul2) % 16777216
                local k4_16 = math.floor(cfg.k4 % 65536)
                local pseed = bxor32((strSalt * cfg.ps_m1 + opSalt * cfg.ps_m2 + cfg.ps_inc) % MOD32, cfg.k1)
                local ikey = bxor32(k4_16, (strSalt * cfg.ik_m1 + opSalt * cfg.ik_m2) % 65536)
                if ikey == 0 then ikey = cfg.ik_nz end
                local jkey = bxor32(ikey, (opSalt * cfg.jk_m1 + cfg.jk_inc) % 65536)
                if jkey == 0 then jkey = cfg.jk_nz end
                local jmpId = layout.opcodes.JMP
                local jtrueId = layout.opcodes.JTRUE
                local jfalseId = layout.opcodes.JFALSE

                local cs0, cs1, cs2, cs3 = arxStep(cfg.k1, cfg.k2, cfg.k3, cfg.k4, strSalt * 257 + opSalt, cfg.ps_arx1, cfg.ps_arx2)
                cs0, cs1, cs2, cs3 = arxStep(cs0, cs1, cs2, cs3, pseed, cfg.ps_arx1, cfg.ps_arx2)
                local ksRem, ksW, stepCtr = 0, 0, 0

                local function emitEncByte(b)
                    if ksRem == 0 then
                        stepCtr = stepCtr + 1
                        cs0, cs1, cs2, cs3 = arxStep(cs0, cs1, cs2, cs3, stepCtr, cfg.ps_arx1, cfg.ps_arx2)
                        ksW = bxor32((cs0 + cs2) % MOD32, bxor32(cs1, rshift32(cs3, 9)))
                        ksRem = 4
                    end
                    local kb = ksW % 256
                    ksW = (ksW - kb) / 256
                    ksRem = ksRem - 1
                    out[#out + 1] = string.char(XOR8[b % 256][kb])
                end

                local function emitVarint(n)
                    n = math.floor(n)
                    while n >= 128 do
                        emitEncByte((n % 128) + 128)
                        n = math.floor(n / 128)
                    end
                    emitEncByte(n)
                end

                local function emitU16LE(v)
                    v = math.floor(v % 65536)
                    local b0 = v % 256
                    local b1 = (v - b0) / 256
                    emitEncByte(b0); emitEncByte(b1)
                end

                local function emitU32LE(v)
                    v = math.floor(v % MOD32)
                    local b0 = v % 256; v = (v - b0) / 256
                    local b1 = v % 256; v = (v - b1) / 256
                    local b2 = v % 256; local b3 = (v - b2) / 256
                    emitEncByte(b0); emitEncByte(b1); emitEncByte(b2); emitEncByte(b3)
                end

                for sIdx = 1, 7 do
                    local sec = cfg.sec_order[sIdx]
                    if sec == 1 then
                        emitEncByte(bxor32(proto.vararg and 1 or 0, opSalt % 2))
                    elseif sec == 2 then
                        emitVarint(proto.maxRegister or 0)
                    elseif sec == 3 then
                        local params = proto.params or {{}}
                        emitVarint(#params)
                        for i = 1, #params do
                            emitVarint(params[i][1])
                            emitEncByte(params[i][2] and 1 or 0)
                        end
                    elseif sec == 4 then
                        if not isChild then
                            local captures = proto.captures or {{}}
                            emitVarint(#captures)
                            for i = 1, #captures do
                                emitEncByte(captures[i][1])
                                emitVarint(captures[i][2])
                            end
                        end
                    elseif sec == 5 then
                        local constants = proto.constants or {{}}
                        local constVst = proto.constVst or {{}}
                        local seenStrOrig = {{}}
                        local origStByIdx = {{}}
                        local k2_24 = math.floor(cfg.k2 % 16777216)
                        emitVarint(#constants)
                        for i = 1, #constants do
                            local c = constants[i]
                            local t = type(c)
                            local cvst = constVst[i] or 0
                            local eq1 = bxor32((cfg.k2 + i * cfg.q_m1) % MOD32, bxor32(cfg.k4, bxor32(pseed, cvst)))
                            local eq2 = bxor32((cfg.k3 + i * cfg.q_m2 + 1 * cfg.q_ml) % MOD32, cfg.k1)
                            local etag = computeOneWayKTag(eq1, eq2, i, cfg)
                            if t == "boolean" then
                                emitEncByte(c and cfg.t_true or cfg.t_false)
                                emitU16LE(etag)
                            elseif t == "number" then
                                if c == math.floor(c) and c >= -2147483647 and c <= 2147483647 and (c ~= 0 or 1/c > 0) then
                                    local numMask = computeIntMask7(pseed, cfg.k3, cfg.k4, i, cfg.num_m1, cfg.num_m2)
                                    if c >= 0 then
                                        emitEncByte(cfg.t_pint)
                                        emitU16LE(etag)
                                        emitVarint(bxor32(c, numMask))
                                    else
                                        emitEncByte(cfg.t_nint)
                                        emitU16LE(etag)
                                        emitVarint(bxor32(-c, numMask))
                                    end
                                else
                                    emitEncByte(cfg.t_float)
                                    emitU16LE(etag)
                                    local fbytes = _py_pack_f64(c)
                                    for fi = 0, 7 do emitEncByte(fbytes[fi]) end
                                end
                            elseif t == "string" then
                                local authMix = bxor32(eq1, (eq2 * cfg.q_mix) % MOD32)
                                local origIdx = (#c >= 8) and seenStrOrig[c] or nil
                                if origIdx then
                                    emitEncByte(cfg.t_ref)
                                    emitVarint(origIdx)
                                    emitU16LE(etag)
                                    emitU32LE(bxor32(origStByIdx[origIdx], authMix))
                                else
                                    local stag = isSensitiveStr(c) and cfg.t_sstr or cfg.t_str
                                    emitEncByte(stag)
                                    emitVarint(#c)
                                    local lin = (strSalt * cfg.st_m1 + k2_24 * cfg.st_m2 + i * cfg.st_m3 + cfg.st_inc) % MOD32
                                    local stOrig = bxor32(lin, authMix)
                                    local encStr = encryptConstStream(c, strSalt, i, cfg, authMix)
                                    out[#out + 1] = encStr
                                    emitU16LE(etag)
                                    if #c >= 8 then
                                        seenStrOrig[c] = i
                                        origStByIdx[i] = stOrig
                                    end
                                end
                            else
                                error("Unsupported constant type: " .. tostring(t))
                            end
                        end
                    elseif sec == 6 then
                        local code = proto.code or {{}}
                        emitVarint(#code)
                        for i = 1, #code do
                            local enc = layout:encode(code[i])
                            if enc[1] == jmpId then
                                local jslot = layout.opcodeOperands.JMP[1]
                                enc[jslot] = bxor32(enc[jslot], jkey)
                            elseif enc[1] == jtrueId or enc[1] == jfalseId then
                                local jslot = layout.operandsById[enc[1]][2]
                                enc[jslot] = bxor32(enc[jslot], jkey)
                            end
                            local sboxOp = cfg.inv_op_perm[enc[1]]
                            emitEncByte(bxor32(sboxOp, (i * cfg.op_m1 + opSalt) % 256))
                            local mask, mult = 0, 1
                            for slot = 2, 5 do
                                local v = enc[slot]
                                local st = 0
                                if v ~= nil then
                                    if type(v) == "table" then st = 3
                                    elseif v < 0 then st = 2
                                    else st = 1 end
                                end
                                mask = mask + st * mult
                                mult = mult * 4
                            end
                            emitEncByte(bxor32(mask, (i * cfg.mode_m1 + strSalt) % 256))
                            for slot = 2, 5 do
                                local v = enc[slot]
                                if v ~= nil then
                                    if type(v) == "table" then
                                        emitVarint(#v)
                                        for j = 1, #v do emitVarint(v[j]) end
                                    elseif v < 0 then
                                        emitVarint(-v)
                                    else
                                        emitVarint(v)
                                    end
                                end
                            end
                        end
                    elseif sec == 7 then
                        local children = proto.children or {{}}
                        emitVarint(#children)
                        for i = 1, #children do
                            local child = children[i]
                            local caps = child.captures or {{}}
                            emitVarint(#caps)
                            for ci = 1, #caps do
                                emitEncByte(caps[ci][1])
                                emitVarint(caps[ci][2])
                            end
                            local childOut = {{}}
                            serializeProto(
                                child, layout, childOut,
                                (strSalt * cfg.ch_m1 + i * cfg.ch_m2 + cfg.ch_a1) % 16777216,
                                (opSalt * cfg.ch_m3 + i * cfg.ch_m4 + cfg.ch_a2) % 16777216,
                                cfg, true
                            )
                            local childBlob = table.concat(childOut)
                            emitVarint(#childBlob)
                            out[#out + 1] = childBlob
                        end
                    end
                end
            end

            local function countProtoStats(proto)
                local insns, consts, protos = #(proto.code or {{}}), #(proto.constants or {{}}), 1
                for _, ch in ipairs(proto.children or {{}}) do
                    local ci, cc, cp = countProtoStats(ch)
                    insns = insns + ci; consts = consts + cc; protos = protos + cp
                end
                return insns, consts, protos
            end

            function compileStage2Vmify(code, filename, seed, cfg)
                math.randomseed(seed)
                local ast = Parser:new({{ LuaVersion = "LuaU" }}):parse(code, filename)
                analyzeBindings(ast)
                local layout = Layout.new(seed)
                local proto = Compiler:compile(ast)
                local totalInsns, totalConsts, totalProtos = countProtoStats(proto)

                local ps = bxor32(
                    (cfg.k1 + 1 * cfg.inv_lmul) % MOD32,
                    bxor32(cfg.k2, (cfg.k3 * cfg.perm_m1 + cfg.k4) % MOD32)
                )
                if ps == 0 then ps = cfg.perm_nz end
                local op_perm = {{}}
                for i = 0, 255 do op_perm[i] = i end
                for i = 255, 1, -1 do
                    ps = bxor32(ps, lshift32(ps, cfg.psh1))
                    ps = bxor32(ps, rshift32(ps, cfg.psh2))
                    ps = bxor32(ps, lshift32(ps, cfg.psh3))
                    ps = (ps * cfg.plcg_m + cfg.plcg_c) % MOD32
                    local j = ps % (i + 1)
                    op_perm[i], op_perm[j] = op_perm[j], op_perm[i]
                end
                local inv_op_perm = {{}}
                for i = 0, 255 do inv_op_perm[op_perm[i]] = i end
                cfg.inv_op_perm = inv_op_perm

                local hm_enc = {{}}
                for i = 1, 250 do
                    ps = bxor32(ps, lshift32(ps, cfg.psh1))
                    ps = bxor32(ps, rshift32(ps, cfg.psh2))
                    ps = bxor32(ps, lshift32(ps, cfg.psh3))
                    ps = (ps * cfg.plcg_m + cfg.plcg_c) % MOD32
                    local pm = layout.hmodeById[i]
                    if pm then hm_enc[i] = bxor32(pm, ps % 256) end
                end
                for i = 251, 256 do
                    local k = (i == 256) and 0 or i
                    ps = (ps * cfg.plcg_m + cfg.plcg_c) % MOD32
                    local pm = layout.hmodeById[k]
                    if pm then hm_enc[k] = bxor32(pm, ps % 256) end
                end

                local effStrSalt = bxor32(math.floor(cfg.k1 % 16777216), cfg.base_ss24)
                local effOpSalt = bxor32(math.floor(cfg.k2 % 16777216), cfg.base_os24)
                local out = {{}}
                serializeProto(proto, layout, out, effStrSalt, effOpSalt, cfg, false)
                local blob = table.concat(out)
                local hex = (blob:gsub(".", function(c) return string.format("%02x", string.byte(c)) end))

                local rtOpts = {{
                    hm_enc = hm_enc, is_luau = cfg.is_luau, inv_lmul = cfg.inv_lmul,
                    perm_m1 = cfg.perm_m1, perm_nz = cfg.perm_nz, psh1 = cfg.psh1,
                    psh2 = cfg.psh2, psh3 = cfg.psh3, plcg_m = cfg.plcg_m, plcg_c = cfg.plcg_c,
                    pc_mul = cfg.pc_mul, q_m1 = cfg.q_m1, q_m2 = cfg.q_m2, q_ml = cfg.q_ml,
                    st_fetch = cfg.st_fetch, st_disp_lo = cfg.st_disp_lo, st_disp_hi = cfg.st_disp_hi,
                    st_exec = cfg.st_exec,
                }}

                local f = layout.fields
                local rawRt = Runtime.build(layout, rtOpts)
                rawRt = rawRt:gsub("__UPV_ERR__%('unknown VM opcode: '%s*%.%.%s*tostring%(opcode%),%s*0%)", "return")
                rawRt = rawRt:gsub("nativeError%('unknown VM opcode: '%s*%.%.%s*tostring%(opcode%),%s*0%)", "return")
                rawRt = rawRt:gsub("if x == nil then __UPV_ERR__%([^%)]+%) end", "if x == nil then return end")
                rawRt = rawRt:gsub("if x == nil then nativeError%([^%)]+%) end", "if x == nil then return end")
                rawRt = rawRt:gsub('__UPV_SEL__%("#",%s*%.%.%.%)', "__UPV_SEL__(_sharp, ...)")
                rawRt = rawRt:gsub('nativeSelect%("#",%s*%.%.%.%)', "__UPV_SEL__(_sharp, ...)")
                rawRt = rawRt:gsub("_hsalt,%s*0%s*}}", "_hsalt, 0, 0, 0, 0, 0, 0, 0, 0, 0 }}")

                local lnDef = cfg.is_luau and "0" or "1"
                local readBlobByte = cfg.is_luau and "__UPV_BRU8__(_blob, _pos - 1)" or "(_blob[_pos] or 0)"
                local allocEncK = cfg.is_luau
                    and "local _eb_arr = __UPV_BCREATE__(_l); for _j = 1, _l do __UPV_BWU8__(_eb_arr, _j - 1, __UPV_BRU8__(_blob, _pos - 1)); _pos = _pos + 1 end; _enc_k[_i] = _eb_arr"
                    or "local _eb_arr = {{}}; for _j = 1, _l do _eb_arr[_j] = _blob[_pos] or 0; _pos = _pos + 1 end; _enc_k[_i] = _eb_arr"
                local readEncKByte = cfg.is_luau and "__UPV_BRU8__(_raw, _j - 1)" or "_raw[_j]"

                local rpSt = cfg.rp_states
                local nextState = {{}}
                for sIdx = 1, 7 do
                    local curSec = cfg.sec_order[sIdx]
                    nextState[curSec] = (sIdx < 7) and rpSt[cfg.sec_order[sIdx + 1]] or rpSt[8]
                end

                local dummyInits = {{}}
                for dIdx = 1, #(layout.dummyFields or {{}}) do
                    local df = layout.dummyFields[dIdx]
                    local valExpr = (df.kind == "num") and string.format("_bxor(_pseed, %d)", (dIdx * 4099 + cfg.ps_inc) % 65521)
                        or ((df.kind == "bool") and "((_os % 2) == 0)"
                        or ((df.kind == "tbl") and "{{ _ss % 251, _os % 241 }}" or "function() return _pseed end"))
                    dummyInits[#dummyInits + 1] = string.format("_p[%d] = %s", df.slot, valExpr)
                end

                local secSnippets = {{
                    [1] = string.format([=[
            if _pos > _end then return nil end
            _p[%d] = (_bxor(_rb(), _os %% 2) == 1)
            _rs = 0x%X]=], f.vararg, nextState[1]),
                    [2] = string.format([=[
            if _pos > _end then return nil end
            _p[%d] = _rv()
            if _bad then return nil end
            _rs = 0x%X]=], f.maxRegister, nextState[2]),
                    [3] = string.format([=[
            local _npar = _rv()
            if _bad or _npar > _end then return nil end
            local _pars = {{}}
            for _i = 1, _npar do _pars[_i] = {{ _rv(), _rb() == 1 }} end
            if _bad then return nil end
            _p[%d] = _pars
            _rs = 0x%X]=], f.params, nextState[3]),
                    [4] = string.format([=[
            if _in_caps ~= nil then
                _p[%d] = _in_caps
            else
                local _ncap = _rv()
                if _bad or _ncap > _end then return nil end
                local _caps = {{}}
                for _i = 1, _ncap do _caps[_i] = {{ _rb(), _rv() }} end
                if _bad then return nil end
                _p[%d] = _caps
            end
            _rs = 0x%X]=], f.captures, f.captures, nextState[4]),
                    [5] = string.format([=[
            local _ncon = _rv()
            if _bad or _ncon > _end then return nil end
            local _cons, _enc_k, _elen, _nocache, _ktbl, _sdelta = {{}}, {{}}, {{}}, {{}}, {{}}, {{}}
            for _i = 1, _ncon do
                if _pos > _end then return nil end
                local _tag = _rb()
                if _tag == %d or _tag == %d then
                    local _l = _rv()
                    if _bad or _l > _end or (_pos + _l - 1) > _end then return nil end
                    %s
                    _elen[_i] = _l
                    if _tag == %d then _nocache[_i] = true end
                    _ktbl[_i] = _ru16()
                    if _bad then return nil end
                elseif _tag == %d then
                    local _orig = _rv()
                    if _bad or _orig < 1 or _orig >= _i or not _enc_k[_orig] then return nil end
                    _enc_k[_i] = _enc_k[_orig]
                    _elen[_i] = _elen[_orig]
                    _nocache[_i] = _nocache[_orig]
                    _ktbl[_i] = _ru16()
                    _sdelta[_i] = _ru32()
                    if _bad then return nil end
                else
                    _ktbl[_i] = _ru16()
                    if _bad then return nil end
                    if _tag == %d then _cons[_i] = false
                    elseif _tag == %d then _cons[_i] = true
                    elseif _tag == %d or _tag == %d then
                        local _ih = (_bxor(_pseed, _k3v) * %d + _k4_24 + _i * %d) %% 4294967296
                        _ih = _bxor(_ih, _rshift(_ih, 15))
                        _ih = (_ih * 1664525 + 1013904223) %% 4294967296
                        local _imk = _bxor(_ih, _rshift(_ih, 12)) %% 128
                        local _iv = _bxor(_rv(), _imk)
                        _cons[_i] = (_tag == %d) and _iv or (-_iv)
                    elseif _tag == %d then
                        _cons[_i] = _rf64()
                        if _bad then return nil end
                    else return nil end
                end
            end
            local _lru_k, _lru_v, _lru_t, _lru_n, _lru_clk = {{}}, {{}}, {{}}, 0, 0
            local _p_ss = _ss
            _p[%d] = function(_idx, _q1, _q2)
                if _q1 == nil or _q2 == nil or __UPV_TYPE__(_q1) ~= _tnum or __UPV_TYPE__(_q2) ~= _tnum then return nil end
                local _q1_32, _q2_32 = _q1 %% 4294967296, _q2 %% 4294967296
                local _etag = _ktbl[_idx]
                local _th = (_q1_32 * %d + _q2_32 * %d + _idx * %d) %% 4294967296
                _th = _bxor(_th, _rshift(_th, 15))
                _th = (_th * 1664525 + _q2_32 + %d) %% 4294967296
                local _chk = _bxor(_th, _rshift(_th, 13)) %% 65536
                local _valid = (_etag ~= nil and _chk == _etag)
                local _nc = _nocache[_idx]
                if _valid then
                    local _lit = _cons[_idx]
                    if _lit ~= nil then return _lit end
                    if not _nc then
                        for _slot = 1, _lru_n do
                            if _lru_k[_slot] == _idx then
                                _lru_clk = _lru_clk + 1; _lru_t[_slot] = _lru_clk
                                return _lru_v[_slot]
                            end
                        end
                    end
                end
                local _raw = _enc_k[_idx]
                if not _raw then return nil end
                local _len = _elen[_idx] or 0
                local _out = {{}}
                local _amix = _bxor(_q1_32, (_q2_32 * %d) %% 4294967296)
                local _sd = _sdelta[_idx]
                local _st
                if _sd ~= nil then
                    _st = _bxor(_sd, _amix)
                else
                    local _lin = (_p_ss * %d + _band(_gk2(), 16777215) * %d + _idx * %d + %d) %% 4294967296
                    _st = _bxor(_lin, _amix)
                end
                if _st == 0 then _st = %d end
                for _j = 1, _len do
                    local _eb = %s
                    _st = _bxor(_st, _lshift(_st, %d))
                    _st = _bxor(_st, _rshift(_st, %d))
                    _st = _bxor(_st, _lshift(_st, %d))
                    _out[_j] = _band(_bxor(_eb, _st), 255)
                    _st = (_st * %d + _eb + %d) %% 4294967296
                end
                local _val = _b2s(_out, _len)
                if _valid and not _nc then
                    _lru_clk = _lru_clk + 1
                    if _lru_n < 24 then
                        _lru_n = _lru_n + 1
                        _lru_k[_lru_n], _lru_v[_lru_n], _lru_t[_lru_n] = _idx, _val, _lru_clk
                    else
                        local _ev, _bt = 1, _lru_t[1]
                        for _s = 2, 24 do if _lru_t[_s] < _bt then _ev, _bt = _s, _lru_t[_s] end end
                        _lru_k[_ev], _lru_v[_ev], _lru_t[_ev] = _idx, _val, _lru_clk
                    end
                end
                return _val
            end
            _rs = 0x%X]=],
                        cfg.t_str, cfg.t_sstr, allocEncK, cfg.t_sstr, cfg.t_ref,
                        cfg.t_false, cfg.t_true, cfg.t_pint, cfg.t_nint, cfg.num_m1, cfg.num_m2, cfg.t_pint,
                        cfg.t_float, f.constants, cfg.tag_m1, cfg.tag_m2, cfg.tag_m3, cfg.tag_inc,
                        cfg.q_mix, cfg.st_m1, cfg.st_m2, cfg.st_m3, cfg.st_inc, cfg.st_nz,
                        readEncKByte, cfg.sh1, cfg.sh2, cfg.sh3, cfg.lcg_mul, cfg.lcg_inc, nextState[5]
                    ),
                    [6] = string.format([=[
            local _ncode = _rv()
            if _bad or _ncode > _end then return nil end
            local _ikey = _bxor(_k4_16, (_ss * %d + _os * %d) %% 65536)
            if _ikey == 0 then _ikey = %d end
            local _jkey = _bxor(_ikey, (_os * %d + %d) %% 65536)
            if _jkey == 0 then _jkey = %d end
            local _code = {{ [-1] = _jkey, [0] = _ikey }}
            for _i = 1, _ncode do
                if _pos + 1 > _end then return nil end
                local _op = _bxor(_rb(), (_i * %d + _os) %% 256)
                local _mask = _bxor(_rb(), (_i * %d + _ss) %% 256)
                local _im = _bxor(_ikey, (_i * %d) %% 65536)
                local _ins = {{ _bxor(_op, _im %% 256) }}
                for _slot = 2, 5 do
                    local _st = _mask %% 4; _mask = (_mask - _st) / 4
                    if _st == 1 then _ins[_slot] = _bxor(_rv(), _im)
                    elseif _st == 2 then _ins[_slot] = -_bxor(_rv(), _im) - 1
                    elseif _st == 3 then
                        local _al = _rv()
                        if _bad or _al > _end then return nil end
                        local _arr = {{}}
                        for _j = 1, _al do _arr[_j] = _rv() end
                        _ins[_slot] = _arr
                    end
                end
                _code[_i] = _ins
            end
            if _bad then return nil end
            _p[%d] = _code
            _rs = 0x%X]=], cfg.ik_m1, cfg.ik_m2, cfg.ik_nz, cfg.jk_m1, cfg.jk_inc, cfg.jk_nz, cfg.op_m1, cfg.mode_m1, cfg.pc_mul, f.code, nextState[6]),
                    [7] = string.format([=[
            local _nch = _rv()
            if _bad or _nch > 1024 then return nil end
            local _ch = {{}}
            for _i = 1, _nch do
                local _nc = _rv()
                if _bad or _nc > 512 then return nil end
                local _cc = {{}}
                for _ci = 1, _nc do _cc[_ci] = {{ _rb(), _rv() }} end
                local _clen = _rv()
                if _bad or _clen < 4 or (_pos + _clen - 1) > _end then return nil end
                _ch[_i] = {{
                    [0] = 1, _pos, _pos + _clen - 1,
                    (_ss * %d + _i * %d + %d) %% 16777216,
                    (_os * %d + _i * %d + %d) %% 16777216, _cc,
                }}
                _pos = _pos + _clen
            end
            _p[%d] = _ch
            _rs = 0x%X]=], cfg.ch_m1, cfg.ch_m2, cfg.ch_a1, cfg.ch_m3, cfg.ch_m4, cfg.ch_a2, f.children, nextState[7]),
                    [8] = string.format([=[
            if _pos ~= _end + 1 then return nil end
            _p[%d] = _pseed
            %s
            _rs = 0]=], f.pseed, table.concat(dummyInits, "; ")),
                }}

                local cffLines = {{}}
                for bIdx = 1, 8 do
                    local secId = cfg.rp_branch_order[bIdx]
                    local kw = (bIdx == 1) and "if" or "elseif"
                    cffLines[#cffLines + 1] = string.format("        %s _rs == 0x%X then\\n%s", kw, rpSt[secId], secSnippets[secId])
                end
                cffLines[#cffLines + 1] = "        else return nil end"
                local rprotoCffBody = table.concat(cffLines, "\\n")

                local unpackAndRunSrc = string.format([=[
return function(_blob, _blen, _k1, _k2, _k3, _k4, _bxor, _band, _lshift, _rshift, ...)
    if not _blob or not _blen or _blen < 8 then return end
    local _sharp = __UPV_CHAR__(35)
    local _l_str = __UPV_CHAR__(108)
    local _tnum = __UPV_TYPE__(1)
    local _x1, _x2, _x3, _x4 = _bxor(_k1, %d), _bxor(_k2, %d), _bxor(_k3, %d), _bxor(_k4, %d)
    local function _gk1() return _bxor(_x1, %d) end
    local function _gk2() return _bxor(_x2, %d) end
    local function _gk3() return _bxor(_x3, %d) end
    local function _gk4() return _bxor(_x4, %d) end
    local _hsalt = _band(_bxor(_k2, _k4), 65535) + 17
    local _init_ss = _bxor(_band(_k1, 16777215), %d)
    local _init_os = _bxor(_band(_k2, 16777215), %d)
    _k1, _k2, _k3, _k4 = nil, nil, nil, nil
    local function _arx(_s0, _s1, _s2, _s3, _w)
        _s0 = (_s0 + _s1 + (_w %% 4294967296)) %% 4294967296
        _s3 = _bxor(_s3, _s0); _s3 = (_lshift(_s3, 16) + _rshift(_s3, 16)) %% 4294967296
        _s2 = (_s2 + _s3) %% 4294967296
        _s1 = _bxor(_s1, _s2); _s1 = (_lshift(_s1, 12) + _rshift(_s1, 20)) %% 4294967296
        _s0 = (_s0 * %d + _s1) %% 4294967296
        _s3 = _bxor(_s3, _rshift(_s0, 15))
        _s2 = (_s2 * %d + _s3) %% 4294967296
        _s1 = _bxor(_s1, _rshift(_s2, 13))
        return _s0, _s1, _s2, _s3
    end
    local function _b2s(_arr, _len)
        if _len <= 0 then return __UPV_CHAR__()
        elseif _len <= 32 then return __UPV_CHAR__(__UPV_UNPACK__(_arr, 1, _len)) end
        local _parts, _k = {{}}, 0
        for _i = 1, _len, 32 do
            local _j = _i + 31; if _j > _len then _j = _len end
            _k = _k + 1; _parts[_k] = __UPV_CHAR__(__UPV_UNPACK__(_arr, _i, _j))
        end
        while _k > 1 do
            local _nk = 0
            for _i = 1, _k, 2 do
                _nk = _nk + 1
                _parts[_nk] = (_i + 1 <= _k) and (_parts[_i] .. _parts[_i + 1]) or _parts[_i]
            end
            _k = _nk
        end
        return _parts[1]
    end
    local function _rproto(_off, _end, _ss, _os, _in_caps)
        local _pos, _bad = _off, false
        local _ln_rp = (__UPV_DINFO__ and __UPV_DINFO__(_rproto, _l_str)) or %s
        _ss = (_ss + _ln_rp * %d) %% 16777216
        _os = (_os + _ln_rp * %d) %% 16777216
        local _k1v, _k2v, _k3v, _k4v = _gk1(), _gk2(), _gk3(), _gk4()
        local _k4_24, _k4_16 = _band(_k4v, 16777215), _band(_k4v, 65535)
        local _pseed = _bxor((_ss * %d + _os * %d + %d) %% 4294967296, _k1v)
        local _cs0, _cs1, _cs2, _cs3 = _arx(_k1v, _k2v, _k3v, _k4v, _ss * 257 + _os)
        _cs0, _cs1, _cs2, _cs3 = _arx(_cs0, _cs1, _cs2, _cs3, _pseed)
        local _krem, _kw, _sctr = 0, 0, 0
        local function _rb()
            if _pos > _end then _bad = true; return 0 end
            if _krem == 0 then
                _sctr = _sctr + 1
                _cs0, _cs1, _cs2, _cs3 = _arx(_cs0, _cs1, _cs2, _cs3, _sctr)
                _kw = _bxor((_cs0 + _cs2) %% 4294967296, _bxor(_cs1, _rshift(_cs3, 9)))
                _krem = 4
            end
            local _kb = _kw %% 256; _kw = (_kw - _kb) / 256; _krem = _krem - 1
            local _b = %s; _pos = _pos + 1
            return _bxor(_b, _kb)
        end
        local function _ru16()
            local _b0, _b1 = _rb(), _rb()
            return _b0 + _b1 * 256
        end
        local function _ru32()
            local _b0, _b1, _b2, _b3 = _rb(), _rb(), _rb(), _rb()
            return _b0 + _b1 * 256 + _b2 * 65536 + _b3 * 16777216
        end
        local function _rf64()
            local _b0, _b1, _b2, _b3 = _rb(), _rb(), _rb(), _rb()
            local _b4, _b5, _b6, _b7 = _rb(), _rb(), _rb(), _rb()
            local _sg = (_b7 >= 128) and -1 or 1
            local _ex = (_b7 %% 128) * 16 + _rshift(_b6, 4)
            local _mh = (_b6 %% 16) * 65536 + _b5 * 256 + _b4
            local _ml = _b3 * 16777216 + _b2 * 65536 + _b1 * 256 + _b0
            if _ex == 0 then
                if _mh == 0 and _ml == 0 then return _sg * 0 end
                return _sg * ((_mh * 4294967296 + _ml) * (2 ^ -52)) * (2 ^ -1022)
            elseif _ex == 2047 then
                if _mh == 0 and _ml == 0 then return _sg * (1 / 0) end
                return 0 / 0
            end
            return _sg * (1 + (_mh * 4294967296 + _ml) * (2 ^ -52)) * (2 ^ (_ex - 1023))
        end
        local function _rv()
            local _r, _m = 0, 1
            for _step = 1, 5 do
                local _b = _rb()
                if _bad then return 0 end
                if _b < 128 then return _r + _b * _m end
                _r = _r + (_b - 128) * _m; _m = _m * 128
            end
            _bad = true; return 0
        end
        local _p, _rs = {{}}, 0x%X
        while _rs ~= 0 do
__RPROTO_SECTIONS__
        end
        if _bad then return nil end
        return _p
    end
    local function _mat(_desc) return _rproto(_desc[1], _desc[2], _desc[3], _desc[4], _desc[5]) end
    local _root = _rproto(1, _blen, _init_ss, _init_os, nil)
    if not _root then return end
    local _Information = {{ _root, _gk1, _gk2, _gk3, _gk4, _hsalt, _mat }}
    _root = nil
    __VM_RUNTIME_BODY__
end
]=],
                    cfg.km1, cfg.km2, cfg.km3, cfg.km4,
                    cfg.km1, cfg.km2, cfg.km3, cfg.km4,
                    cfg.base_ss24, cfg.base_os24,
                    cfg.ps_arx1, cfg.ps_arx2,
                    lnDef, cfg.rp_lmul1, cfg.rp_lmul2,
                    cfg.ps_m1, cfg.ps_m2, cfg.ps_inc,
                    readBlobByte, rpSt[cfg.sec_order[1]]
                )

                unpackAndRunSrc = unpackAndRunSrc:gsub("__RPROTO_SECTIONS__", function() return rprotoCffBody end)
                rawRt = rawRt:gsub("__PROTOTYPES__", "_Information")
                unpackAndRunSrc = unpackAndRunSrc:gsub("__VM_RUNTIME_BODY__", function() return rawRt end)

                local rtAst = Parser:new({{ LuaVersion = "Lua51" }}):parse(unpackAndRunSrc, "vm_rt")
                analyzeBindings(rtAst)
                if type(NameGenerators.MangledShuffled.prepare) == "function" then
                    NameGenerators.MangledShuffled.prepare(rtAst)
                end
                renameVariables(rtAst, {{
                    Keywords = Enums.Conventions.LuaU.Keywords,
                    generateName = NameGenerators.MangledShuffled.generateName,
                    prefix = "",
                }})
                local minifiedRt = Unparser:new({{ LuaVersion = "LuaU", PrettyPrint = false }}):unparse(rtAst)
                minifiedRt = minifiedRt:gsub("^%s*return%s+", ""):gsub("[\\r\\n]+", " ")
                return hex, minifiedRt, totalInsns, totalConsts, totalProtos
            end
            """
        )
        self._compile_s2_fn = self.rt.eval("compileStage2Vmify")
        self._parse_luau_fn = self.rt.eval(
            """
            function(code, filename)
                local ast = Parser:new({ LuaVersion = "LuaU" }):parse(code, filename or "chunk")
                local max_scope_locals = 0
                visitast(ast, function(node)
                    if node.body and node.body.scope and node.body.scope.variables then
                        local n = #node.body.scope.variables
                        if n > max_scope_locals then max_scope_locals = n end
                    end
                end, nil)
                return #ast.body.statements, max_scope_locals
            end
            """
        )

    def compile_stage2_vmify(
        self,
        code: str,
        filename: str,
        seed: int,
        s2_cfg: Dict[str, object],
    ) -> Tuple[bytes, str, int, int, int]:
        lua_cfg = self.rt.table_from(s2_cfg)
        lua_cfg.sec_order = self.rt.table_from(s2_cfg["sec_order"])
        lua_cfg.rp_states = self.rt.table_from(s2_cfg["rp_states"])
        lua_cfg.rp_branch_order = self.rt.table_from(s2_cfg["rp_branch_order"])
        res = self._compile_s2_fn(code, filename, seed, lua_cfg)
        return bytes.fromhex(res[0]), str(res[1]), int(res[2]), int(res[3]), int(res[4])

    def verify_luau_syntax(self, code: str, filename: str) -> Tuple[int, int]:
        res = self._parse_luau_fn(code, filename)
        if isinstance(res, tuple):
            return int(res[0]), int(res[1])
        return int(res), 0


LUA_RESERVED_KEYWORDS: Set[str] = {
    "and", "break", "do", "else", "elseif", "end", "false", "for",
    "function", "if", "in", "local", "nil", "not", "or", "repeat",
    "return", "then", "true", "until", "while", "continue",
    "_G", "_ENV", "bit32", "buffer", "debug", "string", "table", "math",
    "coroutine", "os", "task", "game", "workspace", "Enum", "Vector3", "UDim2",
}


class IdentifierGenerator:
    def __init__(self, rng: random.Random) -> None:
        self._rng = rng
        self._used: Set[str] = set(LUA_RESERVED_KEYWORDS)
        self._map: Dict[str, str] = {}
        self._first = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_"
        self._rest = self._first + "0123456789"

    def alloc(self) -> str:
        while True:
            ln = self._rng.randint(2, 4)
            cand = self._rng.choice(self._first) + "".join(
                self._rng.choice(self._rest) for _ in range(ln - 1)
            )
            if cand not in self._used:
                self._used.add(cand)
                return cand

    def __getitem__(self, key: str) -> str:
        if key not in self._map:
            self._map[key] = self.alloc()
        return self._map[key]


# =============================================================================
# Core v9.0 Dual-VM Polymorphic Compiler
# =============================================================================
def compile_polymorphic_vm(
    clean_source: str,
    rel_path: str = "chunk.lua",
    bridge: Optional[PrometheusBridge] = None,
    file_seed: Optional[int] = None,
    target: str = "luau",
    game_ids: Optional[Tuple[int, int]] = None,
    dom_profile_1: Optional[Tuple[int, Sequence[Tuple[str, str]]]] = None,
    dom_profile_2: Optional[Tuple[int, Sequence[Tuple[str, str]]]] = None,
    remote_key_url: Optional[str] = None,
    remote_key_shard: int = 0,
    obfuscate_module_ids: bool = True,
) -> str:
    """
    Compiles `clean_source` into a single-line v9.0 Dual-VM obfuscated Luau/Lua51 chunk.
    - When `game_ids`, `dom_profile_*`, and `remote_key_url` are omitted (`None`), emits
      Universal Luau / Lua5.1 output (runs in any Luau or Roblox environment while keeping
      full 128-bit ARX anti-tamper/anti-hook sponge + Stage-1/Stage-2 VM protection).
    - When `game_ids` / `dom_profile_*` / `remote_key_url` are provided, binds decryption
      cryptographically to the target Roblox Universe `GameId`(s), `k-of-n` Lagrange Quorum
      DOM anchors, and/or ephemeral Feistel Cloudflare Worker key shard.
    """
    if bridge is None:
        bridge = PrometheusBridge()
    if file_seed is None:
        file_seed = int.from_bytes(os.urandom(8), "little")
    rng = random.Random(file_seed)
    is_luau = target == "luau"
    lock_roblox = is_luau and bool(game_ids or dom_profile_1 or remote_key_url)

    def rand_safe(lo: int, hi: int) -> int:
        while True:
            v = rng.randint(lo, hi)
            if v not in FORBIDDEN_MAGIC_NUMS:
                return v

    if obfuscate_module_ids and clean_source.startswith("local __modules = {"):
        clean_source = obfuscate_bundled_module_keys(clean_source, rng)

    iv0 = rand_safe(100_000_001, 0x7EFFFFFF)
    iv1 = rand_safe(100_000_001, 0x7EFFFFFF)
    iv2 = rand_safe(100_000_001, 0x7EFFFFFF)
    iv3 = rand_safe(100_000_001, 0x7EFFFFFF)
    sp_m1 = rng.randint(275_001, 485_000) * 4 + 1
    sp_m2 = rng.randint(275_001, 485_000) * 4 + 1
    s1_m1 = rng.randint(275_001, 485_000) * 4 + 1
    s1_m2 = rng.randint(275_001, 485_000) * 4 + 1
    s1_nonce = rand_safe(100_000_001, 0x7EFFFFFF)
    dom_arx1 = rng.randint(275_001, 485_000) * 4 + 1
    dom_arx2 = rng.randint(275_001, 485_000) * 4 + 1
    rem_shard32 = (remote_key_shard & 0xFFFFFFFF) if (lock_roblox and remote_key_url) else 0

    while True:
        mt_lock = rand_safe(201, 8999)
        mt_idx_m = rand_safe(7, 43)
        mt_idx_a = rand_safe(11, 89)
        mt_new_a = rand_safe(19, 97)
        mt_raw_v = rand_safe(23, 131)
        mt_w1 = rand_safe(5, 31); mt_w2 = rand_safe(11, 67)
        mt_w3 = rand_safe(37, 149); mt_w4 = rand_safe(13, 61)
        behav = (5 * mt_idx_m + mt_idx_a) * mt_w1 + mt_raw_v * mt_w2 + mt_w3 + mt_lock + 5 * mt_w4
        if behav not in FORBIDDEN_MAGIC_NUMS:
            break

    while True:
        can_w1 = rng.randint(7, 47); can_w2 = rng.randint(9, 43); can_w3 = rng.randint(3, 31)
        can_val = 1 * can_w1 + 2 * can_w2 + can_w3
        if can_val not in FORBIDDEN_MAGIC_NUMS and can_val != 42 and can_val >= 28:
            break
    can_l51_adj = can_val - 76 - 11
    can_dump_adj = can_val - 27

    while True:
        cf_w1 = rand_safe(131, 389); cf_w2 = rng.randint(3, 19)
        cf_w3 = rng.randint(17, 59); cf_w4 = rng.randint(5, 29)
        w_cclosure = 91 * cf_w1 + 67 * cf_w2 + 4 + cf_w4
        if w_cclosure not in FORBIDDEN_MAGIC_NUMS:
            break
    cf_dump_q, cf_dump_r = divmod(w_cclosure, 27)

    st_w1 = rand_safe(13, 67); st_w2 = rand_safe(19, 83)
    st_w3 = rand_safe(23, 97); st_w4 = rand_safe(29, 107)
    stack_val = (st_w1 + st_w2 + st_w3 + st_w4) if is_luau else 0
    can_mul = rand_safe(131, 509); stack_mul = rand_safe(137, 499)
    sp_idx_m1 = rand_safe(41, 199); sp_idx_m2 = rand_safe(3001, 14999)

    bv_a = rand_safe(10_001, 60_000); bv_b = rand_safe(10_001, 60_000)
    bv_c1 = rng.randint(65, 90); bv_c2 = rng.randint(97, 122)
    bv_buf_u32 = rand_safe(0x1020304, 0x7EFFFFFF)
    beh_expected = (
        ((bv_a ^ bv_b) * 17) + ((bv_a & bv_b) * 31)
        + (((bv_a << 5) & 0xFFFFFFFF) % 65521) + ((bv_b >> 3) * 13)
        + bv_c2 * 257 + 4 * 1021 + 19 * 521 + 247 * 131 + 3 * 4099
        + (bv_buf_u32 if is_luau else 0)
    ) % 4294967296
    rem_local_fallback = (beh_expected ^ ((can_val * 65537 + behav * 257) % 4294967296)) & 0xFFFFFFFF
    rem_local_rot = ((rem_local_fallback >> 7) | ((rem_local_fallback << 25) & 0xFFFFFFFF)) & 0xFFFFFFFF
    eff_rem32 = (remote_key_shard & 0xFFFFFFFF) if (lock_roblox and remote_key_url) else (rem_local_fallback if lock_roblox else 0)
    eff_rem_rot = ((eff_rem32 >> 7) | ((eff_rem32 << 25) & 0xFFFFFFFF)) & 0xFFFFFFFF
    inv_mul1 = rng.randint(37, 251) * 2 + 1
    inv_mul2 = rng.randint(19, 241) * 2 + 1

    dom_m1 = rand_safe(1009, 65521)
    dom_m2 = rand_safe(1009, 65521)
    dom_primes = (PRIME_P, PRIME_P2, PRIME_P3)

    g_shifts = rng.choice(MARSAGLIA_TRIPLES)
    g_lcg_m = rng.randint(275_001, 480_000) * 4 + 1
    g_lcg_c = rng.randint(250_000_001, 650_000_000) * 2 + 1
    g_salts: List[int] = []
    g_nzs: List[int] = []
    g_poly_coeffs: List[Tuple[int, int, int]] = []
    g_env_shares: List[int] = []

    target_g1 = game_ids[0] if game_ids else 0
    target_g2 = game_ids[1] if (game_ids and len(game_ids) > 1) else target_g1
    has_dom1 = lock_roblox and dom_profile_1 is not None and len(dom_profile_1[1]) >= 2
    has_dom2 = lock_roblox and dom_profile_2 is not None and len(dom_profile_2[1]) >= 2 and target_g2 != target_g1

    dom_sec_1 = [rand_safe(1_000_001, pr - 2) if has_dom1 else 0 for pr in dom_primes]
    dom_sec_2 = []
    for m_idx, pr in enumerate(dom_primes):
        if has_dom2:
            sv = rand_safe(1_000_001, pr - 2)
            while sv == dom_sec_1[m_idx]:
                sv = rand_safe(1_000_001, pr - 2)
            dom_sec_2.append(sv)
        else:
            dom_sec_2.append(dom_sec_1[m_idx])

    dom1_shares_3: List[List[int]] = [[], [], []]
    dom2_shares_3: List[List[int]] = [[], [], []]
    if has_dom1 and dom_profile_1 is not None:
        thr1, entries1 = dom_profile_1
        names1 = [nm for _, nm in entries1]
        for m_idx, pr in enumerate(dom_primes):
            dom1_shares_3[m_idx] = generate_quorum_dom_shares(
                secret=dom_sec_1[m_idx], names=names1, threshold=thr1,
                dom_m1=dom_m1 + m_idx * 17, dom_m2=dom_m2 + m_idx * 29,
                id_offset=0, rb_sig=EXPECTED_RB_SIG,
                forbidden_vals=(dom_sec_2[m_idx],) if has_dom2 else (),
                rng=rng, prime=pr,
            )
    if has_dom2 and dom_profile_2 is not None:
        thr2, entries2 = dom_profile_2
        names2 = [nm for _, nm in entries2]
        for m_idx, pr in enumerate(dom_primes):
            dom2_shares_3[m_idx] = generate_quorum_dom_shares(
                secret=dom_sec_2[m_idx], names=names2, threshold=thr2,
                dom_m1=dom_m1 + m_idx * 17, dom_m2=dom_m2 + m_idx * 29,
                id_offset=8, rb_sig=EXPECTED_RB_SIG,
                forbidden_vals=(dom_sec_1[m_idx],),
                rng=rng, prime=pr,
            )

    if lock_roblox:
        dmix_1 = [
            (EXPECTED_RB_SIG ^ dom_sec_1[0] ^ eff_rem32) & 0xFFFFFFFF,
            (EXPECTED_RB_SIG ^ dom_sec_1[1] ^ eff_rem_rot) & 0xFFFFFFFF,
            (EXPECTED_RB_SIG ^ ((dom_sec_1[0] * 257 + eff_rem32) % 4294967296) ^ dom_sec_1[2]) & 0xFFFFFFFF,
            (EXPECTED_RB_SIG ^ ((dom_sec_1[1] * 521 + dom_sec_1[2]) % 4294967296) ^ eff_rem32) & 0xFFFFFFFF,
        ]
        dmix_2 = [
            (EXPECTED_RB_SIG ^ dom_sec_2[0] ^ eff_rem32) & 0xFFFFFFFF,
            (EXPECTED_RB_SIG ^ dom_sec_2[1] ^ eff_rem_rot) & 0xFFFFFFFF,
            (EXPECTED_RB_SIG ^ ((dom_sec_2[0] * 257 + eff_rem32) % 4294967296) ^ dom_sec_2[2]) & 0xFFFFFFFF,
            (EXPECTED_RB_SIG ^ ((dom_sec_2[1] * 521 + dom_sec_2[2]) % 4294967296) ^ eff_rem32) & 0xFFFFFFFF,
        ]
        unil_dmix = [rem_local_fallback, rem_local_rot, rem_local_fallback, rem_local_fallback]
        eff_gid_mode = bool(game_ids)
        for j_idx, pr in enumerate(GAME_PRIMES):
            gnz = rand_safe(100_000_001, 0x7EFFFFFF)
            while True:
                gs = rand_safe(100_001, 0x7EFFFFFF)
                if gs in g_salts:
                    continue
                u1 = hash_game_u(target_g1 if eff_gid_mode else 0, dmix_1[j_idx], gs, g_shifts, g_lcg_m, g_lcg_c, pr, gh_nz=gnz)
                u2 = hash_game_u(target_g2 if eff_gid_mode else 0, dmix_2[j_idx], gs, g_shifts, g_lcg_m, g_lcg_c, pr, gh_nz=gnz)
                unil = hash_game_u(0, unil_dmix[j_idx], gs, g_shifts, g_lcg_m, g_lcg_c, pr, gh_nz=gnz)
                if unil not in (u1, u2) and (u1 == u2 or u1 != u2):
                    break
            g_salts.append(gs); g_nzs.append(gnz)
            kj = rand_safe(1_000_001, pr - 2)
            pa = rand_safe(1_000_001, pr - 2)
            c2 = pa % pr
            c1 = (-pa * (u1 + u2)) % pr
            c0 = (pa * u1 * u2 + kj) % pr
            g_poly_coeffs.append((c2, c1, c0))
            g_env_shares.append(kj)
    else:
        for pr in GAME_PRIMES:
            g_env_shares.append(rand_safe(1_000_001, pr - 2))

    s2_seed = (file_seed & 0x7FFFFFFF) or 1337
    init_k1 = rng.randint(1, 0xFFFFFFFF); init_k2 = rng.randint(1, 0xFFFFFFFF)
    init_k3 = rng.randint(1, 0xFFFFFFFF); init_k4 = rng.randint(1, 0xFFFFFFFF)
    sec_order = [1, 2, 3, 4, 5, 6, 7]; rng.shuffle(sec_order)
    s2_hex_pool = [s for s in rng.sample(range(0x1021, 0xFEEE), 20) if s not in FORBIDDEN_MAGIC_NUMS]
    rp_states = s2_hex_pool[:8]
    rp_branch_order = [1, 2, 3, 4, 5, 6, 7, 8]; rng.shuffle(rp_branch_order)
    loop_states = s2_hex_pool[8:12]
    const_tags = rng.sample(range(1, 251), 8)
    s2_shifts = rng.choice(MARSAGLIA_TRIPLES)
    perm_shifts = rng.choice(MARSAGLIA_TRIPLES)

    s2_cfg: Dict[str, object] = {
        "is_luau": is_luau, "k1": init_k1, "k2": init_k2, "k3": init_k3, "k4": init_k4,
        "km1": rng.randint(1, 0xFFFFFFFF), "km2": rng.randint(1, 0xFFFFFFFF),
        "km3": rng.randint(1, 0xFFFFFFFF), "km4": rng.randint(1, 0xFFFFFFFF),
        "ps_arx1": rng.randint(275_001, 485_000) * 4 + 1, "ps_arx2": rng.randint(275_001, 485_000) * 4 + 1,
        "ps_m1": rng.randint(100_001, 450_000) * 2 + 1, "ps_m2": rng.randint(100_001, 450_000) * 2 + 1,
        "ps_inc": rng.randint(100_000_001, 450_000_000) * 2 + 1,
        "jk_m1": rng.randint(19, 123) * 2 + 1, "jk_inc": rand_safe(1025, 65000), "jk_nz": rand_safe(1025, 65000),
        "rp_states": rp_states, "rp_branch_order": rp_branch_order,
        "st_fetch": loop_states[0], "st_disp_lo": loop_states[1], "st_disp_hi": loop_states[2], "st_exec": loop_states[3],
        "sh1": s2_shifts[0], "sh2": s2_shifts[1], "sh3": s2_shifts[2],
        "lcg_mul": rng.randint(275_001, 485_000) * 4 + 1, "lcg_inc": rng.randint(250_000_001, 700_000_000) * 2 + 1,
        "psh1": perm_shifts[0], "psh2": perm_shifts[1], "psh3": perm_shifts[2],
        "plcg_m": rng.randint(275_001, 485_000) * 4 + 1, "plcg_c": rng.randint(250_000_001, 700_000_000) * 2 + 1,
        "perm_m1": rng.randint(100_001, 450_000) * 2 + 1, "perm_nz": rng.randint(100_000_001, 450_000_000) * 2 + 1,
        "inv_lmul": rand_safe(150_001, 950_000), "rp_lmul1": rand_safe(50_001, 650_000), "rp_lmul2": rand_safe(50_001, 650_000),
        "q_m1": rng.randint(60_001, 480_000) * 2 + 1, "q_m2": rng.randint(60_001, 480_000) * 2 + 1,
        "q_ml": rng.randint(150_001, 850_000) * 2 + 1, "q_mix": rng.randint(150_001, 850_000) * 2 + 1,
        "tag_m1": rng.randint(100_001, 420_000) * 2 + 1, "tag_m2": rng.randint(100_001, 420_000) * 2 + 1,
        "tag_m3": rng.randint(10_001, 85_000) * 2 + 1, "tag_inc": rng.randint(100_000_001, 450_000_000) * 2 + 1,
        "base_ss24": rand_safe(100_000, 15_500_000), "base_os24": rand_safe(100_000, 15_500_000),
        "num_m1": rng.randint(35, 125) * 2 + 1, "num_m2": rng.randint(11, 99) * 2 + 1,
        "st_m1": rng.randint(25_000, 92_000) * 2 + 1, "st_m2": rng.randint(25_000, 92_000) * 2 + 1,
        "st_m3": rng.randint(50_000, 420_000) * 2 + 1, "st_inc": rng.randint(50_000_001, 420_000_000) * 2 + 1,
        "st_nz": rng.randint(50_000_001, 420_000_000) * 2 + 1,
        "op_m1": rng.randint(17, 123) * 2 + 1, "mode_m1": rng.randint(17, 123) * 2 + 1,
        "ch_m1": rng.randint(19, 121) * 2 + 1, "ch_m2": rng.randint(11, 97) * 2 + 1, "ch_a1": rng.randint(5, 95),
        "ch_m3": rng.randint(19, 121) * 2 + 1, "ch_m4": rng.randint(11, 97) * 2 + 1, "ch_a2": rng.randint(5, 95),
        "ik_m1": rng.randint(19, 123) * 2 + 1, "ik_m2": rng.randint(19, 123) * 2 + 1, "ik_nz": rand_safe(1025, 65000),
        "pc_mul": rng.randint(131, 1999) * 2 + 1, "sec_order": sec_order,
        "t_false": const_tags[0], "t_true": const_tags[1], "t_pint": const_tags[2],
        "t_nint": const_tags[3], "t_float": const_tags[4], "t_str": const_tags[5],
        "t_sstr": const_tags[6], "t_ref": const_tags[7],
    }

    stage2_blob, minified_rt, _, _, _ = bridge.compile_stage2_vmify(clean_source, rel_path, s2_seed, s2_cfg)
    uses_err = "__UPV_ERR__" in minified_rt
    num_sponge_funcs = (25 if uses_err else 24) if is_luau else (15 if uses_err else 14)

    g_tuple = (g_env_shares[0], g_env_shares[1], g_env_shares[2], g_env_shares[3])
    pre_game_s, untampered_key4 = compute_untampered_sponge128(
        iv0=iv0, iv1=iv1, iv2=iv2, iv3=iv3, num_funcs=num_sponge_funcs,
        behav=behav, can_val=can_val, can_mul=can_mul, stack_val=stack_val, stack_mul=stack_mul,
        beh_vec=beh_expected, w_cclosure=w_cclosure, sp_m1=sp_m1, sp_m2=sp_m2,
        sp_idx_m1=sp_idx_m1, sp_idx_m2=sp_idx_m2, g_shares=g_tuple,
    )
    k0_u, k1_u, k2_u, k3_u = untampered_key4

    enc_dom1, mac_dom1 = ([], 1)
    enc_dom2, mac_dom2 = ([], 2)
    if has_dom1 and dom_profile_1 is not None:
        enc_dom1, mac_dom1 = encrypt_game_dom_blob(
            dom_profile_1[1], target_g1, EXPECTED_RB_SIG, (pre_game_s[0] ^ pre_game_s[1]) & 0xFFFFFFFF, dom_arx1, dom_arx2
        )
    if has_dom2 and dom_profile_2 is not None:
        enc_dom2, mac_dom2 = encrypt_game_dom_blob(
            dom_profile_2[1], target_g2, EXPECTED_RB_SIG, (pre_game_s[2] ^ pre_game_s[3]) & 0xFFFFFFFF, dom_arx1, dom_arx2
        )

    gm_mix = arx128_step(g_tuple[0], g_tuple[1], g_tuple[2], g_tuple[3], 0x5851F42D, sp_m1, sp_m2)

    raw_probe_bytes = ("\0".join(PROBE_SYMBOLS) + "\0").encode("utf-8")
    probe_xor = rng.randint(17, 251)
    probe_step = rng.randint(3, 125) * 2 + 1
    enc_probe_nums = [((b ^ probe_xor) + (i + 1) * probe_step) & 0xFF for i, b in enumerate(raw_probe_bytes)]

    alpha85_list = rng.sample(list(BASE85_SAFE_ASCII_POOL), 85)
    rng.shuffle(alpha85_list)
    alpha85 = "".join(alpha85_list)
    alpha_mul = rng.randint(3, 251); alpha_add = rng.randint(7, 249)
    enc_alpha_nums = [(ord(ch) + (i + 1) * alpha_mul + alpha_add) & 0xFF for i, ch in enumerate(alpha85)]

    s1_op_names = ["OP_INIT", "OP_FOLD_MAC", "OP_MBA", "OP_MIX", "OP_ROT_MIX", "OP_SLICE_CRC", "OP_XOR_PAIR", "OP_EXTRACT", "OP_EXEC", "OP_RET"]
    s1_op_pool = list(range(1, len(s1_op_names) + 1)); rng.shuffle(s1_op_pool)
    s1_op_ids: Dict[str, int] = dict(zip(s1_op_names, s1_op_pool))

    s1_perm = list(range(256))
    ps0, ps1, ps2, ps3 = k0_u, k1_u, k2_u, k3_u
    for idx_p in range(255, 0, -1):
        ps0, ps1, ps2, ps3 = arx128_step(ps0, ps1, ps2, ps3, idx_p, s1_m1, s1_m2)
        sw_p = ps0 % (idx_p + 1)
        s1_perm[idx_p], s1_perm[sw_p] = s1_perm[sw_p], s1_perm[idx_p]
    inv_s1_perm = [0] * 256
    for raw_b, mapped_b in enumerate(s1_perm):
        inv_s1_perm[mapped_b] = raw_b

    s1_slots = [1, 2, 3, 4, 5, 6]; rng.shuffle(s1_slots)
    slot_op, slot_a, slot_b, slot_c, slot_d, slot_guard = s1_slots
    drawn_regs = list(range(1, 11)); rng.shuffle(drawn_regs)
    reg_k1, reg_k2, reg_k3, reg_k4, reg_mba, reg_mix, reg_s2_arr, reg_exec_res, reg_tmp, reg_fnv = drawn_regs

    s2_len = len(stage2_blob)
    num_crc_ranges = rng.randint(4, 6) if s2_len >= 64 else 3
    range_bounds: List[Tuple[int, int]] = []
    step_sz = max(1, (s2_len + num_crc_ranges - 1) // num_crc_ranges)
    for r_start in range(0, s2_len, step_sz):
        range_bounds.append((r_start, min(s2_len, r_start + step_sz)))
    range_order = list(range(len(range_bounds))); rng.shuffle(range_order)

    skeleton_count = 8 + 2 * len(range_order)
    planned_s1_count = rng.randint(max(21, skeleton_count + 1), max(skeleton_count + 3, 29))
    extra_mix_budget = planned_s1_count - skeleton_count
    s2_lua_start = 7 + planned_s1_count * 24
    mac_tag32 = compute_payload_mac32(stage2_blob, untampered_key4, planned_s1_count)

    s1_fnv_init = rand_safe(100_000_001, 0x7EFFFFFF)
    s1_fnv_mul = rng.randint(275_001, 480_000) * 4 + 1
    s1_fnv_inc = rng.randint(50_000_001, 350_000_000) * 2 + 1
    s1_mac_mul = rng.randint(275_001, 480_000) * 4 + 1
    s1_state_mul = rng.randint(275_001, 480_000) * 4 + 1
    s1_mix_mul = rng.randint(275_001, 480_000) * 4 + 1

    def slice_hash32(segment: bytes) -> int:
        crc = s1_fnv_init
        for b in segment:
            crc = (((crc ^ b) * s1_fnv_mul) + s1_fnv_inc) & 0xFFFFFFFF
        return crc

    s1_insns: List[List[int]] = []
    sim_regs: Dict[int, int] = {}

    def emit_s1(op_name: str, a: int, b: int, c: int, d: int) -> None:
        pre_roll = sim_regs.get(reg_k1, 0) & 0xFF
        arr = [0] * 6
        guard_val = rand_safe(300, 65000)
        arr[slot_guard - 1] = guard_val
        arr[slot_op - 1] = inv_s1_perm[s1_op_ids[op_name]] ^ ((guard_val + pre_roll) & 0xFF)
        arr[slot_a - 1] = a & 0xFFFFFFFF; arr[slot_b - 1] = b & 0xFFFFFFFF
        arr[slot_c - 1] = c & 0xFFFFFFFF; arr[slot_d - 1] = d & 0xFFFFFFFF
        s1_insns.append(arr)
        A, B, C, D = arr[slot_a - 1], arr[slot_b - 1], arr[slot_c - 1], arr[slot_d - 1]
        if op_name == "OP_INIT":
            sim_regs[A] = B; sim_regs[C] = D
        elif op_name == "OP_FOLD_MAC":
            sim_regs[A] = (sim_regs[A] ^ (mac_tag32 ^ B)) & 0xFFFFFFFF
            sim_regs[C] = (sim_regs[C] ^ ((mac_tag32 * s1_mac_mul + D) & 0xFFFFFFFF)) & 0xFFFFFFFF
        elif op_name == "OP_MBA":
            m = ((B + C) - 2 * (B & C)) & 0xFFFFFFFF
            sim_regs[A] = (m ^ D ^ sim_regs[reg_k2]) & 0xFFFFFFFF
        elif op_name == "OP_MIX":
            sim_regs[A] = (B * s1_mix_mul + C + D) & 0xFFFFFFFF
        elif op_name == "OP_ROT_MIX":
            v = ((sim_regs[B] * s1_mix_mul + C) & 0xFFFFFFFF) ^ ((sim_regs[D] >> 7) | ((sim_regs[D] << 25) & 0xFFFFFFFF))
            sim_regs[A] = (sim_regs[A] ^ v) & 0xFFFFFFFF
        elif op_name == "OP_SLICE_CRC":
            crc = slice_hash32(stage2_blob[A - s2_lua_start : B - s2_lua_start + 1])
            nk = (((sim_regs[reg_k1] * s1_state_mul + sim_regs[D]) & 0xFFFFFFFF) ^ ((crc + C) & 0xFFFFFFFF)) & 0xFFFFFFFF
            ok1, ok2, ok3, ok4 = sim_regs[reg_k1], sim_regs[reg_k2], sim_regs[reg_k3], sim_regs[reg_k4]
            sim_regs[reg_k1] = (ok2 ^ ((crc >> 3) & 0xFFFFFFFF)) & 0xFFFFFFFF
            sim_regs[reg_k2] = (ok3 ^ C) & 0xFFFFFFFF
            sim_regs[reg_k3] = (ok4 ^ ((nk << 5) & 0xFFFFFFFF)) & 0xFFFFFFFF
            sim_regs[reg_k4] = nk
        elif op_name == "OP_XOR_PAIR":
            sim_regs[A] = (sim_regs[A] ^ B) & 0xFFFFFFFF
            sim_regs[C] = (sim_regs[C] ^ D) & 0xFFFFFFFF

    extra_per_slot = [0] * (len(range_order) + 1)
    for _ in range(extra_mix_budget):
        extra_per_slot[rng.randint(0, len(range_order))] += 1

    def emit_random_mix() -> None:
        if rng.randint(0, 1) == 0:
            emit_s1("OP_MIX", reg_mix, rand_safe(500, 900_000), rand_safe(500, 900_000), rand_safe(1, 65000))
        else:
            ks = [reg_k1, reg_k2, reg_k3, reg_k4]
            emit_s1("OP_ROT_MIX", rng.choice(ks), rng.choice(ks), rand_safe(1001, 50_000_000), rng.choice(ks))

    emit_s1("OP_INIT", reg_k1, rand_safe(10_000, 0x7EFFFFFF), reg_k2, rand_safe(10_000, 0x7EFFFFFF))
    emit_s1("OP_INIT", reg_k3, rand_safe(10_000, 0x7EFFFFFF), reg_k4, rand_safe(10_000, 0x7EFFFFFF))
    emit_s1("OP_INIT", reg_fnv, s1_fnv_init, reg_tmp, rand_safe(100, 99999))
    emit_s1("OP_FOLD_MAC", reg_k1, rand_safe(10_000, 0x7EFFFFFF), reg_k3, rand_safe(10_000, 0x7EFFFFFF))
    for _ in range(extra_per_slot[0]):
        emit_random_mix()
    for step_idx, r_idx in enumerate(range_order):
        r_start, r_end = range_bounds[r_idx]
        emit_s1("OP_MBA", reg_mba, rand_safe(20_000, 0x3FFFFFFF), rand_safe(20_000, 0x3FFFFFFF), rand_safe(20_000, 0x3FFFFFFF))
        emit_s1("OP_SLICE_CRC", s2_lua_start + r_start, s2_lua_start + r_end - 1, rand_safe(10_000, 0x3FFFFFFF), reg_mba)
        for _ in range(extra_per_slot[step_idx + 1]):
            emit_random_mix()

    mask_k1 = (sim_regs[reg_k1] ^ init_k1 ^ gm_mix[0]) & 0xFFFFFFFF
    mask_k2 = (sim_regs[reg_k2] ^ init_k2 ^ gm_mix[1]) & 0xFFFFFFFF
    emit_s1("OP_XOR_PAIR", reg_k1, mask_k1, reg_k2, mask_k2)
    mask_k3 = (sim_regs[reg_k3] ^ init_k3 ^ gm_mix[2]) & 0xFFFFFFFF
    mask_k4 = (sim_regs[reg_k4] ^ init_k4 ^ gm_mix[3]) & 0xFFFFFFFF
    emit_s1("OP_EXTRACT", reg_s2_arr, s2_lua_start, s2_len, 0)
    emit_s1("OP_EXEC", reg_exec_res, reg_s2_arr, mask_k3, mask_k4)
    emit_s1("OP_RET", reg_exec_res, 0, 0, 0)

    inner_buf = bytearray()
    inner_buf.extend(struct.pack("<H", (len(s1_insns) ^ (k3_u & 0xFFFF)) & 0xFFFF))
    for ins in s1_insns:
        inner_buf.extend(struct.pack("<6I", *ins))
    inner_buf.extend(struct.pack("<I", (s2_len ^ k1_u) & 0xFFFFFFFF))
    inner_buf.extend(stage2_blob)
    pad_len = rng.randint(16, 56)
    inner_buf.extend(bytes(rng.randint(0, 255) for _ in range(pad_len)))
    inner_buf.extend(struct.pack("<I", mac_tag32))
    rem4 = len(inner_buf) % 4
    if rem4:
        inner_buf[-4:-4] = bytes(rng.randint(0, 255) for _ in range(4 - rem4))
    raw_total_len = len(inner_buf)
    unified_plaintext = struct.pack("<I", (raw_total_len ^ k2_u) & 0xFFFFFFFF) + bytes(inner_buf)
    unified_ciphertext = encrypt_arx128_stream(unified_plaintext, untampered_key4, s1_nonce, mul_a=s1_m1, mul_b=s1_m2)
    unified_b85 = base85_encode(unified_ciphertext, alpha85)
    b85_slices = _slice_base85_random_segments(unified_b85, rng)

    n_slices = len(b85_slices)
    dyn_order = list(range(n_slices))
    sh_st = (k1_u ^ k3_u) & 0xFFFFFFFF or 0x5A17C3E9
    for idx_sl in range(n_slices - 1, 0, -1):
        sh_st = (sh_st * 1664525 + 1013904223) % 4294967296
        j_sl = sh_st % (idx_sl + 1)
        dyn_order[idx_sl], dyn_order[j_sl] = dyn_order[j_sl], dyn_order[idx_sl]
    stored_slices = [""] * n_slices
    for read_step, stored_pos in enumerate(dyn_order):
        stored_slices[stored_pos] = b85_slices[read_step]

    idgen = IdentifierGenerator(rng)
    L = idgen
    v_bxor, v_band, v_lshift, v_rshift = L.alloc(), L.alloc(), L.alloc(), L.alloc()
    v_byte, v_char, v_sub, v_gsub = L.alloc(), L.alloc(), L.alloc(), L.alloc()
    v_pcall, v_type, v_tonum, v_sel, v_unpack = L.alloc(), L.alloc(), L.alloc(), L.alloc(), L.alloc()
    v_dbginfo, v_isyield, v_mflr, v_err = L.alloc(), L.alloc(), L.alloc(), L.alloc()
    v_smt, v_gmt, v_rset, v_rget = L.alloc(), L.alloc(), L.alloc(), L.alloc()
    v_getfenv, v_setfenv, v_env = L.alloc(), L.alloc(), L.alloc()
    v_bcreate, v_bru8, v_bwu8, v_bru32 = L.alloc(), L.alloc(), L.alloc(), L.alloc()
    v_str_lib, v_tbl_lib, v_args = L.alloc(), L.alloc(), L.alloc()
    v_st, v_ctx, v_anchor = L.alloc(), L.alloc(), L.alloc()
    b_t1, b_t2, b_t3, b_t4, b_t5, b_t6, b_t7, b_t8 = (L.alloc() for _ in range(8))
    b_i, b_j, b_k, b_r = L.alloc(), L.alloc(), L.alloc(), L.alloc()

    upv_map = {
        "__UPV_TONUM__": v_tonum, "__UPV_SEL__": v_sel, "__UPV_MFLR__": v_mflr,
        "__UPV_ERR__": v_err, "__UPV_UNPACK__": v_unpack, "__UPV_GETFENV__": v_getfenv,
        "__UPV_SETFENV__": v_setfenv, "__UPV_ENV__": v_env, "__UPV_BCREATE__": v_bcreate,
        "__UPV_BRU8__": v_bru8, "__UPV_BWU8__": v_bwu8, "__UPV_BRU32__": v_bru32,
        "__UPV_CHAR__": v_char, "__UPV_TYPE__": v_type, "__UPV_DINFO__": v_dbginfo,
        "__UPV_SMT__": v_smt,
    }
    for ph, ov in upv_map.items():
        minified_rt = minified_rt.replace(ph, ov)

    ctx_keys = rng.sample([k for k in range(11, 990) if k not in FORBIDDEN_MAGIC_NUMS], 18)
    (k_k0, k_k1, k_k2, k_k3, k_plain, k_plen, k_s1code, k_reg, k_pc, k_vmfn, k_argc, k_insn, k_mac, k_gm0, k_gm1, k_gm2, k_gm3, k_inv) = ctx_keys
    cff_pool = [s for s in rng.sample(range(0x1021, 0xFEEE), 12) if s not in FORBIDDEN_MAGIC_NUMS]
    cff_probe, cff_b85_cfb, cff_unpack_s1, cff_s1_fetch, cff_s1_disp = cff_pool[:5]
    cff_decoys = cff_pool[5:8]

    if is_luau:
        iife_pairs = [
            (v_bxor, "bit32.bxor"), (v_band, "bit32.band"), (v_lshift, "bit32.lshift"), (v_rshift, "bit32.rshift"),
            (v_bcreate, "buffer.create"), (v_bru8, "buffer.readu8"), (v_bwu8, "buffer.writeu8"), (v_bru32, "buffer.readu32"),
            (v_byte, "string.byte"), (v_char, "string.char"), (v_sub, "string.sub"), (v_gsub, "string.gsub"),
            (v_pcall, "pcall"), (v_type, "type"), (v_tonum, "tonumber"), (v_sel, "select"), (v_unpack, "unpack or table.unpack"),
            (v_dbginfo, "debug and debug.info"), (v_isyield, "coroutine and coroutine.isyieldable"), (v_mflr, "math.floor"),
            (v_smt, "setmetatable"), (v_gmt, "getmetatable"), (v_rset, "rawset"), (v_rget, "rawget"),
            (v_env, "_ENV"), (v_str_lib, "string"), (v_tbl_lib, "table"), (v_args, "{...}"),
        ]
    else:
        iife_pairs = [
            (v_bxor, "bit32 and bit32.bxor"), (v_band, "bit32 and bit32.band"), (v_lshift, "bit32 and bit32.lshift"), (v_rshift, "bit32 and bit32.rshift"),
            (v_byte, "string.byte"), (v_char, "string.char"), (v_sub, "string.sub"), (v_gsub, "string.gsub"),
            (v_pcall, "pcall"), (v_type, "type"), (v_tonum, "tonumber"), (v_sel, "select"), (v_unpack, "unpack or table.unpack"),
            (v_dbginfo, "debug and debug.info"), (v_isyield, "coroutine and coroutine.isyieldable"), (v_mflr, "math and math.floor"),
            (v_smt, "setmetatable"), (v_gmt, "getmetatable"), (v_rset, "rawset"), (v_rget, "rawget"),
            (v_getfenv, "getfenv"), (v_setfenv, "setfenv"), (v_str_lib, "string"), (v_tbl_lib, "table"), (v_args, "{...}"),
        ]
    if uses_err:
        iife_pairs.append((v_err, "error"))
    rng.shuffle(iife_pairs)
    v_tail_fn = L.alloc()
    iife_params_str = ",".join([*(p for p, _ in iife_pairs), v_tail_fn])
    iife_args_str = ",".join([*(a for _, a in iife_pairs), f"function({b_j},{b_t8})return {b_j} end"])

    lua51_fallback_stmt = ""
    if not is_luau:
        lua51_fallback_stmt = (
            f"if not {v_bxor} then local {b_t1}={{}};"
            f"for {b_i}=0,255 do local {b_t2}={{}};{b_t1}[{b_i}]={b_t2};"
            f"for {b_j}=0,255 do local {b_r},{b_k},{b_t3},{b_t4}=0,1,{b_i},{b_j};"
            f"while {b_t3}>0 or {b_t4}>0 do local {b_t5},{b_t6}={b_t3}%2,{b_t4}%2;"
            f"if {b_t5}~={b_t6} then {b_r}={b_r}+{b_k} end;{b_t3}=({b_t3}-{b_t5})/2;{b_t4}=({b_t4}-{b_t6})/2;{b_k}={b_k}*2 end;"
            f"{b_t2}[{b_j}]={b_r} end end;"
            f"{v_bxor}=function({b_i},{b_j}){b_i}={v_mflr}({b_i}%4294967296);{b_j}={v_mflr}({b_j}%4294967296);"
            f"local {b_r},{b_k}=0,1;while {b_i}>0 or {b_j}>0 do local {b_t3},{b_t4}={b_i}%256,{b_j}%256;"
            f"{b_r}={b_r}+{b_t1}[{b_t3}][{b_t4}]*{b_k};{b_i}=({b_i}-{b_t3})/256;{b_j}=({b_j}-{b_t4})/256;{b_k}={b_k}*256 end;return {b_r} end;"
            f"{v_band}=function({b_i},{b_j}){b_i}={v_mflr}({b_i}%4294967296);{b_j}={v_mflr}({b_j}%4294967296);return(({b_i}+{b_j})-{v_bxor}({b_i},{b_j}))/2 end;"
            f"{v_lshift}=function({b_i},{b_j})return({v_mflr}({b_i}%4294967296)*(2^{b_j}))%4294967296 end;"
            f"{v_rshift}=function({b_i},{b_j})return {v_mflr}({v_mflr}({b_i}%4294967296)/(2^{b_j}))end;end;"
        )

    probe_nums_str = "{" + ",".join(str(x) for x in enc_probe_nums) + "}"
    alpha_nums_str = "{" + ",".join(str(x) for x in enc_alpha_nums) + "}"
    slices_tbl_str = "{" + ",".join(f'"{s}"' for s in stored_slices) + "}"
    err_item = f",{v_err}" if uses_err else ""
    yip_list_str = (
        f"{{{v_type},{v_pcall},{v_byte},{v_char},{v_sub},{v_gsub},{v_tonum},{v_sel},{v_unpack},"
        f"{v_smt},{v_gmt},{v_rset},{v_rget},{v_mflr}{err_item},"
        f"{v_bxor},{v_band},{v_lshift},{v_rshift},{v_dbginfo},{v_isyield},"
        f"{v_bcreate},{v_bru8},{v_bwu8},{v_bru32}}}"
        if is_luau
        else f"{{{v_type},{v_pcall},{v_byte},{v_char},{v_sub},{v_gsub},{v_tonum},{v_sel},{v_unpack},"
        f"{v_smt},{v_gmt},{v_rset},{v_rget},{v_mflr}{err_item}}}"
    )

    isyield_and_stack_lua = (
        f"local {b_t7},{b_t8}=false,nil;"
        f"if {v_type}({v_isyield})=={v_type}({v_pcall})then {b_t7},{b_t8}={v_pcall}({v_isyield})end;"
        f"local {b_k}=(not {b_t7} or {v_type}({b_t8})~={v_type}(true))and 733 or 0;"
        f"local {b_t7}=0;"
        f"if {v_type}({b_t2})=={v_type}({v_pcall})and {v_type}({v_gsub})=={v_type}({v_pcall})then "
        f"local {L['ofn']}={b_t2}(1,{v_char}(102));"
        f"local {L['slq']},{L['slqf']},{L['xq']}={v_char}(115,108),{v_char}(115,108,102),{v_char}(120);"
        f"{v_pcall}({v_gsub},{L['xq']},{L['xq']},function()"
        f"local {L['q1']},{L['u1']}={b_t2}(1,{L['slq']});local {L['q2']},{L['u2']}={b_t2}(2,{L['slq']});local {L['q3']},{L['u3']}={b_t2}(3,{L['slq']});local {L['q4']},{L['u4']},{L['f4']}={b_t2}(4,{L['slqf']});"
        f"if {v_type}({L['q1']})=={v_type}({L['slq']})and not(#{L['q1']}==3 and {v_byte}({L['q1']},1)==91 and {v_byte}({L['q1']},2)==67 and {v_byte}({L['q1']},3)==93)and {v_type}({L['u1']})=={v_type}(1)and {L['u1']}>=1 then {b_t7}={b_t7}+{L['u1']}*{st_w1} end;"
        f"if {v_type}({L['q2']})=={v_type}({L['slq']})and #{L['q2']}==3 and {v_byte}({L['q2']},1)==91 and {v_byte}({L['q2']},2)==67 and {L['u2']}==-1 then {b_t7}={b_t7}+{st_w2} end;"
        f"if {v_type}({L['q3']})=={v_type}({L['slq']})and #{L['q3']}==3 and {v_byte}({L['q3']},1)==91 and {v_byte}({L['q3']},2)==67 and {L['u3']}==-1 then {b_t7}={b_t7}+{st_w3} end;"
        f"if {v_type}({L['q4']})=={v_type}({L['slq']})and not(#{L['q4']}==3 and {v_byte}({L['q4']},1)==91 and {v_byte}({L['q4']},2)==67 and {v_byte}({L['q4']},3)==93)and {v_type}({L['u4']})=={v_type}(1)and {L['u4']}>=1 and {L['f4']}~=nil and {L['f4']}=={L['ofn']} then {b_t7}={b_t7}+{L['u4']}*{st_w4} end;"
        f"return {L['xq']} end)end;"
        if is_luau
        else f"local {b_k},{b_t7}=0,0;"
    )

    can_l51_expr = f"{v_byte}({L['gw2']},1)+{can_l51_adj}+({L['p3']}>0 and {L['p3']}*11 or 0)" if can_l51_adj >= 0 else f"{v_byte}({L['gw2']},1)-{-can_l51_adj}+({L['p3']}>0 and {L['p3']}*11 or 0)"
    can_dump_expr = f"{v_byte}({L['s2']},1)+{can_dump_adj}" if can_dump_adj >= 0 else f"{v_byte}({L['s2']},1)-{-can_dump_adj}"
    buf_beh_lua = (
        f"local bvf=0;if {v_type}({v_bcreate})=={v_type}({v_pcall})and {v_type}({v_bwu8})=={v_type}({v_pcall})and {v_type}({v_bru32})=={v_type}({v_pcall})then "
        f"local ob,tb={v_pcall}({v_bcreate},4);if ob and tb then "
        f"{v_pcall}({v_bwu8},tb,0,{bv_buf_u32 & 0xFF});{v_pcall}({v_bwu8},tb,1,{(bv_buf_u32 >> 8) & 0xFF});"
        f"{v_pcall}({v_bwu8},tb,2,{(bv_buf_u32 >> 16) & 0xFF});{v_pcall}({v_bwu8},tb,3,{(bv_buf_u32 >> 24) & 0xFF});"
        f"local oru,ru={v_pcall}({v_bru32},tb,0);if oru and {v_type}(ru)=={v_type}(1)then bvf=ru end end end;"
        if is_luau else "local bvf=0;"
    )

    if lock_roblox:
        g_sh1, g_sh2, g_sh3 = g_shifts
        remote_fetch_lua = ""
        if remote_key_url:
            parsed_rurl = urllib.parse.urlsplit(remote_key_url)
            rurl_qs = urllib.parse.parse_qs(parsed_rurl.query, keep_blank_values=True)
            hub_tok = rurl_qs.get("t", [""])[0]
            tok_key32 = cf_djb2_u32(hub_tok)
            q_seed32 = (tok_key32 ^ 0x9E3779B9) & 0xFFFFFFFF or 0x6D2B79F5
            sep_ord = 38 if "?" in remote_key_url else 63
            r_xor = rng.randint(19, 249); r_step = rng.randint(3, 121) * 2 + 1
            enc_rurl = [((b ^ r_xor) + (idx + 1) * r_step) & 0xFF for idx, b in enumerate(remote_key_url.encode("utf-8"))]
            rurl_str = "{" + ",".join(str(x) for x in enc_rurl) + "}"
            nonce_salt = rand_safe(100_000_001, 0x7EFFFFFF)
            remote_fetch_lua = (
                f"do local {L['ru']},{L['rb_ch']}={rurl_str},{{}};"
                f"for i=1,#{L['ru']} do {L['rb_ch']}[i]={v_bxor}(({L['ru']}[i]-i*{r_step})%256,{r_xor}) end;"
                f"local {L['rn']}={v_char}({v_unpack}({L['rb_ch']},1,#{L['rb_ch']}));"
                f"local function {L['djb']}(s)local h=5381;for i=1,#s do h=(h*33+{v_byte}(s,i))%4294967296 end;return h end;"
                f"local function {L['xlcg']}(x,a)if x==0 then x=1831565813 end;x={v_bxor}(x,{v_lshift}(x,13));x={v_bxor}(x,{v_rshift}(x,17));x={v_bxor}(x,{v_lshift}(x,5));return(x*1664525+a+1013904223)%4294967296 end;"
                f"local function {L['hx8']}(v)local c={{}};for i=8,1,-1 do local d=v%16;v=(v-d)/16;c[i]=d<10 and(48+d)or(87+d)end;return {v_char}({v_unpack}(c,1,8))end;"
                f"local {L['hws']},ghw,ohw,rhw=0,{b_r}[{b_t1}[46]],false,nil;"
                f"if {v_type}(ghw)=={v_type}({v_pcall})then ohw,rhw={v_pcall}(ghw) else ohw,rhw={v_pcall}(function()local a={L['gobj']}[{b_t1}[40]]({L['gobj']},{b_t1}[47]);return a[{b_t1}[48]](a)end)end;"
                f"if ohw and {v_type}(rhw)=={v_type}({L['rn']})and #rhw>0 then {L['hws']}={L['djb']}(rhw)end;"
                f"local fts,ent={b_r}[{b_t1}[49]],{nonce_salt};"
                f"if {v_type}(fts)=={v_type}({v_pcall})then local o,s={v_pcall}(fts,{{}});if o and {v_type}(s)=={v_type}({L['rn']})then ent={v_bxor}(ent,{L['djb']}(s))end end;"
                f"local clk=0;if {v_type}({b_r}[{b_t1}[38]])=={v_type}({v_ctx})and {v_type}({b_r}[{b_t1}[38]][{b_t1}[39]])=={v_type}({v_pcall})then local o,c={v_pcall}({b_r}[{b_t1}[38]][{b_t1}[39]]);if o and {v_type}(c)=={v_type}(1)then clk={v_mflr}((c*1000000000)%4294967296)end end;"
                f"local nnc={L['xlcg']}({v_bxor}(ent,{L['rb_sig']}),clk);if nnc==0 then nnc=1511506921 end;"
                f"local qm={L['xlcg']}({L['xlcg']}({q_seed32},{L['hws']}),{tok_key32});"
                f"local en={v_bxor}(nnc,qm);"
                f"local qurl={L['rn']}..{v_char}({sep_ord},110,61)..{L['hx8']}(en)..{v_char}(38,104,61)..{L['hx8']}({L['hws']});"
                f"local okh,rh={v_pcall}(function()return {L['gobj']}[{b_t1}[43]]({L['gobj']},qurl)end);"
                f"if okh and {v_type}(rh)=={v_type}({L['rn']})then local cw={v_tonum}(rh);"
                f"if {v_type}(cw)=={v_type}(1)then cw={v_mflr}(cw%4294967296);"
                f"local st={v_bxor}(nnc,{v_bxor}({tok_key32},2772213271));if st==0 then st=1831565813 end;"
                f"local rks={{}};"
                f"st={L['xlcg']}(st,{L['hws']});rks[1]={v_band}({v_bxor}(st,{v_rshift}(st,16)),65535);"
                f"st={L['xlcg']}(st,nnc);rks[2]={v_band}({v_bxor}(st,{v_rshift}(st,16)),65535);"
                f"st={L['xlcg']}(st,{tok_key32});rks[3]={v_band}({v_bxor}(st,{v_rshift}(st,16)),65535);"
                f"st={L['xlcg']}(st,{v_bxor}({L['hws']},nnc));rks[4]={v_band}({v_bxor}(st,{v_rshift}(st,16)),65535);"
                f"local Lf,Rf={v_rshift}(cw,16),{v_band}(cw,65535);"
                f"for ri=4,1,-1 do local x,rk=Lf,rks[ri];local u=({v_bxor}(x,rk)*40503+29713)%4294967296;local v=((x+rk)*25165+17)%65536;"
                f"local f16={v_band}({v_bxor}({v_bxor}({v_rshift}(u,9),u),v),65535);Lf,Rf={v_band}({v_bxor}(Rf,f16),65535),Lf end;"
                f"{L['rem_s']}={v_lshift}(Lf,16)+Rf end end;end;"
            )

        guarded_remote_lua = (
            f"if pns or sns then {remote_fetch_lua} end;"
            if (remote_fetch_lua and (has_dom1 or has_dom2))
            else remote_fetch_lua
        )
        dom_vars_init = "local pns,sns=nil,nil;" if (has_dom1 or has_dom2) else ""
        dom_quorum_lua = dom_vars_init
        if has_dom1:
            e1_str = "{" + ",".join(str(x) for x in enc_dom1) + "}"
            s1_strs = ["{" + ",".join(str(x) for x in arr) + "}" for arr in dom1_shares_3]
            dom_quorum_lua += (
                f"pns=dec_dn({e1_str},{mac_dom1},{v_bxor}({L['sp0']},{L['sp1']}));"
                f"if pns then local px,y1,y2,y3={{}},{{}},{{}},{{}};local t1s,t2s,t3s={s1_strs[0]},{s1_strs[1]},{s1_strs[2]};"
                f"for ix=1,#pns do local tk=pns[ix];local rt,nm={v_byte}(tk,1),{v_sub}(tk,3);"
                f"local ch=fch(rt==87 and {L['wobj']} or rs,nm);"
                f"if ch then local h=sh24(ch[{b_t1}[44]]);px[#px+1]=ix;"
                f"y1[#y1+1]=(t1s[ix]+(h*{dom_m1}+{L['rb_sig']}+ix*{dom_m2})%{PRIME_P})%{PRIME_P};"
                f"y2[#y2+1]=(t2s[ix]+(h*{dom_m1 + 17}+{L['rb_sig']}+ix*{dom_m2 + 29})%{PRIME_P2})%{PRIME_P2};"
                f"y3[#y3+1]=(t3s[ix]+(h*{dom_m1 + 34}+{L['rb_sig']}+ix*{dom_m2 + 58})%{PRIME_P3})%{PRIME_P3} end end;"
                f"d1,d2,d3=lag0(px,y1,#px,{PRIME_P}),lag0(px,y2,#px,{PRIME_P2}),lag0(px,y3,#px,{PRIME_P3}) end;"
            )
        if has_dom2:
            e2_str = "{" + ",".join(str(x) for x in enc_dom2) + "}"
            s2_strs = ["{" + ",".join(str(x) for x in arr) + "}" for arr in dom2_shares_3]
            dom_quorum_lua += (
                f"sns=dec_dn({e2_str},{mac_dom2},{v_bxor}({L['sp2']},{L['sp3']}));"
                f"if sns then local sx,y1,y2,y3={{}},{{}},{{}},{{}};local t1s,t2s,t3s={s2_strs[0]},{s2_strs[1]},{s2_strs[2]};"
                f"for ix=1,#sns do local tk=sns[ix];local rt,nm={v_byte}(tk,1),{v_sub}(tk,3);"
                f"local ch=fch(rt==87 and {L['wobj']} or rs,nm);"
                f"if ch then local h=sh24(ch[{b_t1}[44]]);sx[#sx+1]=ix;"
                f"y1[#y1+1]=(t1s[ix]+(h*{dom_m1}+{L['rb_sig']}+(ix+8)*{dom_m2})%{PRIME_P})%{PRIME_P};"
                f"y2[#y2+1]=(t2s[ix]+(h*{dom_m1 + 17}+{L['rb_sig']}+(ix+8)*{dom_m2 + 29})%{PRIME_P2})%{PRIME_P2};"
                f"y3[#y3+1]=(t3s[ix]+(h*{dom_m1 + 34}+{L['rb_sig']}+(ix+8)*{dom_m2 + 58})%{PRIME_P3})%{PRIME_P3} end end;"
                f"d1,d2,d3=lag0(sx,y1,#sx,{PRIME_P}),lag0(sx,y2,#sx,{PRIME_P2}),lag0(sx,y3,#sx,{PRIME_P3}) end;"
            )

        poly_eval_lines = []
        for j_idx, pr in enumerate(GAME_PRIMES):
            c2, c1, c0 = g_poly_coeffs[j_idx]
            poly_eval_lines.append(
                f"do local gh={v_bxor}(gbase,{v_bxor}(dmix[{j_idx + 1}],{g_salts[j_idx]}));"
                f"if gh==0 then gh={g_nzs[j_idx]} end;"
                f"gh={v_bxor}(gh,{v_lshift}(gh,{g_sh1}));gh={v_bxor}(gh,{v_rshift}(gh,{g_sh2}));gh={v_bxor}(gh,{v_lshift}(gh,{g_sh3}));"
                f"gh=(gh*{g_lcg_m}+dmix[{j_idx + 1}]+{g_lcg_c})%4294967296;"
                f"gh={v_bxor}(gh,{v_lshift}(gh,{g_sh1}));gh={v_bxor}(gh,{v_rshift}(gh,{g_sh2}));gh={v_bxor}(gh,{v_lshift}(gh,{g_sh3}));"
                f"gh=(gh*{g_lcg_m}+ghi+{g_lcg_c})%4294967296;"
                f"local ug=gh%{pr};"
                f"{L['gs']}[{j_idx + 1}]=(((({c2}*ug)%{pr})*ug)%{pr}+({c1}*ug)%{pr}+{c0})%{pr} end;"
            )

        gid_read_expr = f"{v_tonum}({L['gobj']}[{b_t1}[23]])or 0" if game_ids else "0"
        game_key_lua = (
            f"do local {L['gobj']},{L['wobj']},{L['f_to']}={b_r}[{b_t1}[15]],{b_r}[{b_t1}[17]],{b_r}[{b_t1}[18]];"
            f"local rb_ok=({v_type}({L['gobj']})=={b_t1}[16])and({v_type}({L['wobj']})=={b_t1}[16]);"
            f"local {L['rb_sig']},{L['gid']},{L['rem_s']},d1,d2,d3=0,0,{v_bxor}(bvec,({b_t8}*65537+{b_t4}*257)%4294967296),0,0,0;"
            f"if rb_ok then {v_pcall}(function()"
            f"local cng,cnw={L['gobj']}[{b_t1}[20]],{L['wobj']}[{b_t1}[20]];"
            f"local function sh24(s)local h=5381;for i=1,#s do h=(h*33+{v_byte}(s,i))%16777216 end;return h end;"
            f"local hg,hw=sh24(cng),sh24(cnw);"
            f"local kc={b_r}[{b_t1}[24]][{b_t1}[25]];"
            f"local vrc,vrs,vkx=kc[{b_t1}[26]][{b_t1}[29]],kc[{b_t1}[27]][{b_t1}[29]],kc[{b_t1}[28]][{b_t1}[29]];"
            f"local vmg={v_mflr}({b_r}[{b_t1}[30]][{b_t1}[31]](3,4,12)[{b_t1}[32]]);"
            f"local vud={b_r}[{b_t1}[33]][{b_t1}[34]](390,146)[{b_t1}[28]][{b_t1}[35]];"
            f"{L['gid']}={gid_read_expr};"
            f"{L['rb_sig']}={v_bxor}((hg*257+hw)%4294967296,((vrc*1021+vrs)*521+vkx*131+vmg*4099+vud*17)%4294967296);"
            f"local gl,gh_i={L['gid']}%67108864,{v_mflr}({L['gid']}/67108864)%134217728;"
            f"local function dec_dn(eb,emac,smx)"
            f"local a0,a1,a2,a3={L['arx']}(gl,gh_i,{L['rb_sig']},smx,2654435769,{dom_arx1},{dom_arx2});"
            f"a0,a1,a2,a3={L['arx']}(a0,a1,a2,a3,{v_bxor}(gl,gh_i),{dom_arx1},{dom_arx2});"
            f"local kr,kw,mc,out,cur,cn=0,0,5381,{{}},{{}},0;"
            f"for i=1,#eb do if kr==0 then a0,a1,a2,a3={L['arx']}(a0,a1,a2,a3,i,{dom_arx1},{dom_arx2});kw={v_bxor}((a0+a2)%4294967296,{v_bxor}(a1,{v_rshift}(a3,9)));kr=4 end;"
            f"local kb=kw%256;kw=(kw-kb)/256;kr=kr-1;local b={v_bxor}(eb[i],kb);mc=(mc*33+b)%4294967296;"
            f"if b==0 then out[#out+1]={v_char}({v_unpack}(cur,1,cn));cur,cn={{}},0 else cn=cn+1;cur[cn]=b end end;"
            f"if mc~=emac then return nil end;return out end;"
            f"local function fch(pr,nm)if not pr or not nm then return nil end;local okf,ch={v_pcall}(function()return pr[{b_t1}[42]](pr,nm)end);if not okf or ch==nil or {v_type}(ch)~={b_t1}[16]then return nil end;local okn,rnm={v_pcall}(function()return ch[{b_t1}[44]]end);if not okn or rnm~=nm then return nil end;return ch end;"
            f"local function lag0(xs,ys,n,pr)local s=0;for j=1,n do local nm,dn,xj=1,1,xs[j];for m=1,n do if m~=j then nm=(nm*(pr-xs[m]))%pr;dn=(dn*((xj-xs[m])%pr))%pr end end;local iv,b,e=1,dn,pr-2;while e>0 do if e%2==1 then iv=(iv*b)%pr;e=e-1 end;b=(b*b)%pr;e=e/2 end;s=(s+(((ys[j]*nm)%pr)*iv)%pr)%pr end;return s end;"
            f"local okrs,rs={v_pcall}(function()return {L['gobj']}[{b_t1}[40]]({L['gobj']},{b_t1}[41])end);if not okrs then rs=nil end;"
            f"{dom_quorum_lua}{guarded_remote_lua}end)end;"
            f"local rrot={v_rshift}({L['rem_s']},7)+{v_lshift}({v_band}({L['rem_s']},127),25);"
            f"local dmix={{ {v_bxor}({L['rb_sig']},{v_bxor}(d1,{L['rem_s']})), {v_bxor}({L['rb_sig']},{v_bxor}(d2,rrot)), {v_bxor}({L['rb_sig']},{v_bxor}((d1*257+{L['rem_s']})%4294967296,d3)), {v_bxor}({L['rb_sig']},{v_bxor}((d2*521+d3)%4294967296,{L['rem_s']})) }};"
            f"local glo={L['gid']}%67108864;local ghi={v_mflr}({L['gid']}/67108864)%134217728;local gbase=(glo*65537+ghi*257)%4294967296;"
            + "".join(poly_eval_lines)
            + "end;"
        )
    else:
        game_key_lua = f"{L['gs']}[1],{L['gs']}[2],{L['gs']}[3],{L['gs']}[4]={g_env_shares[0]},{g_env_shares[1]},{g_env_shares[2]},{g_env_shares[3]};"

    env_lookup_expr = f"{v_env}" if is_luau else f"({v_type}({v_getfenv})=={v_type}({v_pcall})and {v_getfenv}())or _ENV or _G"
    d0_hex = f"0x{cff_decoys[0]:X}"
    d1_hex = f"0x{cff_decoys[-1]:X}"

    branch_probe = (
        f"{lua51_fallback_stmt}"
        f"local {b_t1},{b_t2},{b_t3},{b_t4}={{}},{{}},0,{probe_nums_str};"
        f"for {b_i}=1,#{b_t4} do local {b_r}={v_bxor}(({b_t4}[{b_i}]-{b_i}*{probe_step})%256,{probe_xor});"
        f"if {b_r}==0 then {b_t1}[#{b_t1}+1]={v_char}({v_unpack}({b_t2},1,{b_t3}));{b_t2},{b_t3}={{}},0 else {b_t3}={b_t3}+1;{b_t2}[{b_t3}]={b_r} end end;"
        f"local {b_t5}=0;local {b_t6}={v_smt}({{}},{{__metatable={mt_lock},__index=function(_,{b_j})local {b_r}={v_type}({b_j})=={v_type}(1)and {b_j} or 19;{b_t5}={b_t5}+{b_r};return {b_r}*{mt_idx_m}+{mt_idx_a} end,__newindex=function(){b_t5}={b_t5}+{mt_new_a} end}});"
        f"{b_t2}={b_t6}[5];{v_rset}({b_t6},5,{mt_raw_v});{b_t3}={b_t6}[5];"
        f"{b_t4}=({b_t2}*{mt_w1}+{b_t3}*{mt_w2}+({v_rget}({b_t6},9,nil)==nil and {mt_w3} or 0)+({v_type}({v_gmt}({b_t6}))=={v_type}(1)and {v_gmt}({b_t6})or 0)+{b_t5}*{mt_w4})*({v_pcall}({v_smt},{b_t6},{{}})and 3 or 1);"
        f"local {b_r}={env_lookup_expr};"
        f"{b_t5}={v_type}({v_str_lib})=={v_type}({v_ctx})and {v_str_lib}[{b_t1}[1]];"
        f"{b_t6}={v_type}({b_r}[{b_t1}[2]])=={v_type}({v_ctx})and {b_r}[{b_t1}[2]];"
        f"{b_t2}={v_dbginfo} or({b_t6} and {v_type}({b_t6}[{b_t1}[3]])=={v_type}({v_pcall})and {b_t6}[{b_t1}[3]]);"
        f"{b_t3}={b_t6} and {v_type}({b_t6}[{b_t1}[4]])=={v_type}({v_pcall})and {b_t6}[{b_t1}[4]];"
        f"{isyield_and_stack_lua}"
        f"local {b_i}={v_tail_fn};"
        f"local {b_j}=function({b_t8})"
        f"if {v_type}({b_t2})=={v_type}({v_pcall})then local {L['s1']},{L['s2']},{L['s3']},{L['s4']},{L['s5']}={v_pcall}({b_t2},{b_t8},{v_char}(115,108,97));"
        f"if {L['s1']} and {v_type}({L['s2']})=={v_type}({b_t1}[1])then return({v_byte}({L['s2']},1)or 0)*{cf_w1}+({v_byte}({L['s2']},2)or 0)*{cf_w2}+((({L['s3']} or 0)<0)and 4 or({L['s3']} or 0)*{cf_w3})+(({L['s4']} and {L['s4']}>0)and({L['s4']}*19)or 0)+({L['s5']} and {cf_w4} or 0)end end;"
        f"if {v_type}({b_t3})=={v_type}({v_pcall})then local {L['g1']},{L['g2']}={v_pcall}({b_t3},{b_t8},{v_char}(83,108));"
        f"if {L['g1']} and {v_type}({L['g2']})=={v_type}({v_ctx})then local {L['gs1']},{L['gw1']},{L['gl1']}={L['g2']}[{b_t1}[11]],{L['g2']}[{b_t1}[12]],{L['g2']}[{b_t1}[13]];"
        f"if {v_type}({L['gs1']})=={v_type}({b_t1}[1])and {v_type}({L['gw1']})=={v_type}({b_t1}[1])then return({v_byte}({L['gs1']},1)or 0)*{cf_w1}+({v_byte}({L['gw1']},1)or 0)*{cf_w2}+((({L['gl1']} or 0)<0)and {4 + cf_w4} or({L['gl1']} or 0)*{cf_w3})end end end;"
        f"if {v_type}({b_t5})=={v_type}({v_pcall})then local {L['d1']},{L['d2']}={v_pcall}({b_t5},{b_t8});"
        f"if not {L['d1']} then return {cf_dump_q}*27+{cf_dump_r} end;if {v_type}({L['d2']})=={v_type}({b_t1}[1])then return {v_byte}({L['d2']},1)or 19 end end;"
        f"return 71 end;"
        f"local {L['wref']}={b_j}({v_pcall});local {b_t8}={can_val};"
        f"if {v_type}({b_t2})=={v_type}({v_pcall})then local {L['p1']},{L['p2']},{L['p3']},{L['p4']},{L['p5']}={v_pcall}({b_t2},{b_i},{v_char}(115,108,97));"
        f"if {L['p1']} and {v_type}({L['p2']})=={v_type}({b_t1}[1])then {b_t8}=({v_byte}({L['p2']},1)==91 and {v_byte}({L['p2']},2)==67 and {v_byte}({L['p2']},3)==93 and {L['p3']}==-1)and 991 or((({L['p3']} and {L['p3']}>=1)and 1 or 9)*{can_w1}+({L['p4']} or 0)*{can_w2}+({L['p5']} and 83 or {can_w3}))end "
        f"elseif {v_type}({b_t3})=={v_type}({v_pcall})then local {L['p1']},{L['p2']}={v_pcall}({b_t3},{b_i},{v_char}(83,108,117));"
        f"if {L['p1']} and {v_type}({L['p2']})=={v_type}({v_ctx})then local {L['gw2']},{L['gl2']}={L['p2']}[{b_t1}[12]],{L['p2']}[{b_t1}[13]];"
        f"if {v_type}({L['gw2']})=={v_type}({b_t1}[1])then local {L['p3']}=({L['gl2']} and {L['gl2']}>=1)and 1 or 9;{b_t8}={can_l51_expr} end end "
        f"elseif {v_type}({b_t5})=={v_type}({v_pcall})then local {L['s1']},{L['s2']}={v_pcall}({b_t5},{b_i});"
        f"if {L['s1']} and {v_type}({L['s2']})=={v_type}({b_t1}[1])and #{L['s2']}>6 then {b_t8}={can_dump_expr} else {b_t8}=883 end end;"
        f"local {L['xpen']}={b_k};"
        f"for {L['qi']}=5,8 do local {L['qf']}={b_r}[{b_t1}[{L['qi']}]];"
        f"if {v_type}({L['qf']})=={v_type}({v_pcall})then if {b_j}({L['qf']})~={L['wref']} then {L['xpen']}={L['xpen']}+571 else "
        f"local {L['o1']},{L['r1']}={v_pcall}({L['qf']},{v_pcall});local {L['o2']},{L['r2']}={v_pcall}({L['qf']},{b_i});"
        f"if {L['qi']}==5 and(not {L['o1']} or {L['r1']}~=true or({L['o2']} and {L['r2']}~=false))then {L['xpen']}={L['xpen']}+613 "
        f"elseif {L['qi']}==6 and(not {L['o2']} or {L['r2']}~=true or({L['o1']} and {L['r1']}~=false))then {L['xpen']}={L['xpen']}+617 "
        f"elseif ({L['qi']}==7 or {L['qi']}==8)and({L['o1']} and {L['r1']}==true)then {L['xpen']}={L['xpen']}+619 end end end end;"
        f"for {L['qi']}=9,10 do local {L['lf']}={b_r}[{b_t1}[{L['qi']}]];if {L['lf']}~=nil and({v_type}({L['lf']})~={v_type}({v_pcall})or {b_j}({L['lf']})~={L['wref']})then {L['xpen']}={L['xpen']}+641 end end;"
        f"if {v_type}({v_tbl_lib})=={v_type}({v_ctx})then local {L['cf']}={v_tbl_lib}[{b_t1}[14]];if {L['cf']}~=nil and({v_type}({L['cf']})~={v_type}({v_pcall})or {b_j}({L['cf']})~={L['wref']})then {L['xpen']}={L['xpen']}+659 end end;"
        f"{buf_beh_lua}"
        f"local bcs={v_char}({bv_c1},{bv_c2},{bv_c1});"
        f"local _,_,gn={v_pcall}({v_gsub},bcs,{v_char}(46),function(x)return x end);"
        f"local bvec=({v_bxor}({bv_a},{bv_b})*17+{v_band}({bv_a},{bv_b})*31+{v_lshift}({bv_a},5)%65521+{v_rshift}({bv_b},3)*13+{v_byte}({v_sub}(bcs,2,2),1)*257+{v_sel}({v_char}(35),9,8,7,6)*1021+{v_mflr}(19.875)*521+({v_tonum}({v_char}(50,52,55))or 0)*131+(gn or 0)*4099+bvf)%4294967296;"
        f"local function {L['arx']}(s0,s1,s2,s3,w,ma,mb)"
        f"s0=(s0+s1+(w%4294967296))%4294967296;s3={v_bxor}(s3,s0);s3=({v_lshift}(s3,16)+{v_rshift}(s3,16))%4294967296;"
        f"s2=(s2+s3)%4294967296;s1={v_bxor}(s1,s2);s1=({v_lshift}(s1,12)+{v_rshift}(s1,20))%4294967296;"
        f"s0=(s0*ma+s1)%4294967296;s3={v_bxor}(s3,{v_rshift}(s0,15));"
        f"s2=(s2*mb+s3)%4294967296;s1={v_bxor}(s1,{v_rshift}(s2,13));return s0,s1,s2,s3 end;"
        f"local {L['sp0']}={v_bxor}({v_ctx}[{k_k0}],({b_t4}+{L['xpen']})%4294967296);"
        f"local {L['sp1']}=({iv1}+{b_t8}*{can_mul})%4294967296;"
        f"local {L['sp2']}=({iv2}+{b_t7}*{stack_mul})%4294967296;"
        f"local {L['sp3']}={v_bxor}({iv3},(({b_t4}+{L['xpen']})*4099)%4294967296);"
        f"{L['sp0']},{L['sp1']},{L['sp2']},{L['sp3']}={L['arx']}({L['sp0']},{L['sp1']},{L['sp2']},{L['sp3']},bvec,{sp_m1},{sp_m2});"
        f"local {L['fl']}={yip_list_str};"
        f"for {b_k}=1,#{L['fl']} do local {L['fn']}={L['fl']}[{b_k}];local {L['tn']}={v_type}({L['fn']});"
        f"local {L['mx']}={v_band}({b_j}({L['fn']})+({v_byte}({L['tn']},1)or 0)*#{L['tn']}+{b_k}*{sp_idx_m1},16777215);"
        f"{L['sp0']},{L['sp1']},{L['sp2']},{L['sp3']}={L['arx']}({L['sp0']},{L['sp1']},{L['sp2']},{L['sp3']},({L['mx']}+{b_k}*{sp_idx_m2})%4294967296,{sp_m1},{sp_m2})end;"
        f"local {L['gs']}={{0,0,0,0}};{game_key_lua}"
        f"for {b_k}=1,4 do {L['sp0']},{L['sp1']},{L['sp2']},{L['sp3']}={L['arx']}({L['sp0']},{L['sp1']},{L['sp2']},{L['sp3']},{L['gs']}[{b_k}],{sp_m1},{sp_m2})end;"
        f"local fk0,fk1,fk2,fk3={v_bxor}({L['sp0']},{iv0}),{v_bxor}({L['sp1']},{iv1}),{v_bxor}({L['sp2']},{iv2}),{v_bxor}({L['sp3']},{iv3});"
        f"local gm0,gm1,gm2,gm3={L['arx']}({L['gs']}[1],{L['gs']}[2],{L['gs']}[3],{L['gs']}[4],1481765933,{sp_m1},{sp_m2});"
        f"{v_ctx}[{k_k0}],{v_ctx}[{k_k1}],{v_ctx}[{k_k2}],{v_ctx}[{k_k3}]=fk0,fk1,fk2,fk3;"
        f"{v_ctx}[{k_gm0}],{v_ctx}[{k_gm1}],{v_ctx}[{k_gm2}],{v_ctx}[{k_gm3}]=gm0,gm1,gm2,gm3;"
        f"{v_ctx}[{k_argc}]={v_sel}({v_char}(35),{v_unpack}({v_args}));"
        f"local inv_v=({v_bxor}(bvec,({b_t4}*{inv_mul1})%4294967296)+{b_t8}*{inv_mul2})%65521;"
        f"{v_ctx}[{k_inv}]=inv_v;"
        f"local oqa,oqb={v_bxor}(fk0%65536,inv_v),(bvec+{b_t4})%4096;"
        f"{v_st}=(((oqa+oqb)-{v_bxor}(oqa,oqb))~=2*{v_band}(oqa,oqb))and {d0_hex} or 0x{cff_b85_cfb:X}"
    )

    if is_luau:
        plain_init_lua = f"local {b_t6},{b_t7}={v_bcreate}(#{b_t5}*4),0;"
        plain_emit4_lua = (
            f"{v_bwu8}({b_t6},{b_t7},{v_band}(pw,255));{v_bwu8}({b_t6},{b_t7}+1,{v_band}({v_rshift}(pw,8),255));"
            f"{v_bwu8}({b_t6},{b_t7}+2,{v_band}({v_rshift}(pw,16),255));{v_bwu8}({b_t6},{b_t7}+3,{v_rshift}(pw,24));{b_t7}={b_t7}+4;"
        )
        hdr_len_lua = f"local rlen={v_bxor}({v_bru32}({b_t6},0),{v_ctx}[{k_k2}]or 0);"
        unpack_hdr_lua = (
            f"local {b_t1},{b_t2}={v_ctx}[{k_plain}],{v_ctx}[{k_plen}]or 0;"
            f"if not {b_t1} or {b_t2}<26 then {v_st}=0;return end;"
            f"local {b_t3}={{}};"
            f"local scnt={v_bxor}({v_bru8}({b_t1},4)+{v_bru8}({b_t1},5)*256,{v_band}({v_ctx}[{k_k3}]or 0,65535));"
            f"if scnt<8 or scnt>64 or(10+scnt*24)>{b_t2} then {v_st}=0;return end;"
            f"local {b_t5}=6;for {b_i}=1,scnt do {b_t3}[{b_i}]={{"
            f"{v_bru32}({b_t1},{b_t5}),{v_bru32}({b_t1},{b_t5}+4),{v_bru32}({b_t1},{b_t5}+8),"
            f"{v_bru32}({b_t1},{b_t5}+12),{v_bru32}({b_t1},{b_t5}+16),{v_bru32}({b_t1},{b_t5}+20)}};{b_t5}={b_t5}+24 end;"
            f"local {b_t7}={v_bru32}({b_t1},{b_t2});"
        )
        slice_crc_read_lua = f"{v_bru8}({L['pb']},{b_i}+3)"
        op_extract_lua = (
            f"local {L['pb']},{L['plen']}={v_ctx}[{k_plain}],{v_ctx}[{k_plen}]or 0;"
            f"local sl=({L['pb']} and({b_t4}+3)<={L['plen']})and {v_bxor}({v_bru32}({L['pb']},{b_t4}-1),{v_ctx}[{k_k1}]or 0)or 0;"
            f"if not {L['pb']} or sl<8 or sl~={b_t5} or({b_t4}+3+sl)>({L['plen']}-4)then {b_t1}[{b_t3}]=nil else "
            f"local sb={v_bcreate}(sl);for {b_i}=0,sl-1 do {v_bwu8}(sb,{b_i},{v_bru8}({L['pb']},{b_t4}+3+{b_i}))end;"
            f"{b_t1}[{b_t3}]={{sb,sl}};{v_ctx}[{k_plain}]=nil end"
        )
    else:
        plain_init_lua = f"local {b_t6},{b_t7}={{}},0;"
        plain_emit4_lua = (
            f"{b_t6}[{b_t7}+1]={v_band}(pw,255);{b_t6}[{b_t7}+2]={v_band}({v_rshift}(pw,8),255);"
            f"{b_t6}[{b_t7}+3]={v_band}({v_rshift}(pw,16),255);{b_t6}[{b_t7}+4]={v_rshift}(pw,24);{b_t7}={b_t7}+4;"
        )
        hdr_len_lua = f"local rlen={v_bxor}(({b_t6}[1]or 0)+({b_t6}[2]or 0)*256+({b_t6}[3]or 0)*65536+({b_t6}[4]or 0)*16777216,{v_ctx}[{k_k2}]or 0);"
        unpack_hdr_lua = (
            f"local {b_t1},{b_t2}={v_ctx}[{k_plain}],{v_ctx}[{k_plen}]or 0;"
            f"if not {b_t1} or {b_t2}<26 then {v_st}=0;return end;"
            f"local {b_t3}={{}};"
            f"local scnt={v_bxor}(({b_t1}[5]or 0)+({b_t1}[6]or 0)*256,{v_band}({v_ctx}[{k_k3}]or 0,65535));"
            f"if scnt<8 or scnt>64 or(10+scnt*24)>{b_t2} then {v_st}=0;return end;"
            f"local {b_t5}=7;local function ru(p)return({b_t1}[p]or 0)+({b_t1}[p+1]or 0)*256+({b_t1}[p+2]or 0)*65536+({b_t1}[p+3]or 0)*16777216 end;"
            f"for {b_i}=1,scnt do {b_t3}[{b_i}]={{ru({b_t5}),ru({b_t5}+4),ru({b_t5}+8),ru({b_t5}+12),ru({b_t5}+16),ru({b_t5}+20)}};{b_t5}={b_t5}+24 end;"
            f"local {b_t7}=ru({b_t2}+1);"
        )
        slice_crc_read_lua = f"({L['pb']}[{b_i}+4]or 0)"
        op_extract_lua = (
            f"local {L['pb']},{L['plen']}={v_ctx}[{k_plain}],{v_ctx}[{k_plen}]or 0;"
            f"local p0={b_t4};local sl=({L['pb']} and(p0+3)<={L['plen']})and {v_bxor}(({L['pb']}[p0]or 0)+({L['pb']}[p0+1]or 0)*256+({L['pb']}[p0+2]or 0)*65536+({L['pb']}[p0+3]or 0)*16777216,{v_ctx}[{k_k1}]or 0)or 0;"
            f"if not {L['pb']} or sl<8 or sl~={b_t5} or(p0+3+sl)>({L['plen']})then {b_t1}[{b_t3}]=nil else "
            f"local sb={{}};for {b_i}=1,sl do sb[{b_i}]={L['pb']}[p0+3+{b_i}]or 0 end;"
            f"{b_t1}[{b_t3}]={{sb,sl}};{v_ctx}[{k_plain}]=nil end"
        )

    branch_b85_cfb = (
        f"local {b_t1},{b_t2}={alpha_nums_str},{{}};"
        f"for {b_i}=1,85 do {b_t2}[({b_t1}[{b_i}]-{b_i}*{alpha_mul}-{alpha_add})%256]={b_i}-1 end;"
        f"local {b_t3}={slices_tbl_str};local ns=#{b_t3};local ord={{}};"
        f"for {b_i}=1,ns do ord[{b_i}]={b_i} end;"
        f"local sst={v_bxor}({v_ctx}[{k_k1}]or 0,{v_ctx}[{k_k3}]or 0);if sst==0 then sst=1511506921 end;"
        f"for {b_i}=ns,2,-1 do sst=(sst*1664525+1013904223)%4294967296;local j=(sst%{b_i})+1;ord[{b_i}],ord[j]=ord[j],ord[{b_i}] end;"
        f"local {b_t5},{b_r},{b_j},{b_k}={{}},0,0,0;"
        f"for {b_i}=1,ns do local seg={b_t3}[ord[{b_i}]];for p=1,#seg do "
        f"local d={b_t2}[{v_byte}(seg,p)];if d~=nil then {b_j}={b_j}*85+(d-{b_r})%85;{b_k}={b_k}+1;"
        f"if {b_k}==5 then {b_t5}[{b_r}+1]={b_j}%4294967296;{b_r}={b_r}+1;{b_j},{b_k}=0,0 end end end end;"
        f"local c0,c1,c2,c3={v_ctx}[{k_k0}]or 1,{v_ctx}[{k_k1}]or 1,{v_ctx}[{k_k2}]or 1,{v_ctx}[{k_k3}]or 1;"
        f"local function stp(w)"
        f"c0=(c0+c1+(w%4294967296))%4294967296;c3={v_bxor}(c3,c0);c3=({v_lshift}(c3,16)+{v_rshift}(c3,16))%4294967296;"
        f"c2=(c2+c3)%4294967296;c1={v_bxor}(c1,c2);c1=({v_lshift}(c1,12)+{v_rshift}(c1,20))%4294967296;"
        f"c0=(c0*{s1_m1}+c1)%4294967296;c3={v_bxor}(c3,{v_rshift}(c0,15));"
        f"c2=(c2*{s1_m2}+c3)%4294967296;c1={v_bxor}(c1,{v_rshift}(c2,13)) end;"
        f"stp({s1_nonce});{plain_init_lua}"
        f"for {b_i}=1,#{b_t5} do local w={b_t5}[{b_i}];"
        f"local cw={v_rshift}(w,24)+{v_band}({v_rshift}(w,16),255)*256+{v_band}({v_rshift}(w,8),255)*65536+{v_band}(w,255)*16777216;"
        f"local z={v_bxor}((c0+c2)%4294967296,{v_bxor}(c1,{v_rshift}(c3,9)));"
        f"local pw={v_bxor}(cw,z);{plain_emit4_lua}stp(cw)end;"
        f"if {b_t7}<32 then {v_st}=0;return end;"
        f"{hdr_len_lua}if rlen<26 or(rlen+4)>{b_t7} then {v_st}=0;return end;"
        f"{v_ctx}[{k_plain}],{v_ctx}[{k_plen}]={b_t6},rlen;"
        f"local oq2a,oq2b={v_bxor}(c0%65536,{v_ctx}[{k_inv}]or 0),(c2+rlen)%8192;"
        f"{v_st}=({v_band}(oq2a,{v_bxor}(oq2a,oq2b))~=(oq2a-{v_band}(oq2a,oq2b)))and {d1_hex} or 0x{cff_unpack_s1:X}"
    )

    branch_unpack_s1 = (
        f"for {b_i}=0,255 do {v_anchor}[{b_i}]={b_i} end;"
        f"local p0,p1,p2,p3={v_ctx}[{k_k0}]or 1,{v_ctx}[{k_k1}]or 1,{v_ctx}[{k_k2}]or 1,{v_ctx}[{k_k3}]or 1;"
        f"for {b_i}=255,1,-1 do "
        f"p0=(p0+p1+{b_i})%4294967296;p3={v_bxor}(p3,p0);p3=({v_lshift}(p3,16)+{v_rshift}(p3,16))%4294967296;"
        f"p2=(p2+p3)%4294967296;p1={v_bxor}(p1,p2);p1=({v_lshift}(p1,12)+{v_rshift}(p1,20))%4294967296;"
        f"p0=(p0*{s1_m1}+p1)%4294967296;p3={v_bxor}(p3,{v_rshift}(p0,15));"
        f"p2=(p2*{s1_m2}+p3)%4294967296;p1={v_bxor}(p1,{v_rshift}(p2,13));"
        f"local {b_r}=p0%({b_i}+1);{v_anchor}[{b_i}],{v_anchor}[{b_r}]={v_anchor}[{b_r}],{v_anchor}[{b_i}] end;"
        f"{unpack_hdr_lua}"
        f"{v_ctx}[{k_mac}],{v_ctx}[{k_s1code}],{v_ctx}[{k_reg}],{v_ctx}[{k_pc}],{v_ctx}[{k_vmfn}]={b_t7},{b_t3},{{}},1,{minified_rt};"
        f"{v_st}=0x{cff_s1_fetch:X}"
    )

    branch_s1_fetch = f"local {b_t1}={v_ctx}[{k_s1code}][{v_ctx}[{k_pc}]];if not {b_t1} then {v_st}=0 else {v_ctx}[{k_insn}]={b_t1};{v_st}=0x{cff_s1_disp:X} end"

    s1_handlers: Dict[int, str] = {
        s1_op_ids["OP_INIT"]: f"{b_t1}[{b_t3}]={b_t4};{b_t1}[{b_t5}]={b_t6}",
        s1_op_ids["OP_FOLD_MAC"]: (
            f"local {L['mc']}={v_ctx}[{k_mac}]or 0;"
            f"{b_t1}[{b_t3}]={v_bxor}({b_t1}[{b_t3}]or 0,{v_bxor}({L['mc']},{b_t4}));"
            f"{b_t1}[{b_t5}]={v_bxor}({b_t1}[{b_t5}]or 0,({L['mc']}*{s1_mac_mul}+{b_t6})%4294967296)"
        ),
        s1_op_ids["OP_MBA"]: f"local m=(({b_t4}+{b_t5})-2*{v_band}({b_t4},{b_t5}))%4294967296;{b_t1}[{b_t3}]={v_bxor}({v_bxor}(m,{b_t6}),{b_t1}[{reg_k2}]or 0)",
        s1_op_ids["OP_MIX"]: f"{b_t1}[{b_t3}]=({b_t4}*{s1_mix_mul}+{b_t5}+{b_t6})%4294967296",
        s1_op_ids["OP_ROT_MIX"]: (
            f"local u,w={b_t1}[{b_t4}]or 0,{b_t1}[{b_t6}]or 0;"
            f"local v={v_bxor}((u*{s1_mix_mul}+{b_t5})%4294967296,{v_rshift}(w,7)+{v_lshift}({v_band}(w,127),25));"
            f"{b_t1}[{b_t3}]={v_bxor}({b_t1}[{b_t3}]or 0,v)"
        ),
        s1_op_ids["OP_SLICE_CRC"]: (
            f"local {L['pb']},{L['plen']},{L['crc']}={v_ctx}[{k_plain}],{v_ctx}[{k_plen}]or 0,{b_t1}[{reg_fnv}]or 0;"
            f"local lo,hi={b_t3},{b_t4};if lo<1 then lo=1 end;if hi>{L['plen']} then hi={L['plen']} end;"
            f"if {L['pb']} then for {b_i}=lo,hi do {L['crc']}=({v_bxor}({L['crc']},{slice_crc_read_lua})*{s1_fnv_mul}+{s1_fnv_inc})%4294967296 end end;"
            f"local rk1,rk2,rk3,rk4={reg_k1},{reg_k2},{reg_k3},{reg_k4};"
            f"local ok1,ok2,ok3,ok4={b_t1}[rk1]or 0,{b_t1}[rk2]or 0,{b_t1}[rk3]or 0,{b_t1}[rk4]or 0;"
            f"local nk={v_bxor}((ok1*{s1_state_mul}+({b_t1}[{b_t6}]or 0))%4294967296,({L['crc']}+{b_t5})%4294967296);"
            f"{b_t1}[rk1]={v_bxor}(ok2,{v_rshift}({L['crc']},3));{b_t1}[rk2]={v_bxor}(ok3,{b_t5});"
            f"{b_t1}[rk3]={v_bxor}(ok4,{v_lshift}(nk,5));{b_t1}[rk4]=nk"
        ),
        s1_op_ids["OP_XOR_PAIR"]: f"{b_t1}[{b_t3}]={v_bxor}({b_t1}[{b_t3}]or 0,{b_t4});{b_t1}[{b_t5}]={v_bxor}({b_t1}[{b_t5}]or 0,{b_t6})",
        s1_op_ids["OP_EXTRACT"]: op_extract_lua,
        s1_op_ids["OP_EXEC"]: (
            f"local {L['s2p']}={b_t1}[{b_t4}];{b_t1}[{b_t4}]=nil;"
            f"local s2,slen={L['s2p']} and {L['s2p']}[1],{L['s2p']} and {L['s2p']}[2]or 0;"
            f"if not s2 or slen<8 then {b_t1}[{b_t3}]={{[0]=0}} else "
            f"local w1={v_bxor}({b_t1}[{reg_k1}]or 0,{v_ctx}[{k_gm0}]or 0);"
            f"local w2={v_bxor}({b_t1}[{reg_k2}]or 0,{v_ctx}[{k_gm1}]or 0);"
            f"local w3={v_bxor}({v_bxor}({b_t1}[{reg_k3}]or 0,{b_t5}),{v_ctx}[{k_gm2}]or 0);"
            f"local w4={v_bxor}({v_bxor}({b_t1}[{reg_k4}]or 0,{b_t6}),{v_ctx}[{k_gm3}]or 0);"
            f"local pk=function(...)return{{[0]={v_sel}({v_char}(35),...),...}}end;"
            f"{b_t1}[{b_t3}]=pk({v_ctx}[{k_vmfn}](s2,slen,w1,w2,w3,w4,{v_bxor},{v_band},{v_lshift},{v_rshift},{v_unpack}({v_args},1,{v_ctx}[{k_argc}])))end"
        ),
        s1_op_ids["OP_RET"]: f"local rv={b_t1}[{b_t3}];if not rv then return end;return {v_unpack}(rv,1,rv[0])",
    }
    sorted_s1_ops = sorted(s1_handlers.items(), key=lambda kv: kv[0])

    def emit_s1_tree(items: List[Tuple[int, str]]) -> str:
        if len(items) == 1:
            return f"if {b_t2}=={items[0][0]} then {items[0][1]} end"
        mid = len(items) // 2
        return f"if {b_t2}<={items[mid - 1][0]} then {emit_s1_tree(items[:mid])} else {emit_s1_tree(items[mid:])} end"

    branch_s1_disp = (
        f"local {b_t1},{b_t7}={v_ctx}[{k_reg}],{v_ctx}[{k_insn}];"
        f"local {b_t8}={b_t1}[{reg_k1}]or 0;"
        f"local {b_t2}={v_anchor}[{v_bxor}({b_t7}[{slot_op}],({b_t7}[{slot_guard}]+{b_t8}%256)%256)];"
        f"local {b_t3},{b_t4},{b_t5},{b_t6}={b_t7}[{slot_a}],{b_t7}[{slot_b}],{b_t7}[{slot_c}],{b_t7}[{slot_d}];"
        f"{emit_s1_tree(sorted_s1_ops)};{v_ctx}[{k_pc}]={v_ctx}[{k_pc}]+1;{v_st}=0x{cff_s1_fetch:X}"
    )

    decoy_pairs = []
    for d_idx, d_state in enumerate(cff_decoys):
        dm1 = rng.randint(275_001, 485_000) * 4 + 1
        da1 = rng.randint(100_001, 900_000_001) * 2 + 1
        dx1 = rand_safe(1025, 65535)
        if d_idx + 1 < len(cff_decoys):
            decoy_pairs.append((d_state, f"local {b_t1}={v_bxor}({v_ctx}[{k_k0}]or 1,{dx1});{v_ctx}[{k_k0}]=({b_t1}*{dm1}+{da1})%4294967296;{v_st}=0x{cff_decoys[d_idx + 1]:X}"))
        else:
            decoy_pairs.append((d_state, f"local {b_t1}={v_ctx}[{k_mac}]or {dx1};{v_ctx}[{k_mac}]=({b_t1}*{dm1}+{da1})%4294967296;{v_st}=0"))

    cff_branches = [(cff_probe, branch_probe), (cff_b85_cfb, branch_b85_cfb), (cff_unpack_s1, branch_unpack_s1), (cff_s1_fetch, branch_s1_fetch), (cff_s1_disp, branch_s1_disp), *decoy_pairs]
    rng.shuffle(cff_branches)
    cff_if_chain = "".join(f"{'if' if i == 0 else 'elseif'} {v_st}==0x{sv:X} then {sb} " for i, (sv, sb) in enumerate(cff_branches)) + f"else {v_st}=0 end"

    vm_body = (
        f"return(function({iife_params_str})"
        f"local {v_st},{v_ctx},{v_anchor}=0x{cff_probe:X},{{[{k_k0}]={iv0}}},{{}};"
        f"while {v_st}~=0 do {cff_if_chain} end "
        f"end)({iife_args_str})"
    ).replace("\r", " ").replace("\n", " ")

    output = f"{vm_body}\n"
    for magic in FORBIDDEN_MAGIC_NUMS:
        if re.search(rf"(?<![0-9]){magic}(?![0-9])", output):
            return compile_polymorphic_vm(
                clean_source, rel_path, bridge, file_seed=file_seed + 13, target=target,
                game_ids=game_ids, dom_profile_1=dom_profile_1, dom_profile_2=dom_profile_2,
                remote_key_url=remote_key_url, remote_key_shard=remote_key_shard,
                obfuscate_module_ids=obfuscate_module_ids,
            )
    if STATIC_CONST_ARITH_RE.search(output):
        return compile_polymorphic_vm(
            clean_source, rel_path, bridge, file_seed=file_seed + 17, target=target,
            game_ids=game_ids, dom_profile_1=dom_profile_1, dom_profile_2=dom_profile_2,
            remote_key_url=remote_key_url, remote_key_shard=remote_key_shard,
            obfuscate_module_ids=obfuscate_module_ids,
        )
    return output


def parse_dom_profile_arg(spec: str) -> Tuple[int, List[Tuple[str, str]]]:
    """
    Parses `<threshold>:<root>:<Name>,<root>:<Name>,...` where `<root>` is `rs` (ReplicatedStorage)
    or `ws` (Workspace), e.g.: `3:rs:Core,rs:Remotes,ws:Map,ws:Zones`.
    """
    parts = spec.split(":", 1)
    if len(parts) != 2:
        raise ValueError(f"Invalid --dom-quorum spec: {spec!r}")
    threshold = int(parts[0])
    entries: List[Tuple[str, str]] = []
    for item in parts[1].split(","):
        item = item.strip()
        if not item:
            continue
        if ":" in item:
            rtag, nm = item.split(":", 1)
            entries.append(("W" if rtag.lower().startswith("w") else "R", nm.strip()))
        else:
            entries.append(("R", item))
    if not (2 <= threshold <= len(entries)):
        raise ValueError(f"Quorum threshold {threshold} must satisfy 2 <= k <= {len(entries)}")
    return threshold, entries


def run_self_test() -> int:
    print("[Luaobf v9.0] Running standalone Dual-VM, Quorum DOM, and Ephemeral CF Worker self-tests...")
    bridge = PrometheusBridge()

    sample = r"""
    local f64 = 3.141592653589793
    local nz = -0.0
    local sec = "https://api.example.invalid/token/alpha99"
    local add_fast = LPH_NO_VIRTUALIZE(function(a, b) return a + b * 3 end)
    local loop_jit = LPH_JIT_MAX(function(n)
        local s = 0
        for i = 1, n do s = s + i end
        return s
    end)
    return {
        pi = f64,
        nz = (1 / nz < 0),
        sec = sec,
        af = add_fast(4, 5),
        lj = loop_jit(50),
        obf = LPH_OBFUSCATED,
    }
    """
    obf_univ = compile_polymorphic_vm(sample, "univ.lua", bridge, file_seed=10101, target="luau")
    assert "\n" not in obf_univ.strip()
    _, max_loc = bridge.verify_luau_syntax(obf_univ, "univ.lua")
    assert max_loc < 55, f"max_scope_locals={max_loc} >= 55"
    assert "alpha99" not in obf_univ and "getfenv" not in obf_univ

    rt = lua51.LuaRuntime(unpack_returned_tuples=True)
    install_fn = rt.eval(f"(function()\n{TEST_LUAU_ENV_LUA}\nreturn _install_luau_test_env\nend)()")
    install_fn(None, None)
    res_u = rt.eval(f"assert(loadstring({obf_univ!r}, '=univ'))")()
    assert res_u["pi"] == 3.141592653589793 and res_u["nz"] is True
    assert res_u["sec"] == "https://api.example.invalid/token/alpha99"
    assert res_u["af"] == 19 and res_u["lj"] == 1275 and res_u["obf"] is True
    print(f"  [PASS] Universal Luau Dual-VM execution (max_scope_locals={max_loc}, size={len(obf_univ)}B)")

    # Test 3-of-5 Quorum DOM + Ephemeral CF Worker Challenge-Response
    gid1 = 700000001
    dom_prof = (3, [("R", "CoreSys"), ("R", "NetBus"), ("R", "Assets"), ("W", "MapRoot"), ("W", "Actors")])
    rem_url = "https://worker.example.invalid/k?t=UnitTok77"
    rem_shard = 0x55AA99CC
    obf_locked = compile_polymorphic_vm(
        "return 'UNLOCKED_' .. tostring(21 * 2)",
        "locked.lua",
        bridge,
        file_seed=20202,
        target="luau",
        game_ids=(gid1, gid1),
        dom_profile_1=dom_prof,
        remote_key_url=rem_url,
        remote_key_shard=rem_shard,
    )
    for _, nm in dom_prof[1]:
        assert nm not in obf_locked, f"DOM anchor {nm} leaked in plaintext!"

    rt2 = lua51.LuaRuntime(unpack_returned_tuples=True)
    install_fn2 = rt2.eval(f"(function()\n{TEST_LUAU_ENV_LUA}\nreturn _install_luau_test_env\nend)()")
    spec_tbl = rt2.table_from({gid1: rt2.table_from([rt2.table_from([r, n]) for r, n in dom_prof[1]])})
    _, _, make_rbx = install_fn2(gid1, spec_tbl)
    seen: Set[str] = set()
    sim_http = lambda u: cf_worker_simulate_http(u, rem_shard, hub_token="UnitTok77", seen_nonces=seen)

    # Rename 2 of 5 folders -> 3/5 survive -> MUST UNLOCK!
    make_rbx(gid1, None, rt2.table_from({
        "rename_dom": rt2.table_from({"Assets": "AssetsV2", "Actors": "ActorsV2"}),
        "http_get_fn": sim_http,
    }))
    assert rt2.eval(f"assert(loadstring({obf_locked!r}, '=l1'))")() == "UNLOCKED_42"

    # Rename 3 of 5 folders -> 2/5 survive (< 3) -> MUST FAIL CLOSED!
    make_rbx(gid1, None, rt2.table_from({
        "rename_dom": rt2.table_from({"CoreSys": "C2", "Assets": "A2", "Actors": "X2"}),
        "http_get_fn": sim_http,
    }))
    assert rt2.eval(f"assert(loadstring({obf_locked!r}, '=l2'))")() is None
    print("  [PASS] 3-of-5 Quorum DOM recovery + below-threshold fail-closed + Ephemeral CF Worker anti-replay")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Luaobf v9.0 — Polymorphic Luau / Lua 5.1 Dual-VM Obfuscator")
    parser.add_argument("input", nargs="?", help="Input .lua/.luau source file")
    parser.add_argument("-o", "--output", help="Output obfuscated .lua file path")
    parser.add_argument("--bundle-dir", help="Bundle an entire directory of .lua/.luau modules before obfuscating")
    parser.add_argument("--entry", default="main", help="Entrypoint module name when using --bundle-dir (default: main)")
    parser.add_argument("--target", choices=["luau", "lua51"], default="luau", help="Target VM dialect (default: luau)")
    parser.add_argument("--seed", type=int, default=None, help="Optional deterministic integer seed")
    parser.add_argument("--game-ids", help="Optional comma-separated Roblox Universe GameId(s) to lock execution")
    parser.add_argument("--dom-quorum", help="Optional k-of-n DOM quorum spec, e.g. '3:rs:Core,rs:Remotes,ws:Map,ws:Zones'")
    parser.add_argument("--dom-quorum-2", help="Optional second GameId k-of-n DOM quorum spec")
    parser.add_argument("--remote-key-url", help="Optional Cloudflare Worker URL for ephemeral Feistel key-shard challenge")
    parser.add_argument("--remote-key-shard", help="32-bit hex/int key shard matching Worker env.KEY_SHARD (e.g. 0xA1B2C3D4)")
    parser.add_argument("--self-test", action="store_true", help="Run standalone v9.0 security & runtime self-tests")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    if not args.input and not args.bundle_dir:
        parser.error("Provide either an input file, --bundle-dir <dir>, or --self-test")
    if not args.output:
        parser.error("-o / --output is required")

    t0 = time.time()
    if args.bundle_dir:
        from bundler import bundle_from_dir
        clean_src = bundle_from_dir(args.bundle_dir, entry=args.entry)
        label = f"{args.entry}.bundle.lua"
    else:
        with open(args.input, "r", encoding="utf-8-sig") as f:
            clean_src = f.read()
        label = os.path.basename(args.input)

    gids: Optional[Tuple[int, int]] = None
    if args.game_ids:
        parsed_ids = [int(x.strip(), 0) for x in args.game_ids.split(",") if x.strip()]
        if parsed_ids:
            gids = (parsed_ids[0], parsed_ids[1] if len(parsed_ids) > 1 else parsed_ids[0])

    dom1 = parse_dom_profile_arg(args.dom_quorum) if args.dom_quorum else None
    dom2 = parse_dom_profile_arg(args.dom_quorum_2) if args.dom_quorum_2 else None
    rem_shard = int(str(args.remote_key_shard), 0) if args.remote_key_shard else 0

    bridge = PrometheusBridge()
    obf_code = compile_polymorphic_vm(
        clean_source=clean_src,
        rel_path=label,
        bridge=bridge,
        file_seed=args.seed,
        target=args.target,
        game_ids=gids,
        dom_profile_1=dom1,
        dom_profile_2=dom2,
        remote_key_url=args.remote_key_url,
        remote_key_shard=rem_shard,
    )
    stmts, max_loc = bridge.verify_luau_syntax(obf_code, label)
    os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
    with open(args.output, "w", encoding="utf-8", newline="\n") as f:
        f.write(obf_code)
    print(
        f"[Luaobf v9.0] Obfuscated {label} -> {args.output} | "
        f"{len(clean_src)}B -> {len(obf_code)}B | 1 line | max_locals={max_loc} | {time.time() - t0:.2f}s"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
