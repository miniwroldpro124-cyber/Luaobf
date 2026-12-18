#!/usr/bin/env python3
"""
Luaobf v10.0 — Polymorphic Luau / Lua 5.1 Dual-VM Obfuscator & Module Bundler
=============================================================================
Architecture highlights:
  1. Stage-1 Outer VM, 128-Bit Anti-Tamper Sponge & Fermat Opaque Predicates:
     - 4-word (128-bit) IEEE-754-exact ARX sponge `(K0, K1, K2, K3)` with Miyaguchi-Preneel
       feedforward (`K_i = S_i ^ IV_i`), positive behavioral C-primitive test vectors,
       `debug.info` C-closure / stack / arity & relative line-delta verification, metatable
       lock canaries, and whitened binary header (`inner_len ^ K2`, `s1_count ^ K3`, `s2_len ^ K1`).
     - Non-trivial Fermat's Little Theorem modular-exponentiation opaque predicates
       (`pow_mod(x, p - 1, p) == 1` over per-build primes `p in 40009..65521`) coupled with
       live runtime metatable/`pcall`/`gsub` behavioral invariants and live-cyclic CFF decoys.
  2. Stage-2 Packed 20-Byte `buffer` Register VM & True Native `LPH_NO_VIRTUALIZE`:
     - Unpacks Stage-2 bytecode directly into a flat 20-byte-per-PC Luau `buffer` (`_cbuf`,
       zero `{op, a, b, c}` instruction table allocations) with rotated `FORLOOP`, 24 hot-loop
       super-instructions, single-turn cluster dispatch, and 5-way polymorphic MBA (`bit32.bor`).
     - Compiles `LPH_NO_VIRTUALIZE(function(...) ... end)` closures into direct native Luau
       functions (`_native_fns`, zero `loadstring`, ~175M ops/sec) while keeping `LPH_JIT`,
       `LPH_JIT_MAX`, and `LPH_OBFUSCATED` support and weak-keyed `_reg_closures` GC.
  3. Zero-String ARX-128 Preimage Quorum DOM Lock & 256-Bit Ephemeral Diffie-Hellman Worker:
     - Replaces `GameId`-decryptable anchor names and recursive `FindFirstChild(..., true)` with
       bounded shallow container `GetChildren()` (`depth = 1..3`, `Folder` / `ModuleScript` /
       `Configuration`), matching 32-bit one-way ARX-128 preimage tags `h0` and unmasking
       `k-of-n` Shamir shares via unexposed `(h1, h2, h3)` words + optional `--game-props`.
     - Upgrades `cf_key_worker.js` + `--remote-key-url` to 256-bit Ephemeral Diffie-Hellman
       over Safe Prime `P_DH = 2^256 - 36113` (`G_DH = 2`), server-held `MASTER_SECRET` KDF,
       ARX-128 Encrypt-then-MAC, and Cloudflare Durable Object / KV anti-replay.
"""

from __future__ import annotations

import argparse
import itertools
import json
import os
import random
import re
import secrets
import struct
import sys
import time
import urllib.parse
from typing import Dict, List, Optional, Sequence, Set, Tuple, Union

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

# Verified 256-Bit Safe Prime (`P_DH = 2*Q_DH + 1`, `G_DH = 2` generates prime-order subgroup `Q_DH`)
DH_C = 36113
P_DH = (1 << 256) - DH_C
Q_DH = (P_DH - 1) >> 1
G_DH = 2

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
    "GetChildren",          # 50
    "getgenv",              # 51
    "getfenv",              # 52
]


def _shash24(s: str) -> int:
    h = 5381
    for b in s.encode("utf-8"):
        h = (h * 33 + b) % 16777216
    return h


CLS_FOLDER_H24 = _shash24("Folder")
CLS_MODSCR_H24 = _shash24("ModuleScript")
CLS_CONFIG_H24 = _shash24("Configuration")
CLS_MODEL_H24 = _shash24("Model")


def _is_prime_small(n: int) -> bool:
    if n < 2 or n % 2 == 0:
        return n == 2
    d = 3
    while d * d <= n:
        if n % d == 0:
            return False
        d += 2
    return True


def _pick_prime_16(rng: random.Random, lo: int = 40009, hi: int = 65521, exclude: Set[int] = frozenset()) -> int:
    while True:
        cand = rng.randrange(lo | 1, hi + 1, 2)
        if cand not in exclude and cand not in FORBIDDEN_MAGIC_NUMS and _is_prime_small(cand):
            return cand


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
# Zero-String One-Way ARX-128 Preimage Quorum DOM Shares & Property Binding
# =============================================================================
DomEntrySpec = Union[Tuple[str, str], Tuple[str, str, str]]


def _normalize_dom_entries(entries: Sequence[DomEntrySpec]) -> List[Tuple[str, str, str]]:
    out: List[Tuple[str, str, str]] = []
    for item in entries:
        if len(item) == 2:
            rtag, nm = item[0], item[1]
            cls_nm = "Folder"
        elif len(item) == 3:
            rtag, cls_nm, nm = item[0], item[1], item[2]
        else:
            raise ValueError(f"Invalid DOM entry tuple: {item!r}")
        out.append(("W" if rtag.lower().startswith("w") else "R", cls_nm, nm))
    return out


def compute_dom_preimage_arx128(
    gid: int,
    root_id: int,
    cls_name: str,
    node_name: str,
    rb_sig: int,
    dom_salt: int,
    mul_a: int,
    mul_b: int,
) -> Tuple[int, int, int, int]:
    """
    2-round 128-bit Miyaguchi-Preneel ARX one-way preimage hash over `(GameId, root_id, ClassName, Name, rb_sig)`.
    `depth` is intentionally omitted so renaming a parent container (`Core` -> `Core_v2`) leaves child
    preimage hashes `(h0, h1, h2, h3)` invariant at depths 1..3. Only `h0` is stored as a match tag;
    `(h1, h2, h3)` unmask the Shamir shares and CANNOT be derived offline from `h0` + `GameId`.
    """
    glo = gid % 67108864
    ghi = (gid // 67108864) % 134217728
    hc = _shash24(cls_name)
    hn = _shash24(node_name)
    i0 = (glo + (root_id & 0xFFFFFFFF)) % 4294967296
    i1 = (ghi * 65537 + hc) % 4294967296
    i2 = (hn * 257 + (hc % 251)) % 4294967296
    i3 = rb_sig & 0xFFFFFFFF
    a0, a1, a2, a3 = arx128_step(i0, i1, i2, i3, (hn ^ (dom_salt & 0xFFFFFFFF)) & 0xFFFFFFFF, mul_a, mul_b)
    a0, a1, a2, a3 = arx128_step(a0, a1, a2, a3, (glo ^ ghi ^ (root_id & 0xFFFFFFFF)) & 0xFFFFFFFF, mul_a, mul_b)
    return (
        (a0 ^ i0) & 0xFFFFFFFF,
        (a1 ^ i1) & 0xFFFFFFFF,
        (a2 ^ i2) & 0xFFFFFFFF,
        (a3 ^ i3) & 0xFFFFFFFF,
    )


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


def generate_preimage_quorum_dom_shares(
    secrets_3: Sequence[int],
    entries: Sequence[DomEntrySpec],
    threshold: int,
    gid: int,
    dom_r_id: int,
    dom_w_id: int,
    rb_sig: int,
    dom_salt: int,
    dom_arx1: int,
    dom_arx2: int,
    forbidden_3: Sequence[int] = (0, 0, 0),
    rng: Optional[random.Random] = None,
) -> Tuple[List[int], List[List[int]]]:
    r = rng or random.Random()
    norm_entries = _normalize_dom_entries(entries)
    n = len(norm_entries)
    if not (2 <= threshold <= n):
        raise ValueError(f"Invalid quorum threshold {threshold} for n={n} (require 2 <= k <= n)")

    tags_h0: List[int] = []
    masks_by_prime: List[List[int]] = [[], [], []]
    for rtag, cls_nm, nm in norm_entries:
        rid = dom_w_id if rtag == "W" else dom_r_id
        h0, h1, h2, h3 = compute_dom_preimage_arx128(
            gid=gid,
            root_id=rid,
            cls_name=cls_nm,
            node_name=nm,
            rb_sig=rb_sig,
            dom_salt=dom_salt,
            mul_a=dom_arx1,
            mul_b=dom_arx2,
        )
        tags_h0.append(h0)
        masks_by_prime[0].append(h1 % PRIME_P)
        masks_by_prime[1].append(h2 % PRIME_P2)
        masks_by_prime[2].append(h3 % PRIME_P3)

    if len(set(tags_h0)) != n:
        raise ValueError("Anchor h0 tag collision; regenerate dom_salt")

    primes_3 = (PRIME_P, PRIME_P2, PRIME_P3)
    masked_shares_3: List[List[int]] = []
    for m_idx, pr in enumerate(primes_3):
        sec = secrets_3[m_idx] % pr
        forb = {0, sec, forbidden_3[m_idx] % pr}
        while True:
            coeffs = [sec] + [r.randint(1, pr - 1) for _ in range(threshold - 1)]
            ys_raw = []
            for x in range(1, n + 1):
                val = 0
                xp = 1
                for c in coeffs:
                    val = (val + c * xp) % pr
                    xp = (xp * x) % pr
                ys_raw.append(val)

            bad_sub = False
            for sz in range(1, threshold):
                for comb in itertools.combinations(range(n), sz):
                    sub_x = [i + 1 for i in comb]
                    sub_y = [ys_raw[i] for i in comb]
                    if lagrange_interpolate_zero_fp(sub_x, sub_y, pr) in forb:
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
                    assert lagrange_interpolate_zero_fp(sub_x, sub_y, pr) == sec

            masked_shares_3.append([(ys_raw[i] - masks_by_prime[m_idx][i]) % pr for i in range(n)])
            break

    return tags_h0, masked_shares_3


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


def parse_game_props_arg(spec: str) -> List[Tuple[str, List[str], str]]:
    """
    Parses comma-separated external live property bindings:
      `game.CreatorId=123456,ws.MapVersion.Value=42,rs.BuildTag.Value=live`
    """
    out: List[Tuple[str, List[str], str]] = []
    if not spec:
        return out
    for raw_item in spec.split(","):
        item = raw_item.strip()
        if not item:
            continue
        if "=" not in item:
            raise ValueError(f"Invalid --game-props entry {item!r} (expected path=value)")
        lhs, rhs = item.split("=", 1)
        parts = [p.strip() for p in lhs.strip().split(".") if p.strip()]
        if len(parts) < 2:
            raise ValueError(f"Invalid --game-props path {lhs!r} (expected game.<Prop> or rs/ws.<Child>...)")
        head = parts[0].lower()
        if head in ("game", "datamodel", "g"):
            rkind = "G"
        elif head in ("ws", "workspace", "w"):
            rkind = "W"
        elif head in ("rs", "replicatedstorage", "r"):
            rkind = "R"
        else:
            raise ValueError(f"Unknown root {parts[0]!r} in --game-props (use game, rs, or ws)")
        out.append((rkind, parts[1:], rhs.strip()))
    return out


def compute_game_props_sig(
    props: Optional[Sequence[Tuple[str, List[str], str]]],
    rb_sig: int,
    prop_salt: int,
    mul_a: int,
    mul_b: int,
) -> int:
    if not props:
        return 0
    s0 = (0x243F6A88 ^ (prop_salt & 0xFFFFFFFF)) & 0xFFFFFFFF
    s1 = rb_sig & 0xFFFFFFFF
    s2 = 0x85A308D3
    s3 = 0x13198A2E
    for idx, (_, _, exp_val) in enumerate(props):
        hv = 5381
        for b in str(exp_val).encode("utf-8"):
            hv = (hv * 33 + b) % 4294967296
        s0, s1, s2, s3 = arx128_step(s0, s1, s2, s3, (hv ^ ((idx + 1) * 0x9E3779B1)) & 0xFFFFFFFF, mul_a, mul_b)
    return (s0 ^ s2 ^ _rotl32(s1, 7) ^ (s3 >> 5)) & 0xFFFFFFFF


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
# v10.0 256-Bit Ephemeral Diffie-Hellman + Server MASTER_SECRET KDF Helpers
# =============================================================================
def cf_djb2_u32(s: str) -> int:
    h = 5381
    for ch in s:
        h = (h * 33 + ord(ch)) % 4294967296
    return h & 0xFFFFFFFF


def cf_is_valid_dh_public(pub: int) -> bool:
    return isinstance(pub, int) and 2 <= pub <= (P_DH - 2) and pow(pub, Q_DH, P_DH) == 1


def cf_derive_master_shard(master_secret: str, build_id: int) -> int:
    raw = str(master_secret).encode("utf-8")
    pad_len = max(4, ((len(raw) + 3) // 4) * 4)
    padded = raw + b"\x00" * (pad_len - len(raw))
    iv0, iv1, iv2, iv3 = 0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A
    s0, s1, s2, s3 = (iv0 ^ (len(raw) & 0xFFFFFFFF)) & 0xFFFFFFFF, iv1, iv2, iv3
    for off in range(0, pad_len, 4):
        w = padded[off] | (padded[off + 1] << 8) | (padded[off + 2] << 16) | (padded[off + 3] << 24)
        s0, s1, s2, s3 = arx128_step(s0, s1, s2, s3, w)
    bid = build_id & 0xFFFFFFFF
    s0, s1, s2, s3 = arx128_step(s0, s1, s2, s3, bid)
    s0, s1, s2, s3 = arx128_step(s0, s1, s2, s3, (bid ^ 0x9E3779B9) & 0xFFFFFFFF)
    f0, f1, f2, f3 = (s0 ^ iv0) & 0xFFFFFFFF, (s1 ^ iv1) & 0xFFFFFFFF, (s2 ^ iv2) & 0xFFFFFFFF, (s3 ^ iv3) & 0xFFFFFFFF
    return (((f0 + f2) % 4294967296) ^ f1 ^ (f3 >> 9)) & 0xFFFFFFFF


def cf_fold_shared_secret128(shared_s: int) -> Tuple[int, int, int, int]:
    words = [(shared_s >> (32 * i)) & 0xFFFFFFFF for i in range(8)]
    return (
        (words[0] ^ words[4]) & 0xFFFFFFFF,
        (words[1] ^ words[5]) & 0xFFFFFFFF,
        (words[2] ^ words[6]) & 0xFFFFFFFF,
        (words[3] ^ words[7]) & 0xFFFFFFFF,
    )


def cf_derive_dh_session_key(
    shared_s: int,
    a_low32: int,
    b_low32: int,
    hw_sig: int,
    build_id: int,
    tok_key: int,
) -> Tuple[int, int, int, int, int]:
    k0, k1, k2, k3 = cf_fold_shared_secret128(shared_s)
    k0, k1, k2, k3 = arx128_step(k0, k1, k2, k3, a_low32 & 0xFFFFFFFF)
    k0, k1, k2, k3 = arx128_step(k0, k1, k2, k3, b_low32 & 0xFFFFFFFF)
    k0, k1, k2, k3 = arx128_step(k0, k1, k2, k3, hw_sig & 0xFFFFFFFF)
    k0, k1, k2, k3 = arx128_step(k0, k1, k2, k3, ((build_id ^ tok_key) & 0xFFFFFFFF))
    ks32 = (((k0 + k2) % 4294967296) ^ k1 ^ (k3 >> 9)) & 0xFFFFFFFF
    return ks32, k0, k1, k2, k3


def cf_compute_dh_transcript_mac(k0: int, k1: int, k2: int, k3: int, cipher32: int) -> int:
    m0, m1, m2, m3 = arx128_step(k0, k1, k2, k3, ((cipher32 ^ 0xA53C9E17) & 0xFFFFFFFF))
    return (((m0 + m3) % 4294967296) ^ m1 ^ (m2 >> 11)) & 0xFFFFFFFF


def cf_encrypt_dh_shard_payload(
    shard32: int,
    client_pub_a: int,
    server_priv_b: int,
    hw_sig: int,
    build_id: int,
    tok_key: int,
) -> str:
    server_pub_b = pow(G_DH, server_priv_b, P_DH)
    shared_s = pow(client_pub_a, server_priv_b, P_DH)
    a_low = client_pub_a & 0xFFFFFFFF
    b_low = server_pub_b & 0xFFFFFFFF
    ks32, k0, k1, k2, k3 = cf_derive_dh_session_key(shared_s, a_low, b_low, hw_sig, build_id, tok_key)
    cipher32 = ((shard32 & 0xFFFFFFFF) ^ ks32) & 0xFFFFFFFF
    mac32 = cf_compute_dh_transcript_mac(k0, k1, k2, k3, cipher32)
    return f"0x{server_pub_b:064x}:{cipher32:08x}:{mac32:08x}"


def cf_decrypt_dh_shard_payload(
    payload: str,
    client_priv_a: int,
    client_pub_a: int,
    hw_sig: int,
    build_id: int,
    tok_key: int,
) -> Optional[int]:
    m = re.fullmatch(r"0x([0-9a-f]{64}):([0-9a-f]{8}):([0-9a-f]{8})", payload.strip().lower())
    if not m:
        return None
    server_pub_b = int(m.group(1), 16)
    if not cf_is_valid_dh_public(server_pub_b):
        return None
    cipher32 = int(m.group(2), 16) & 0xFFFFFFFF
    got_mac = int(m.group(3), 16) & 0xFFFFFFFF
    shared_s = pow(server_pub_b, client_priv_a, P_DH)
    ks32, k0, k1, k2, k3 = cf_derive_dh_session_key(
        shared_s, client_pub_a & 0xFFFFFFFF, server_pub_b & 0xFFFFFFFF, hw_sig, build_id, tok_key
    )
    if got_mac != cf_compute_dh_transcript_mac(k0, k1, k2, k3, cipher32):
        return None
    return (cipher32 ^ ks32) & 0xFFFFFFFF


def _make_dh_decoy_payload(seed_tag: str, r: random.Random) -> str:
    decoy_exp = (r.getrandbits(128) | (1 << 127)) & ~1
    decoy_b = pow(G_DH, decoy_exp, P_DH)
    salt = cf_djb2_u32(seed_tag)
    c_hex = (r.getrandbits(32) ^ salt) & 0xFFFFFFFF
    m_hex = (r.getrandbits(32) ^ _rotl32(salt, 13)) & 0xFFFFFFFF
    return f"0x{decoy_b:064x}:{c_hex:08x}:{m_hex:08x}"


def cf_worker_simulate_http(
    req_url: str,
    key_shard: int = 0,
    hub_token: str = "",
    seen_nonces: Optional[Set[str]] = None,
    allowed_hwids: Optional[Set[str]] = None,
    banned_hwids: Optional[Set[str]] = None,
    master_secret: str = "",
    rng: Optional[random.Random] = None,
) -> str:
    r = rng or random.SystemRandom()
    parsed = urllib.parse.urlsplit(req_url)
    qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    got_tok = qs.get("t", [""])[0]
    if hub_token and got_tok != hub_token:
        return _make_dh_decoy_payload("tok:" + got_tok, r)

    raw_b = qs.get("b", ["0"])[0].strip().lower().removeprefix("0x")
    raw_a = qs.get("a", [""])[0].strip().lower().removeprefix("0x")
    raw_h = qs.get("h", ["0"])[0].strip().lower().removeprefix("0x")
    if (
        not re.fullmatch(r"[0-9a-f]{1,8}", raw_b)
        or not re.fullmatch(r"[0-9a-f]{1,64}", raw_a)
        or not re.fullmatch(r"[0-9a-f]{1,8}", raw_h)
    ):
        return _make_dh_decoy_payload("fmt:" + raw_b, r)

    build_id = int(raw_b, 16) & 0xFFFFFFFF
    hw_sig = int(raw_h, 16) & 0xFFFFFFFF
    hw_hex = f"{hw_sig:08x}"
    a_hex64 = raw_a.zfill(64)
    client_pub_a = int(a_hex64, 16)

    if not cf_is_valid_dh_public(client_pub_a):
        return _make_dh_decoy_payload("subgrp:" + a_hex64[:16], r)

    if banned_hwids and hw_hex in {x.lower().removeprefix("0x").zfill(8) for x in banned_hwids}:
        return _make_dh_decoy_payload("ban:" + hw_hex, r)
    if allowed_hwids and hw_hex not in {x.lower().removeprefix("0x").zfill(8) for x in allowed_hwids}:
        return _make_dh_decoy_payload("allow:" + hw_hex, r)

    replay_key = f"{hw_hex}:{a_hex64}"
    if seen_nonces is not None:
        if replay_key in seen_nonces:
            return _make_dh_decoy_payload("replay:" + replay_key[:24], r)
        seen_nonces.add(replay_key)

    eff_shard = (
        cf_derive_master_shard(master_secret, build_id)
        if master_secret
        else (key_shard & 0xFFFFFFFF)
    )
    tok_key = cf_djb2_u32(hub_token)
    server_priv_b = (r.getrandbits(128) | (1 << 127)) & ~1
    return cf_encrypt_dh_shard_payload(eff_shard, client_pub_a, server_priv_b, hw_sig, build_id, tok_key)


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
    local orig_char = string.char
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
            if b == nil then return a == nil and 0 or orig_floor(a % MOD32) end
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
        writeu32 = function(u, off, v)
            local b = buf_store[u]; off = orig_floor(off)
            if not b or off < 0 or off + 3 >= b.len then error("oob", 0) end
            v = orig_floor(v % MOD32)
            local d = b.d
            d[off] = v % 256; v = (v - d[off]) / 256
            d[off + 1] = v % 256; v = (v - d[off + 1]) / 256
            d[off + 2] = v % 256
            d[off + 3] = (v - d[off + 2]) / 256
        end,
        tostring = function(u)
            local b = buf_store[u]
            if not b then error("invalid buffer", 0) end
            local d, n = b.d, b.len
            if n <= 0 then return "" end
            local parts, k = {}, 0
            for i = 0, n - 1, 32 do
                local lim = i + 31; if lim >= n then lim = n - 1 end
                local chunk = {}
                for j = i, lim do chunk[#chunk + 1] = d[j] or 0 end
                k = k + 1; parts[k] = orig_char(orig_unpack(chunk))
            end
            return table.concat(parts)
        end,
    }

    if not coroutine then coroutine = {} end
    coroutine.isyieldable = function() return false end

    local rbx_types = {}
    local rbx_kids = {}
    _G.typeof = function(v) return rbx_types[v] or (buf_store[v] and "buffer") or orig_type(v) end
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
        [buffer.readu8] = true, [buffer.writeu8] = true, [buffer.readu32] = true, [buffer.writeu32] = true,
        [buffer.tostring] = true,
        [coroutine.isyieldable] = true, [_G.typeof] = true, [_G.Vector3.new] = true,
        [_G.UDim2.fromOffset] = true, [_G.task.wait] = true, [_G.os.clock] = true,
    }

    local function make_inst(cls, name, children, on_hit, extra_props, on_rec_ffc)
        local u = orig_newproxy(true)
        rbx_types[u] = "Instance"
        local cmap = children or {}
        rbx_kids[u] = cmap
        local ffc
        ffc = function(_, cname, rec)
            if rec and on_rec_ffc then on_rec_ffc(cname) end
            if cmap[cname] ~= nil then return cmap[cname] end
            if rec then
                for _, ch in orig_pairs(cmap) do
                    local f = ffc(ch, cname, true)
                    if f ~= nil then return f end
                end
            end
            return nil
        end
        local get_ch = function()
            local arr = {}
            for _, ch in orig_pairs(cmap) do arr[#arr + 1] = ch end
            return arr
        end
        orig_gmt(u).__index = function(_, k)
            if k == "ClassName" then return cls end
            if k == "Name" then return name end
            if k == "FindFirstChild" then return ffc end
            if k == "GetChildren" then return get_ch end
            if extra_props and extra_props[k] ~= nil then return extra_props[k] end
            if cmap[k] ~= nil then return cmap[k] end
            if on_hit then on_hit(k) end
            error("STAGE2_INST_" .. tostring(k), 0)
        end
        return u
    end

    local function make_rbx_env(gid, on_stage2_hit, opts)
        opts = opts or {}
        local ren = opts.rename_dom or {}
        local rec_cb = opts.on_rec_ffc
        local function rn(nm) return ren[nm] or nm end
        local rs_ch, ws_ch = {}, {}
        local node_by_orig = {}
        if not opts.no_dom and dom_spec_map and dom_spec_map[gid] then
            for _, item in ipairs(dom_spec_map[gid]) do
                local rtag = item[1]
                local cls, orig_nm, parent_orig = "Folder", item[2], nil
                if item[3] ~= nil and item[4] ~= nil then
                    cls, orig_nm, parent_orig = item[2], item[3], item[4]
                elseif item[3] ~= nil then
                    cls, orig_nm = item[2], item[3]
                end
                local nm = rn(orig_nm)
                if nm ~= "DROP" then
                    local sub_map = {}
                    local inst = make_inst(cls, nm, sub_map, on_stage2_hit, nil, rec_cb)
                    node_by_orig[orig_nm] = sub_map
                    if parent_orig and node_by_orig[parent_orig] then
                        node_by_orig[parent_orig][nm] = inst
                    elseif rtag == "W" then
                        ws_ch[nm] = inst
                    else
                        rs_ch[nm] = inst
                    end
                end
            end
            ws_ch["Baseplate"] = make_inst("Part", "Baseplate", {
                Decoy = make_inst("Folder", "Decoy", nil, on_stage2_hit, nil, rec_cb),
            }, on_stage2_hit, nil, rec_cb)
        end
        local rs_obj = make_inst("ReplicatedStorage", "ReplicatedStorage", rs_ch, on_stage2_hit, opts.rs_props, rec_cb)
        local ws = make_inst("Workspace", "Workspace", ws_ch, on_stage2_hit, opts.ws_props, rec_cb)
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
            if opts.game_props and opts.game_props[k] ~= nil then return opts.game_props[k] end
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
# Stage-2 Prometheus Vmify Bridge (v10.0)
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
                h = (h * cfg.tag_lcg_m + eq2 + cfg.tag_inc) % MOD32
                return bxor32(h, rshift32(h, 13)) % 65536
            end

            local function computeIntMask7(pseed, k3, k4, idx, m1, m2, lcgM, lcgC)
                local h = (bxor32(pseed, k3) * m1 + (k4 % 16777216) + idx * m2) % MOD32
                h = bxor32(h, rshift32(h, 15))
                h = (h * lcgM + lcgC) % MOD32
                return bxor32(h, rshift32(h, 12)) % 128
            end

            local function serializeProto(proto, layout, out, strSalt, opSalt, cfg, isChild)
                strSalt = strSalt % 16777216
                opSalt = opSalt % 16777216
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
                            local eq2 = bxor32((cfg.k3 + i * cfg.q_m2) % MOD32, cfg.k1)
                            local etag = computeOneWayKTag(eq1, eq2, i, cfg)
                            if t == "boolean" then
                                emitEncByte(c and cfg.t_true or cfg.t_false)
                                emitU16LE(etag)
                            elseif t == "number" then
                                if c == math.floor(c) and c >= -2147483647 and c <= 2147483647 and (c ~= 0 or 1/c > 0) then
                                    local numMask = computeIntMask7(pseed, cfg.k3, cfg.k4, i, cfg.num_m1, cfg.num_m2, cfg.im_lcg_m, cfg.im_lcg_c)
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
                        local fetchVst = proto.fetchVst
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
                            local fv7 = ((fetchVst and fetchVst[i]) or 0) % 128
                            local sboxOp = bxor32(cfg.inv_op_perm[enc[1]], fv7)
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
                                        emitVarint(bxor32(-v, fv7))
                                    else
                                        emitVarint(bxor32(v, fv7))
                                    end
                                end
                            end
                        end
                    elseif sec == 7 then
                        local children = proto.children or {{}}
                        emitVarint(#children)
                        for i = 1, #children do
                            local child = children[i]
                            local nid = child.nativeId or 0
                            emitVarint(nid)
                            if nid == 0 then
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
                local layout = Layout.new(seed, {{ min_dummy_fields = cfg.wm_carrier and 3 or nil }})
                local compileOpts = {{
                    vst_mul = cfg.vst_mul,
                    vst_inc = cfg.vst_inc,
                    vst_shr = cfg.vst_shr,
                    init_vst = cfg.init_vst,
                    is_luau = cfg.is_luau,
                }}
                local proto = Compiler:compile(ast, compileOpts)
                local totalInsns, totalConsts, totalProtos = countProtoStats(proto)

                local ps = bxor32(
                    cfg.k1 % MOD32,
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
                    st_exec = cfg.st_exec, vst_mul = cfg.vst_mul, vst_inc = cfg.vst_inc, vst_shr = cfg.vst_shr,
                    vst_init_mask = cfg.vst_init_mask, mba_c1 = cfg.mba_c1, mba_c2 = cfg.mba_c2,
                    wm_carrier = cfg.wm_carrier,
                }}

                local nfParts = {{}}
                local nsrcs = proto.nativeSources or {{}}
                for idx = 1, #nsrcs do
                    nfParts[#nfParts + 1] = string.format("[%d] = (%s)", idx, nsrcs[idx])
                end
                local nativeFnsInit = (#nfParts > 0) and ("{{ " .. table.concat(nfParts, ", ") .. " }}") or "nil"

                local f = layout.fields
                local rawRt = Runtime.build(layout, rtOpts)
                rawRt = rawRt:gsub("__UPV_ERR__%('unknown VM opcode: '%s*%.%.%s*tostring%(opcode%),%s*0%)", "return")
                rawRt = rawRt:gsub("nativeError%('unknown VM opcode: '%s*%.%.%s*tostring%(opcode%),%s*0%)", "return")
                rawRt = rawRt:gsub("if x == nil then __UPV_ERR__%([^%)]+%) end", "if x == nil then return end")
                rawRt = rawRt:gsub("if x == nil then nativeError%([^%)]+%) end", "if x == nil then return end")
                rawRt = rawRt:gsub('__UPV_SEL__%("#",%s*%.%.%.%)', "__UPV_SEL__(_sharp, ...)")
                rawRt = rawRt:gsub('nativeSelect%("#",%s*%.%.%.%)', "__UPV_SEL__(_sharp, ...)")

                local readBlobByte = cfg.is_luau and "__UPV_BRU8__(_blob, _pos - 1)" or "(_blob[_pos] or 0)"
                local allocEncK = cfg.is_luau
                    and "local _eb_arr = __UPV_BCREATE__(_l); for _j = 1, _l do __UPV_BWU8__(_eb_arr, _j - 1, __UPV_BRU8__(_blob, _pos - 1)); _pos = _pos + 1 end; _enc_k[_i] = _eb_arr"
                    or "local _eb_arr = {{}}; for _j = 1, _l do _eb_arr[_j] = _blob[_pos] or 0; _pos = _pos + 1 end; _enc_k[_i] = _eb_arr"
                local allocStrOut = cfg.is_luau and "local _out = __UPV_BCREATE__(_len)" or "local _out = {{}}"
                local writeStrByte = cfg.is_luau and "__UPV_BWU8__(_out, _j - 1, _band(_bxor(_eb, _st), 255))" or "_out[_j] = _band(_bxor(_eb, _st), 255)"
                local finishStrOut = cfg.is_luau and "__UPV_BTOS__(_out)" or "_b2s(_out, _len)"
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
                    local valExpr
                    if cfg.wm_carrier and dIdx <= 3 then
                        valExpr = string.format("__WM_C%d__", dIdx - 1)
                    else
                        valExpr = (df.kind == "num") and string.format("_bxor(_pseed, %d)", (dIdx * 4099 + cfg.ps_inc) % 65521)
                            or ((df.kind == "bool") and "((_os % 2) == 0)"
                            or ((df.kind == "tbl") and "{{ _ss % 251, _os % 241 }}" or "function() return _pseed end"))
                    end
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
                        _ih = (_ih * %d + %d) %% 4294967296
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
                _th = (_th * %d + _q2_32 + %d) %% 4294967296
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
                %s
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
                    %s
                    _st = (_st * %d + _eb + %d) %% 4294967296
                end
                local _val = %s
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
                        cfg.t_false, cfg.t_true, cfg.t_pint, cfg.t_nint, cfg.num_m1, cfg.num_m2, cfg.im_lcg_m, cfg.im_lcg_c, cfg.t_pint,
                        cfg.t_float, f.constants, cfg.tag_m1, cfg.tag_m2, cfg.tag_m3, cfg.tag_lcg_m, cfg.tag_inc,
                        allocStrOut, cfg.q_mix, cfg.st_m1, cfg.st_m2, cfg.st_m3, cfg.st_inc, cfg.st_nz,
                        readEncKByte, cfg.sh1, cfg.sh2, cfg.sh3, writeStrByte, cfg.lcg_mul, cfg.lcg_inc, finishStrOut, nextState[5]
                    ),
                    [6] = cfg.is_luau and string.format([=[
            local _ncode = _rv()
            if _bad or _ncode > _end then return nil end
            local _ikey = _bxor(_k4_16, (_ss * %d + _os * %d) %% 65536)
            if _ikey == 0 then _ikey = %d end
            local _jkey = _bxor(_ikey, (_os * %d + %d) %% 65536)
            if _jkey == 0 then _jkey = %d end
            local _cbuf, _arrs = __UPV_BCREATE__(_ncode * 20), {{}}
            local _code = {{ [-1] = _jkey, [0] = _ikey, [1] = _cbuf, [2] = _arrs }}
            for _i = 1, _ncode do
                if _pos + 1 > _end then return nil end
                local _op = _bxor(_rb(), (_i * %d + _os) %% 256)
                local _mask = _bxor(_rb(), (_i * %d + _ss) %% 256)
                local _im = _bxor(_ikey, (_i * %d) %% 65536)
                local _base = (_i - 1) * 20
                __UPV_BWU32__(_cbuf, _base, _bxor(_op, _im %% 256) + _mask * 256)
                local _m = _mask
                for _slot = 2, 5 do
                    local _st = _m %% 4; _m = (_m - _st) / 4
                    local _woff = _base + (_slot - 1) * 4
                    if _st == 1 or _st == 2 then
                        __UPV_BWU32__(_cbuf, _woff, _bxor(_rv(), _im))
                    elseif _st == 3 then
                        __UPV_BWU32__(_cbuf, _woff, _im)
                        local _al = _rv()
                        if _bad or _al > _end then return nil end
                        local _arr = {{}}
                        for _j = 1, _al do _arr[_j] = _rv() end
                        local _arow = _arrs[_i]
                        if not _arow then _arow = {{}}; _arrs[_i] = _arow end
                        _arow[_slot] = _arr
                    else
                        __UPV_BWU32__(_cbuf, _woff, _im)
                    end
                end
            end
            if _bad then return nil end
            _p[%d] = _code
            _rs = 0x%X]=], cfg.ik_m1, cfg.ik_m2, cfg.ik_nz, cfg.jk_m1, cfg.jk_inc, cfg.jk_nz, cfg.op_m1, cfg.mode_m1, cfg.pc_mul, f.code, nextState[6])
                    or string.format([=[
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
                local _nid = _rv()
                if _bad then return nil end
                if _nid > 0 then
                    _ch[_i] = {{ [0] = 2, _nid }}
                else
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
    local _ln_base = (__UPV_DINFO__ and __UPV_DINFO__(_gk1, _l_str)) or 0
    local _native_fns = __NATIVE_FNS_INIT__
    local function _rproto(_off, _end, _ss, _os, _in_caps)
        local _pos, _bad = _off, false
        local _ln_rp = (((__UPV_DINFO__ and __UPV_DINFO__(_rproto, _l_str)) or _ln_base) - _ln_base) %% 65536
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
    local _Information = {{ _root, _gk1, _gk2, _gk3, _gk4, _hsalt, _mat, _ln_base, _native_fns }}
    _root = nil
    __VM_RUNTIME_BODY__
end
]=],
                    cfg.km1, cfg.km2, cfg.km3, cfg.km4,
                    cfg.km1, cfg.km2, cfg.km3, cfg.km4,
                    cfg.base_ss24, cfg.base_os24,
                    cfg.ps_arx1, cfg.ps_arx2,
                    cfg.rp_lmul1, cfg.rp_lmul2,
                    cfg.ps_m1, cfg.ps_m2, cfg.ps_inc,
                    readBlobByte, rpSt[cfg.sec_order[1]]
                )

                unpackAndRunSrc = unpackAndRunSrc:gsub("__NATIVE_FNS_INIT__", function() return nativeFnsInit end)
                unpackAndRunSrc = unpackAndRunSrc:gsub("__RPROTO_SECTIONS__", function() return rprotoCffBody end)
                rawRt = rawRt:gsub("__PROTOTYPES__", "_Information")
                unpackAndRunSrc = unpackAndRunSrc:gsub("__VM_RUNTIME_BODY__", function() return rawRt end)

                local rtAst = Parser:new({{ LuaVersion = cfg.is_luau and "LuaU" or "Lua51" }}):parse(unpackAndRunSrc, "vm_rt")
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

        self._mangle_luau_fn = self.rt.eval(
            """
            function(code, seed)
                math.randomseed(seed or 202611)
                local ast = Parser:new({ LuaVersion = "LuaU" }):parse(code, "v11_stub")
                analyzeBindings(ast)
                if type(NameGenerators.MangledShuffled.prepare) == "function" then
                    NameGenerators.MangledShuffled.prepare(ast)
                end
                renameVariables(ast, {
                    Keywords = Enums.Conventions.LuaU.Keywords,
                    generateName = NameGenerators.MangledShuffled.generateName,
                    prefix = "",
                })
                local out = Unparser:new({ LuaVersion = "LuaU", PrettyPrint = false }):unparse(ast)
                return (out:gsub("[\\r\\n]+", " "))
            end
            """
        )

    def mangle_and_minify_luau(self, code: str, seed: int = 202611) -> str:
        return str(self._mangle_luau_fn(code, seed)).strip() + "\n"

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
            if any(c.isupper() for c in cand) and cand not in self._used:
                self._used.add(cand)
                return cand

    def __getitem__(self, key: str) -> str:
        if key not in self._map:
            self._map[key] = self.alloc()
        return self._map[key]


# =============================================================================
# Core v10.0 Dual-VM Polymorphic Compiler
# =============================================================================
def compile_polymorphic_vm(
    clean_source: str,
    rel_path: str = "chunk.lua",
    bridge: Optional[PrometheusBridge] = None,
    file_seed: Optional[int] = None,
    target: str = "luau",
    game_ids: Optional[Tuple[int, int]] = None,
    dom_profile_1: Optional[Tuple[int, Sequence[DomEntrySpec]]] = None,
    dom_profile_2: Optional[Tuple[int, Sequence[DomEntrySpec]]] = None,
    remote_key_url: Optional[str] = None,
    remote_key_shard: int = 0,
    remote_master_secret: str = "",
    build_id: Optional[int] = None,
    game_props: Optional[Sequence[Tuple[str, List[str], str]]] = None,
    game_props_2: Optional[Sequence[Tuple[str, List[str], str]]] = None,
    obfuscate_module_ids: bool = True,
    wm_carrier: bool = False,
) -> str:
    """
    Compiles `clean_source` into a single-line v10.0 Dual-VM obfuscated Luau/Lua51 chunk.
    - When `game_ids`, `dom_profile_*`, `game_props*`, and `remote_key_url` are omitted (`None`),
      emits Universal Luau / Lua 5.1 output while keeping full 128-bit ARX anti-tamper/anti-hook
      sponge + Fermat Stage-1 + Packed `buffer` Stage-2 VM + native `LPH_NO_VIRTUALIZE` support.
    - When `game_ids` / `dom_profile_*` / `game_props*` / `remote_key_url` are provided, binds
      decryption cryptographically to Roblox Universe `GameId`(s), zero-string ARX-128 preimage
      `k-of-n` Shamir DOM shares (via shallow container `GetChildren()`), live external properties,
      and/or 256-bit Ephemeral Diffie-Hellman Cloudflare Worker key transport.
    """
    if bridge is None:
        bridge = PrometheusBridge()
    if file_seed is None:
        file_seed = secrets.randbits(32)
    rng = random.Random(file_seed)
    is_luau = target == "luau"
    lock_roblox = is_luau and bool(game_ids or dom_profile_1 or remote_key_url or game_props or game_props_2)

    def rand_safe(lo: int, hi: int) -> int:
        while True:
            v = rng.randint(lo, hi)
            if v not in FORBIDDEN_MAGIC_NUMS:
                return v

    def rand_lcg_mul4() -> int:
        m = rng.randint(275_001, 485_000) * 4 + 1
        while m == 1664525 or m in FORBIDDEN_MAGIC_NUMS:
            m = rng.randint(275_001, 485_000) * 4 + 1
        return m

    def rand_lcg_odd() -> int:
        c = rng.randint(150_000_001, 440_000_000) * 2 + 1
        while c == 1013904223 or c in FORBIDDEN_MAGIC_NUMS:
            c = rng.randint(150_000_001, 440_000_000) * 2 + 1
        return c

    if obfuscate_module_ids and clean_source.startswith("local __modules = {"):
        clean_source = obfuscate_bundled_module_keys(clean_source, rng)

    eff_build_id = (build_id & 0xFFFFFFFF) if build_id is not None else rand_safe(0x100001, 0x7EFFFFFF)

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
    if lock_roblox and remote_key_url:
        eff_rem32 = (
            cf_derive_master_shard(remote_master_secret, eff_build_id)
            if remote_master_secret
            else (remote_key_shard & 0xFFFFFFFF)
        )
    else:
        eff_rem32 = rem_local_fallback if lock_roblox else 0
    eff_rem_rot = ((eff_rem32 >> 7) | ((eff_rem32 << 25) & 0xFFFFFFFF)) & 0xFFFFFFFF
    inv_mul1 = rng.randint(37, 251) * 2 + 1
    inv_mul2 = rng.randint(19, 241) * 2 + 1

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
    eff_gid_mode = bool(game_ids)
    has_dom1 = lock_roblox and dom_profile_1 is not None and len(dom_profile_1[1]) >= 2
    has_dom2 = lock_roblox and dom_profile_2 is not None and len(dom_profile_2[1]) >= 2 and target_g2 != target_g1
    dom1_thresh = dom_profile_1[0] if (has_dom1 and dom_profile_1 is not None) else 1
    dom2_thresh = dom_profile_2[0] if (has_dom2 and dom_profile_2 is not None) else 1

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

    dom_r_id = rand_safe(100_001, 0x3EFFFFFF)
    dom_w_id = rand_safe(100_001, 0x3EFFFFFF)
    while dom_w_id == dom_r_id:
        dom_w_id = rand_safe(100_001, 0x3EFFFFFF)
    dom_salt = rand_safe(100_001, 0x3EFFFFFF)
    dom1_tags: List[int] = []
    dom2_tags: List[int] = []
    dom1_shares_3: List[List[int]] = [[], [], []]
    dom2_shares_3: List[List[int]] = [[], [], []]

    if has_dom1 and dom_profile_1 is not None:
        while True:
            dom_r_id = rand_safe(100_001, 0x3EFFFFFF)
            dom_w_id = rand_safe(100_001, 0x3EFFFFFF)
            if dom_r_id == dom_w_id:
                continue
            dom_salt = rand_safe(100_001, 0x3EFFFFFF)
            try:
                dom1_tags, dom1_shares_3 = generate_preimage_quorum_dom_shares(
                    secrets_3=dom_sec_1,
                    entries=dom_profile_1[1],
                    threshold=dom_profile_1[0],
                    gid=target_g1 if eff_gid_mode else 0,
                    dom_r_id=dom_r_id,
                    dom_w_id=dom_w_id,
                    rb_sig=EXPECTED_RB_SIG,
                    dom_salt=dom_salt,
                    dom_arx1=dom_arx1,
                    dom_arx2=dom_arx2,
                    forbidden_3=dom_sec_2 if has_dom2 else (0, 0, 0),
                    rng=rng,
                )
                if has_dom2 and dom_profile_2 is not None:
                    dom2_tags, dom2_shares_3 = generate_preimage_quorum_dom_shares(
                        secrets_3=dom_sec_2,
                        entries=dom_profile_2[1],
                        threshold=dom_profile_2[0],
                        gid=target_g2 if eff_gid_mode else 0,
                        dom_r_id=dom_r_id,
                        dom_w_id=dom_w_id,
                        rb_sig=EXPECTED_RB_SIG,
                        dom_salt=dom_salt,
                        dom_arx1=dom_arx1,
                        dom_arx2=dom_arx2,
                        forbidden_3=dom_sec_1,
                        rng=rng,
                    )
            except ValueError:
                continue
            combined_tags = set(dom1_tags) | set(dom2_tags)
            if len(combined_tags) == len(dom1_tags) + len(dom2_tags) and not (combined_tags & FORBIDDEN_MAGIC_NUMS):
                break

    prop_salt = rand_safe(100_001, 0x3EFFFFFF)
    prop_sig_1 = compute_game_props_sig(game_props, EXPECTED_RB_SIG, prop_salt, dom_arx1, dom_arx2) if lock_roblox else 0
    eff_props_2 = game_props_2 if game_props_2 is not None else game_props
    prop_sig_2 = compute_game_props_sig(eff_props_2, EXPECTED_RB_SIG, prop_salt, dom_arx1, dom_arx2) if lock_roblox else 0

    if lock_roblox:
        dmix_1 = [
            (EXPECTED_RB_SIG ^ dom_sec_1[0] ^ eff_rem32 ^ prop_sig_1) & 0xFFFFFFFF,
            (EXPECTED_RB_SIG ^ dom_sec_1[1] ^ eff_rem_rot ^ _rotl32(prop_sig_1, 11)) & 0xFFFFFFFF,
            (EXPECTED_RB_SIG ^ ((dom_sec_1[0] * 257 + eff_rem32) % 4294967296) ^ dom_sec_1[2] ^ prop_sig_1) & 0xFFFFFFFF,
            (EXPECTED_RB_SIG ^ ((dom_sec_1[1] * 521 + dom_sec_1[2]) % 4294967296) ^ eff_rem32 ^ _rotl32(prop_sig_1, 19)) & 0xFFFFFFFF,
        ]
        dmix_2 = [
            (EXPECTED_RB_SIG ^ dom_sec_2[0] ^ eff_rem32 ^ prop_sig_2) & 0xFFFFFFFF,
            (EXPECTED_RB_SIG ^ dom_sec_2[1] ^ eff_rem_rot ^ _rotl32(prop_sig_2, 11)) & 0xFFFFFFFF,
            (EXPECTED_RB_SIG ^ ((dom_sec_2[0] * 257 + eff_rem32) % 4294967296) ^ dom_sec_2[2] ^ prop_sig_2) & 0xFFFFFFFF,
            (EXPECTED_RB_SIG ^ ((dom_sec_2[1] * 521 + dom_sec_2[2]) % 4294967296) ^ eff_rem32 ^ _rotl32(prop_sig_2, 19)) & 0xFFFFFFFF,
        ]
        unil_dmix = [rem_local_fallback, rem_local_rot, rem_local_fallback, rem_local_fallback]
        for j_idx, pr in enumerate(GAME_PRIMES):
            gnz = rand_safe(100_000_001, 0x7EFFFFFF)
            while True:
                gs = rand_safe(100_001, 0x7EFFFFFF)
                if gs in g_salts:
                    continue
                u1 = hash_game_u(target_g1 if eff_gid_mode else 0, dmix_1[j_idx], gs, g_shifts, g_lcg_m, g_lcg_c, pr, gh_nz=gnz)
                u2 = hash_game_u(target_g2 if eff_gid_mode else 0, dmix_2[j_idx], gs, g_shifts, g_lcg_m, g_lcg_c, pr, gh_nz=gnz)
                unil = hash_game_u(0, unil_dmix[j_idx], gs, g_shifts, g_lcg_m, g_lcg_c, pr, gh_nz=gnz)
                if unil not in (u1, u2) and (not has_dom2 or u1 != u2):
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

    s2_seed = (file_seed & 0x7FFFFFFF) or secrets.randbits(31) or 1
    init_k1 = rng.randint(1, 0xFFFFFFFF); init_k2 = rng.randint(1, 0xFFFFFFFF)
    init_k3 = rng.randint(1, 0xFFFFFFFF); init_k4 = rng.randint(1, 0xFFFFFFFF)
    vst_init_mask = rand_safe(0x100001, 0x7EFFFFFF)
    init_vst = (init_k1 ^ init_k3 ^ vst_init_mask) & 0xFFFFFFFF
    if init_vst == 0:
        vst_init_mask ^= 0x5A5A5A5A
        init_vst = (init_k1 ^ init_k3 ^ vst_init_mask) & 0xFFFFFFFF
    mba_c1 = rand_safe(0x10001, 0x7EFFFFFF)
    mba_c2 = rand_safe(0x10001, 0x7EFFFFFF)
    while mba_c2 == mba_c1:
        mba_c2 = rand_safe(0x10001, 0x7EFFFFFF)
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
        "vst_mul": rand_lcg_mul4(), "vst_inc": rand_lcg_odd(), "vst_shr": rng.choice((11, 12, 14, 15, 16, 17)),
        "vst_init_mask": vst_init_mask, "init_vst": init_vst,
        "mba_c1": mba_c1, "mba_c2": mba_c2, "wm_carrier": bool(wm_carrier),
        "tag_lcg_m": rand_lcg_mul4(), "im_lcg_m": rand_lcg_mul4(), "im_lcg_c": rand_lcg_odd(),
        "sh1": s2_shifts[0], "sh2": s2_shifts[1], "sh3": s2_shifts[2],
        "lcg_mul": rand_lcg_mul4(), "lcg_inc": rand_lcg_odd(),
        "psh1": perm_shifts[0], "psh2": perm_shifts[1], "psh3": perm_shifts[2],
        "plcg_m": rand_lcg_mul4(), "plcg_c": rand_lcg_odd(),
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
    num_sponge_funcs = (28 if uses_err else 27) if is_luau else (15 if uses_err else 14)

    g_tuple = (g_env_shares[0], g_env_shares[1], g_env_shares[2], g_env_shares[3])
    _, untampered_key4 = compute_untampered_sponge128(
        iv0=iv0, iv1=iv1, iv2=iv2, iv3=iv3, num_funcs=num_sponge_funcs,
        behav=behav, can_val=can_val, can_mul=can_mul, stack_val=stack_val, stack_mul=stack_mul,
        beh_vec=beh_expected, w_cclosure=w_cclosure, sp_m1=sp_m1, sp_m2=sp_m2,
        sp_idx_m1=sp_idx_m1, sp_idx_m2=sp_idx_m2, g_shares=g_tuple,
    )
    k0_u, k1_u, k2_u, k3_u = untampered_key4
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

    s1_shuf_m = rand_lcg_mul4()
    s1_shuf_c = rand_lcg_odd()
    n_slices = len(b85_slices)
    dyn_order = list(range(n_slices))
    sh_st = (k1_u ^ k3_u) & 0xFFFFFFFF or 0x5A17C3E9
    for idx_sl in range(n_slices - 1, 0, -1):
        sh_st = (sh_st * s1_shuf_m + s1_shuf_c) % 4294967296
        j_sl = sh_st % (idx_sl + 1)
        dyn_order[idx_sl], dyn_order[j_sl] = dyn_order[j_sl], dyn_order[idx_sl]
    stored_slices = [""] * n_slices
    for read_step, stored_pos in enumerate(dyn_order):
        stored_slices[stored_pos] = b85_slices[read_step]

    idgen = IdentifierGenerator(rng)
    L = idgen
    v_bxor, v_band, v_bor, v_lshift, v_rshift = L.alloc(), L.alloc(), L.alloc(), L.alloc(), L.alloc()
    v_byte, v_char, v_sub, v_gsub = L.alloc(), L.alloc(), L.alloc(), L.alloc()
    v_pcall, v_type, v_tonum, v_sel, v_unpack = L.alloc(), L.alloc(), L.alloc(), L.alloc(), L.alloc()
    v_dbginfo, v_isyield, v_mflr, v_err = L.alloc(), L.alloc(), L.alloc(), L.alloc()
    v_smt, v_gmt, v_rset, v_rget = L.alloc(), L.alloc(), L.alloc(), L.alloc()
    v_getfenv, v_setfenv, v_env, v_g = L.alloc(), L.alloc(), L.alloc(), L.alloc()
    v_bcreate, v_bru8, v_bwu8, v_bru32, v_bwu32, v_btos = L.alloc(), L.alloc(), L.alloc(), L.alloc(), L.alloc(), L.alloc()
    v_tcreate = L.alloc()
    v_str_lib, v_tbl_lib, v_args = L.alloc(), L.alloc(), L.alloc()
    v_st, v_ctx, v_anchor = L.alloc(), L.alloc(), L.alloc()
    b_t1, b_t2, b_t3, b_t4, b_t5, b_t6, b_t7, b_t8 = (L.alloc() for _ in range(8))
    b_i, b_j, b_k, b_r = L.alloc(), L.alloc(), L.alloc(), L.alloc()

    upv_map = {
        "__UPV_TONUM__": v_tonum, "__UPV_SEL__": v_sel, "__UPV_MFLR__": v_mflr,
        "__UPV_ERR__": v_err, "__UPV_UNPACK__": v_unpack, "__UPV_GETFENV__": v_getfenv,
        "__UPV_SETFENV__": v_setfenv, "__UPV_ENV__": v_env, "__UPV_BCREATE__": v_bcreate,
        "__UPV_BRU8__": v_bru8, "__UPV_BWU8__": v_bwu8, "__UPV_BRU32__": v_bru32,
        "__UPV_BWU32__": v_bwu32, "__UPV_BTOS__": v_btos, "__UPV_BOR__": v_bor, "__UPV_CHAR__": v_char,
        "__UPV_TYPE__": v_type, "__UPV_DINFO__": v_dbginfo, "__UPV_SMT__": v_smt,
        "__UPV_TCREATE__": v_tcreate,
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
            (v_bxor, "bit32.bxor"), (v_band, "bit32.band"), (v_bor, "bit32.bor"),
            (v_lshift, "bit32.lshift"), (v_rshift, "bit32.rshift"),
            (v_bcreate, "buffer.create"), (v_bru8, "buffer.readu8"), (v_bwu8, "buffer.writeu8"),
            (v_bru32, "buffer.readu32"), (v_bwu32, "buffer.writeu32"), (v_btos, "buffer.tostring"),
            (v_tcreate, "table.create or function()return{}end"),
            (v_byte, "string.byte"), (v_char, "string.char"), (v_sub, "string.sub"), (v_gsub, "string.gsub"),
            (v_pcall, "pcall"), (v_type, "type"), (v_tonum, "tonumber"), (v_sel, "select"), (v_unpack, "unpack or table.unpack"),
            (v_dbginfo, "debug and debug.info"), (v_isyield, "coroutine and coroutine.isyieldable"), (v_mflr, "math.floor"),
            (v_smt, "setmetatable"), (v_gmt, "getmetatable"), (v_rset, "rawset"), (v_rget, "rawget"),
            (v_env, "_ENV or(getgenv and getgenv())"), (v_g, "_G"), (v_str_lib, "string"), (v_tbl_lib, "table"), (v_args, "{...}"),
        ]
    else:
        iife_pairs = [
            (v_bxor, "bit32 and bit32.bxor"), (v_band, "bit32 and bit32.band"), (v_bor, "bit32 and bit32.bor"),
            (v_lshift, "bit32 and bit32.lshift"), (v_rshift, "bit32 and bit32.rshift"),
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
            f"local {b_r},{b_k}=0,1;"
            f"while {b_i}>0 or {b_j}>0 do local {b_t3},{b_t4}={b_i}%256,{b_j}%256;"
            f"{b_r}={b_r}+{b_t1}[{b_t3}][{b_t4}]*{b_k};{b_i}=({b_i}-{b_t3})/256;{b_j}=({b_j}-{b_t4})/256;{b_k}={b_k}*256 end;return {b_r} end;"
            f"{v_band}=function({b_i},{b_j}){b_i}={v_mflr}({b_i}%4294967296);{b_j}={v_mflr}({b_j}%4294967296);return(({b_i}+{b_j})-{v_bxor}({b_i},{b_j}))/2 end;"
            f"{v_bor}=function({b_i},{b_j}){b_i}={v_mflr}({b_i}%4294967296);{b_j}={v_mflr}({b_j}%4294967296);return({b_i}+{b_j})-{v_band}({b_i},{b_j})end;"
            f"{v_lshift}=function({b_i},{b_j})return({v_mflr}({b_i}%4294967296)*(2^{b_j}))%4294967296 end;"
            f"{v_rshift}=function({b_i},{b_j})return {v_mflr}({v_mflr}({b_i}%4294967296)/(2^{b_j}))end;end;"
            f"if not {v_bor} then {v_bor}=function({b_i},{b_j}){b_i}={v_mflr}({b_i}%4294967296);{b_j}={v_mflr}({b_j}%4294967296);return({b_i}+{b_j})-{v_band}({b_i},{b_j})end end;"
        )

    probe_nums_str = "{" + ",".join(str(x) for x in enc_probe_nums) + "}"
    alpha_nums_str = "{" + ",".join(str(x) for x in enc_alpha_nums) + "}"
    slices_tbl_str = "{" + ",".join(f'"{s}"' for s in stored_slices) + "}"
    err_item = f",{v_err}" if uses_err else ""
    yip_list_str = (
        f"{{{v_type},{v_pcall},{v_byte},{v_char},{v_sub},{v_gsub},{v_tonum},{v_sel},{v_unpack},"
        f"{v_smt},{v_gmt},{v_rset},{v_rget},{v_mflr}{err_item},"
        f"{v_bxor},{v_band},{v_bor},{v_lshift},{v_rshift},{v_dbginfo},{v_isyield},"
        f"{v_bcreate},{v_bru8},{v_bwu8},{v_bru32},{v_bwu32},{v_btos}}}"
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
        f"if {v_type}({L['q1']})=={v_type}({L['slq']})and not(#{L['q1']}==3 and {v_byte}({L['q1']},1)==91 and {v_byte}({L['q1']},2)==67 and {v_byte}({L['q1']},3)==93)and {v_type}({L['u1']})=={v_type}(1)and {v_type}({L['u4']})=={v_type}(1)and {L['u1']}>=1 then {b_t7}={b_t7}+(1+(({L['u1']}-{L['u4']})%65536))*{st_w1} end;"
        f"if {v_type}({L['q2']})=={v_type}({L['slq']})and #{L['q2']}==3 and {v_byte}({L['q2']},1)==91 and {v_byte}({L['q2']},2)==67 and {L['u2']}==-1 then {b_t7}={b_t7}+{st_w2} end;"
        f"if {v_type}({L['q3']})=={v_type}({L['slq']})and #{L['q3']}==3 and {v_byte}({L['q3']},1)==91 and {v_byte}({L['q3']},2)==67 and {L['u3']}==-1 then {b_t7}={b_t7}+{st_w3} end;"
        f"if {v_type}({L['q4']})=={v_type}({L['slq']})and not(#{L['q4']}==3 and {v_byte}({L['q4']},1)==91 and {v_byte}({L['q4']},2)==67 and {v_byte}({L['q4']},3)==93)and {v_type}({L['u4']})=={v_type}(1)and {v_type}({L['u1']})=={v_type}(1)and {L['u4']}>=1 and {L['f4']}~=nil and {L['f4']}=={L['ofn']} then {b_t7}={b_t7}+(1+(({L['u4']}-{L['u1']})%65536))*{st_w4} end;"
        f"return {L['xq']} end)end;"
        if is_luau
        else f"local {b_k},{b_t7}=0,0;"
    )

    can_l51_expr = f"{v_byte}({L['gw2']},1)+{can_l51_adj}+({L['p3']}>0 and {L['p3']}*11 or 0)" if can_l51_adj >= 0 else f"{v_byte}({L['gw2']},1)-{-can_l51_adj}+({L['p3']}>0 and {L['p3']}*11 or 0)"
    can_dump_expr = f"{v_byte}({L['s2']},1)+{can_dump_adj}" if can_dump_adj >= 0 else f"{v_byte}({L['s2']},1)-{-can_dump_adj}"
    buf_beh_lua = (
        f"local bvf=0;if {v_type}({v_bcreate})=={v_type}({v_pcall})and {v_type}({v_bwu8})=={v_type}({v_pcall})and {v_type}({v_bru32})=={v_type}({v_pcall})and {v_type}({v_btos})=={v_type}({v_pcall})then "
        f"local ob,tb={v_pcall}({v_bcreate},4);if ob and tb then "
        f"{v_pcall}({v_bwu8},tb,0,{bv_buf_u32 & 0xFF});{v_pcall}({v_bwu8},tb,1,{(bv_buf_u32 >> 8) & 0xFF});"
        f"{v_pcall}({v_bwu8},tb,2,{(bv_buf_u32 >> 16) & 0xFF});{v_pcall}({v_bwu8},tb,3,{(bv_buf_u32 >> 24) & 0xFF});"
        f"local oru,ru={v_pcall}({v_bru32},tb,0);local ots,ts={v_pcall}({v_btos},tb);local onil={v_pcall}({v_btos},nil);"
        f"local xok=true;if xpcall and {v_type}({v_dbginfo})=={v_type}({v_pcall})then "
        f"local _fq={v_char}(102);local _chk=function(_tfn,_a,_b,_c)"
        f"local _hit=false;local _ok=xpcall(function()return _tfn(_a,_b,_c)end,function()"
        f"local _f2={v_dbginfo}(2,_fq);local _f3={v_dbginfo}(3,_fq);"
        f"local _rf=(_f2==error and _f3)or _f2;if _rf==_tfn then _hit=true end end);"
        f"return(not _ok)and _hit end;"
        f"if not _chk({v_btos},nil)or not _chk({v_bwu32},nil,0,0)then xok=false end end;"
        f"if xok and oru and {v_type}(ru)=={v_type}(1)and ots and {v_type}(ts)=={v_type}({v_char}())and #ts==4 and {v_byte}(ts,1)=={bv_buf_u32 & 0xFF} and not onil then bvf=ru end end end;"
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
                f"local function {L['hx8']}(v)local c={{}};for i=8,1,-1 do local d=v%16;v=(v-d)/16;c[i]=d<10 and(48+d)or(87+d)end;return {v_char}({v_unpack}(c,1,8))end;"
                f"local function {L['mulm']}(a,b)"
                f"local t={{}};for i=1,32 do t[i]=0 end;"
                f"for i=1,16 do local ai=a[i];if ai~=0 then for j=1,16 do local k=i+j-1;t[k]=t[k]+ai*b[j]end end end;"
                f"local cy=0;for i=1,32 do local v=t[i]+cy;local m=v%65536;t[i]=m;cy=(v-m)/65536 end;"
                f"local r={{}};cy=0;for i=1,16 do local v=t[i]+t[i+16]*{DH_C}+cy;local m=v%65536;r[i]=m;cy=(v-m)/65536 end;"
                f"while cy>0 do local v=r[1]+cy*{DH_C};local m=v%65536;r[1]=m;cy=(v-m)/65536;local k=2;"
                f"while cy>0 and k<=16 do local vk=r[k]+cy;local mk=vk%65536;r[k]=mk;cy=(vk-mk)/65536;k=k+1 end end;"
                f"local chk,u={DH_C},{{}};for i=1,16 do local v=r[i]+chk;local m=v%65536;u[i]=m;chk=(v-m)/65536 end;"
                f"return chk>0 and u or r end;"
                f"local function {L['mexp']}(bs,ex)"
                f"local b,rs={{}},{{1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0}};for i=1,16 do b[i]=bs[i]end;"
                f"for i=1,#ex do local w=ex[i];for _=1,16 do local o=w%2;w=(w-o)/2;if o==1 then rs={L['mulm']}(rs,b)end;b={L['mulm']}(b,b)end end;"
                f"return rs end;"
                f"local {L['hws']},ghw,ohw,rhw=0,{b_r}[{b_t1}[46]],false,nil;"
                f"if {v_type}(ghw)=={v_type}({v_pcall})then ohw,rhw={v_pcall}(ghw) else ohw,rhw={v_pcall}(function()local a={L['gobj']}[{b_t1}[40]]({L['gobj']},{b_t1}[47]);return a[{b_t1}[48]](a)end)end;"
                f"if ohw and {v_type}(rhw)=={v_type}({L['rn']})and #rhw>0 then {L['hws']}={L['djb']}(rhw)end;"
                f"local fts,ep1,ep2={b_r}[{b_t1}[49]],{nonce_salt},2654435769;"
                f"if {v_type}(fts)=={v_type}({v_pcall})then local o1,s1={v_pcall}(fts,{{}});local o2,s2={v_pcall}(fts,{{}});"
                f"if o1 and {v_type}(s1)=={v_type}({L['rn']})then ep1={v_bxor}(ep1,{L['djb']}(s1))end;"
                f"if o2 and {v_type}(s2)=={v_type}({L['rn']})then ep2={v_bxor}(ep2,{L['djb']}(s2))end end;"
                f"local clk=0;if {v_type}({b_r}[{b_t1}[38]])=={v_type}({v_ctx})and {v_type}({b_r}[{b_t1}[38]][{b_t1}[39]])=={v_type}({v_pcall})then local o,c={v_pcall}({b_r}[{b_t1}[38]][{b_t1}[39]]);if o and {v_type}(c)=={v_type}(1)then clk={v_mflr}((c*1000000000)%4294967296)end end;"
                f"local e0,e1,e2,e3={L['arx']}(ep1,ep2,{L['rb_sig']},{v_bxor}({L['hws']},clk),{eff_build_id},1664525,1013907);"
                f"e0,e1,e2,e3={L['arx']}(e0,e1,e2,e3,{v_bxor}(clk,ep1),1664525,1013907);"
                f"local al={{{v_band}(e0,65534),{v_rshift}(e0,16),{v_band}(e1,65535),{v_rshift}(e1,16),{v_band}(e2,65535),{v_rshift}(e2,16),{v_band}(e3,65535),{v_bor}({v_rshift}(e3,16),32768)}};"
                f"local ap={L['mexp']}({{2,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0}},al);"
                f"local ahc,ak={{}},0;for i=16,1,-1 do local v=ap[i];for j=4,1,-1 do local d=v%16;v=(v-d)/16;ahc[ak+j]=d<10 and(48+d)or(87+d)end;ak=ak+4 end;"
                f"local ahx=({v_char}({v_unpack}(ahc,1,32)))..({v_char}({v_unpack}(ahc,33,64)));"
                f"local qurl={L['rn']}..{v_char}({sep_ord},98,61)..{L['hx8']}({eff_build_id})..{v_char}(38,97,61)..ahx..{v_char}(38,104,61)..{L['hx8']}({L['hws']});"
                f"local okh,rh={v_pcall}(function()return {L['gobj']}[{b_t1}[43]]({L['gobj']},qurl)end);"
                f"if okh and {v_type}(rh)=={v_type}({L['rn']})and #rh==84 and {v_byte}(rh,1)==48 and({v_byte}(rh,2)==120 or {v_byte}(rh,2)==88)and {v_byte}(rh,67)==58 and {v_byte}(rh,76)==58 then "
                f"local function phx(s,p,n)local v=0;for i=p,p+n-1 do local c={v_byte}(s,i);local d=(c>=48 and c<=57)and(c-48)or((c>=97 and c<=102)and(c-87)or((c>=65 and c<=70)and(c-55)or -1));if d<0 then return nil end;v=v*16+d end;return v end;"
                f"local bl,bok={{}},true;for i=1,16 do local w=phx(rh,67-i*4,4);if not w then bok=false;break end;bl[i]=w end;"
                f"local cw,mw=phx(rh,68,8),phx(rh,77,8);"
                f"if bok and cw and mw then local hsum,hmax=0,true;for i=2,16 do hsum=hsum+bl[i];if bl[i]~=65535 then hmax=false end end;"
                f"if (bl[1]>=2 or hsum>0)and not(hmax and bl[1]>=29422)then local sl={L['mexp']}(bl,al);for i=1,8 do al[i]=0 end;"
                f"local ssum=0;for i=2,16 do ssum=ssum+sl[i]end;"
                f"if sl[1]>=2 or ssum>0 then "
                f"local k0,k1,k2,k3={v_bxor}(sl[1]+sl[2]*65536,sl[9]+sl[10]*65536),{v_bxor}(sl[3]+sl[4]*65536,sl[11]+sl[12]*65536),{v_bxor}(sl[5]+sl[6]*65536,sl[13]+sl[14]*65536),{v_bxor}(sl[7]+sl[8]*65536,sl[15]+sl[16]*65536);"
                f"for i=1,16 do sl[i]=0 end;"
                f"k0,k1,k2,k3={L['arx']}(k0,k1,k2,k3,ap[1]+ap[2]*65536,1664525,1013907);"
                f"k0,k1,k2,k3={L['arx']}(k0,k1,k2,k3,bl[1]+bl[2]*65536,1664525,1013907);"
                f"k0,k1,k2,k3={L['arx']}(k0,k1,k2,k3,{L['hws']},1664525,1013907);"
                f"k0,k1,k2,k3={L['arx']}(k0,k1,k2,k3,{eff_build_id ^ tok_key32},1664525,1013907);"
                f"local ks={v_bxor}((k0+k2)%4294967296,{v_bxor}(k1,{v_rshift}(k3,9)));"
                f"local m0,m1,m2,m3={L['arx']}(k0,k1,k2,k3,{v_bxor}(cw,2772213271),1664525,1013907);"
                f"local em={v_bxor}((m0+m3)%4294967296,{v_bxor}(m1,{v_rshift}(m2,11)));"
                f"if em==mw then {L['rem_s']}={v_bxor}(cw,ks)end end end end end;"
                f"for i=1,8 do al[i]=0 end;end;"
            )

        dom_quorum_lua = "local psel=0;"
        if has_dom1:
            n1 = len(dom1_tags)
            t1_tags_str = "{" + ",".join(str(x) for x in dom1_tags) + "}"
            s1_strs = ["{" + ",".join(str(x) for x in arr) + "}" for arr in dom1_shares_3]
            if has_dom2:
                n2 = len(dom2_tags)
                t2_tags_str = "{" + ",".join(str(x) for x in dom2_tags) + "}"
                s2_strs = ["{" + ",".join(str(x) for x in arr) + "}" for arr in dom2_shares_3]
                sst_init = f"local sst={{{{}},{{}},{{}},{{}},{{}},{t2_tags_str},{s2_strs[0]},{s2_strs[1]},{s2_strs[2]}}};"
                sst_match = (
                    f"for ix=1,{n2} do if h0==sst[6][ix]and not sst[5][ix]then sst[5][ix]=true;local n=#sst[1]+1;sst[1][n]=ix;"
                    f"sst[2][n]=(sst[7][ix]+(h1%{PRIME_P}))%{PRIME_P};sst[3][n]=(sst[8][ix]+(h2%{PRIME_P2}))%{PRIME_P2};sst[4][n]=(sst[9][ix]+(h3%{PRIME_P3}))%{PRIME_P3} end end;"
                )
                sel_tail = (
                    f"if #pst[1]>0 and #pst[1]>=#sst[1]then psel=1;d1,d2,d3=lag0(pst[1],pst[2],#pst[1],{PRIME_P}),lag0(pst[1],pst[3],#pst[1],{PRIME_P2}),lag0(pst[1],pst[4],#pst[1],{PRIME_P3}) "
                    f"elseif #sst[1]>0 then psel=2;d1,d2,d3=lag0(sst[1],sst[2],#sst[1],{PRIME_P}),lag0(sst[1],sst[3],#sst[1],{PRIME_P2}),lag0(sst[1],sst[4],#sst[1],{PRIME_P3}) end "
                )
            else:
                sst_init = ""
                sst_match = ""
                sel_tail = f"if #pst[1]>0 then psel=1;d1,d2,d3=lag0(pst[1],pst[2],#pst[1],{PRIME_P}),lag0(pst[1],pst[3],#pst[1],{PRIME_P2}),lag0(pst[1],pst[4],#pst[1],{PRIME_P3}) end "

            dom_quorum_lua += (
                f"do local pst={{{{}},{{}},{{}},{{}},{{}},{t1_tags_str},{s1_strs[0]},{s1_strs[1]},{s1_strs[2]}}};{sst_init}"
                f"local bq,qh,qt,vcnt={{}},1,0,0;"
                f"if rs then qt=qt+1;bq[qt]={{rs,{dom_r_id},1}} end;"
                f"if {L['wobj']} then qt=qt+1;bq[qt]={{{L['wobj']},{dom_w_id},1}} end;"
                f"while qh<=qt do local cur=bq[qh];qh=qh+1;local nd,rid,dp=cur[1],cur[2],cur[3];"
                f"local okk,ks={v_pcall}(function()return nd[{b_t1}[50]](nd)end);"
                f"if okk and {v_type}(ks)=={v_type}({v_ctx})then "
                f"for ki=1,#ks do local ch=ks[ki];"
                f"if ch~=nil and {v_type}(ch)=={b_t1}[16]then "
                f"local tok=true;if {L['f_to']}~=nil then local ot,rt={v_pcall}({L['f_to']},ch);if not ot or rt~={b_t1}[19]then tok=false end end;"
                f"if tok then local oc,cn={v_pcall}(function()return ch[{b_t1}[20]]end);local on,nm={v_pcall}(function()return ch[{b_t1}[44]]end);"
                f"if oc and on and {v_type}(cn)=={v_type}({b_t1}[1])and {v_type}(nm)=={v_type}({b_t1}[1])then local hc=sh24(cn);"
                f"if hc=={CLS_FOLDER_H24} or hc=={CLS_MODSCR_H24} or hc=={CLS_CONFIG_H24} or hc=={CLS_MODEL_H24} then "
                f"local hn=sh24(nm);"
                f"local i0,i1,i2,i3=(gl+rid)%4294967296,(gh_i*65537+hc)%4294967296,(hn*257+(hc%251))%4294967296,{L['rb_sig']};"
                f"local a0,a1,a2,a3={L['arx']}(i0,i1,i2,i3,{v_bxor}(hn,{dom_salt}),{dom_arx1},{dom_arx2});"
                f"a0,a1,a2,a3={L['arx']}(a0,a1,a2,a3,{v_bxor}(gl,{v_bxor}(gh_i,rid)),{dom_arx1},{dom_arx2});"
                f"local h0,h1,h2,h3={v_bxor}(a0,i0),{v_bxor}(a1,i1),{v_bxor}(a2,i2),{v_bxor}(a3,i3);"
                f"for ix=1,{n1} do if h0==pst[6][ix]and not pst[5][ix]then pst[5][ix]=true;local n=#pst[1]+1;pst[1][n]=ix;"
                f"pst[2][n]=(pst[7][ix]+(h1%{PRIME_P}))%{PRIME_P};pst[3][n]=(pst[8][ix]+(h2%{PRIME_P2}))%{PRIME_P2};pst[4][n]=(pst[9][ix]+(h3%{PRIME_P3}))%{PRIME_P3} end end;"
                f"{sst_match}"
                f"if dp<3 and vcnt<512 then vcnt=vcnt+1;qt=qt+1;bq[qt]={{ch,rid,dp+1}} end "
                f"end end end end end end;"
                f"if #pst[1]>={dom1_thresh}" + (f" or #sst[1]>={dom2_thresh}" if has_dom2 else "") + " then break end "
                f"end;{sel_tail}end;"
            )

        game_props_lua = ""
        if game_props or game_props_2:
            def _emit_prop_eval(plist: Optional[Sequence[Tuple[str, List[str], str]]], dst_var: str) -> str:
                if not plist:
                    return f"{dst_var}=0;"
                p_xor = rng.randint(17, 251); p_step = rng.randint(3, 119) * 2 + 1
                step_lines = [
                    f"do local s0,s1,s2,s3={0x243F6A88 ^ prop_salt},{L['rb_sig']},2242054355,320440878;"
                    f"local fts={b_r}[{b_t1}[49]];"
                ]
                for p_idx, (rkind, pparts, _) in enumerate(plist):
                    root_expr = L["gobj"] if rkind == "G" else (L["wobj"] if rkind == "W" else "rs")
                    raw_p = ("\0".join(pparts) + "\0").encode("utf-8")
                    enc_p = [((b ^ p_xor) + (k + 1) * p_step) & 0xFF for k, b in enumerate(raw_p)]
                    enc_p_str = "{" + ",".join(str(x) for x in enc_p) + "}"
                    step_lines.append(
                        f"do local ea,eb,en,ks={enc_p_str},{{}},0,{{}};"
                        f"for ki=1,#ea do local r={v_bxor}((ea[ki]-ki*{p_step})%256,{p_xor});"
                        f"if r==0 then ks[#ks+1]={v_char}({v_unpack}(eb,1,en));eb,en={{}},0 else en=en+1;eb[en]=r end end;"
                        f"local okp,pv={v_pcall}(function()local c={root_expr};for i=1,#ks do c=c[ks[i]]end;return c end);"
                        f"local hv=0;if okp and pv~=nil then local sv=({v_type}(pv)=={v_type}(1)and pv=={v_mflr}(pv))and(fts and fts({v_mflr}(pv))or {v_char}())or(fts and fts(pv)or {v_char}());"
                        f"hv=5381;for i=1,#sv do hv=(hv*33+{v_byte}(sv,i))%4294967296 end end;"
                        f"s0,s1,s2,s3={L['arx']}(s0,s1,s2,s3,{v_bxor}(hv,{((p_idx + 1) * 0x9E3779B1) & 0xFFFFFFFF}),{dom_arx1},{dom_arx2})end;"
                    )
                step_lines.append(f"{dst_var}={v_bxor}({v_bxor}(s0,s2),{v_bxor}(({v_lshift}(s1,7)+{v_rshift}(s1,25))%4294967296,{v_rshift}(s3,5)))end;")
                return "".join(step_lines)

            sel_prop_expr = "(psel==1)and psg1 or(psel==2 and psg2 or((psg2~=0 and {gid}=={tg2})and psg2 or psg1))".format(
                gid=L["gid"], tg2=target_g2
            )
            game_props_lua = f"local psg1,psg2=0,0;{_emit_prop_eval(game_props, 'psg1')}{_emit_prop_eval(eff_props_2, 'psg2')}psig={sel_prop_expr};"

        guarded_remote_lua = (
            f"if psel~=0 then {remote_fetch_lua} end;"
            if (remote_fetch_lua and has_dom1)
            else remote_fetch_lua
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
        gid_guard_expr = f"({L['gid']}=={target_g1} or {L['gid']}=={target_g2})" if eff_gid_mode else "true"
        game_key_lua = (
            f"do local {L['gobj']},{L['wobj']},{L['f_to']}={b_r}[{b_t1}[15]],{b_r}[{b_t1}[17]],{b_r}[{b_t1}[18]];"
            f"local rb_ok=({v_type}({L['gobj']})=={b_t1}[16])and({v_type}({L['wobj']})=={b_t1}[16]);"
            f"local {L['rb_sig']},{L['gid']},{L['rem_s']},d1,d2,d3,psig=0,0,{v_bxor}(bvec,({b_t8}*65537+{b_t4}*257)%4294967296),0,0,0,0;"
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
            f"local function lag0(xs,ys,n,pr)local s=0;for j=1,n do local nm,dn,xj=1,1,xs[j];for m=1,n do if m~=j then nm=(nm*(pr-xs[m]))%pr;dn=(dn*((xj-xs[m])%pr))%pr end end;local iv,b,e=1,dn,pr-2;while e>0 do if e%2==1 then iv=(iv*b)%pr;e=e-1 end;b=(b*b)%pr;e=e/2 end;s=(s+(((ys[j]*nm)%pr)*iv)%pr)%pr end;return s end;"
            + (
                f"local okrs,rs=false,nil;if {gid_guard_expr} then "
                f"okrs,rs={v_pcall}(function()return {L['gobj']}[{b_t1}[40]]({L['gobj']},{b_t1}[41])end);if not okrs then rs=nil end;"
                f"{dom_quorum_lua}{game_props_lua}{guarded_remote_lua}end;"
                if (has_dom1 or game_props_lua or guarded_remote_lua)
                else ""
            )
            + "end)end;"
            f"local rrot={v_rshift}({L['rem_s']},7)+{v_lshift}({v_band}({L['rem_s']},127),25);"
            f"local pr11=({v_lshift}(psig,11)+{v_rshift}(psig,21))%4294967296;"
            f"local pr19=({v_lshift}(psig,19)+{v_rshift}(psig,13))%4294967296;"
            f"local dmix={{ {v_bxor}({v_bxor}({L['rb_sig']},{v_bxor}(d1,{L['rem_s']})),psig), {v_bxor}({v_bxor}({L['rb_sig']},{v_bxor}(d2,rrot)),pr11), {v_bxor}({v_bxor}({L['rb_sig']},{v_bxor}((d1*257+{L['rem_s']})%4294967296,d3)),psig), {v_bxor}({v_bxor}({L['rb_sig']},{v_bxor}((d2*521+d3)%4294967296,{L['rem_s']})),pr19) }};"
            f"local glo={L['gid']}%67108864;local ghi={v_mflr}({L['gid']}/67108864)%134217728;local gbase=(glo*65537+ghi*257)%4294967296;"
            + "".join(poly_eval_lines)
            + "end;"
        )
    else:
        game_key_lua = f"{L['gs']}[1],{L['gs']}[2],{L['gs']}[3],{L['gs']}[4]={g_env_shares[0]},{g_env_shares[1]},{g_env_shares[2]},{g_env_shares[3]};"

    env_lookup_stmt = (
        f"if not {v_env} and {v_g} then "
        f"if {v_type}({v_g}[{b_t1}[51]])=={v_type}({v_pcall})then {v_env}={v_g}[{b_t1}[51]]()"
        f"elseif {v_type}({v_g}[{b_t1}[52]])=={v_type}({v_pcall})then {v_env}={v_g}[{b_t1}[52]](0)end end;"
        f"local {b_r}={v_env} or {v_g};if not {v_env} then {v_env}={b_r} end;"
        if is_luau
        else f"local {b_r}=({v_type}({v_getfenv})=={v_type}({v_pcall})and {v_getfenv}())or _ENV or _G;"
    )
    p_opaq1 = _pick_prime_16(rng, 40009, 65521)
    p_opaq2 = _pick_prime_16(rng, 40009, 65521, exclude={p_opaq1})
    delta_op1 = (cff_b85_cfb ^ cff_decoys[0]) & 0xFFFF
    delta_op2 = (cff_unpack_s1 ^ cff_decoys[-1]) & 0xFFFF

    branch_probe = (
        f"{lua51_fallback_stmt}"
        f"local {b_t1},{b_t2},{b_t3},{b_t4}={{}},{{}},0,{probe_nums_str};"
        f"for {b_i}=1,#{b_t4} do local {b_r}={v_bxor}(({b_t4}[{b_i}]-{b_i}*{probe_step})%256,{probe_xor});"
        f"if {b_r}==0 then {b_t1}[#{b_t1}+1]={v_char}({v_unpack}({b_t2},1,{b_t3}));{b_t2},{b_t3}={{}},0 else {b_t3}={b_t3}+1;{b_t2}[{b_t3}]={b_r} end end;"
        f"local {b_t5}=0;local {L['lkt']}={v_smt}({{}},{{__metatable={mt_lock},__index=function(_,{b_j})local {b_r}={v_type}({b_j})=={v_type}(1)and {b_j} or 19;{b_t5}={b_t5}+{b_r};return {b_r}*{mt_idx_m}+{mt_idx_a} end,__newindex=function(){b_t5}={b_t5}+{mt_new_a} end}});"
        f"{b_t2}={L['lkt']}[5];{v_rset}({L['lkt']},5,{mt_raw_v});{b_t3}={L['lkt']}[5];"
        f"{b_t4}=({b_t2}*{mt_w1}+{b_t3}*{mt_w2}+({v_rget}({L['lkt']},9,nil)==nil and {mt_w3} or 0)+({v_type}({v_gmt}({L['lkt']}))=={v_type}(1)and {v_gmt}({L['lkt']})or 0)+{b_t5}*{mt_w4})*({v_pcall}({v_smt},{L['lkt']},{{}})and 3 or 1);"
        f"{env_lookup_stmt}"
        f"{b_t5}={v_type}({v_str_lib})=={v_type}({v_ctx})and {v_str_lib}[{b_t1}[1]];"
        f"local {b_t6}={v_type}({b_r}[{b_t1}[2]])=={v_type}({v_ctx})and {b_r}[{b_t1}[2]];"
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
        f"local {L['r1']},{L['r3']}={v_pcall}({b_t2},{L['rfn']},{v_char}(108));"
        f"if {L['p1']} and {v_type}({L['p2']})=={v_type}({b_t1}[1])then local {L['rln']}=({L['r1']} and {v_type}({L['p3']})=={v_type}(1)and {v_type}({L['r3']})=={v_type}(1)and {L['p3']}>=1 and {L['r3']}>=1)and(1+(({L['p3']}-{L['r3']})%65536))or 9;"
        f"{b_t8}=({v_byte}({L['p2']},1)==91 and {v_byte}({L['p2']},2)==67 and {v_byte}({L['p2']},3)==93 and {L['p3']}==-1)and 991 or({L['rln']}*{can_w1}+({L['p4']} or 0)*{can_w2}+({L['p5']} and 83 or {can_w3}))end "
        f"elseif {v_type}({b_t3})=={v_type}({v_pcall})then local {L['p1']},{L['p2']}={v_pcall}({b_t3},{b_i},{v_char}(83,108,117));"
        f"local {L['r1']},{L['r2']}={v_pcall}({b_t3},{L['rfn']},{v_char}(83,108));"
        f"if {L['p1']} and {v_type}({L['p2']})=={v_type}({v_ctx})then local {L['gw2']},{L['gl2']}={L['p2']}[{b_t1}[12]],{L['p2']}[{b_t1}[13]];"
        f"local {L['gr2']}=({L['r1']} and {v_type}({L['r2']})=={v_type}({v_ctx}))and {L['r2']}[{b_t1}[13]]or nil;"
        f"if {v_type}({L['gw2']})=={v_type}({b_t1}[1])then local {L['p3']}=({L['gl2']} and {L['gr2']} and {L['gl2']}>=1 and {L['gr2']}>=1)and(1+(({L['gl2']}-{L['gr2']})%65536))or 9;{b_t8}={can_l51_expr} end end "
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
        f"local {L['gs']}={{0,0,0,0}};if {b_j}({v_char})=={L['wref']} then {game_key_lua} end;"
        f"for {b_k}=1,4 do {L['sp0']},{L['sp1']},{L['sp2']},{L['sp3']}={L['arx']}({L['sp0']},{L['sp1']},{L['sp2']},{L['sp3']},{L['gs']}[{b_k}],{sp_m1},{sp_m2})end;"
        f"local fk0,fk1,fk2,fk3={v_bxor}({L['sp0']},{iv0}),{v_bxor}({L['sp1']},{iv1}),{v_bxor}({L['sp2']},{iv2}),{v_bxor}({L['sp3']},{iv3});"
        f"local gm0,gm1,gm2,gm3={L['arx']}({L['gs']}[1],{L['gs']}[2],{L['gs']}[3],{L['gs']}[4],1481765933,{sp_m1},{sp_m2});"
        f"{v_ctx}[{k_k0}],{v_ctx}[{k_k1}],{v_ctx}[{k_k2}],{v_ctx}[{k_k3}]=fk0,fk1,fk2,fk3;"
        f"{v_ctx}[{k_gm0}],{v_ctx}[{k_gm1}],{v_ctx}[{k_gm2}],{v_ctx}[{k_gm3}]=gm0,gm1,gm2,gm3;"
        f"{v_ctx}[{k_argc}]={v_sel}({v_char}(35),{v_unpack}({v_args}));"
        f"local inv_v=({v_bxor}(bvec,({b_t4}*{inv_mul1})%4294967296)+{b_t8}*{inv_mul2})%65521;"
        f"{v_ctx}[{k_inv}]=inv_v;"
        f"local f_op1=1;do local b,e=(({v_bxor}(fk0%65536,inv_v)+{b_t4})%{p_opaq1 - 1})+1,{p_opaq1 - 1}+({v_pcall}({v_smt},{L['lkt']},{{}})and 1 or 0);"
        f"while e>0 do if e%2==1 then f_op1=(f_op1*b)%{p_opaq1};e=e-1 end;b=(b*b)%{p_opaq1};e=(e-e%2)/2 end end;"
        f"{v_st}={v_bxor}(0x{cff_b85_cfb:X},((f_op1-1)*{delta_op1})%65536)"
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
        f"for {b_i}=ns,2,-1 do sst=(sst*{s1_shuf_m}+{s1_shuf_c})%4294967296;local j=(sst%{b_i})+1;ord[{b_i}],ord[j]=ord[j],ord[{b_i}] end;"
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
        f"local _,_,gn_op2={v_pcall}({v_gsub},{v_char}({bv_c1},{bv_c2}),{v_char}(46),{v_char}(46));"
        f"local f_op2=1;do local b,e=(({v_bxor}(c0%65536,{v_ctx}[{k_inv}]or 0)+rlen)%{p_opaq2 - 1})+1,{p_opaq2 - 3}+(gn_op2 or 0);"
        f"while e>0 do if e%2==1 then f_op2=(f_op2*b)%{p_opaq2};e=e-1 end;b=(b*b)%{p_opaq2};e=(e-e%2)/2 end end;"
        f"{v_st}={v_bxor}(0x{cff_unpack_s1:X},((f_op2-1)*{delta_op2})%65536)"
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
        dm1 = rand_lcg_mul4()
        da1 = rng.randint(100_001, 900_000_001) * 2 + 1
        dx1 = rand_safe(1025, 65535)
        if d_idx + 1 < len(cff_decoys):
            decoy_pairs.append((d_state, f"local {b_t1}={v_bxor}({v_ctx}[{k_k0}]or 1,{dx1});{v_ctx}[{k_k0}]=({b_t1}*{dm1}+{da1})%4294967296;{v_st}=0x{cff_decoys[d_idx + 1]:X}"))
        else:
            sh_d = rng.randint(3, 19)
            live_rejoin = cff_unpack_s1 if (dx1 % 2 == 0) else cff_s1_fetch
            decoy_pairs.append((
                d_state,
                f"local {b_t1}={v_ctx}[{k_mac}]or {dx1};"
                f"{v_ctx}[{k_mac}]={v_bxor}({v_lshift}({b_t1},{sh_d}),({b_t1}*{dm1}+{da1})%4294967296);"
                f"{v_ctx}[{k_k2}]={v_bxor}({v_ctx}[{k_k2}]or 0,{dx1});"
                f"{v_st}=0x{live_rejoin:X}",
            ))

    cff_branches = [(cff_probe, branch_probe), (cff_b85_cfb, branch_b85_cfb), (cff_unpack_s1, branch_unpack_s1), (cff_s1_fetch, branch_s1_fetch), (cff_s1_disp, branch_s1_disp), *decoy_pairs]
    rng.shuffle(cff_branches)
    cff_if_chain = "".join(f"{'if' if i == 0 else 'elseif'} {v_st}==0x{sv:X} then {sb} " for i, (sv, sb) in enumerate(cff_branches)) + f"else {v_st}=0 end"

    vm_body = (
        f"return(function({iife_params_str})"
        f"local {v_st},{v_ctx},{v_anchor},{L['rfn']}=0x{cff_probe:X},{{[{k_k0}]={iv0}}},{{}},function()end;"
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
                remote_master_secret=remote_master_secret, build_id=build_id,
                game_props=game_props, game_props_2=game_props_2,
                obfuscate_module_ids=obfuscate_module_ids, wm_carrier=wm_carrier,
            )
    if STATIC_CONST_ARITH_RE.search(output):
        return compile_polymorphic_vm(
            clean_source, rel_path, bridge, file_seed=file_seed + 17, target=target,
            game_ids=game_ids, dom_profile_1=dom_profile_1, dom_profile_2=dom_profile_2,
            remote_key_url=remote_key_url, remote_key_shard=remote_key_shard,
            remote_master_secret=remote_master_secret, build_id=build_id,
            game_props=game_props, game_props_2=game_props_2,
            obfuscate_module_ids=obfuscate_module_ids, wm_carrier=wm_carrier,
        )
    return output


def inject_anti_remotespy_shield(clean_source: str) -> str:
    """Prepends the hardened Anti-RemoteSpy & Anti-HookMetamethod shield (`anti_remotespy.lua`) as a frozen local."""
    for cand in (
        os.path.join(THIS_DIR, "anti_remotespy.lua"),
        os.path.join(ROOT_DIR, "tools", "anti_remotespy.lua"),
    ):
        if os.path.isfile(cand):
            with open(cand, "r", encoding="utf-8") as f:
                shield_src = f.read()
            return (
                "local __V11_SHIELD = (function()\n"
                + shield_src
                + "\nend)()\n"
                + clean_source
            )
    return clean_source


def build_v11_stream_profile(seed: int) -> Tuple[int, Dict[str, object]]:
    """
    Deterministically derives a Stage-2 VM runtime profile `(s2_seed, s2_cfg)` shared between
    the embedded `__V11_VM_RUN` host inside `compile_x25519_loader_stub` and server-side
    `compile_v11_stream_blob` binary Stage-2 payloads (zero-`loadstring` execution).
    """
    rng = random.Random((seed ^ 0x51A7BEEF) & 0xFFFFFFFF)

    def rand_safe(lo: int, hi: int) -> int:
        while True:
            v = rng.randint(lo, hi)
            if v not in FORBIDDEN_MAGIC_NUMS:
                return v

    def rand_lcg_mul4() -> int:
        m = rng.randint(275_001, 485_000) * 4 + 1
        while m == 1664525 or m in FORBIDDEN_MAGIC_NUMS:
            m = rng.randint(275_001, 485_000) * 4 + 1
        return m

    def rand_lcg_odd() -> int:
        c = rng.randint(150_000_001, 440_000_000) * 2 + 1
        while c == 1013904223 or c in FORBIDDEN_MAGIC_NUMS:
            c = rng.randint(150_000_001, 440_000_000) * 2 + 1
        return c

    s2_seed = ((seed ^ 0x20261102) & 0x7FFFFFFF) or 1337
    init_k1 = rng.randint(1, 0xFFFFFFFF)
    init_k2 = rng.randint(1, 0xFFFFFFFF)
    init_k3 = rng.randint(1, 0xFFFFFFFF)
    init_k4 = rng.randint(1, 0xFFFFFFFF)
    vst_init_mask = rand_safe(0x100001, 0x7EFFFFFF)
    init_vst = (init_k1 ^ init_k3 ^ vst_init_mask) & 0xFFFFFFFF
    if init_vst == 0:
        vst_init_mask ^= 0x5A5A5A5A
        init_vst = (init_k1 ^ init_k3 ^ vst_init_mask) & 0xFFFFFFFF
    mba_c1 = rand_safe(0x10001, 0x7EFFFFFF)
    mba_c2 = rand_safe(0x10001, 0x7EFFFFFF)
    while mba_c2 == mba_c1:
        mba_c2 = rand_safe(0x10001, 0x7EFFFFFF)
    sec_order = [1, 2, 3, 4, 5, 6, 7]
    rng.shuffle(sec_order)
    s2_hex_pool = [s for s in rng.sample(range(0x1021, 0xFEEE), 20) if s not in FORBIDDEN_MAGIC_NUMS]
    rp_states = s2_hex_pool[:8]
    rp_branch_order = [1, 2, 3, 4, 5, 6, 7, 8]
    rng.shuffle(rp_branch_order)
    loop_states = s2_hex_pool[8:12]
    const_tags = rng.sample(range(1, 251), 8)
    s2_shifts = rng.choice(MARSAGLIA_TRIPLES)
    perm_shifts = rng.choice(MARSAGLIA_TRIPLES)

    s2_cfg: Dict[str, object] = {
        "is_luau": True, "k1": init_k1, "k2": init_k2, "k3": init_k3, "k4": init_k4,
        "km1": rng.randint(1, 0xFFFFFFFF), "km2": rng.randint(1, 0xFFFFFFFF),
        "km3": rng.randint(1, 0xFFFFFFFF), "km4": rng.randint(1, 0xFFFFFFFF),
        "ps_arx1": rng.randint(275_001, 485_000) * 4 + 1, "ps_arx2": rng.randint(275_001, 485_000) * 4 + 1,
        "ps_m1": rng.randint(100_001, 450_000) * 2 + 1, "ps_m2": rng.randint(100_001, 450_000) * 2 + 1,
        "ps_inc": rng.randint(100_000_001, 450_000_000) * 2 + 1,
        "jk_m1": rng.randint(19, 123) * 2 + 1, "jk_inc": rand_safe(1025, 65000), "jk_nz": rand_safe(1025, 65000),
        "rp_states": rp_states, "rp_branch_order": rp_branch_order,
        "st_fetch": loop_states[0], "st_disp_lo": loop_states[1], "st_disp_hi": loop_states[2], "st_exec": loop_states[3],
        "vst_mul": rand_lcg_mul4(), "vst_inc": rand_lcg_odd(), "vst_shr": rng.choice((11, 12, 14, 15, 16, 17)),
        "vst_init_mask": vst_init_mask, "init_vst": init_vst,
        "mba_c1": mba_c1, "mba_c2": mba_c2, "wm_carrier": False,
        "tag_lcg_m": rand_lcg_mul4(), "im_lcg_m": rand_lcg_mul4(), "im_lcg_c": rand_lcg_odd(),
        "sh1": s2_shifts[0], "sh2": s2_shifts[1], "sh3": s2_shifts[2],
        "lcg_mul": rand_lcg_mul4(), "lcg_inc": rand_lcg_odd(),
        "psh1": perm_shifts[0], "psh2": perm_shifts[1], "psh3": perm_shifts[2],
        "plcg_m": rand_lcg_mul4(), "plcg_c": rand_lcg_odd(),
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
    return s2_seed, s2_cfg


def compile_v11_stream_blob(
    clean_source: str,
    rel_path: str,
    bridge: PrometheusBridge,
    stream_seed: int,
    embed_wm_header: bool = True,
) -> Dict[str, object]:
    """
    Compiles a Luau module into a Stage-2 binary blob descriptor compatible with `cf_key_worker.js`
    Mode B (`embedWatermarkIntoStage2`) and the zero-`loadstring` `__V11_VM_RUN` host embedded in
    `compile_x25519_loader_stub(..., stream_seed=stream_seed)`.
    """
    s2_seed, s2_cfg = build_v11_stream_profile(stream_seed)
    blob, _, _, _, _ = bridge.compile_stage2_vmify(clean_source, rel_path, s2_seed, s2_cfg)
    k1 = int(s2_cfg["k1"]) & 0xFFFFFFFF
    k2 = int(s2_cfg["k2"]) & 0xFFFFFFFF
    k3 = int(s2_cfg["k3"]) & 0xFFFFFFFF
    k4 = int(s2_cfg["k4"]) & 0xFFFFFFFF
    if embed_wm_header:
        r0 = secrets.randbits(32)
        r1 = secrets.randbits(32)
        r2 = secrets.randbits(32)
        k1_mask = secrets.randbits(32)
        comp = (k1 ^ k1_mask ^ r0 ^ r1 ^ r2) & 0xFFFFFFFF
        full_blob = struct.pack("<4I", r0, r1, r2, comp) + blob
        return {
            "blobHex": full_blob.hex(),
            "wmOffset": 0,
            "vstCompOffset": 12,
            "keys": [k1_mask, k2, k3, k4],
            "wmh": 1,
        }
    return {
        "blobHex": blob.hex(),
        "keys": [k1, k2, k3, k4],
        "wmh": 0,
    }


def compile_x25519_loader_stub(
    worker_url: str,
    server_pub_hex: str,
    bridge: PrometheusBridge,
    build_id: int = 0x20261101,
    fallback_worker_url: str = "",
    pow_bits: int = 0,
    canary_telemetry: bool = False,
    game_ids: Optional[Tuple[int, int]] = None,
    file_seed: Optional[int] = None,
    wrap_stage1: bool = True,
    stream_seed: Optional[int] = None,
) -> str:
    """
    Generates a hardened single-line v11.2 Thin Loader Stub (wrapped through Stage-1 VM by default)
    with RFC 7748 X25519 Noise-IK, RFC 8439 ChaCha20 + RFC 7693 BLAKE2s-128 AEAD, BLAKE2s PoW,
    high-entropy 12-round RNG keygen, Dual-Worker failover, SessionTicket (`/v11/resume`),
    Lazy Module Streamer (`/v11/module`), Filtered Split-Exec (`/v11/split`), Rolling Heartbeat
    (`/v11/heartbeat`), Silent Telemetry (`/v11/diag`), and embedded zero-`loadstring` Stage-2
    binary blob execution (`__V11_VM_RUN`).
    """
    clean_pub = server_pub_hex.strip().lower().removeprefix("0x")
    if len(clean_pub) != 64:
        raise ValueError("server_pub_hex must be a 64-char hex X25519 public key (32 bytes)")
    pub_bytes = bytes.fromhex(clean_pub)
    pub_limbs = [int.from_bytes(pub_bytes[i * 2 : i * 2 + 2], "little") for i in range(16)]
    pub_limbs[15] &= 0x7FFF
    pub_limbs_lua = "{" + ",".join(str(x) for x in pub_limbs) + "}"

    base_u1 = worker_url.rstrip("/")
    if base_u1.endswith("/v11/init"):
        base_u1 = base_u1[: -len("/v11/init")]
    base_u2 = fallback_worker_url.rstrip("/")
    if base_u2.endswith("/v11/init"):
        base_u2 = base_u2[: -len("/v11/init")]

    eff_seed = file_seed if file_seed is not None else secrets.randbits(32)
    eff_stream_seed = stream_seed if stream_seed is not None else eff_seed
    host_s2_seed, host_s2_cfg = build_v11_stream_profile(eff_stream_seed)
    _, host_rt_raw, _, _, _ = bridge.compile_stage2_vmify("return nil", "v11_vm_host.lua", host_s2_seed, host_s2_cfg)
    host_upv_map = {
        "__UPV_TONUM__": "_u_tonum", "__UPV_SEL__": "_u_sel", "__UPV_MFLR__": "_u_mflr",
        "__UPV_ERR__": "_u_err", "__UPV_UNPACK__": "_u_unpack", "__UPV_GETFENV__": "getfenv",
        "__UPV_SETFENV__": "setfenv", "__UPV_ENV__": "_u_env", "__UPV_BCREATE__": "_u_bcreate",
        "__UPV_BRU8__": "_u_bru8", "__UPV_BWU8__": "_u_bwu8", "__UPV_BRU32__": "_u_bru32",
        "__UPV_BWU32__": "_u_bwu32", "__UPV_BTOS__": "_u_btos", "__UPV_TCREATE__": "_u_tcreate",
        "__UPV_BOR__": "_u_bor", "__UPV_CHAR__": "_u_char", "__UPV_TYPE__": "_u_type",
        "__UPV_DINFO__": "_u_dinfo", "__UPV_SMT__": "_u_smt",
    }
    host_rt = host_rt_raw
    for ph, repl in host_upv_map.items():
        host_rt = host_rt.replace(ph, repl)

    rng_s = random.Random(eff_seed)
    s_xor = rng_s.randint(29, 241)
    s_step = rng_s.randint(5, 119) * 2 + 1
    stub_strs = [
        base_u1, base_u2, "/v11/init?b=", "/v11/resume?tk=", "/v11/module?mod=",
        "/v11/split?act=", "/v11/heartbeat?tk=", "/v11/diag?e=",
        "ReplicatedStorage", "HttpService", "RbxAnalyticsService", "GetClientId",
        "GetChildren", "GetService", "HttpGet", "JSONDecode",
        "ClassName", "Name", "DataModel", "Workspace", "GameId", "GenerateGUID",
    ]
    raw_st = ("\0".join(stub_strs) + "\0").encode("utf-8")
    enc_st = [((b ^ s_xor) + (i + 1) * s_step) & 0xFF for i, b in enumerate(raw_st)]
    enc_st_lua = "{" + ",".join(str(x) for x in enc_st) + "}"
    tg1, tg2 = game_ids if game_ids is not None else (0, 0)

    stub_luau = f"""
return (function(...)
local _PSRV = {pub_limbs_lua}
local _BID = {build_id & 0xFFFFFFFF}
local _POW_BITS = {max(0, min(20, int(pow_bits)))}
local _CANARY = {'true' if canary_telemetry else 'false'}
local _bxor, _band, _bor, _lsh, _rsh = bit32.bxor, bit32.band, bit32.bor, bit32.lshift, bit32.rshift
local _mflr, _byte, _char, _sub = math.floor, string.byte, string.char, string.sub
local _unpack = table.unpack or unpack
local _dinfo = debug and debug.info
local _rfn = function() end
local _diagMask = 0
if type(_dinfo) == "function" then
    local function _isc(fn)
        if type(fn) ~= "function" then return false end
        local ok, s, l = pcall(_dinfo, fn, "sl")
        return ok and s == "[C]" and l == -1
    end
    if not _isc(pcall) or not _isc(_bxor) or not _isc(_char) or not _isc(_byte) then _diagMask = _bor(_diagMask, 1) end
    if loadstring and not _isc(loadstring) then _diagMask = _bor(_diagMask, 2) end
    local ok1, l1 = pcall(_dinfo, _rfn, "l")
    local ok2, l2 = pcall(_dinfo, function() end, "l")
    if ok1 and ok2 and type(l1) == "number" and type(l2) == "number" and l1 > 0 and l2 > 0 and l1 ~= l2 then _diagMask = _bor(_diagMask, 4) end
end
if _diagMask ~= 0 then return nil end
local _EA, _EB, _EN, _ST = {enc_st_lua}, {{}}, 0, {{}}
for i = 1, #_EA do
    local r = _bxor((_EA[i] - i * {s_step}) % 256, {s_xor})
    if r == 0 then _ST[#_ST + 1] = _char(_unpack(_EB, 1, _EN)); _EB, _EN = {{}}, 0
    else _EN = _EN + 1; _EB[_EN] = r end
end
local _URLS = {{ _ST[1] }}
if #_ST[2] > 0 then _URLS[2] = _ST[2] end
local function _u32le(b, o) return (b[o] or 0) + (b[o + 1] or 0) * 256 + (b[o + 2] or 0) * 65536 + (b[o + 3] or 0) * 16777216 end
local function _putU32(t, o, v) v = v % 4294967296; t[o] = v % 256; t[o + 1] = _mflr(v / 256) % 256; t[o + 2] = _mflr(v / 65536) % 256; t[o + 3] = _mflr(v / 16777216) % 256 end
local function _s2b(s) local t = {{}}; for i = 1, #s do t[i] = _byte(s, i) end; return t end
local function _catB(...) local out, k = {{}}, 0; local arg = {{...}}; for i = 1, #arg do local a = arg[i]; for j = 1, #a do k = k + 1; out[k] = a[j] end end; return out end
local _blake2s = LPH_NO_VIRTUALIZE(function(msg, key, outLen)
    local bxor, band, bor, lsh, rsh, mflr = bit32.bxor, bit32.band, bit32.bor, bit32.lshift, bit32.rshift, math.floor
    local rotr = function(x, k) return (rsh(x, k) + lsh(x, 32 - k)) % 4294967296 end
    local IV = {{ 0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19 }}
    local SIG = {{
        {{1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16}}, {{15,11,5,9,10,16,14,7,2,13,1,3,12,8,6,4}},
        {{12,9,13,1,6,3,16,14,11,15,4,7,8,2,10,5}}, {{8,10,4,2,14,13,12,15,3,7,6,11,5,1,16,9}},
        {{10,1,6,8,3,5,11,16,15,2,12,13,7,9,4,14}}, {{3,13,7,11,1,12,9,4,5,14,8,6,16,15,2,10}},
        {{13,6,2,16,15,14,5,11,1,8,7,4,10,3,9,12}}, {{14,12,8,15,13,2,4,10,6,1,16,5,9,7,3,11}},
        {{7,16,15,10,12,4,1,9,13,3,14,8,2,5,11,6}}, {{11,3,9,5,8,7,2,6,16,12,10,15,4,13,14,1}},
    }}
    local comp = function(h, blk, tLo, tHi, last)
        local v, m = {{}}, {{}}
        for i = 1, 8 do v[i] = h[i]; v[i + 8] = IV[i] end
        v[13] = bxor(v[13], tLo); v[14] = bxor(v[14], tHi)
        if last then v[15] = bxor(v[15], 4294967295) end
        for i = 1, 16 do local o = (i - 1) * 4 + 1; m[i] = blk[o] + blk[o + 1] * 256 + blk[o + 2] * 65536 + blk[o + 3] * 16777216 end
        for r = 1, 10 do
            local s = SIG[r]
            local G = function(a, b, c, d, x, y)
                v[a] = (v[a] + v[b] + x) % 4294967296; v[d] = rotr(bxor(v[d], v[a]), 16)
                v[c] = (v[c] + v[d]) % 4294967296; v[b] = rotr(bxor(v[b], v[c]), 12)
                v[a] = (v[a] + v[b] + y) % 4294967296; v[d] = rotr(bxor(v[d], v[a]), 8)
                v[c] = (v[c] + v[d]) % 4294967296; v[b] = rotr(bxor(v[b], v[c]), 7)
            end
            G(1,5,9,13,m[s[1]],m[s[2]]); G(2,6,10,14,m[s[3]],m[s[4]])
            G(3,7,11,15,m[s[5]],m[s[6]]); G(4,8,12,16,m[s[7]],m[s[8]])
            G(1,6,11,16,m[s[9]],m[s[10]]); G(2,7,12,13,m[s[11]],m[s[12]])
            G(3,8,9,14,m[s[13]],m[s[14]]); G(4,5,10,15,m[s[15]],m[s[16]])
        end
        for i = 1, 8 do h[i] = bxor(h[i], bxor(v[i], v[i + 8])) end
    end
    local kLen = key and #key or 0
    local h = {{}}; for i = 1, 8 do h[i] = IV[i] end
    h[1] = bxor(h[1], bor(0x01010000, bor(lsh(kLen, 8), outLen)))
    local tLo, tHi = 0, 0
    local addT = function(inc) local n = tLo + inc; if n >= 4294967296 then tHi = (tHi + mflr(n / 4294967296)) % 4294967296 end; tLo = n % 4294967296 end
    local blk = {{}}; for i = 1, 64 do blk[i] = 0 end
    if kLen > 0 then
        for i = 1, kLen do blk[i] = key[i] end
        addT(64)
        if #msg == 0 then
            comp(h, blk, tLo, tHi, true)
            local out = {{}}; for i = 0, outLen - 1 do out[i + 1] = band(rsh(h[mflr(i / 4) + 1], (i % 4) * 8), 255) end; return out
        end
        comp(h, blk, tLo, tHi, false)
    end
    local off, mLen = 0, #msg
    while mLen - off > 64 do
        for i = 1, 64 do blk[i] = msg[off + i] end; off = off + 64; addT(64); comp(h, blk, tLo, tHi, false)
    end
    for i = 1, 64 do blk[i] = 0 end
    local rem = mLen - off
    for i = 1, rem do blk[i] = msg[off + i] end
    addT(rem); comp(h, blk, tLo, tHi, true)
    local out = {{}}; for i = 0, outLen - 1 do out[i + 1] = band(rsh(h[mflr(i / 4) + 1], (i % 4) * 8), 255) end
    return out
end)
local _ccXor = LPH_NO_VIRTUALIZE(function(inp, key32, ctrStart, nonce12)
    local bxor, lsh, rsh, mflr, mmin = bit32.bxor, bit32.lshift, bit32.rshift, math.floor, math.min
    local rotl = function(x, k) return (lsh(x, k) + rsh(x, 32 - k)) % 4294967296 end
    local u32 = function(b, o) return b[o] + b[o + 1] * 256 + b[o + 2] * 65536 + b[o + 3] * 16777216 end
    local ccBlock = function(ctr)
        local init = {{ 0x61707865, 0x3320646E, 0x79622D32, 0x6B206574 }}
        for i = 1, 8 do init[4 + i] = u32(key32, (i - 1) * 4 + 1) end
        init[13] = ctr % 4294967296; init[14] = u32(nonce12, 1); init[15] = u32(nonce12, 5); init[16] = u32(nonce12, 9)
        local st = {{}}; for i = 1, 16 do st[i] = init[i] end
        local qr = function(a, b, c, d)
            st[a] = (st[a] + st[b]) % 4294967296; st[d] = rotl(bxor(st[d], st[a]), 16)
            st[c] = (st[c] + st[d]) % 4294967296; st[b] = rotl(bxor(st[b], st[c]), 12)
            st[a] = (st[a] + st[b]) % 4294967296; st[d] = rotl(bxor(st[d], st[a]), 8)
            st[c] = (st[c] + st[d]) % 4294967296; st[b] = rotl(bxor(st[b], st[c]), 7)
        end
        for _ = 1, 10 do
            qr(1,5,9,13); qr(2,6,10,14); qr(3,7,11,15); qr(4,8,12,16)
            qr(1,6,11,16); qr(2,7,12,13); qr(3,8,9,14); qr(4,5,10,15)
        end
        local out = {{}}
        for i = 1, 16 do
            local v = (st[i] + init[i]) % 4294967296; local o = (i - 1) * 4 + 1
            out[o] = v % 256; out[o + 1] = mflr(v / 256) % 256; out[o + 2] = mflr(v / 65536) % 256; out[o + 3] = mflr(v / 16777216) % 256
        end
        return out
    end
    if inp == nil then return ccBlock(ctrStart) end
    local out, ctr = {{}}, ctrStart % 4294967296
    for off = 0, #inp - 1, 64 do
        local ks = ccBlock(ctr); ctr = (ctr + 1) % 4294967296
        local lim = mmin(64, #inp - off)
        for i = 1, lim do out[off + i] = bxor(inp[off + i], ks[i]) end
    end
    return out
end)
local function _mkNonce(d, id, seq) local n = {{}}; _putU32(n, 1, d); _putU32(n, 5, id); _putU32(n, 9, seq); return n end
local function _aeadEnc(pt, key32, nonce12, aad)
    local mk = {{}}; local b0 = _ccXor(nil, key32, 0, nonce12); for i = 1, 32 do mk[i] = b0[i] end
    local ct = _ccXor(pt, key32, 1, nonce12)
    local la, lc = {{}}, {{}}; _putU32(la, 1, #aad); _putU32(lc, 1, #ct)
    local tag = _blake2s(_catB(aad, ct, la, lc), mk, 16)
    return ct, tag
end
local function _aeadDec(ct, key32, nonce12, expTag, aad)
    if not expTag or #expTag ~= 16 then return nil end
    local mk = {{}}; local b0 = _ccXor(nil, key32, 0, nonce12); for i = 1, 32 do mk[i] = b0[i] end
    local la, lc = {{}}, {{}}; _putU32(la, 1, #aad); _putU32(lc, 1, #ct)
    local tag = _blake2s(_catB(aad, ct, la, lc), mk, 16)
    local diff = 0; for i = 1, 16 do diff = _bor(diff, _bxor(tag[i], expTag[i])) end
    if diff ~= 0 then return nil end
    local pt = _ccXor(ct, key32, 1, nonce12)
    local chars = {{}}; for i = 1, #pt, 32 do chars[#chars + 1] = _char(_unpack(pt, i, math.min(#pt, i + 31))) end
    return table.concat(chars)
end
local function _djb2(s) local h = 5381; for i = 1, #s do h = (h * 33 + _byte(s, i)) % 4294967296 end; return h end
local function _sh24(s) local h = 5381; for i = 1, #s do h = (h * 33 + _byte(s, i)) % 16777216 end; return h end
local _domProof = 0
if type(game) == "userdata" and type(workspace) == "userdata" then
    pcall(function()
        if game[_ST[17]] ~= _ST[19] or workspace[_ST[17]] ~= _ST[20] then return end
        local gid = tonumber(game[_ST[21]]) or 0
        if ({tg1} ~= 0 and gid ~= {tg1} and gid ~= {tg2}) then return end
        local okRs, rs = pcall(function() return game[_ST[14]](game, _ST[9]) end)
        local bq, qh, qt, vcnt = {{}}, 1, 0, 0
        if okRs and type(rs) == "userdata" then qt = qt + 1; bq[qt] = {{ rs, 1, 1 }} end
        qt = qt + 1; bq[qt] = {{ workspace, 2, 1 }}
        local acc = {{}}; _putU32(acc, 1, gid % 4294967296); _putU32(acc, 5, _BID)
        while qh <= qt do
            local cur = bq[qh]; qh = qh + 1; local nd, rid, dp = cur[1], cur[2], cur[3]
            local okK, ks = pcall(function() return nd[_ST[13]](nd) end)
            if okK and type(ks) == "table" then
                for ki = 1, #ks do
                    local ch = ks[ki]
                    if type(ch) == "userdata" then
                        local oc, cn = pcall(function() return ch[_ST[17]] end)
                        local on, nm = pcall(function() return ch[_ST[18]] end)
                        if oc and on and type(cn) == "string" and type(nm) == "string" then
                            local hc = _sh24(cn)
                            if hc == {CLS_FOLDER_H24} or hc == {CLS_MODSCR_H24} or hc == {CLS_CONFIG_H24} or hc == {CLS_MODEL_H24} then
                                if dp == 1 then local w = {{}}; _putU32(w, 1, _bxor(_sh24(nm), rid * 65537 + hc)); acc = _blake2s(_catB(acc, w), nil, 16) end
                                if dp < 3 and vcnt < 256 then vcnt = vcnt + 1; qt = qt + 1; bq[qt] = {{ ch, rid, dp + 1 }} end
                            end
                        end
                    end
                end
            end
        end
        _domProof = _u32le(acc, 1)
    end)
end
local function _hx8(v)
    local t = {{}}; v = v % 4294967296
    for i = 8, 1, -1 do local d = v % 16; v = (v - d) / 16; t[i] = d < 10 and (48 + d) or (87 + d) end
    return _char(_unpack(t, 1, 8))
end
local _b2h = LPH_NO_VIRTUALIZE(function(b)
    local mflr, char, tcat = math.floor, string.char, table.concat
    local p = {{}}
    for i = 1, #b do local v = b[i]; local hi = mflr(v / 16); local lo = v % 16; p[i] = char(hi < 10 and (48 + hi) or (87 + hi), lo < 10 and (48 + lo) or (87 + lo)) end
    return tcat(p)
end)
local _h2b = LPH_NO_VIRTUALIZE(function(s)
    if #s % 2 ~= 0 then return nil end
    local byte = string.byte
    local out, k = {{}}, 0
    for i = 1, #s, 2 do
        local c1, c2 = byte(s, i), byte(s, i + 1)
        local d1 = (c1 >= 48 and c1 <= 57) and (c1 - 48) or ((c1 >= 97 and c1 <= 102) and (c1 - 87) or ((c1 >= 65 and c1 <= 70) and (c1 - 55) or -1))
        local d2 = (c2 >= 48 and c2 <= 57) and (c2 - 48) or ((c2 >= 97 and c2 <= 102) and (c2 - 87) or ((c2 >= 65 and c2 <= 70) and (c2 - 55) or -1))
        if d1 < 0 or d2 < 0 then return nil end
        k = k + 1; out[k] = d1 * 16 + d2
    end
    return out
end)
local _x25519 = LPH_NO_VIRTUALIZE(function(kBytes, uLimbs)
    local bxor, band, bor, rsh, mflr = bit32.bxor, bit32.band, bit32.bor, bit32.rshift, math.floor
    local norm = function(r)
        local cy = 0
        for i = 1, 16 do local v = r[i] + cy; local m = v % 65536; r[i] = m; cy = (v - m) / 65536 end
        local hi15 = mflr(r[16] / 32768); r[16] = r[16] % 32768
        local fold = (cy * 2 + hi15) * 19
        if fold > 0 then
            local c2 = fold
            for i = 1, 16 do local v = r[i] + c2; local m = v % 65536; r[i] = m; c2 = (v - m) / 65536; if c2 == 0 then break end end
            if r[16] >= 32768 then
                r[16] = r[16] - 32768; r[1] = r[1] + 19; local c3 = 0
                for i = 1, 16 do local v = r[i] + c3; local m = v % 65536; r[i] = m; c3 = (v - m) / 65536 end
            end
        end
        local u, kc = {{}}, 19
        for i = 1, 16 do local v = r[i] + kc; local m = v % 65536; u[i] = m; kc = (v - m) / 65536 end
        if u[16] >= 32768 then u[16] = u[16] - 32768; return u end
        return r
    end
    local addp = function(a, b) local r = {{}}; for i = 1, 16 do r[i] = a[i] + b[i] end; return norm(r) end
    local subp = function(a, b) local r = {{ a[1] + 65498 - b[1] }}; for i = 2, 16 do r[i] = a[i] + 65535 - b[i] end; return norm(r) end
    local mulp = function(a, b)
        local t = {{0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0}}
        for i = 1, 16 do local ai = a[i]; if ai ~= 0 then for j = 1, 16 do local idx = i + j - 1; t[idx] = t[idx] + ai * b[j] end end end
        local cy = 0; for i = 1, 32 do local v = t[i] + cy; local m = v % 65536; t[i] = m; cy = (v - m) / 65536 end
        local hi15 = mflr(t[16] / 32768); t[16] = t[16] % 32768
        local r = {{ t[1] + t[17] * 38 + hi15 * 19 + cy * 38 * 65536 }}
        for i = 2, 16 do r[i] = t[i] + t[i + 16] * 38 end
        return norm(r)
    end
    local A24 = {{ 56129, 1, 0,0,0,0,0,0,0,0,0,0,0,0,0,0 }}
    local kb = {{}}; for i = 1, 32 do kb[i] = kBytes[i] end
    kb[1] = band(kb[1], 248); kb[32] = bor(band(kb[32], 127), 64)
    local x1 = {{}}; for i = 1, 16 do x1[i] = uLimbs[i] end; x1[16] = band(x1[16], 32767)
    local x2, z2 = {{1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0}}, {{0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0}}
    local x3, z3 = {{}}, {{1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0}}; for i = 1, 16 do x3[i] = x1[i] end
    local sw = 0
    for t = 254, 0, -1 do
        local kt = band(rsh(kb[mflr(t / 8) + 1], t % 8), 1)
        if bxor(sw, kt) == 1 then x2, x3 = x3, x2; z2, z3 = z3, z2 end
        sw = kt
        local A = addp(x2, z2); local AA = mulp(A, A); local B = subp(x2, z2); local BB = mulp(B, B)
        local E = subp(AA, BB); local C = addp(x3, z3); local D = subp(x3, z3)
        local DA = mulp(D, A); local CB = mulp(C, B); local p1 = addp(DA, CB); local m1 = subp(DA, CB)
        x3 = mulp(p1, p1); z3 = mulp(x1, mulp(m1, m1)); x2 = mulp(AA, BB); z2 = mulp(E, addp(AA, mulp(A24, E)))
    end
    if sw == 1 then x2, x3 = x3, x2; z2, z3 = z3, z2 end
    local zinv = {{1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0}}
    for t = 254, 0, -1 do zinv = mulp(zinv, zinv); if t ~= 2 and t ~= 4 then zinv = mulp(zinv, z2) end end
    local outL, outB = mulp(x2, zinv), {{}}
    for i = 1, 16 do outB[i * 2 - 1] = outL[i] % 256; outB[i * 2] = mflr(outL[i] / 256) end
    return outB
end)
local function _bytesToLimbs(b) local l = {{}}; for i = 1, 16 do l[i] = b[i * 2 - 1] + b[i * 2] * 256 end; l[16] = _band(l[16], 32767); return l end
local function _ephemKeypair(salt)
    local ent = {{}}
    ent[#ent + 1] = tostring(salt or _BID)
    for r = 1, 4 do
        ent[#ent + 1] = tostring(math.random(0, 2147483647))
        ent[#ent + 1] = tostring({{}})
        ent[#ent + 1] = tostring(function() return r end)
        local c0 = os and os.clock and os.clock() or 0
        local spin = 0; for j = 1, 17 + r * 7 do spin = _bxor(spin * 31 + j, r * 65537) end
        local c1 = os and os.clock and os.clock() or 0
        ent[#ent + 1] = tostring(c0) .. ":" .. tostring(c1) .. ":" .. tostring(spin)
    end
    local okTk, tkv = pcall(function() return tick and tick() or 0 end)
    if okTk then ent[#ent + 1] = tostring(tkv) end
    local okDt, dtv = pcall(function() return DateTime and DateTime.now and DateTime.now().UnixTimestampMillis or 0 end)
    if okDt then ent[#ent + 1] = tostring(dtv) end
    local okG, guid = pcall(function() local hs = game and game[_ST[14]](game, _ST[10]); return hs and hs[_ST[22]](hs, false) or "" end)
    if okG and type(guid) == "string" and #guid > 0 then ent[#ent + 1] = guid end
    local state = _blake2s(_s2b(table.concat(ent, "|")), nil, 32)
    for round = 1, 12 do
        local rb = {{}}; _putU32(rb, 1, round * 0x9E3779B9); _putU32(rb, 5, _mflr(((os and os.clock and os.clock() or 0) * 1e9) % 4294967296))
        state = _blake2s(_catB(state, rb), state, 32)
    end
    return state, _x25519(state, {{9,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0}})
end
local function _httpWithFailover(pq)
    for i = 1, #_URLS do
        local ok, body = pcall(function() return game[_ST[15]](game, _URLS[i] .. pq) end)
        if ok and type(body) == "string" and #body >= 100 and _sub(body, 1, 2) == "0x" then return body end
    end
    return nil
end
local function _packWordsLE(words)
    local b = {{}}
    for i = 1, #words do _putU32(b, (i - 1) * 4 + 1, words[i]) end
    return b
end
local _TAG_STATIC = _s2b("NOISE-IK-STATIC-V11")
local _TAG_SESS = _s2b("NOISE-IK-SESS-V11")
local _TAG_POW = _s2b("POW1")
local function _deriveStaticKey(sStatic, ecBytes) return _blake2s(_catB(_TAG_STATIC, ecBytes), sStatic, 32) end
local function _deriveSessKey(sStatic, sEphem, ecBytes, esBytes, bid)
    local ikm = _blake2s(_catB(sStatic, sEphem), nil, 32)
    local b4 = {{}}; _putU32(b4, 1, bid)
    return _blake2s(_catB(_TAG_SESS, ecBytes, esBytes, b4), ikm, 32)
end
local function _decodeWire(wire, priv, pub, sStatic)
    if type(wire) ~= "string" or #wire < 100 or _sub(wire, 1, 2) ~= "0x" or _sub(wire, 67, 67) ~= ":" then return nil end
    local lastColon = #wire - 32; if _sub(wire, lastColon, lastColon) ~= ":" then return nil end
    local esBytes, cBytes, tag16 = _h2b(_sub(wire, 3, 66)), _h2b(_sub(wire, 68, lastColon - 1)), _h2b(_sub(wire, lastColon + 1))
    if not esBytes or not cBytes or not tag16 or #tag16 ~= 16 then return nil end
    local sEphem = _x25519(priv, _bytesToLimbs(esBytes)); for i = 1, 32 do priv[i] = 0 end
    local kSess = _deriveSessKey(sStatic, sEphem, pub, esBytes, _BID)
    local b4 = {{}}; _putU32(b4, 1, _BID)
    local jsonStr = _aeadDec(cBytes, kSess, _mkNonce(0x52455350, _BID, 1), tag16, _catB(b4, pub, esBytes))
    if not jsonStr then return nil end
    if game and pcall(function() return game[_ST[14]](game, _ST[10]) end) then
        local okJ, parsed = pcall(function() local hs = game[_ST[14]](game, _ST[10]); return hs[_ST[16]](hs, jsonStr) end)
        if okJ and type(parsed) == "table" then return parsed end
    end
    local _jstr = LPH_NO_VIRTUALIZE(function(js, key)
        local byte, char, tcat = string.byte, string.char, table.concat
        local _, e = js:find('"' .. key .. '"%s*:%s*"'); if not e then return nil end
        local out, i, n = {{}}, e + 1, #js
        while i <= n do
            local b = byte(js, i); if b == 34 then return tcat(out) end
            if b == 92 and i < n then
                i = i + 1; local esc = byte(js, i)
                out[#out + 1] = esc == 110 and char(10) or (esc == 114 and char(13) or (esc == 116 and char(9) or char(esc)))
            else out[#out + 1] = char(b) end
            i = i + 1
        end
        return nil
    end)
    local bkRaw = jsonStr:match('"bk"%s*:%s*%[([%d%s,]+)%]')
    local bkArr = nil
    if bkRaw then bkArr = {{}}; for d in bkRaw:gmatch("%d+") do bkArr[#bkArr + 1] = tonumber(d) end end
    local wmhVal = tonumber(jsonStr:match('"wmh"%s*:%s*(%d+)') or "0")
    return {{ tk = _jstr(jsonStr, "tk"), rot = tonumber(jsonStr:match('"rot"%s*:%s*(%d+)') or "0"), code = _jstr(jsonStr, "code"), blob = _jstr(jsonStr, "blob"), bk = bkArr, wmh = wmhVal }}
end
local __V11_VM_RUN = LPH_NO_VIRTUALIZE(function(rawB, bk, wmh, ...)
    local _u_tonum, _u_sel, _u_mflr, _u_err = tonumber, select, math.floor, error
    local _u_unpack = table.unpack or unpack
    local _u_env = _ENV or (getgenv and getgenv()) or _G
    local _u_bcreate, _u_bru8, _u_bwu8, _u_bru32, _u_bwu32, _u_btos = buffer.create, buffer.readu8, buffer.writeu8, buffer.readu32, buffer.writeu32, buffer.tostring
    local _u_tcreate = table.create or function() return {{}} end
    local _u_bor, _u_bxor, _u_band, _u_lsh, _u_rsh = bit32.bor, bit32.bxor, bit32.band, bit32.lshift, bit32.rshift
    local _u_char, _u_type, _u_dinfo, _u_smt = string.char, type, debug and debug.info, setmetatable
    if _u_type(rawB) ~= "table" or _u_type(bk) ~= "table" then return nil end
    local k1, k2, k3, k4 = bk[1] or 0, bk[2] or 0, bk[3] or 0, bk[4] or 0
    local startOff = 1
    if wmh == 1 then
        if #rawB < 24 then return nil end
        local w0 = rawB[1] + rawB[2] * 256 + rawB[3] * 65536 + rawB[4] * 16777216
        local w1 = rawB[5] + rawB[6] * 256 + rawB[7] * 65536 + rawB[8] * 16777216
        local w2 = rawB[9] + rawB[10] * 256 + rawB[11] * 65536 + rawB[12] * 16777216
        local wc = rawB[13] + rawB[14] * 256 + rawB[15] * 65536 + rawB[16] * 16777216
        k1 = _u_bxor(k1, _u_bxor(wc, _u_bxor(w0, _u_bxor(w1, w2))))
        startOff = 17
    end
    local blen = #rawB - startOff + 1
    if blen < 8 then return nil end
    local b = _u_bcreate(blen)
    for i = 0, blen - 1 do _u_bwu8(b, i, rawB[startOff + i]) end
    local _runner = {host_rt}
    return _runner(b, blen, k1, k2, k3, k4, _u_bxor, _u_band, _u_lsh, _u_rsh, ...)
end)
local function _execStreamed(obj, ...)
    if type(obj.blob) == "string" and #obj.blob > 0 and type(__V11_VM_RUN) == "function" then
        local rawB = _h2b(obj.blob)
        if rawB then return __V11_VM_RUN(rawB, obj.bk, obj.wmh, ...) end
    end
    if type(obj.code) == "string" and #obj.code > 0 and loadstring then
        local fn = loadstring(obj.code)
        if fn then return fn(...) end
    end
    return nil
end
local hwStr = (gethwid and gethwid()) or ""
if #hwStr == 0 then pcall(function() local a = game[_ST[14]](game, _ST[11]); hwStr = tostring(a[_ST[12]](a)) end) end
local hwSig = #hwStr > 0 and _djb2(hwStr) or 0
local ukStr = tostring(LUAOBF_KEY or (_G and _G.LUAOBF_KEY) or "")
local ukSig = #ukStr > 0 and _djb2(ukStr) or 0
local tsSec = os and os.time and os.time() or 0
local priv, pub = _ephemKeypair(hwSig)
local sStatic = _x25519(priv, _PSRV)
local kAuth = _deriveStaticKey(sStatic, pub)
local powNonce = 0
if _POW_BITS > 0 then
    local mask = _lsh(1, _POW_BITS) - 1
    local ec8 = {{}}; for i = 1, 8 do ec8[i] = pub[i] end
    local bid4 = {{}}; _putU32(bid4, 1, _BID)
    local n4 = {{}}
    for n = 0, 0x7FFFFFFF do
        _putU32(n4, 1, n)
        local dg = _blake2s(_catB(_TAG_POW, ec8, bid4, n4), nil, 16)
        if _band(_u32le(dg, 1), mask) == 0 then powNonce = n; break end
    end
end
local sessObj, cachedTk = nil, __V11_TICKET or (_G and _G.__V11_TICKET)
if type(cachedTk) == "string" and #cachedTk > 16 then
    local rWire = _httpWithFailover(_ST[4] .. cachedTk .. "&e=" .. _b2h(pub))
    if rWire then local pc = {{}}; for i = 1, 32 do pc[i] = priv[i] end; sessObj = _decodeWire(rWire, pc, pub, sStatic) end
end
if not sessObj then
    local b4 = {{}}; _putU32(b4, 1, _BID)
    local cAuth, tAuth = _aeadEnc(_packWordsLE({{ _BID, hwSig, ukSig, _domProof, tsSec, _diagMask }}), kAuth, _mkNonce(0x494E4954, _BID, 0), _catB(b4, pub))
    local wire = _httpWithFailover(_ST[3] .. _hx8(_BID) .. "&e=" .. _b2h(pub) .. "&p=" .. _hx8(powNonce) .. "&c=" .. _b2h(cAuth) .. "&m=" .. _b2h(tAuth))
    if not wire then
        if _CANARY then
            local dC, dT = _aeadEnc(_packWordsLE({{ _BID, hwSig, 8 }}), kAuth, _mkNonce(0x44494147, 0, 0), pub)
            for i = 1, #_URLS do pcall(function() game[_ST[15]](game, _URLS[i] .. _ST[8] .. _b2h(pub) .. "&c=" .. _b2h(dC) .. "&m=" .. _b2h(dT)) end) end
        end
        return nil
    end
    sessObj = _decodeWire(wire, priv, pub, sStatic)
end
if not sessObj or ((type(sessObj.code) ~= "string" or #sessObj.code == 0) and (type(sessObj.blob) ~= "string" or #sessObj.blob == 0)) then return nil end
if sessObj.tk then __V11_TICKET = sessObj.tk; if _G then pcall(rawset, _G, "__V11_TICKET", sessObj.tk) end end
local _modCache = {{}}
__V11_STREAM = {{
    rotKey = sessObj.rot or 0,
    loadModule = function(modId, ...)
        if _modCache[modId] ~= nil then return _modCache[modId] end
        local tk = __V11_TICKET or (_G and _G.__V11_TICKET); if not tk then return nil end
        local mp, mpub = _ephemKeypair(_djb2(tostring(modId))); local ms = _x25519(mp, _PSRV)
        local mw = _httpWithFailover(_ST[5] .. tostring(modId) .. "&tk=" .. tk .. "&e=" .. _b2h(mpub))
        local mobj = mw and _decodeWire(mw, mp, mpub, ms); if not mobj then return nil end
        local res = _execStreamed(mobj, ...); _modCache[modId] = res; return res
    end,
    resolveSplit = function(actionId)
        local tk = __V11_TICKET or (_G and _G.__V11_TICKET); if not tk then return nil end
        local sp, spub = _ephemKeypair(_djb2(tostring(actionId))); local ss = _x25519(sp, _PSRV)
        local sw = _httpWithFailover(_ST[6] .. tostring(actionId) .. "&tk=" .. tk .. "&e=" .. _b2h(spub))
        return sw and _decodeWire(sw, sp, spub, ss) or nil
    end,
    heartbeat = function()
        local tk = __V11_TICKET or (_G and _G.__V11_TICKET); if not tk then return false end
        local hp, hpub = _ephemKeypair(os and os.time and os.time() or 1); local hs = _x25519(hp, _PSRV)
        local hw = _httpWithFailover(_ST[7] .. tk .. "&e=" .. _b2h(hpub))
        local hobj = hw and _decodeWire(hw, hp, hpub, hs)
        if hobj and hobj.ok ~= false then
            if hobj.tk then __V11_TICKET = hobj.tk; if _G then pcall(rawset, _G, "__V11_TICKET", hobj.tk) end end
            if hobj.rot then __V11_STREAM.rotKey = hobj.rot end; return true
        end
        return false
    end,
}}
return _execStreamed(sessObj, ...)
end)(...)
"""
    if wrap_stage1:
        return compile_polymorphic_vm(
            clean_source=stub_luau,
            rel_path="v11_stub.lua",
            bridge=bridge,
            file_seed=eff_seed,
            target="luau",
        )
    return bridge.mangle_and_minify_luau(stub_luau, eff_seed)


def parse_dom_profile_arg(spec: str) -> Tuple[int, List[DomEntrySpec]]:
    """
    Parses `<threshold>:<root>[:<ClassName>]:<Name>,...` where `<root>` is `rs` (ReplicatedStorage)
    or `ws` (Workspace), e.g.: `3:rs:Core,rs:ModuleScript:Remotes,ws:Map,ws:Zones`.
    """
    parts = spec.split(":", 1)
    if len(parts) != 2:
        raise ValueError(f"Invalid --dom-quorum spec: {spec!r}")
    threshold = int(parts[0])
    entries: List[DomEntrySpec] = []
    for item in parts[1].split(","):
        item = item.strip()
        if not item:
            continue
        segs = [s.strip() for s in item.split(":") if s.strip()]
        if len(segs) >= 3:
            entries.append(("W" if segs[0].lower().startswith("w") else "R", segs[1], segs[2]))
        elif len(segs) == 2:
            entries.append(("W" if segs[0].lower().startswith("w") else "R", segs[1]))
        else:
            entries.append(("R", segs[0]))
    if not (2 <= threshold <= len(entries)):
        raise ValueError(f"Quorum threshold {threshold} must satisfy 2 <= k <= {len(entries)}")
    return threshold, entries


def run_self_test() -> int:
    print("[Luaobf v10.0] Running standalone Dual-VM, Preimage Quorum DOM, and 256-Bit DH Worker self-tests...")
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
    # Verify relative line-delta: prepending multi-line `-- header\n` comments still executes cleanly!
    hdr_src = "-- header 1\n-- header 2\n" + obf_univ
    res_hdr = rt.eval(f"assert(loadstring({hdr_src!r}, '=univ_hdr'))")()
    assert res_hdr["af"] == 19 and res_hdr["lj"] == 1275
    print(f"  [PASS] Universal Luau Dual-VM + Packed Buffer + Native LPH_NO_VIRTUALIZE (max_locals={max_loc}, size={len(obf_univ)}B)")

    # Test 3-of-5 Zero-String ARX-128 Preimage DOM + 256-Bit Ephemeral DH Worker + --game-props
    gid1 = 700000001
    dom_prof: Tuple[int, List[DomEntrySpec]] = (
        3,
        [("R", "ModuleScript", "CoreSys"), ("R", "Folder", "NetBus"), ("R", "Folder", "Assets"), ("W", "Folder", "MapRoot"), ("W", "Folder", "Actors")],
    )
    rem_url = "https://worker.example.invalid/k?t=UnitTok77"
    master_sec = "UnitMasterSecret_v10"
    props1 = parse_game_props_arg("game.CreatorId=424242")
    obf_locked = compile_polymorphic_vm(
        "return 'UNLOCKED_' .. tostring(21 * 2)",
        "locked.lua",
        bridge,
        file_seed=20202,
        target="luau",
        game_ids=(gid1, gid1),
        dom_profile_1=dom_prof,
        remote_key_url=rem_url,
        remote_master_secret=master_sec,
        build_id=0xABCDEF01,
        game_props=props1,
    )
    for leak in ("CoreSys", "NetBus", "Assets", "MapRoot", "Actors", "CreatorId", "UnitMasterSecret_v10"):
        assert leak not in obf_locked, f"Secret/anchor {leak} leaked in plaintext!"

    rt2 = lua51.LuaRuntime(unpack_returned_tuples=True)
    install_fn2 = rt2.eval(f"(function()\n{TEST_LUAU_ENV_LUA}\nreturn _install_luau_test_env\nend)()")
    spec_tbl = rt2.table_from({
        gid1: rt2.table_from([
            rt2.table_from(["R", "ModuleScript", "CoreSys"]),
            rt2.table_from(["R", "Folder", "NetBus", "CoreSys"]),  # nested depth=2 under CoreSys!
            rt2.table_from(["R", "Folder", "Assets"]),
            rt2.table_from(["W", "Folder", "MapRoot"]),
            rt2.table_from(["W", "Folder", "Actors", "MapRoot"]),  # nested depth=2 under MapRoot!
        ])
    })
    _, _, make_rbx = install_fn2(gid1, spec_tbl)
    seen: Set[str] = set()
    rec_ffc_calls: List[str] = []
    sim_http = lambda u: cf_worker_simulate_http(u, master_secret=master_sec, hub_token="UnitTok77", seen_nonces=seen)

    # Rename parent `CoreSys` -> `CoreSysV2` and `Assets` -> `AssetsV2` -> child `NetBus` at depth=2 + `MapRoot` + `Actors` (3/5 >= 3) STILL MATCH!
    make_rbx(gid1, None, rt2.table_from({
        "rename_dom": rt2.table_from({"CoreSys": "CoreSysV2", "Assets": "AssetsV2"}),
        "http_get_fn": sim_http,
        "on_rec_ffc": lambda nm: rec_ffc_calls.append(str(nm)),
        "game_props": rt2.table_from({"CreatorId": 424242}),
    }))
    assert rt2.eval(f"assert(loadstring({obf_locked!r}, '=l1'))")() == "UNLOCKED_42"
    assert len(rec_ffc_calls) == 0, f"Unexpected recursive FindFirstChild: {rec_ffc_calls}"

    # Rename 3 of 5 anchors -> 2/5 survive (< 3) -> MUST FAIL CLOSED!
    make_rbx(gid1, None, rt2.table_from({
        "rename_dom": rt2.table_from({"CoreSys": "C2", "Assets": "A2", "Actors": "X2"}),
        "http_get_fn": sim_http,
        "game_props": rt2.table_from({"CreatorId": 424242}),
    }))
    assert rt2.eval(f"assert(loadstring({obf_locked!r}, '=l2'))")() is None
    print("  [PASS] 3-of-5 Preimage Quorum DOM (depth 1..3, zero recursive FFC) + 256-Bit Ephemeral DH + --game-props")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Luaobf v10.0 — Polymorphic Luau / Lua 5.1 Dual-VM Obfuscator")
    parser.add_argument("input", nargs="?", help="Input .lua/.luau source file")
    parser.add_argument("-o", "--output", help="Output obfuscated .lua file path")
    parser.add_argument("--bundle-dir", help="Bundle an entire directory of .lua/.luau modules before obfuscating")
    parser.add_argument("--entry", default="main", help="Entrypoint module name when using --bundle-dir (default: main)")
    parser.add_argument("--target", choices=["luau", "lua51"], default="luau", help="Target VM dialect (default: luau)")
    parser.add_argument("--seed", type=int, default=None, help="Optional deterministic integer seed")
    parser.add_argument("--game-ids", help="Optional comma-separated Roblox Universe GameId(s) to lock execution")
    parser.add_argument("--dom-quorum", help="Optional k-of-n DOM quorum spec, e.g. '3:rs:Core,rs:ModuleScript:Remotes,ws:Map'")
    parser.add_argument("--dom-quorum-2", help="Optional second GameId k-of-n DOM quorum spec")
    parser.add_argument("--game-props", help="Optional live property bindings, e.g. 'game.CreatorId=12345,ws.Ver.Value=2'")
    parser.add_argument("--game-props-2", help="Optional second GameId live property bindings")
    parser.add_argument("--remote-key-url", help="Optional Cloudflare Worker URL for 256-bit Ephemeral DH key-shard handshake")
    parser.add_argument("--remote-key-shard", help="32-bit hex/int fallback shard matching Worker env.KEY_SHARD")
    parser.add_argument("--remote-master-secret", default="", help="Server-held MASTER_SECRET used to derive per-build shard (never embedded in Lua!)")
    parser.add_argument("--build-id", help="Optional 32-bit hex/int build ID for MASTER_SECRET KDF")
    parser.add_argument("--anti-remotespy", action="store_true", help="Inject v11.0 In-Game Anti-RemoteSpy & Anti-HookMetamethod runtime shield")
    parser.add_argument("--loader-stub-out", help="Output path for ~12 KB v11.0 X25519 Noise-IK thin streaming loader stub (0 Stage-2 VM bytes)")
    parser.add_argument("--server-pub-key", default="", help="64-char hex static server X25519 public key (P_srv) for --loader-stub-out")
    parser.add_argument("--fallback-worker-url", default="", help="Optional secondary Cloudflare Worker URL for failover in --loader-stub-out")
    parser.add_argument("--pow-bits", type=int, default=0, help="Client Proof-of-Work difficulty bits (0..16) for --loader-stub-out")
    parser.add_argument("--canary-telemetry", action="store_true", help="Enable encrypted silent diagnostic telemetry to /v11/diag")
    parser.add_argument("--wm-carrier", action="store_true", help="Embed coupled 3-word watermark carrier inside Stage-2 _vst and dummyFields")
    parser.add_argument("--no-wrap-stub", action="store_true", help="Emit minified v11 loader stub without Stage-1 VM wrapping")
    parser.add_argument("--self-test", action="store_true", help="Run standalone v11.2 security & runtime self-tests")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    if args.loader_stub_out and not args.input and not args.bundle_dir:
        if not args.remote_key_url or not args.server_pub_key:
            parser.error("--loader-stub-out requires --remote-key-url and --server-pub-key")
        bridge = PrometheusBridge()
        gids_s = None
        if args.game_ids:
            pids = [int(x.strip(), 0) for x in args.game_ids.split(",") if x.strip()]
            if pids:
                gids_s = (pids[0], pids[1] if len(pids) > 1 else pids[0])
        stub = compile_x25519_loader_stub(
            worker_url=args.remote_key_url,
            server_pub_hex=args.server_pub_key,
            bridge=bridge,
            build_id=int(str(args.build_id), 0) if args.build_id else 0x20261101,
            fallback_worker_url=args.fallback_worker_url,
            pow_bits=args.pow_bits,
            canary_telemetry=args.canary_telemetry,
            game_ids=gids_s,
            file_seed=args.seed,
            wrap_stage1=not args.no_wrap_stub,
        )
        os.makedirs(os.path.dirname(os.path.abspath(args.loader_stub_out)), exist_ok=True)
        with open(args.loader_stub_out, "w", encoding="utf-8", newline="\n") as f:
            f.write(stub)
        print(f"[Luaobf v11.0] Generated X25519 Thin Loader Stub -> {args.loader_stub_out} ({len(stub):,} B, 0 Stage-2 VM bytes)")
        return 0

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
    props1 = parse_game_props_arg(args.game_props) if args.game_props else None
    props2 = parse_game_props_arg(args.game_props_2) if args.game_props_2 else None
    rem_shard = int(str(args.remote_key_shard), 0) if args.remote_key_shard else 0
    bid = int(str(args.build_id), 0) if args.build_id else None

    if args.anti_remotespy:
        clean_src = inject_anti_remotespy_shield(clean_src)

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
        remote_master_secret=args.remote_master_secret,
        build_id=bid,
        game_props=props1,
        game_props_2=props2,
        wm_carrier=args.wm_carrier,
    )
    stmts, max_loc = bridge.verify_luau_syntax(obf_code, label)
    os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
    with open(args.output, "w", encoding="utf-8", newline="\n") as f:
        f.write(obf_code)
    print(
        f"[Luaobf v10.0] Obfuscated {label} -> {args.output} | "
        f"{len(clean_src)}B -> {len(obf_code)}B | 1 line | max_locals={max_loc} | {time.time() - t0:.2f}s"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
