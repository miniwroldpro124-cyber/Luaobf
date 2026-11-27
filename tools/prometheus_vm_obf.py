#!/usr/bin/env python3
"""
Steph HUB - Prometheus Vmify Polymorphic Luau Dual-VM Obfuscator & Bundler Pipeline (v8.0)
==========================================================================================
1. Backs up clean unobfuscated Luau sources FIRST to:
   - C:\\Users\\LaptopAT\\AppData\\Local\\Real\\workspace\\stephhub-src\\ (clean tree + *.unobf.lua)
   - C:\\Users\\LaptopAT\\.gemini\\antigravity\\scratch\\pet99bynhmt_unobf\\
   - C:\\Users\\LaptopAT\\.gemini\\antigravity\\scratch\\pet99bynhmt\\unobf\\ (gitignored)
2. Executor-Safe Anti-Beautify, Call-Stack Depth Anti-Wrap & Deep Target-Game DOM Key (F_P1 x F_P2):
   - Zero false positives on Lua-wrapped UNC shims (`getconstants`, `iscclosure`, `loadstring`)
     and empty chunknames (`loadstring(code)()` / `loadstring(code, "=")()`).
   - Strictly single-line output (`linedefined == 1`) with frame-1..4 stack-depth & outer-closure
     identity check (`debug.info(4, "slf") == outer_fn`) to defeat same-line wrapper injection.
   - Binds Stage-1 & Stage-2 keys over F_67108859 x F_67108837 (~52-bit) not only to Roblox engine
     constants + Universe `GameId`, but also to deep target-game internal `ReplicatedStorage` and
     `workspace` Instance hierarchies for Pet Simulator 99 & Steal an Egg (+ optional Cloudflare
     Worker remote 32-bit key shard via `--remote-key-url` / `--remote-key-shard`).
3. Multi-Dispatcher CFF VM, Lazy CFF `_rproto`, 9 Unified `_hmode` Clusters & Zero `_ks` Table:
   - Interleaved Multi-Dispatcher CFF loop (`ST_FETCH` <-> `ST_DISP_LO`/`ST_DISP_HI` <-> `ST_EXEC`)
     with rolling per-prototype `_vst` threaded into dual-challenge `K(_idx, _q1, _q2)`.
   - 46/57 base opcodes merged into 9 AST-identical `_hmode` clusters + encrypted jump targets (`_jkey`).
   - Lazy CFF-flattened `_rproto` deserializes child prototypes on first closure invocation and
     adds 1..3 randomized dummy fields (`9..11` shuffled prototype slots) to break `getgc(true)`.
   - Replaces 4-element `_ks` key table with 4 closure-sealed scalar getters (`_gk1.._gk4`).
4. Luau Native Performance (`--target=luau`) & Monolith-Only Public Distribution:
   - Zero `getfenv`/`setfenv` on `--target=luau` (uses `_ENV` directly for native fastcalls).
   - Uses native Luau `buffer` (`buffer.create`/`readu8`/`writeu8`/`readu32`) for Stage-1 plaintext,
     Stage-2 bytecode blob, and `_enc_k` encrypted constant blobs.
   - Adaptive 24-slot LRU constant cache with strict no-cache policy for sensitive strings.
   - Default monolith-only build outputs ONLY `main.lua` (23-module bundle); use `--all-files` for dev.
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import os
import random
import re
import shutil
import struct
import sys
import time
from typing import Dict, List, Optional, Tuple

from lupa import lua51

REPO_DIR = r"C:\Users\LaptopAT\.gemini\antigravity\scratch\pet99bynhmt"
UNOBF_EXTERNAL_DIR = r"C:\Users\LaptopAT\.gemini\antigravity\scratch\pet99bynhmt_unobf"
UNOBF_LOCAL_DIR = os.path.join(REPO_DIR, "unobf")
WORKSPACE_DIR = r"C:\Users\LaptopAT\AppData\Local\Real\workspace"
WORKSPACE_SRC_DIR = os.path.join(WORKSPACE_DIR, "stephhub-src")

PROMETHEUS_DIRS = [
    os.path.join(REPO_DIR, "tools", "Prometheus", "src"),
    r"C:\Users\LaptopAT\.gemini\antigravity\scratch\Prometheus\src",
]

LEGACY_VM_MARKER = "--[[STEPH_PROMETHEUS_VM]]"
FORBIDDEN_ANCHOR_RE = re.compile(r"AnchorPoint\s*=\s*UDim2")
STATIC_CONST_ARITH_RE = re.compile(r"\(-?\d+[\+\-%]-?\d+\)")
FORBIDDEN_MAGIC_NUMS = {23575, 3257, 3008093, 8314969, 5441028}
FORBIDDEN_MAGIC_STRS = ("23575", "3257", "3008093", "8314969", "5441028")

# Dual independent 26-bit prime moduli (P^2 = 4.50359e15 < 2^53 = 9.00719e15, IEEE-754 exact; ~52-bit combined keyspace!)
PRIME_P = 67108859
PRIME_P2 = 67108837

# Proven GF(2) full-period (2^32 - 1) Marsaglia Xorshift32 triples distinct from fixed (13, 17, 5)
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

# 90 safe single-byte printable ASCII characters (0x21..0x7E excluding `"`, `'`, `\`, `` ` ``)
BASE85_SAFE_ASCII_POOL = "".join(
    chr(c) for c in range(33, 127) if chr(c) not in ('"', "'", "\\", "`")
)

# Encrypted at build time into numeric byte array (ZERO plaintext probe/Roblox identifiers in output)
PROBE_SYMBOLS = [
    "dump",              # 1
    "debug",             # 2
    "info",              # 3
    "getinfo",           # 4
    "iscclosure",        # 5
    "islclosure",        # 6
    "ishooked",          # 7
    "isfunctionhooked",  # 8
    "loadstring",        # 9
    "load",              # 10
    "short_src",         # 11
    "what",              # 12
    "linedefined",       # 13
    "concat",            # 14
    "game",              # 15
    "userdata",          # 16
    "workspace",         # 17
    "typeof",            # 18
    "Instance",          # 19
    "ClassName",         # 20
    "DataModel",         # 21
    "Workspace",         # 22
    "GameId",            # 23
    "Enum",              # 24
    "KeyCode",           # 25
    "RightControl",      # 26
    "RightShift",        # 27
    "X",                 # 28
    "Value",             # 29
    "Vector3",           # 30
    "new",               # 31
    "Magnitude",         # 32
    "UDim2",             # 33
    "fromOffset",        # 34
    "Offset",            # 35
    "task",              # 36
    "wait",              # 37
    "os",                # 38
    "clock",             # 39
    "GetService",        # 40
    "ReplicatedStorage", # 41
    "FindFirstChild",    # 42
    "Library",           # 43
    "Client",            # 44
    "Directory",         # 45
    "Network",           # 46
    "__DIRECTORY",       # 47
    "__THINGS",          # 48
    "EggState",          # 49
    "World",             # 50
    "Areas",             # 51
    "GuardAreas",        # 52
    "HttpGet",           # 53
    "Name",              # 54
    "IsLoaded",          # 55
]

PS99_DOM_NAMES: Tuple[str, ...] = ("Library", "Client", "Directory", "Network", "__DIRECTORY", "__THINGS")
SAE_DOM_NAMES: Tuple[str, ...] = ("Client", "EggState", "World", "Areas", "GuardAreas")


def _shash24(s: str) -> int:
    h = 5381
    for b in s.encode("utf-8"):
        h = (h * 33 + b) % 16777216
    return h


def compute_dom_sig(names: Tuple[str, ...], bit_offset: int = 0) -> int:
    """
    Deterministic 32-bit target-game internal DOM hash over verified `ReplicatedStorage`
    and `workspace` child hierarchies (PS99: 6 nodes; Steal an Egg: 5 nodes).
    """
    h = 5381
    for idx, name in enumerate(names):
        h = (h * 33 + _shash24(name) + (1 << (bit_offset + idx))) % 4294967296
    return h


EXPECTED_DOM_PS99 = compute_dom_sig(PS99_DOM_NAMES, 0)
EXPECTED_DOM_SAE = compute_dom_sig(SAE_DOM_NAMES, 6)


def compute_expected_rb_sig() -> int:
    """
    Exact 32-bit Roblox engine invariant hash over DataModel, Workspace, Enum.KeyCode,
    Vector3.Magnitude, and UDim2.fromOffset. Evaluates to 0 if `_G.game == nil`.
    """
    hg = _shash24("DataModel")
    hw = _shash24("Workspace")
    vrc, vrs, vkx, vmg, vud = 305, 303, 120, 13, 390
    p1 = (hg * 257 + hw) % 4294967296
    p2 = ((vrc * 1021 + vrs) * 521 + vkx * 131 + vmg * 4099 + vud * 17) % 4294967296
    return (p1 ^ p2) & 0xFFFFFFFF


EXPECTED_RB_SIG = compute_expected_rb_sig()


def hash_game_u(
    gid: int,
    rb_sig: int,
    g_salt: int,
    g_shifts: Tuple[int, int, int],
    g_lcg_m: int,
    g_lcg_c: int,
    prime: int = PRIME_P,
) -> int:
    """
    2-round Xorshift32 + LCG hash mapping `(gid, rb_sig, g_salt)` into F_prime (`[0, prime - 1]`).
    Splits `gid` into 26-bit + 27-bit limbs so 53-bit Roblox Universe IDs (> 2^32) stay IEEE-754 exact!
    """
    glo = gid % 67108864
    ghi = (gid // 67108864) % 134217728
    gh = (((glo * 65537 + ghi * 257) % 4294967296) ^ ((rb_sig ^ g_salt) & 0xFFFFFFFF)) & 0xFFFFFFFF
    if gh == 0:
        gh = 1831565813
    sh1, sh2, sh3 = g_shifts
    for add_term in (rb_sig, ghi):
        gh = (gh ^ ((gh << sh1) & 0xFFFFFFFF)) & 0xFFFFFFFF
        gh = (gh ^ (gh >> sh2)) & 0xFFFFFFFF
        gh = (gh ^ ((gh << sh3) & 0xFFFFFFFF)) & 0xFFFFFFFF
        gh = (gh * g_lcg_m + add_term + g_lcg_c) % 4294967296
    return gh % prime


def load_target_game_ids(repo_dir: str = REPO_DIR) -> Tuple[int, int]:
    """
    Dynamically parses target Roblox Universe `GameId`s from gitignored `unobf/main.lua`
    as `(ps99_game_id, steal_an_egg_game_id)` so zero literal GameId integers live in `tools/*.py`.
    """
    candidates = [
        os.path.join(repo_dir, "unobf", "main.lua"),
        os.path.join(UNOBF_LOCAL_DIR, "main.lua"),
        os.path.join(UNOBF_EXTERNAL_DIR, "main.lua"),
        os.path.join(WORKSPACE_SRC_DIR, "main.lua"),
        os.path.join(WORKSPACE_SRC_DIR, "main.unobf.lua"),
        os.path.join(repo_dir, "main.lua"),
    ]
    ps99_gid: Optional[int] = None
    sae_gid: Optional[int] = None
    fallback: List[int] = []
    for path in candidates:
        try:
            if not os.path.isfile(path):
                continue
            with open(path, "r", encoding="utf-8") as f:
                text = f.read()
        except OSError:
            continue
        for m in re.finditer(r"local\s+([A-Z0-9_]+_GAME_ID)\s*=\s*(\d+)", text):
            name, val = m.group(1), int(m.group(2))
            if val <= 0:
                continue
            if "PS99" in name:
                ps99_gid = val
            elif "STEAL" in name or "EGG" in name:
                sae_gid = val
            if val not in fallback:
                fallback.append(val)
        if ps99_gid and sae_gid:
            return ps99_gid, sae_gid
        if len(fallback) >= 2:
            return fallback[0], fallback[1]
    raise RuntimeError("Could not parse both target Universe GameIds from unobf/main.lua!")


# =============================================================================
# Luau + Roblox Mock Runtime Bootstrap for Lua 5.1 (`lupa`) Test Harness
# =============================================================================
TEST_LUAU_ENV_LUA = r"""
local function _install_luau_test_env(default_gid, ps99_gid, sae_gid)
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
    local orig_coro_running = coroutine and coroutine.running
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
                a = (a - ra) / 2
                b = (b - rb) / 2
                p = p * 2
            end
            row[j] = r
        end
    end
    local AND8 = {}
    for i = 0, 255 do
        local row = {}
        AND8[i] = row
        for j = 0, 255 do
            row[j] = ((i + j) - XOR8[i][j]) / 2
        end
    end
    local POW2 = {}
    for k = 0, 31 do POW2[k] = 2 ^ k end

    local function bxor2(a, b)
        a = orig_floor(a % MOD32)
        b = orig_floor(b % MOD32)
        local a0 = a % 256; a = (a - a0) / 256
        local a1 = a % 256; a = (a - a1) / 256
        local a2 = a % 256; local a3 = (a - a2) / 256
        local b0 = b % 256; b = (b - b0) / 256
        local b1 = b % 256; b = (b - b1) / 256
        local b2 = b % 256; local b3 = (b - b2) / 256
        return XOR8[a0][b0] + XOR8[a1][b1] * 256 + XOR8[a2][b2] * 65536 + XOR8[a3][b3] * 16777216
    end

    local function band2(a, b)
        a = orig_floor(a % MOD32)
        b = orig_floor(b % MOD32)
        if b == 255 then return a % 256 end
        if b == 4294967295 then return a end
        if a == 255 then return b % 256 end
        if a == 4294967295 then return b end
        local a0 = a % 256; a = (a - a0) / 256
        local a1 = a % 256; a = (a - a1) / 256
        local a2 = a % 256; local a3 = (a - a2) / 256
        local b0 = b % 256; b = (b - b0) / 256
        local b1 = b % 256; b = (b - b1) / 256
        local b2 = b % 256; local b3 = (b - b2) / 256
        return AND8[a0][b0] + AND8[a1][b1] * 256 + AND8[a2][b2] * 65536 + AND8[a3][b3] * 16777216
    end

    local function bor2(a, b)
        a = orig_floor(a % MOD32)
        b = orig_floor(b % MOD32)
        return (a + b) - band2(a, b)
    end

    local b_bxor = function(a, b, ...)
        if b == nil then
            if a == nil then return 0 end
            return orig_floor(a % MOD32)
        end
        local r = bxor2(a, b)
        local n = orig_select("#", ...)
        for i = 1, n do r = bxor2(r, orig_select(i, ...)) end
        return r
    end

    local b_band = function(a, b, ...)
        if b == nil then
            if a == nil then return 4294967295 end
            return orig_floor(a % MOD32)
        end
        local r = band2(a, b)
        local n = orig_select("#", ...)
        for i = 1, n do r = band2(r, orig_select(i, ...)) end
        return r
    end

    local b_bor = function(a, b, ...)
        if b == nil then
            if a == nil then return 0 end
            return orig_floor(a % MOD32)
        end
        local r = bor2(a, b)
        local n = orig_select("#", ...)
        for i = 1, n do r = bor2(r, orig_select(i, ...)) end
        return r
    end

    local b_bnot = function(a)
        return 4294967295 - orig_floor(a % MOD32)
    end

    local b_lshift = function(a, disp)
        a = orig_floor(a % MOD32)
        disp = orig_floor(disp)
        if disp < 0 then
            disp = -disp
            if disp >= 32 then return 0 end
            return orig_floor(a / POW2[disp])
        end
        if disp >= 32 then return 0 end
        return (a * POW2[disp]) % MOD32
    end

    local b_rshift = function(a, disp)
        a = orig_floor(a % MOD32)
        disp = orig_floor(disp)
        if disp < 0 then
            disp = -disp
            if disp >= 32 then return 0 end
            return (a * POW2[disp]) % MOD32
        end
        if disp >= 32 then return 0 end
        return orig_floor(a / POW2[disp])
    end

    bit32 = {
        bxor = b_bxor,
        band = b_band,
        bor = b_bor,
        bnot = b_bnot,
        lshift = b_lshift,
        rshift = b_rshift,
    }

    -- Native Luau `buffer` userdata emulation (C-marked in host_c_set)
    local buf_store = {}
    local buf_create = function(n)
        n = orig_floor(n or 0)
        if n < 0 then error("buffer.create: negative size", 0) end
        local u = orig_newproxy(true)
        buf_store[u] = { len = n, d = {} }
        return u
    end
    local buf_len = function(u)
        local b = buf_store[u]
        if not b then error("invalid argument #1 to 'buffer.len' (buffer expected)", 0) end
        return b.len
    end
    local buf_readu8 = function(u, off)
        local b = buf_store[u]
        if not b then error("invalid argument #1 to 'buffer.readu8' (buffer expected)", 0) end
        off = orig_floor(off)
        if off < 0 or off >= b.len then error("buffer access out of bounds", 0) end
        return b.d[off] or 0
    end
    local buf_writeu8 = function(u, off, v)
        local b = buf_store[u]
        if not b then error("invalid argument #1 to 'buffer.writeu8' (buffer expected)", 0) end
        off = orig_floor(off)
        if off < 0 or off >= b.len then error("buffer access out of bounds", 0) end
        b.d[off] = orig_floor(v % 256)
    end
    local buf_readu32 = function(u, off)
        local b = buf_store[u]
        if not b then error("invalid argument #1 to 'buffer.readu32' (buffer expected)", 0) end
        off = orig_floor(off)
        if off < 0 or off + 3 >= b.len then error("buffer access out of bounds", 0) end
        local d = b.d
        return (d[off] or 0) + (d[off + 1] or 0) * 256 + (d[off + 2] or 0) * 65536 + (d[off + 3] or 0) * 16777216
    end
    local buf_writeu32 = function(u, off, v)
        local b = buf_store[u]
        if not b then error("invalid argument #1 to 'buffer.writeu32' (buffer expected)", 0) end
        off = orig_floor(off)
        if off < 0 or off + 3 >= b.len then error("buffer access out of bounds", 0) end
        v = orig_floor(v % MOD32)
        local d = b.d
        d[off] = v % 256; v = (v - d[off]) / 256
        d[off + 1] = v % 256; v = (v - d[off + 1]) / 256
        d[off + 2] = v % 256
        d[off + 3] = (v - d[off + 2]) / 256
    end
    _G.buffer = {
        create = buf_create,
        len = buf_len,
        readu8 = buf_readu8,
        writeu8 = buf_writeu8,
        readu32 = buf_readu32,
        writeu32 = buf_writeu32,
    }

    local c_isyieldable = function()
        if orig_coro_running then
            return orig_coro_running() ~= nil
        end
        return false
    end
    if orig_type(coroutine) == "table" then
        coroutine.isyieldable = c_isyieldable
    end

    local t_create = function(n, val)
        local out = {}
        if val ~= nil and orig_type(n) == "number" and n > 0 then
            for i = 1, n do out[i] = val end
        end
        return out
    end
    table.create = t_create
    table.unpack = table.unpack or orig_unpack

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

    local rbx_instances = {}
    local sim_typeof = function(v)
        if rbx_instances[v] then return "Instance" end
        if buf_store[v] then return "buffer" end
        return orig_type(v)
    end
    local vec3_new = function(x, y, z)
        x, y, z = x or 0, y or 0, z or 0
        return { X = x, Y = y, Z = z, Magnitude = orig_sqrt(x * x + y * y + z * z) }
    end
    local udim2_from_offset = function(x, y)
        return { X = { Scale = 0, Offset = x or 0 }, Y = { Scale = 0, Offset = y or 0 } }
    end
    local udim2_new = function(sx, ox, sy, oy)
        return { X = { Scale = sx or 0, Offset = ox or 0 }, Y = { Scale = sy or 0, Offset = oy or 0 } }
    end
    local task_wait = function() return 0.05 end

    local host_c_set = {
        [b_bxor] = true, [b_band] = true, [b_bor] = true,
        [b_bnot] = true, [b_lshift] = true, [b_rshift] = true,
        [buf_create] = true, [buf_len] = true,
        [buf_readu8] = true, [buf_writeu8] = true,
        [buf_readu32] = true, [buf_writeu32] = true,
        [c_isyieldable] = true, [t_create] = true,
        [sim_typeof] = true, [vec3_new] = true,
        [udim2_from_offset] = true, [udim2_new] = true,
        [task_wait] = true, [orig_os_clock] = true,
    }

    _G.typeof = sim_typeof
    _G.Enum = {
        KeyCode = {
            RightControl = { Value = 305 },
            RightShift = { Value = 303 },
            X = { Value = 120 },
        },
    }
    _G.Vector3 = { new = vec3_new }
    _G.UDim2 = { fromOffset = udim2_from_offset, new = udim2_new }
    _G.task = {
        wait = task_wait,
        spawn = function(f, ...) if orig_type(f) == "function" then orig_pcall(f, ...) end end,
        delay = function() end,
    }
    _G.os = { clock = orig_os_clock, time = os and os.time or function() return 1 end }

    local function make_inst(name, class_name, children_map, on_unknown)
        local obj = orig_newproxy(true)
        rbx_instances[obj] = true
        local kids = children_map or {}
        local ffc = function(_, cname)
            return kids[cname]
        end
        orig_gmt(obj).__index = function(_, k)
            if k == "Name" then return name end
            if k == "ClassName" then return class_name or "Folder" end
            if k == "FindFirstChild" then return ffc end
            if on_unknown then return on_unknown(k) end
            return nil
        end
        return obj
    end

    local function make_rbx_env(gid, on_stage2_hit, opts)
        opts = opts or {}
        local no_dom = opts.no_dom == true
        local rs_kids = {}
        local ws_kids = {}

        if not no_dom then
            if ps99_gid ~= nil and gid == ps99_gid then
                local lib_kids = {
                    Client = make_inst("Client", "Folder"),
                    Directory = make_inst("Directory", "ModuleScript"),
                }
                rs_kids.Library = make_inst("Library", "ModuleScript", lib_kids)
                rs_kids.Network = make_inst("Network", "Folder")
                rs_kids.__DIRECTORY = make_inst("__DIRECTORY", "Folder")
                ws_kids.__THINGS = make_inst("__THINGS", "Folder")
            elseif sae_gid ~= nil and gid == sae_gid then
                local cl_kids = {
                    EggState = make_inst("EggState", "ModuleScript"),
                }
                rs_kids.Client = make_inst("Client", "Folder", cl_kids)
                local ar_kids = {
                    GuardAreas = make_inst("GuardAreas", "Folder"),
                }
                local wld_kids = {
                    Areas = make_inst("Areas", "Folder", ar_kids),
                }
                ws_kids.World = make_inst("World", "Folder", wld_kids)
            end
        end

        local rs_obj = make_inst("ReplicatedStorage", "ReplicatedStorage", rs_kids, function(k)
            if on_stage2_hit then on_stage2_hit("RS_" .. tostring(k)) end
            error("STAGE2_GAME_RS_" .. tostring(k), 0)
        end)

        local ws = make_inst("Workspace", "Workspace", ws_kids, function(k)
            if on_stage2_hit then on_stage2_hit(k) end
            error("STAGE2_GAME_WS_" .. tostring(k), 0)
        end)

        local gm = orig_newproxy(true)
        rbx_instances[gm] = true
        local get_svc = function(_, svc)
            if svc == "ReplicatedStorage" then return rs_obj end
            if on_stage2_hit then on_stage2_hit("GetService:" .. tostring(svc)) end
            error("STAGE2_GAME_SVC_" .. tostring(svc), 0)
        end
        local is_loaded = function() return true end
        local http_get = function(_, url)
            if opts.http_get_map and opts.http_get_map[url] ~= nil then
                return opts.http_get_map[url]
            end
            if on_stage2_hit then on_stage2_hit("HttpGet") end
            error("STAGE2_GAME_HTTPGET_" .. tostring(url), 0)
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

    if default_gid ~= nil then
        make_rbx_env(default_gid, nil)
    end

    local sim_dump = function(fn, ...)
        if host_c_set[fn] then
            error("unable to dump given function", 0)
        end
        return orig_dump(fn, ...)
    end
    host_c_set[sim_dump] = true
    string.dump = sim_dump

    local sim_debug_info
    sim_debug_info = function(target, what)
        local gi = nil
        local is_c = false
        local fn_ref = nil
        if orig_type(target) == "number" then
            if orig_type(what) ~= "string" then return nil end
            if target < 0 then return nil end
            gi = orig_getinfo and orig_getinfo(target + 1, "Snluf") or nil
            if not gi then return nil end
            fn_ref = gi.func
            is_c = (fn_ref and host_c_set[fn_ref]) or (gi.what == "C")
        elseif orig_type(target) == "function" then
            if orig_type(what) ~= "string" then
                error("invalid argument #2 to 'info' (string expected)", 0)
            end
            fn_ref = target
            if host_c_set[target] then
                is_c = true
            elseif orig_getinfo then
                gi = orig_getinfo(target, "Snlu")
                is_c = (gi and gi.what == "C") or false
            end
        else
            error("invalid argument #1 to 'info' (function or number expected)", 0)
        end

        local s, l, a, va, n
        if is_c then
            s, l, a, va, n = "[C]", -1, 0, true, (gi and gi.name) or ""
        else
            s = (gi and gi.short_src and gi.short_src ~= "[C]") and gi.short_src or "[string]"
            if orig_type(target) == "number" then
                l = (gi and gi.currentline and gi.currentline > 0) and gi.currentline
                    or ((gi and gi.linedefined and gi.linedefined > 0) and gi.linedefined or 1)
            else
                l = (gi and gi.linedefined and gi.linedefined > 0) and gi.linedefined or 1
            end
            a, va = parse_lua51_arity(fn_ref)
            n = (gi and gi.name) or ""
        end

        if what == "sl" then return s, l end
        if what == "slf" then return s, l, fn_ref end
        if what == "sla" then return s, l, a, va end
        if what == "s" then return s end
        if what == "l" then return l end
        if what == "f" then return fn_ref end

        local out, k = {}, 0
        for i = 1, #what do
            local ch = orig_sub(what, i, i)
            if ch == "s" then k = k + 1; out[k] = s
            elseif ch == "l" then k = k + 1; out[k] = l
            elseif ch == "n" then k = k + 1; out[k] = n
            elseif ch == "f" then k = k + 1; out[k] = fn_ref
            elseif ch == "a" then
                k = k + 1; out[k] = a
                k = k + 1; out[k] = va
            end
        end
        return orig_unpack(out, 1, k)
    end
    host_c_set[sim_debug_info] = true

    debug = {
        info = sim_debug_info,
        traceback = orig_debug and orig_debug.traceback or nil,
    }
    return host_c_set, orig_debug, make_rbx_env
end
"""


def compute_untampered_seed(
    salt_p1: int,
    salt_p2: int,
    num_funcs: int,
    behav: int,
    can_val: int,
    can_mul: int,
    stack_val: int,
    stack_mul: int,
    w_cclosure: int,
    sp_shifts: Tuple[int, int, int],
    sp_lcg_mul: int,
    sp_lcg_inc: int,
    sp_idx_m1: int,
    sp_idx_m2: int,
    k_env: int,
    k_env2: int,
) -> int:
    """
    Computes the exact 32-bit untampered sponge state `acc` absorbed from per-build
    randomized weights, `linedefined == 1` stack/canary checks, primitive pointer uniqueness,
    and dual 26-bit prime game-bound shares `(k_env, k_env2)` (~52-bit keyspace) using
    non-invertible right-shift Murmur/SplitMix rounds (`>> 16`, `>> 13` defeat 2-adic Hensel lifting).
    """
    tsig = 816  # ord('f') * len("function") = 102 * 8
    sh1, sh2, sh3 = sp_shifts
    s0 = (salt_p1 ^ salt_p2) & 0xFFFFFFFF
    acc = (
        ((s0 ^ behav) * sp_lcg_mul)
        + can_val * can_mul
        + stack_val * stack_mul
        + sp_lcg_inc
    ) & 0xFFFFFFFF
    for i in range(1, num_funcs + 1):
        mix = (w_cclosure + tsig + i * sp_idx_m1) & 0xFFFFFF
        acc = (acc ^ ((acc << sh1) & 0xFFFFFFFF)) & 0xFFFFFFFF
        acc = (acc ^ (acc >> sh2)) & 0xFFFFFFFF
        acc = (acc ^ ((acc << sh3) & 0xFFFFFFFF)) & 0xFFFFFFFF
        acc = (((acc ^ mix) * sp_lcg_mul) + i * sp_idx_m2 + sp_lcg_inc) & 0xFFFFFFFF
    acc = (acc ^ k_env) & 0xFFFFFFFF
    acc = (acc ^ (acc >> 16)) & 0xFFFFFFFF
    acc = (acc * sp_lcg_mul + k_env2 + sp_lcg_inc) & 0xFFFFFFFF
    acc = (acc ^ (acc >> 13)) & 0xFFFFFFFF
    acc = (acc * sp_lcg_mul + k_env + sp_lcg_inc) & 0xFFFFFFFF
    acc = (acc ^ (acc >> 16)) & 0xFFFFFFFF
    return acc if acc != 0 else 0x6D2B79F5


def encrypt_xorshift32_cfb(
    plaintext: bytes,
    seed: int,
    shifts: Tuple[int, int, int] = (13, 17, 5),
    lcg_mul: int = 1664525,
    lcg_inc: int = 1013904223,
) -> bytes:
    """
    Nonlinear 32-bit Xorshift32 + Ciphertext Feedback (CFB) stream cipher.
    Supports per-build Marsaglia shift triples and IEEE-754 exact LCG constants
    (`0xFFFFFFFF * lcg_mul + 255 + lcg_inc < 2^53`; default `1664525`, `1013904223`).
    """
    sh1, sh2, sh3 = shifts
    state = seed & 0xFFFFFFFF
    if state == 0:
        state = 0x6D2B79F5
    out = bytearray(len(plaintext))
    for i, p in enumerate(plaintext):
        state = (state ^ ((state << sh1) & 0xFFFFFFFF)) & 0xFFFFFFFF
        state = (state ^ (state >> sh2)) & 0xFFFFFFFF
        state = (state ^ ((state << sh3) & 0xFFFFFFFF)) & 0xFFFFFFFF
        c = (p ^ state) & 0xFF
        out[i] = c
        state = (state * lcg_mul + c + lcg_inc) & 0xFFFFFFFF
    return bytes(out)


def decrypt_xorshift32_cfb(
    ciphertext: bytes,
    seed: int,
    shifts: Tuple[int, int, int] = (13, 17, 5),
    lcg_mul: int = 1664525,
    lcg_inc: int = 1013904223,
) -> bytes:
    """Inverse of `encrypt_xorshift32_cfb`."""
    sh1, sh2, sh3 = shifts
    state = seed & 0xFFFFFFFF
    if state == 0:
        state = 0x6D2B79F5
    out = bytearray(len(ciphertext))
    for i, c in enumerate(ciphertext):
        state = (state ^ ((state << sh1) & 0xFFFFFFFF)) & 0xFFFFFFFF
        state = (state ^ (state >> sh2)) & 0xFFFFFFFF
        state = (state ^ ((state << sh3) & 0xFFFFFFFF)) & 0xFFFFFFFF
        p = (c ^ state) & 0xFF
        out[i] = p
        state = (state * lcg_mul + c + lcg_inc) & 0xFFFFFFFF
    return bytes(out)


def base85_encode(data: bytes, alpha85: str) -> str:
    """
    Padding-free Base85 encoder (4 binary bytes -> 5 printable ASCII chars) using
    per-build shuffled 85-char alphabet `alpha85` and cyclic block digit rotation.
    """
    if len(alpha85) != 85 or len(set(alpha85)) != 85:
        raise ValueError("alpha85 must contain exactly 85 unique ASCII characters")
    rem = len(data) % 4
    padded = data + (b"\x00" * (4 - rem) if rem else b"")
    out: List[str] = []
    blk_idx = 0
    for i in range(0, len(padded), 4):
        w = (padded[i] << 24) | (padded[i + 1] << 16) | (padded[i + 2] << 8) | padded[i + 3]
        d4 = w % 85
        w //= 85
        d3 = w % 85
        w //= 85
        d2 = w % 85
        w //= 85
        d1 = w % 85
        d0 = w // 85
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
    """Inverse of `base85_encode`."""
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
        out.append((w >> 24) & 0xFF)
        out.append((w >> 16) & 0xFF)
        out.append((w >> 8) & 0xFF)
        out.append(w & 0xFF)
        blk_idx += 1
    return bytes(out)


def get_target_files(repo_dir: str = REPO_DIR, monolith_only: bool = True) -> List[str]:
    if monolith_only:
        return ["main.lua"]
    targets = []
    for rel in ("main.lua", "Stehp-Hub.lua", "ps99_engine_v3.lua", "manifest.lua", "games/steal_an_egg.lua", "games/ps99.lua"):
        if os.path.isfile(os.path.join(repo_dir, rel)) or os.path.isfile(os.path.join(repo_dir, "unobf", rel)):
            targets.append(rel)
    for pattern in ("lib/*.lua", "modules/*.lua"):
        for base in (repo_dir, os.path.join(repo_dir, "unobf")):
            for path in sorted(glob.glob(os.path.join(base, pattern))):
                rel = os.path.relpath(path, base).replace("\\", "/")
                if rel not in targets:
                    targets.append(rel)
    return targets or ["main.lua"]


def is_vm_obfuscated(source: str) -> bool:
    if LEGACY_VM_MARKER in source:
        return True
    stripped = source.strip()
    if not stripped:
        return False
    lines = [ln.strip() for ln in stripped.splitlines() if ln.strip()]
    if len(lines) <= 4 and any(
        ln.startswith("return(function(") or ln.startswith("return (function(")
        for ln in lines
    ):
        return True
    return False


def backup_and_load_clean_sources(repo_dir: str = REPO_DIR, monolith_only: bool = True) -> Dict[str, str]:
    clean_sources: Dict[str, str] = {}
    targets = get_target_files(repo_dir, monolith_only=monolith_only)

    for rel in targets:
        repo_path = os.path.join(repo_dir, rel)
        local_unobf_path = os.path.join(UNOBF_LOCAL_DIR, rel)
        backup_candidates = [
            local_unobf_path,
            os.path.join(UNOBF_EXTERNAL_DIR, rel),
            os.path.join(WORKSPACE_SRC_DIR, rel),
            os.path.join(WORKSPACE_SRC_DIR, rel + ".unobf.lua"),
        ]

        clean_text: Optional[str] = None
        # Prefer local unobf/ first if present and unobfuscated (canonical source of truth)
        if os.path.isfile(local_unobf_path):
            with open(local_unobf_path, "r", encoding="utf-8") as f:
                cand_text = f.read()
            if not is_vm_obfuscated(cand_text):
                clean_text = cand_text

        if clean_text is None and os.path.isfile(repo_path):
            with open(repo_path, "r", encoding="utf-8") as f:
                curr_text = f.read()
            if not is_vm_obfuscated(curr_text):
                clean_text = curr_text

        if clean_text is None:
            existing: List[Tuple[float, str]] = []
            for p in backup_candidates:
                try:
                    if os.path.isfile(p):
                        existing.append((os.path.getmtime(p), p))
                except PermissionError:
                    continue
            existing.sort(key=lambda item: item[0], reverse=True)
            for _, cand in existing:
                try:
                    with open(cand, "r", encoding="utf-8") as f:
                        cand_text = f.read()
                except PermissionError:
                    continue
                if not is_vm_obfuscated(cand_text):
                    clean_text = cand_text
                    break

        if clean_text is None:
            raise RuntimeError(f"Could not find clean unobfuscated source for {rel}!")

        clean_sources[rel] = clean_text

        local_dest = os.path.join(UNOBF_LOCAL_DIR, rel)
        os.makedirs(os.path.dirname(local_dest), exist_ok=True)
        with open(local_dest, "w", encoding="utf-8", newline="\n") as f:
            f.write(clean_text)

        try:
            ext_dest = os.path.join(UNOBF_EXTERNAL_DIR, rel)
            os.makedirs(os.path.dirname(ext_dest), exist_ok=True)
            with open(ext_dest, "w", encoding="utf-8", newline="\n") as f:
                f.write(clean_text)
        except PermissionError:
            pass

        try:
            ws_dest = os.path.join(WORKSPACE_SRC_DIR, rel)
            os.makedirs(os.path.dirname(ws_dest), exist_ok=True)
            with open(ws_dest, "w", encoding="utf-8", newline="\n") as f:
                f.write(clean_text)

            unobf_copy = os.path.join(
                WORKSPACE_SRC_DIR,
                rel[:-4] + ".unobf.lua" if rel.endswith(".lua") else rel + ".unobf.lua",
            )
            os.makedirs(os.path.dirname(unobf_copy), exist_ok=True)
            with open(unobf_copy, "w", encoding="utf-8", newline="\n") as f:
                f.write(clean_text)
        except PermissionError:
            pass

    return clean_sources


def restore_clean_sources(repo_dir: str = REPO_DIR) -> None:
    clean_sources = backup_and_load_clean_sources(repo_dir)
    for rel, text in clean_sources.items():
        dest = os.path.join(repo_dir, rel)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
    print(f"[RESTORE] Restored {len(clean_sources)} clean unobfuscated files into {repo_dir}")


class PrometheusBridge:
    """
    Lua 5.1 lupa bridge to Prometheus LuaU AST Parser, Vmify Polymorphic Bytecode Compiler,
    v8.0 Multi-Dispatcher CFF VM, Lazy CFF `_rproto`, Keyed S-Box `_op_perm`, 9 Unified `_hmode`
    Clusters, Encrypted Jump Targets `_jkey`, 4 Closure-Sealed Key Getters `_gk1.._gk4`, Native
    Luau `buffer` `_enc_k`, and 24-Slot Adaptive LRU + Sensitive No-Cache `K(_idx, _q1, _q2)`.
    """

    def __init__(self) -> None:
        prom_src = None
        for d in PROMETHEUS_DIRS:
            if os.path.isfile(os.path.join(d, "prometheus.lua")):
                prom_src = d
                break
        if not prom_src:
            raise RuntimeError("Prometheus src directory not found!")

        self.prom_src = prom_src
        self.rt = lua51.LuaRuntime()
        escaped_path = prom_src.replace("\\", "\\\\")
        self.rt.execute(
            f"""
            arg = {{}}
            package.path = "{escaped_path}\\\\?.lua;" .. package.path
            Prometheus = require("prometheus")
            Parser = require("prometheus.parser")
            Ast = require("prometheus.ast")
            visitast = require("prometheus.visitast")
            Source = require("prometheus.source")
            Enums = require("prometheus.enums")
            util = require("prometheus.util")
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
                        a = (a - ra) / 2
                        b = (b - rb) / 2
                        p = p * 2
                    end
                    row[j] = r
                end
            end

            local function bxor32(a, b)
                a = math.floor(a % MOD32)
                b = math.floor(b % MOD32)
                local a0 = a % 256; a = (a - a0) / 256
                local a1 = a % 256; a = (a - a1) / 256
                local a2 = a % 256; local a3 = (a - a2) / 256
                local b0 = b % 256; b = (b - b0) / 256
                local b1 = b % 256; b = (b - b1) / 256
                local b2 = b % 256; local b3 = (b - b2) / 256
                return XOR8[a0][b0] + XOR8[a1][b1] * 256 + XOR8[a2][b2] * 65536 + XOR8[a3][b3] * 16777216
            end

            local function lshift32(a, k)
                return (math.floor(a % MOD32) * (2 ^ k)) % MOD32
            end

            local function rshift32(a, k)
                return math.floor(math.floor(a % MOD32) / (2 ^ k))
            end

            local SENSITIVE_PATS = {{
                "https?://", "github", "raw%.", "discord", "webhook", "worker",
                "remote", "breakables_", "network", "token", "secret", "apikey",
                "steph", "exploit", "pass", "auth",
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

            local function writeVarint(out, n)
                n = math.floor(n)
                while n >= 128 do
                    out[#out + 1] = string.char((n % 128) + 128)
                    n = math.floor(n / 128)
                end
                out[#out + 1] = string.char(n)
            end

            local function serializeProto(proto, layout, out, strSalt, opSalt, cfg)
                -- Fold untampered `_rproto` linedefined == 1 directly into prototype salts
                strSalt = (strSalt + 1 * cfg.rp_lmul1) % 16777216
                opSalt = (opSalt + 1 * cfg.rp_lmul2) % 16777216
                local k3_20 = math.floor(cfg.k3 % 1048576)
                local k4_16 = math.floor(cfg.k4 % 65536)
                local k4_x_k3 = bxor32(cfg.k4, cfg.k3)
                local pseed = bxor32((strSalt * cfg.ps_m1 + opSalt * cfg.ps_m2 + cfg.ps_inc) % MOD32, cfg.k1)
                local ikey = bxor32(k4_16, (strSalt * cfg.ik_m1 + opSalt * cfg.ik_m2) % 65536)
                if ikey == 0 then ikey = cfg.ik_nz end
                local jkey = bxor32(ikey, (opSalt * cfg.jk_m1 + cfg.jk_inc) % 65536)
                if jkey == 0 then jkey = cfg.jk_nz end
                local jmpId = layout.opcodes.JMP
                local jtrueId = layout.opcodes.JTRUE
                local jfalseId = layout.opcodes.JFALSE

                for sIdx = 1, 7 do
                    local sec = cfg.sec_order[sIdx]
                    if sec == 1 then
                        out[#out + 1] = string.char(bxor32(proto.vararg and 1 or 0, opSalt % 2))
                    elseif sec == 2 then
                        writeVarint(out, proto.maxRegister or 0)
                    elseif sec == 3 then
                        local params = proto.params or {{}}
                        writeVarint(out, #params)
                        for i = 1, #params do
                            writeVarint(out, params[i][1])
                            out[#out + 1] = string.char(params[i][2] and 1 or 0)
                        end
                    elseif sec == 4 then
                        local captures = proto.captures or {{}}
                        writeVarint(out, #captures)
                        for i = 1, #captures do
                            out[#out + 1] = string.char(captures[i][1])
                            writeVarint(out, captures[i][2])
                        end
                    elseif sec == 5 then
                        local constants = proto.constants or {{}}
                        writeVarint(out, #constants)
                        for i = 1, #constants do
                            local c = constants[i]
                            local t = type(c)
                            if t == "boolean" then
                                out[#out + 1] = string.char(c and cfg.t_true or cfg.t_false)
                            elseif t == "number" then
                                if c == math.floor(c) and c >= -2147483647 and c <= 2147483647 and (c ~= 0 or 1/c > 0) then
                                    local numMask = bxor32((strSalt * cfg.num_m1 + i * cfg.num_m2) % 1048576, k3_20)
                                    if c >= 0 then
                                        out[#out + 1] = string.char(cfg.t_pint)
                                        writeVarint(out, c + numMask)
                                    else
                                        out[#out + 1] = string.char(cfg.t_nint)
                                        writeVarint(out, (-c) + numMask)
                                    end
                                else
                                    out[#out + 1] = string.char(cfg.t_float)
                                    local s = string.format("%.17g", c)
                                    writeVarint(out, #s)
                                    out[#out + 1] = encryptConstStream(s, strSalt, i, cfg, k4_x_k3)
                                end
                            elseif t == "string" then
                                local stag = isSensitiveStr(c) and cfg.t_sstr or cfg.t_str
                                out[#out + 1] = string.char(stag)
                                writeVarint(out, #c)
                                local eq1 = bxor32((cfg.k2 + i * cfg.q_m1) % MOD32, bxor32(cfg.k4, pseed))
                                local eq2 = bxor32((cfg.k3 + i * cfg.q_m2 + 1 * cfg.q_ml) % MOD32, cfg.k1)
                                local authMix = bxor32(eq1, (eq2 * cfg.q_mix) % MOD32)
                                out[#out + 1] = encryptConstStream(c, strSalt, i, cfg, authMix)
                            else
                                error("Unsupported constant type: " .. tostring(t))
                            end
                        end
                    elseif sec == 6 then
                        local code = proto.code or {{}}
                        writeVarint(out, #code)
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
                            local maskedOp = bxor32(sboxOp, (i * cfg.op_m1 + opSalt) % 256)
                            out[#out + 1] = string.char(maskedOp)
                            local mask = 0
                            local mult = 1
                            for slot = 2, 5 do
                                local v = enc[slot]
                                local st = 0
                                if v ~= nil then
                                    if type(v) == "table" then
                                        st = 3
                                    elseif v < 0 then
                                        st = 2
                                    else
                                        st = 1
                                    end
                                end
                                mask = mask + st * mult
                                mult = mult * 4
                            end
                            out[#out + 1] = string.char(bxor32(mask, (i * cfg.mode_m1 + strSalt) % 256))
                            for slot = 2, 5 do
                                local v = enc[slot]
                                if v ~= nil then
                                    if type(v) == "table" then
                                        writeVarint(out, #v)
                                        for j = 1, #v do
                                            writeVarint(out, v[j])
                                        end
                                    elseif v < 0 then
                                        writeVarint(out, -v)
                                    else
                                        writeVarint(out, v)
                                    end
                                end
                            end
                        end
                    elseif sec == 7 then
                        -- Lazy child prototype framing: inline captures + varint(byteLen) + raw child blob
                        local children = proto.children or {{}}
                        writeVarint(out, #children)
                        for i = 1, #children do
                            local child = children[i]
                            local caps = child.captures or {{}}
                            writeVarint(out, #caps)
                            for ci = 1, #caps do
                                out[#out + 1] = string.char(caps[ci][1])
                                writeVarint(out, caps[ci][2])
                            end
                            local childOut = {{}}
                            serializeProto(
                                child,
                                layout,
                                childOut,
                                (strSalt * cfg.ch_m1 + i * cfg.ch_m2 + cfg.ch_a1) % 16777216,
                                (opSalt * cfg.ch_m3 + i * cfg.ch_m4 + cfg.ch_a2) % 16777216,
                                cfg
                            )
                            local childBlob = table.concat(childOut)
                            writeVarint(out, #childBlob)
                            out[#out + 1] = childBlob
                        end
                    end
                end
            end

            local function countProtoStats(proto)
                local insns = #(proto.code or {{}})
                local consts = #(proto.constants or {{}})
                local protos = 1
                for _, ch in ipairs(proto.children or {{}}) do
                    local ci, cc, cp = countProtoStats(ch)
                    insns = insns + ci
                    consts = consts + cc
                    protos = protos + cp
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

                -- Build 256-entry keyed S-Box `op_perm` + inverse `inv_op_perm` + encrypted `hm_enc`
                -- seeded from `(k1, k2, k3, k4, _ln_inv == 1)`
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
                    if pm then
                        hm_enc[i] = bxor32(pm, ps % 256)
                    end
                end

                local k1_24 = math.floor(cfg.k1 % 16777216)
                local k2_24 = math.floor(cfg.k2 % 16777216)
                local effStrSalt = bxor32(k1_24, cfg.base_ss24)
                local effOpSalt = bxor32(k2_24, cfg.base_os24)

                local out = {{}}
                serializeProto(proto, layout, out, effStrSalt, effOpSalt, cfg)
                local blob = table.concat(out)
                local hex = (blob:gsub(".", function(c) return string.format("%02x", string.byte(c)) end))

                local rtOpts = {{
                    hm_enc = hm_enc,
                    is_luau = cfg.is_luau,
                    inv_lmul = cfg.inv_lmul,
                    perm_m1 = cfg.perm_m1,
                    perm_nz = cfg.perm_nz,
                    psh1 = cfg.psh1,
                    psh2 = cfg.psh2,
                    psh3 = cfg.psh3,
                    plcg_m = cfg.plcg_m,
                    plcg_c = cfg.plcg_c,
                    pc_mul = cfg.pc_mul,
                    q_m1 = cfg.q_m1,
                    q_m2 = cfg.q_m2,
                    q_ml = cfg.q_ml,
                    st_fetch = cfg.st_fetch,
                    st_disp_lo = cfg.st_disp_lo,
                    st_disp_hi = cfg.st_disp_hi,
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
                -- Type-safe MBA operand unmasking `(w + m) - 2 * _band(w, m)` (handles nil/table operands cleanly)
                rawRt = rawRt:gsub(
                    "local function _um%(w%) return w end",
                    "local function _um(w, m) if w == nil or __UPV_TYPE__(w) ~= _tnum then return w end if w >= 0 then return (w + m) - 2 * _band(w, m) end w = -w - 1; return -((w + m) - 2 * _band(w, m)) end"
                )

                local lnDef = cfg.is_luau and "0" or "1"
                local readBlobByte = cfg.is_luau and "__UPV_BRU8__(_blob, _pos - 1)" or "(_blob[_pos] or 0)"
                local allocEncK = cfg.is_luau
                    and "local _eb_arr = __UPV_BCREATE__(_l); for _j = 1, _l do __UPV_BWU8__(_eb_arr, _j - 1, __UPV_BRU8__(_blob, _pos - 1)); _pos = _pos + 1 end; _enc_k[_i] = _eb_arr"
                    or "local _eb_arr = {{}}; for _j = 1, _l do _eb_arr[_j] = _blob[_pos] or 0; _pos = _pos + 1 end; _enc_k[_i] = _eb_arr"
                local readEncKByte = cfg.is_luau and "__UPV_BRU8__(_raw, _j - 1)" or "_raw[_j]"

                -- Build 8-state CFF for `_rproto` (7 sections in `cfg.sec_order` + `st_fin` dummy/pseed finalizer)
                local rpSt = cfg.rp_states
                local nextState = {{}}
                for sIdx = 1, 7 do
                    local curSec = cfg.sec_order[sIdx]
                    local nxt = (sIdx < 7) and rpSt[cfg.sec_order[sIdx + 1]] or rpSt[8]
                    nextState[curSec] = nxt
                end

                local dummyInits = {{}}
                for dIdx = 1, #(layout.dummyFields or {{}}) do
                    local df = layout.dummyFields[dIdx]
                    local valExpr
                    if df.kind == "num" then
                        valExpr = string.format("_bxor(_pseed, %d)", (dIdx * 4099 + cfg.ps_inc) % 65521)
                    elseif df.kind == "bool" then
                        valExpr = "((_os % 2) == 0)"
                    elseif df.kind == "tbl" then
                        valExpr = "{{ _ss % 251, _os % 241 }}"
                    else
                        valExpr = "function() return _pseed end"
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
            for _i = 1, _npar do
                _pars[_i] = {{ _rv(), _rb() == 1 }}
            end
            if _bad then return nil end
            _p[%d] = _pars
            _rs = 0x%X]=], f.params, nextState[3]),
                    [4] = string.format([=[
            local _ncap = _rv()
            if _bad or _ncap > _end then return nil end
            local _caps = {{}}
            for _i = 1, _ncap do
                _caps[_i] = {{ _rb(), _rv() }}
            end
            if _bad then return nil end
            _p[%d] = _caps
            _rs = 0x%X]=], f.captures, nextState[4]),
                    [5] = string.format([=[
            local _ncon = _rv()
            if _bad or _ncon > _end then return nil end
            local _cons, _enc_k, _elen, _nocache, _ktbl = {{}}, {{}}, {{}}, {{}}, {{}}
            for _i = 1, _ncon do
                if _pos > _end then return nil end
                local _eq1 = _bxor((_k2v + _i * %d) %% 4294967296, _bxor(_k4v, _pseed))
                local _eq2 = _bxor((_k3v + _i * %d + _ln_rp * %d) %% 4294967296, _k1v)
                _ktbl[_i] = _bxor((_eq1 * %d + _eq2 * %d + _i * %d) %% 4294967296, _rshift(_eq1, 11))
                local _tag = _rb()
                if _tag == %d then
                    _cons[_i] = false
                elseif _tag == %d then
                    _cons[_i] = true
                elseif _tag == %d then
                    _cons[_i] = _rv() - _bxor((_ss * %d + _i * %d) %% 1048576, _k3_20)
                elseif _tag == %d then
                    _cons[_i] = -(_rv() - _bxor((_ss * %d + _i * %d) %% 1048576, _k3_20))
                elseif _tag == %d then
                    local _l = _rv()
                    if _bad or _l > _end or (_pos + _l - 1) > _end then return nil end
                    local _out = {{}}
                    local _lin = (_ss * %d + _k2_24 * %d + _i * %d + %d) %% 4294967296
                    local _st = _bxor(_lin, _k4_x_k3)
                    if _st == 0 then _st = %d end
                    for _j = 1, _l do
                        local _eb = %s
                        _pos = _pos + 1
                        _st = _bxor(_st, _lshift(_st, %d))
                        _st = _bxor(_st, _rshift(_st, %d))
                        _st = _bxor(_st, _lshift(_st, %d))
                        _out[_j] = _band(_bxor(_eb, _st), 255)
                        _st = (_st * %d + _eb + %d) %% 4294967296
                    end
                    _cons[_i] = __UPV_TONUM__(_b2s(_out, _l))
                elseif _tag == %d or _tag == %d then
                    local _l = _rv()
                    if _bad or _l > _end or (_pos + _l - 1) > _end then return nil end
                    %s
                    _elen[_i] = _l
                    if _tag == %d then _nocache[_i] = true end
                else
                    return nil
                end
            end
            local _lru_k, _lru_v, _lru_t, _lru_n, _lru_clk = {{}}, {{}}, {{}}, 0, 0
            local _p_ss = _ss
            _p[%d] = function(_idx, _q1, _q2)
                if _q1 == nil or _q2 == nil or __UPV_TYPE__(_q1) ~= _tnum or __UPV_TYPE__(_q2) ~= _tnum then return nil end
                local _q1_32, _q2_32 = _q1 %% 4294967296, _q2 %% 4294967296
                local _etag = _ktbl[_idx]
                local _chk = _bxor((_q1_32 * %d + _q2_32 * %d + _idx * %d) %% 4294967296, _rshift(_q1_32, 11))
                local _valid = (_etag ~= nil and _chk == _etag)
                local _nc = _nocache[_idx]
                if _valid then
                    local _lit = _cons[_idx]
                    if _lit ~= nil then return _lit end
                    if not _nc then
                        for _slot = 1, _lru_n do
                            if _lru_k[_slot] == _idx then
                                _lru_clk = _lru_clk + 1
                                _lru_t[_slot] = _lru_clk
                                return _lru_v[_slot]
                            end
                        end
                    end
                end
                local _raw = _enc_k[_idx]
                if not _raw then return nil end
                local _len = _elen[_idx] or 0
                local _out = {{}}
                local _lin = (_p_ss * %d + _band(_gk2(), 16777215) * %d + _idx * %d + %d) %% 4294967296
                local _st = _bxor(_lin, _bxor(_q1_32, (_q2_32 * %d) %% 4294967296))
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
                        for _s = 2, 24 do
                            if _lru_t[_s] < _bt then _ev, _bt = _s, _lru_t[_s] end
                        end
                        _lru_k[_ev], _lru_v[_ev], _lru_t[_ev] = _idx, _val, _lru_clk
                    end
                end
                return _val
            end
            _rs = 0x%X]=],
                        cfg.q_m1, cfg.q_m2, cfg.q_ml,
                        cfg.tag_m1, cfg.tag_m2, cfg.tag_m3,
                        cfg.t_false, cfg.t_true,
                        cfg.t_pint, cfg.num_m1, cfg.num_m2,
                        cfg.t_nint, cfg.num_m1, cfg.num_m2,
                        cfg.t_float, cfg.st_m1, cfg.st_m2, cfg.st_m3, cfg.st_inc, cfg.st_nz,
                        readBlobByte,
                        cfg.sh1, cfg.sh2, cfg.sh3, cfg.lcg_mul, cfg.lcg_inc,
                        cfg.t_str, cfg.t_sstr,
                        allocEncK,
                        cfg.t_sstr,
                        f.constants,
                        cfg.tag_m1, cfg.tag_m2, cfg.tag_m3,
                        cfg.st_m1, cfg.st_m2, cfg.st_m3, cfg.st_inc, cfg.q_mix, cfg.st_nz,
                        readEncKByte,
                        cfg.sh1, cfg.sh2, cfg.sh3, cfg.lcg_mul, cfg.lcg_inc,
                        nextState[5]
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
                    local _st = _mask %% 4
                    _mask = (_mask - _st) / 4
                    if _st == 1 then
                        _ins[_slot] = _bxor(_rv(), _im)
                    elseif _st == 2 then
                        _ins[_slot] = -_bxor(_rv(), _im) - 1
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
                    [0] = 1,
                    _pos,
                    _pos + _clen - 1,
                    (_ss * %d + _i * %d + %d) %% 16777216,
                    (_os * %d + _i * %d + %d) %% 16777216,
                    _cc,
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
                    cffLines[#cffLines + 1] = string.format(
                        "        %s _rs == 0x%X then\\n%s",
                        kw, rpSt[secId], secSnippets[secId]
                    )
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
    local function _b2s(_arr, _len)
        if _len <= 0 then
            return __UPV_CHAR__()
        elseif _len <= 32 then
            return __UPV_CHAR__(__UPV_UNPACK__(_arr, 1, _len))
        end
        local _parts, _k = {{}}, 0
        for _i = 1, _len, 32 do
            local _j = _i + 31
            if _j > _len then _j = _len end
            _k = _k + 1
            _parts[_k] = __UPV_CHAR__(__UPV_UNPACK__(_arr, _i, _j))
        end
        while _k > 1 do
            local _nk = 0
            for _i = 1, _k, 2 do
                _nk = _nk + 1
                if _i + 1 <= _k then
                    _parts[_nk] = _parts[_i] .. _parts[_i + 1]
                else
                    _parts[_nk] = _parts[_i]
                end
            end
            _k = _nk
        end
        return _parts[1]
    end
    local function _rproto(_off, _end, _ss, _os)
        local _pos, _bad = _off, false
        local function _rb()
            if _pos > _end then _bad = true; return 0 end
            local _b = %s
            _pos = _pos + 1
            return _b
        end
        local function _rv()
            local _r, _m = 0, 1
            for _step = 1, 5 do
                if _pos > _end then _bad = true; return 0 end
                local _b = %s
                _pos = _pos + 1
                if _b < 128 then return _r + _b * _m end
                _r = _r + (_b - 128) * _m
                _m = _m * 128
            end
            _bad = true
            return 0
        end
        local _ln_rp = (__UPV_DINFO__ and __UPV_DINFO__(_rproto, _l_str)) or %s
        _ss = (_ss + _ln_rp * %d) %% 16777216
        _os = (_os + _ln_rp * %d) %% 16777216
        local _k1v, _k2v, _k3v, _k4v = _gk1(), _gk2(), _gk3(), _gk4()
        local _k2_24, _k3_20, _k4_16 = _band(_k2v, 16777215), _band(_k3v, 1048575), _band(_k4v, 65535)
        local _k4_x_k3 = _bxor(_k4v, _k3v)
        local _pseed = _bxor((_ss * %d + _os * %d + %d) %% 4294967296, _k1v)
        local _p, _rs = {{}}, 0x%X
        while _rs ~= 0 do
__RPROTO_SECTIONS__
        end
        if _bad then return nil end
        return _p
    end
    local function _mat(_desc)
        return _rproto(_desc[1], _desc[2], _desc[3], _desc[4])
    end
    local _root = _rproto(1, _blen, _init_ss, _init_os)
    if not _root then return end
    local _Information = {{ _root, _gk1, _gk2, _gk3, _gk4, _hsalt, _mat }}
    _root = nil
    __VM_RUNTIME_BODY__
end
]=],
                    cfg.km1, cfg.km2, cfg.km3, cfg.km4,
                    cfg.km1, cfg.km2, cfg.km3, cfg.km4,
                    cfg.base_ss24, cfg.base_os24,
                    readBlobByte, readBlobByte,
                    lnDef, cfg.rp_lmul1, cfg.rp_lmul2,
                    cfg.ps_m1, cfg.ps_m2, cfg.ps_inc,
                    rpSt[cfg.sec_order[1]]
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


def make_runtime_int(
    val: int,
    rng: random.Random,
    v_anchor: str,
    anchor_vals: List[int],
    v_bxor: str,
) -> str:
    """
    Emits a runtime-state-dependent expression evaluating to `val` using the
    runtime anchor table `v_anchor[1..16]`.
    Never emits static `(const1 + const2)` arithmetic or forbidden magic constants.
    """
    for _ in range(32):
        idx = rng.randint(1, len(anchor_vals))
        ak = anchor_vals[idx - 1]
        mode = rng.randint(0, 2)
        if mode == 0 and 0 <= val <= 0xFFFFFFFF:
            mask = val ^ ak
            if mask not in FORBIDDEN_MAGIC_NUMS:
                return f"{v_bxor}({v_anchor}[{idx}],{mask})"
        diff = val - ak
        if abs(diff) not in FORBIDDEN_MAGIC_NUMS:
            if diff >= 0:
                return f"({v_anchor}[{idx}]+{diff})"
            else:
                return f"({v_anchor}[{idx}]-{-diff})"
    idx = 1
    ak = anchor_vals[0]
    diff = val - ak
    if diff >= 0:
        return f"({v_anchor}[{idx}]+{diff})"
    return f"({v_anchor}[{idx}]-{-diff})"


def generate_identifiers(count: int, rng: random.Random) -> List[str]:
    alphabet_first = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_"
    alphabet_rest = alphabet_first + "0123456789"
    reserved = {
        "and", "break", "do", "else", "elseif", "end", "false", "for",
        "function", "if", "in", "local", "nil", "not", "or", "repeat",
        "return", "then", "true", "until", "while", "continue",
        "yip", "seen", "acc", "idx", "tsig", "dup", "mix", "wref",
        "xpen", "scur", "pos", "ins", "crc", "gobj", "wobj", "f_to",
        "t_tsk", "t_os", "ok_g", "gid0", "fw", "fc", "ok_t", "t0",
        "ok_c", "now", "ok_i", "cg", "rb_ok", "o1", "r1", "o2", "r2",
        "rb_sig", "gid", "cng", "cnw", "hg", "hw", "ki", "kc", "vrc",
        "vrs", "vkx", "vmg", "vud", "glo", "ghi", "gh", "ug", "k_game",
        "gbase", "gh2", "ug2", "k_game2", "gk2",
        "slq", "xq", "q1", "u1", "q2", "u2", "q3", "u3", "s1", "s2",
        "s3", "s4", "s5", "p1", "p2", "p3", "eb", "w1", "r0", "r0_a",
        "r0_b", "raw_ls", "raw_tc", "s0", "fn", "tn", "wp", "ex", "sl",
        "dv", "c0", "c1", "c2", "c3", "mc", "m", "u", "w", "v", "pb",
        "plen", "lo", "hi", "rk1", "rk2", "rk3", "rk4", "ok1", "ok2",
        "ok3", "ok4", "nk", "slen", "k", "w2", "w3", "w4", "gk", "pk", "rv",
        "ofn", "q4", "u4", "f4", "slqf", "rs", "ok_rs", "dom_sig", "fch",
        "p_h", "p_n", "s_h", "s_n", "c_lib", "c_cl", "c_wld", "c_ar",
        "ok_l", "is_l", "rem_s", "ru", "rn", "rb_ch", "ok_h", "rh",
        "s2p", "buf_p", "tc_len", "sh24", "dom_acc", "c_ch",
        "dm_a", "dm_b", "dm_n", "dm_sh", "dr", "cli", "ok_li",
    }
    used = set(reserved)
    names: List[str] = []
    while len(names) < count:
        length = rng.randint(3, 4)
        cand = rng.choice(alphabet_first) + "".join(rng.choice(alphabet_rest) for _ in range(length - 1))
        if cand not in used:
            used.add(cand)
            names.append(cand)
    return names


def _slice_base85_random_segments(b85_text: str, rng: random.Random) -> List[str]:
    total = len(b85_text)
    max_slices = min(8, max(4, total // 80))
    min_slices = min(5, max_slices)
    num_slices = rng.randint(min_slices, max_slices)
    min_seg = 68
    if total < num_slices * min_seg:
        num_slices = max(1, total // min_seg)
    if num_slices <= 1:
        return [b85_text]

    slack = total - num_slices * min_seg
    weights = [rng.randint(10, 100) for _ in range(num_slices)]
    w_sum = sum(weights)
    extras = [slack * w // w_sum for w in weights]
    rem = slack - sum(extras)
    for i in range(rem):
        extras[i % num_slices] += 1

    slices: List[str] = []
    pos = 0
    for i in range(num_slices):
        seg_len = min_seg + extras[i]
        slices.append(b85_text[pos : pos + seg_len])
        pos += seg_len
    return slices


def compute_payload_mac32(stage2_blob: bytes, cfb_seed: int, s1_count: int) -> int:
    h = (0x811C9DC5 ^ cfb_seed ^ (s1_count * 0x9E3779B1)) & 0xFFFFFFFF
    for b in stage2_blob:
        h = ((h ^ b) * 16777619) & 0xFFFFFFFF
    return h if h != 0 else 0xA5A5F00D


def compile_polymorphic_vm(
    clean_source: str,
    rel_path: str,
    bridge: PrometheusBridge,
    file_seed: Optional[int] = None,
    target: str = "luau",
    game_ids: Optional[Tuple[int, int]] = None,
    remote_key_url: Optional[str] = None,
    remote_key_shard: int = 0,
) -> str:
    """
    Compiles a Luau source file into v8.0 Hardened Dual-VM (`--target=luau` default or `--target=lua51`).
    """
    if target not in ("luau", "lua51"):
        raise ValueError(f"Unsupported target: {target!r}")

    digest = hashlib.sha256((rel_path + f"::v8_0::{target}::" + clean_source).encode("utf-8")).digest()
    if file_seed is None:
        file_seed = int.from_bytes(digest[:4], "big") ^ 0x6A09E667
    rng = random.Random(file_seed)

    is_luau = target == "luau"
    num_sponge_funcs = 25 if is_luau else 15
    target_g1, target_g2 = game_ids if game_ids is not None else load_target_game_ids(REPO_DIR)
    rem_shard32 = (remote_key_shard & 0xFFFFFFFF) if remote_key_url else 0

    def rand_safe(lo: int, hi: int) -> int:
        v = rng.randint(lo, hi)
        while v in FORBIDDEN_MAGIC_NUMS:
            v = rng.randint(lo, hi)
        return v

    # Split build_salt across 3 CFF state transitions
    salt_p1 = rand_safe(100_000, 0x3EFFFFFF)
    salt_p2 = rand_safe(100_000, 0x3EFFFFFF)
    salt_p3 = rand_safe(100_000, 0x3EFFFFFF)
    cfb_mix_mul = rng.randint(250_001, 470_000) * 4 + 1

    # Per-build randomized polynomial weights for Stage-1 sponge
    while True:
        mt_lock = rand_safe(107, 499)
        mt_idx_m = rng.randint(3, 7)
        mt_idx_a = rng.randint(2, 13)
        mt_new_a = rand_safe(53, 199)
        mt_raw_v = rand_safe(23, 89)
        mt_w1 = rand_safe(71, 239)
        mt_w2 = rand_safe(11, 67)
        mt_w3 = rand_safe(37, 149)
        mt_w4 = rand_safe(13, 61)
        behav = (5 * mt_idx_m + mt_idx_a) * mt_w1 + mt_raw_v * mt_w2 + mt_w3 + mt_lock + 5 * mt_w4
        if behav not in FORBIDDEN_MAGIC_NUMS and behav != 3257:
            break

    while True:
        can_w1 = rng.randint(7, 47)
        can_w2 = rng.randint(9, 43)
        can_w3 = rng.randint(3, 31)
        can_val = 1 * can_w1 + 2 * can_w2 + can_w3
        if can_val not in FORBIDDEN_MAGIC_NUMS and can_val != 42 and can_val >= 28:
            break
    can_l51_adj = can_val - 76 - 11
    can_dump_adj = can_val - 27

    while True:
        cf_w1 = rand_safe(131, 389)
        cf_w2 = rng.randint(3, 19)
        cf_w3 = rng.randint(17, 59)
        cf_w4 = rng.randint(5, 29)
        w_cclosure = 91 * cf_w1 + 67 * cf_w2 + 4 + cf_w4
        if w_cclosure not in FORBIDDEN_MAGIC_NUMS and w_cclosure != 23575:
            break
    cf_dump_q, cf_dump_r = divmod(w_cclosure, 27)

    st_w1 = rand_safe(13, 67)
    st_w2 = rand_safe(19, 83)
    st_w3 = rand_safe(23, 97)
    st_w4 = rand_safe(29, 107)
    stack_val = (1 * st_w1 + st_w2 + st_w3 + 1 * st_w4) if is_luau else 0

    can_mul = rand_safe(131, 509)
    stack_mul = rand_safe(137, 499)
    sp_shifts = rng.choice(MARSAGLIA_TRIPLES)
    sp_lcg_mul = rng.randint(275_001, 485_000) * 4 + 1
    sp_lcg_inc = rng.randint(250_000_001, 700_000_000) * 2 + 1
    sp_idx_m1 = rand_safe(41, 199)
    sp_idx_m2 = rand_safe(3001, 14999)

    # Deep Target-Game DOM + Engine + Optional Remote Shard over F_P1 (67108859) x F_P2 (67108837) -> ~52-bit keyspace!
    rb_sig_g1 = (EXPECTED_RB_SIG ^ EXPECTED_DOM_PS99 ^ rem_shard32) & 0xFFFFFFFF
    rb_sig_g2 = (EXPECTED_RB_SIG ^ EXPECTED_DOM_SAE ^ rem_shard32) & 0xFFFFFFFF
    g_shifts = rng.choice(MARSAGLIA_TRIPLES)
    g_lcg_m = rng.randint(275_001, 480_000) * 4 + 1
    g_lcg_c = rng.randint(250_000_001, 650_000_000) * 2 + 1
    while True:
        g_salt = rand_safe(100_001, 0x7EFFFFFF)
        u1_game = hash_game_u(target_g1, rb_sig_g1, g_salt, g_shifts, g_lcg_m, g_lcg_c, PRIME_P)
        u2_game = hash_game_u(target_g2, rb_sig_g2, g_salt, g_shifts, g_lcg_m, g_lcg_c, PRIME_P)
        u_nil = hash_game_u(0, 0, g_salt, g_shifts, g_lcg_m, g_lcg_c, PRIME_P)
        u1_nodom = hash_game_u(target_g1, EXPECTED_RB_SIG, g_salt, g_shifts, g_lcg_m, g_lcg_c, PRIME_P)
        if u1_game != u2_game and u_nil not in (u1_game, u2_game) and u1_nodom not in (u1_game, u2_game):
            break

    while True:
        g_salt2 = rand_safe(100_001, 0x7EFFFFFF)
        if g_salt2 == g_salt:
            continue
        u1_game2 = hash_game_u(target_g1, rb_sig_g1, g_salt2, g_shifts, g_lcg_m, g_lcg_c, PRIME_P2)
        u2_game2 = hash_game_u(target_g2, rb_sig_g2, g_salt2, g_shifts, g_lcg_m, g_lcg_c, PRIME_P2)
        u_nil2 = hash_game_u(0, 0, g_salt2, g_shifts, g_lcg_m, g_lcg_c, PRIME_P2)
        u1_nodom2 = hash_game_u(target_g1, EXPECTED_RB_SIG, g_salt2, g_shifts, g_lcg_m, g_lcg_c, PRIME_P2)
        if u1_game2 != u2_game2 and u_nil2 not in (u1_game2, u2_game2) and u1_nodom2 not in (u1_game2, u2_game2):
            break

    k_env = rand_safe(1_000_001, PRIME_P - 2)
    poly_a = rand_safe(1_000_001, PRIME_P - 2)
    poly_c2 = poly_a % PRIME_P
    poly_c1 = (-poly_a * (u1_game + u2_game)) % PRIME_P
    poly_c0 = (poly_a * u1_game * u2_game + k_env) % PRIME_P

    k_env2 = rand_safe(1_000_001, PRIME_P2 - 2)
    poly2_a = rand_safe(1_000_001, PRIME_P2 - 2)
    poly2_c2 = poly2_a % PRIME_P2
    poly2_c1 = (-poly2_a * (u1_game2 + u2_game2)) % PRIME_P2
    poly2_c0 = (poly2_a * u1_game2 * u2_game2 + k_env2) % PRIME_P2
    gk_mul2 = rand_safe(131, 65521)

    assert ((((poly_c2 * u1_game) % PRIME_P) * u1_game) % PRIME_P + (poly_c1 * u1_game) % PRIME_P + poly_c0) % PRIME_P == k_env
    assert ((((poly_c2 * u2_game) % PRIME_P) * u2_game) % PRIME_P + (poly_c1 * u2_game) % PRIME_P + poly_c0) % PRIME_P == k_env
    assert ((((poly2_c2 * u1_game2) % PRIME_P2) * u1_game2) % PRIME_P2 + (poly2_c1 * u1_game2) % PRIME_P2 + poly2_c0) % PRIME_P2 == k_env2
    assert ((((poly2_c2 * u2_game2) % PRIME_P2) * u2_game2) % PRIME_P2 + (poly2_c1 * u2_game2) % PRIME_P2 + poly2_c0) % PRIME_P2 == k_env2

    untampered_acc = compute_untampered_seed(
        salt_p1=salt_p1,
        salt_p2=salt_p2,
        num_funcs=num_sponge_funcs,
        behav=behav,
        can_val=can_val,
        can_mul=can_mul,
        stack_val=stack_val,
        stack_mul=stack_mul,
        w_cclosure=w_cclosure,
        sp_shifts=sp_shifts,
        sp_lcg_mul=sp_lcg_mul,
        sp_lcg_inc=sp_lcg_inc,
        sp_idx_m1=sp_idx_m1,
        sp_idx_m2=sp_idx_m2,
        k_env=k_env,
        k_env2=k_env2,
    )

    boot_lcg_a = rng.randint(25_000, 95_000) * 4 + 1
    boot_lcg_c = rng.randint(300_000, 6_000_000) * 2 + 1
    boot_idx_m = rng.randint(1001, 3999) * 2 + 1
    anchor_vals: List[int] = []
    s_cur = untampered_acc % 16777216
    for i in range(1, 17):
        s_cur = (s_cur * boot_lcg_a + boot_lcg_c + i * boot_idx_m) % 16777216
        anchor_vals.append(s_cur)

    # Non-invertible right-shift outer CFB seed derivation (ZERO v_anchor linear offset exposure in AST!)
    cfb_s = (untampered_acc ^ salt_p3) & 0xFFFFFFFF
    cfb_s = (cfb_s ^ (cfb_s >> 15)) & 0xFFFFFFFF
    cfb_s = (cfb_s * cfb_mix_mul + salt_p3) & 0xFFFFFFFF
    untampered_cfb_seed = (cfb_s ^ (cfb_s >> 16)) & 0xFFFFFFFF
    if untampered_cfb_seed == 0:
        untampered_cfb_seed = 0x6D2B79F5

    s1_shifts = rng.choice(MARSAGLIA_TRIPLES)
    s1_lcg_mul = rng.randint(275_001, 485_000) * 4 + 1
    s1_lcg_inc = rng.randint(250_000_001, 700_000_000) * 2 + 1

    # Encode PROBE_SYMBOLS[1..39] + C-guarded DOM_PROBE_SYMBOLS[40..55] as encrypted numeric byte arrays
    raw_probe_bytes = ("\0".join(PROBE_SYMBOLS[:39]) + "\0").encode("utf-8")
    probe_xor = rng.randint(17, 251)
    probe_step = rng.randint(3, 125) * 2 + 1
    enc_probe_nums = [
        ((b ^ probe_xor) + (i + 1) * probe_step) & 0xFF
        for i, b in enumerate(raw_probe_bytes)
    ]
    raw_dom_bytes = ("\0".join(PROBE_SYMBOLS[39:]) + "\0").encode("utf-8")
    dom_xor = rng.randint(19, 249)
    dom_step = rng.randint(3, 123) * 2 + 1
    enc_dom_nums = [
        ((b ^ dom_xor) + (i + 1) * dom_step) & 0xFF
        for i, b in enumerate(raw_dom_bytes)
    ]

    # Sample & shuffle 85 safe printable ASCII characters for padding-free Base85
    alpha85_list = rng.sample(list(BASE85_SAFE_ASCII_POOL), 85)
    rng.shuffle(alpha85_list)
    alpha85 = "".join(alpha85_list)
    alpha_mul = rng.randint(3, 251)
    alpha_add = rng.randint(7, 249)
    enc_alpha_nums = [
        (ord(ch) + (i + 1) * alpha_mul + alpha_add) & 0xFF
        for i, ch in enumerate(alpha85)
    ]

    # Full 128-bit (4 x uint32) Stage-1 -> Stage-2 key state & per-build Stage-2 S-Box/cluster/cipher config
    s2_seed = (file_seed & 0x7FFFFFFF) or 1337
    init_k1 = rng.randint(1, 0xFFFFFFFF)
    init_k2 = rng.randint(1, 0xFFFFFFFF)
    init_k3 = rng.randint(1, 0xFFFFFFFF)
    init_k4 = rng.randint(1, 0xFFFFFFFF)

    sec_order = [1, 2, 3, 4, 5, 6, 7]
    rng.shuffle(sec_order)
    s2_hex_pool = [s for s in rng.sample(range(0x1021, 0xFEEE), 20) if s not in FORBIDDEN_MAGIC_NUMS]
    rp_states = s2_hex_pool[:8]
    rp_branch_order = [1, 2, 3, 4, 5, 6, 7, 8]
    rng.shuffle(rp_branch_order)
    loop_states = s2_hex_pool[8:12]
    const_tags = rng.sample(range(1, 251), 7)
    s2_shifts = rng.choice(MARSAGLIA_TRIPLES)
    perm_shifts = rng.choice(MARSAGLIA_TRIPLES)

    s2_cfg: Dict[str, object] = {
        "is_luau": is_luau,
        "k1": init_k1,
        "k2": init_k2,
        "k3": init_k3,
        "k4": init_k4,
        "km1": rng.randint(1, 0xFFFFFFFF),
        "km2": rng.randint(1, 0xFFFFFFFF),
        "km3": rng.randint(1, 0xFFFFFFFF),
        "km4": rng.randint(1, 0xFFFFFFFF),
        "ps_m1": rng.randint(100_001, 450_000) * 2 + 1,
        "ps_m2": rng.randint(100_001, 450_000) * 2 + 1,
        "ps_inc": rng.randint(100_000_001, 450_000_000) * 2 + 1,
        "jk_m1": rng.randint(19, 123) * 2 + 1,
        "jk_inc": rand_safe(1025, 65000),
        "jk_nz": rand_safe(1025, 65000),
        "rp_states": rp_states,
        "rp_branch_order": rp_branch_order,
        "st_fetch": loop_states[0],
        "st_disp_lo": loop_states[1],
        "st_disp_hi": loop_states[2],
        "st_exec": loop_states[3],
        "sh1": s2_shifts[0],
        "sh2": s2_shifts[1],
        "sh3": s2_shifts[2],
        "lcg_mul": rng.randint(275_001, 485_000) * 4 + 1,
        "lcg_inc": rng.randint(250_000_001, 700_000_000) * 2 + 1,
        "psh1": perm_shifts[0],
        "psh2": perm_shifts[1],
        "psh3": perm_shifts[2],
        "plcg_m": rng.randint(275_001, 485_000) * 4 + 1,
        "plcg_c": rng.randint(250_000_001, 700_000_000) * 2 + 1,
        "perm_m1": rng.randint(100_001, 450_000) * 2 + 1,
        "perm_nz": rng.randint(100_000_001, 450_000_000) * 2 + 1,
        "inv_lmul": rand_safe(150_001, 950_000),
        "rp_lmul1": rand_safe(50_001, 650_000),
        "rp_lmul2": rand_safe(50_001, 650_000),
        "q_m1": rng.randint(60_001, 480_000) * 2 + 1,
        "q_m2": rng.randint(60_001, 480_000) * 2 + 1,
        "q_ml": rng.randint(150_001, 850_000) * 2 + 1,
        "q_mix": rng.randint(150_001, 850_000) * 2 + 1,
        "tag_m1": rng.randint(100_001, 420_000) * 2 + 1,
        "tag_m2": rng.randint(100_001, 420_000) * 2 + 1,
        "tag_m3": rng.randint(10_001, 85_000) * 2 + 1,
        "base_ss24": rand_safe(100_000, 15_500_000),
        "base_os24": rand_safe(100_000, 15_500_000),
        "num_m1": rng.randint(35, 125) * 2 + 1,
        "num_m2": rng.randint(11, 99) * 2 + 1,
        "st_m1": rng.randint(25_000, 92_000) * 2 + 1,
        "st_m2": rng.randint(25_000, 92_000) * 2 + 1,
        "st_m3": rng.randint(50_000, 420_000) * 2 + 1,
        "st_inc": rng.randint(50_000_001, 420_000_000) * 2 + 1,
        "st_nz": rng.randint(50_000_001, 420_000_000) * 2 + 1,
        "op_m1": rng.randint(17, 123) * 2 + 1,
        "mode_m1": rng.randint(17, 123) * 2 + 1,
        "ch_m1": rng.randint(19, 121) * 2 + 1,
        "ch_m2": rng.randint(11, 97) * 2 + 1,
        "ch_a1": rng.randint(5, 95),
        "ch_m3": rng.randint(19, 121) * 2 + 1,
        "ch_m4": rng.randint(11, 97) * 2 + 1,
        "ch_a2": rng.randint(5, 95),
        "ik_m1": rng.randint(19, 123) * 2 + 1,
        "ik_m2": rng.randint(19, 123) * 2 + 1,
        "ik_nz": rand_safe(1025, 65000),
        "pc_mul": rng.randint(131, 1999) * 2 + 1,
        "sec_order": sec_order,
        "t_false": const_tags[0],
        "t_true": const_tags[1],
        "t_pint": const_tags[2],
        "t_nint": const_tags[3],
        "t_float": const_tags[4],
        "t_str": const_tags[5],
        "t_sstr": const_tags[6],
    }

    stage2_blob, minified_rt, _, _, _ = bridge.compile_stage2_vmify(
        clean_source,
        rel_path,
        s2_seed,
        s2_cfg,
    )

    # Build Stage-1 Polymorphic VM Program (variable 20..28 instructions & 128-bit state)
    s1_op_names = [
        "OP_INIT",
        "OP_FOLD_MAC",
        "OP_MBA",
        "OP_MIX",
        "OP_ROT_MIX",
        "OP_SLICE_CRC",
        "OP_XOR_PAIR",
        "OP_EXTRACT",
        "OP_EXEC",
        "OP_RET",
    ]
    s1_op_pool = list(range(1, len(s1_op_names) + 1))
    rng.shuffle(s1_op_pool)
    s1_op_ids: Dict[str, int] = dict(zip(s1_op_names, s1_op_pool))

    # Stage-1 runtime-keyed 256-entry Fisher-Yates S-Box (`v_anchor[0..255]`, zero linear `v_anchor - CONST` leaks!)
    s1_perm = list(range(256))
    ps_s1 = untampered_cfb_seed
    s1_p_sh1, s1_p_sh2, s1_p_sh3 = s1_shifts
    for idx_p in range(255, 0, -1):
        ps_s1 = (ps_s1 ^ ((ps_s1 << s1_p_sh1) & 0xFFFFFFFF)) & 0xFFFFFFFF
        ps_s1 = (ps_s1 ^ (ps_s1 >> s1_p_sh2)) & 0xFFFFFFFF
        ps_s1 = (ps_s1 ^ ((ps_s1 << s1_p_sh3) & 0xFFFFFFFF)) & 0xFFFFFFFF
        ps_s1 = (ps_s1 * s1_lcg_mul + s1_lcg_inc) & 0xFFFFFFFF
        sw_p = ps_s1 % (idx_p + 1)
        s1_perm[idx_p], s1_perm[sw_p] = s1_perm[sw_p], s1_perm[idx_p]
    inv_s1_perm = [0] * 256
    for raw_b, mapped_b in enumerate(s1_perm):
        inv_s1_perm[mapped_b] = raw_b

    s1_tuple_width = 6
    s1_slots = list(range(1, s1_tuple_width + 1))
    rng.shuffle(s1_slots)
    slot_op, slot_a, slot_b, slot_c, slot_d, slot_guard = s1_slots

    drawn_regs = list(range(1, 11))
    rng.shuffle(drawn_regs)
    reg_k1, reg_k2, reg_k3, reg_k4, reg_mba, reg_mix, reg_s2_arr, reg_exec_res, reg_tmp, reg_fnv = drawn_regs

    s2_len = len(stage2_blob)
    num_crc_ranges = rng.randint(4, 6) if s2_len >= 64 else 3
    range_bounds: List[Tuple[int, int]] = []
    step_sz = max(1, (s2_len + num_crc_ranges - 1) // num_crc_ranges)
    for r_start in range(0, s2_len, step_sz):
        r_end = min(s2_len, r_start + step_sz)
        range_bounds.append((r_start, r_end))
    range_order = list(range(len(range_bounds)))
    rng.shuffle(range_order)

    skeleton_count = 8 + 2 * len(range_order)
    min_s1 = max(21, skeleton_count + 1)
    max_s1 = max(min_s1 + 2, 29)
    planned_s1_count = rng.randint(min_s1, max_s1)
    extra_mix_budget = planned_s1_count - skeleton_count

    s2_lua_start = 11 + planned_s1_count * 24
    mac_tag32 = compute_payload_mac32(stage2_blob, untampered_cfb_seed, planned_s1_count)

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
        arr = [0] * s1_tuple_width
        guard_val = rand_safe(300, 65000)
        arr[slot_guard - 1] = guard_val
        arr[slot_op - 1] = inv_s1_perm[s1_op_ids[op_name]] ^ ((guard_val + pre_roll) & 0xFF)
        arr[slot_a - 1] = a & 0xFFFFFFFF
        arr[slot_b - 1] = b & 0xFFFFFFFF
        arr[slot_c - 1] = c & 0xFFFFFFFF
        arr[slot_d - 1] = d & 0xFFFFFFFF
        s1_insns.append(arr)

        A, B, C, D = arr[slot_a - 1], arr[slot_b - 1], arr[slot_c - 1], arr[slot_d - 1]
        if op_name == "OP_INIT":
            sim_regs[A] = B
            sim_regs[C] = D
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
            r_off_lo = A - s2_lua_start
            r_off_hi = B - s2_lua_start + 1
            crc = slice_hash32(stage2_blob[r_off_lo:r_off_hi])
            nk = (((sim_regs[reg_k1] * s1_state_mul + sim_regs[D]) & 0xFFFFFFFF) ^ ((crc + C) & 0xFFFFFFFF)) & 0xFFFFFFFF
            old_k1, old_k2, old_k3, old_k4 = sim_regs[reg_k1], sim_regs[reg_k2], sim_regs[reg_k3], sim_regs[reg_k4]
            sim_regs[reg_k1] = (old_k2 ^ ((crc >> 3) & 0xFFFFFFFF)) & 0xFFFFFFFF
            sim_regs[reg_k2] = (old_k3 ^ C) & 0xFFFFFFFF
            sim_regs[reg_k3] = (old_k4 ^ ((nk << 5) & 0xFFFFFFFF)) & 0xFFFFFFFF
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
            dst_r = rng.choice(ks)
            src_b = rng.choice(ks)
            src_d = rng.choice(ks)
            emit_s1("OP_ROT_MIX", dst_r, src_b, rand_safe(1001, 50_000_000), src_d)

    emit_s1("OP_INIT", reg_k1, anchor_vals[1], reg_k2, anchor_vals[4])
    emit_s1("OP_INIT", reg_k3, anchor_vals[7], reg_k4, anchor_vals[10])
    emit_s1("OP_INIT", reg_fnv, s1_fnv_init, reg_tmp, rand_safe(100, 99999))
    emit_s1("OP_FOLD_MAC", reg_k1, rand_safe(10_000, 0x7EFFFFFF), reg_k3, rand_safe(10_000, 0x7EFFFFFF))

    for _ in range(extra_per_slot[0]):
        emit_random_mix()

    for step_idx, r_idx in enumerate(range_order):
        r_start, r_end = range_bounds[r_idx]
        lua_lo = s2_lua_start + r_start
        lua_hi = s2_lua_start + r_end - 1
        m1 = rand_safe(20_000, 0x3FFFFFFF)
        m2 = rand_safe(20_000, 0x3FFFFFFF)
        m3 = rand_safe(20_000, 0x3FFFFFFF)
        crc_delta = rand_safe(10_000, 0x3FFFFFFF)
        emit_s1("OP_MBA", reg_mba, m1, m2, m3)
        emit_s1("OP_SLICE_CRC", lua_lo, lua_hi, crc_delta, reg_mba)
        for _ in range(extra_per_slot[step_idx + 1]):
            emit_random_mix()

    # Bind BOTH 26-bit prime game shares `(k_env, k_env2)` (~52-bit keyspace) directly into Stage-2 `w2`, `w3`, `w4`!
    gk_mix2 = ((k_env * gk_mul2 + k_env2) & 0xFFFFFFFF)
    mask_k1 = (sim_regs[reg_k1] ^ init_k1) & 0xFFFFFFFF
    mask_k2 = (sim_regs[reg_k2] ^ init_k2 ^ k_env) & 0xFFFFFFFF
    emit_s1("OP_XOR_PAIR", reg_k1, mask_k1, reg_k2, mask_k2)

    mask_k3 = (sim_regs[reg_k3] ^ init_k3 ^ k_env2) & 0xFFFFFFFF
    mask_k4 = (sim_regs[reg_k4] ^ init_k4 ^ gk_mix2) & 0xFFFFFFFF

    assert sim_regs[reg_k1] == init_k1 and (sim_regs[reg_k2] ^ k_env) == init_k2
    assert (sim_regs[reg_k3] ^ mask_k3 ^ k_env2) == init_k3 and (sim_regs[reg_k4] ^ mask_k4 ^ gk_mix2) == init_k4

    emit_s1("OP_EXTRACT", reg_s2_arr, s2_lua_start, s2_len, 0)
    emit_s1("OP_EXEC", reg_exec_res, reg_s2_arr, mask_k3, mask_k4)
    emit_s1("OP_RET", reg_exec_res, 0, 0, 0)

    assert len(s1_insns) == planned_s1_count
    assert 21 <= len(s1_insns) <= 29

    # Pack ONE unified binary stream BEFORE encrypting (with trailing 4-byte MAC tag)
    inner_buf = bytearray()
    inner_buf.extend(struct.pack("<H", len(s1_insns)))
    for ins in s1_insns:
        inner_buf.extend(struct.pack("<6I", *ins))
    inner_buf.extend(struct.pack("<I", s2_len))
    inner_buf.extend(stage2_blob)

    min_inner_target = 580
    if len(inner_buf) + 4 < min_inner_target:
        pad_len = (min_inner_target - len(inner_buf)) + rng.randint(16, 64)
    else:
        pad_len = rng.randint(16, 56)
    inner_buf.extend(bytes(rng.randint(0, 255) for _ in range(pad_len)))
    inner_buf.extend(struct.pack("<I", mac_tag32))

    unified_plaintext = struct.pack("<I", len(inner_buf)) + bytes(inner_buf)
    unified_ciphertext = encrypt_xorshift32_cfb(
        unified_plaintext,
        untampered_cfb_seed,
        shifts=s1_shifts,
        lcg_mul=s1_lcg_mul,
        lcg_inc=s1_lcg_inc,
    )
    unified_b85 = base85_encode(unified_ciphertext, alpha85)
    b85_slices = _slice_base85_random_segments(unified_b85, rng)

    slice_perm = list(range(len(b85_slices)))
    rng.shuffle(slice_perm)
    stored_slices = [b85_slices[p] for p in slice_perm]
    slice_read_order = [slice_perm.index(i) + 1 for i in range(len(b85_slices))]

    ids = generate_identifiers(105, rng)
    id_it = iter(ids)

    v_bxor = next(id_it)
    v_band = next(id_it)
    v_lshift = next(id_it)
    v_rshift = next(id_it)
    v_byte = next(id_it)
    v_char = next(id_it)
    v_sub = next(id_it)
    v_gsub = next(id_it)
    v_pcall = next(id_it)
    v_type = next(id_it)
    v_tonum = next(id_it)
    v_sel = next(id_it)
    v_unpack = next(id_it)
    v_dbginfo = next(id_it)
    v_isyield = next(id_it)
    v_mflr = next(id_it)
    v_err = next(id_it)
    v_smt = next(id_it)
    v_gmt = next(id_it)
    v_rset = next(id_it)
    v_rget = next(id_it)
    v_getfenv = next(id_it)
    v_setfenv = next(id_it)
    v_env = next(id_it)
    v_bcreate = next(id_it)
    v_bru8 = next(id_it)
    v_bwu8 = next(id_it)
    v_bru32 = next(id_it)
    v_str_lib = next(id_it)
    v_tbl_lib = next(id_it)
    v_args = next(id_it)
    v_dum1 = next(id_it)
    v_dum2 = next(id_it)
    v_dum3 = next(id_it)

    v_st = next(id_it)
    v_ctx = next(id_it)
    v_anchor = next(id_it)

    b_t1 = next(id_it)
    b_t2 = next(id_it)
    b_t3 = next(id_it)
    b_t4 = next(id_it)
    b_t5 = next(id_it)
    b_t6 = next(id_it)
    b_t7 = next(id_it)
    b_t8 = next(id_it)
    b_i = next(id_it)
    b_j = next(id_it)
    b_k = next(id_it)
    b_r = next(id_it)

    upv_map = {
        "__UPV_TONUM__": v_tonum,
        "__UPV_SEL__": v_sel,
        "__UPV_MFLR__": v_mflr,
        "__UPV_ERR__": v_err,
        "__UPV_UNPACK__": v_unpack,
        "__UPV_GETFENV__": v_getfenv,
        "__UPV_SETFENV__": v_setfenv,
        "__UPV_ENV__": v_env,
        "__UPV_BCREATE__": v_bcreate,
        "__UPV_BRU8__": v_bru8,
        "__UPV_BWU8__": v_bwu8,
        "__UPV_BRU32__": v_bru32,
        "__UPV_CHAR__": v_char,
        "__UPV_TYPE__": v_type,
        "__UPV_DINFO__": v_dbginfo,
    }
    for placeholder, outer_var in upv_map.items():
        minified_rt = minified_rt.replace(placeholder, outer_var)

    def rint(val: int) -> str:
        return make_runtime_int(val, rng, v_anchor, anchor_vals, v_bxor)

    ctx_keys = rng.sample([k for k in range(11, 990) if k not in FORBIDDEN_MAGIC_NUMS], 12)
    k_seed, k_plain, k_plen, k_s1code, k_reg, k_pc, k_vmfn, k_argc, k_insn, k_mac, k_gkey, k_gkey2 = ctx_keys

    # Choose 5 active CFF states + 2..4 per-build decoy states
    num_decoy_states = rng.randint(2, 4)
    cff_pool = [s for s in rng.sample(range(0x1021, 0xFEEE), 16) if s not in FORBIDDEN_MAGIC_NUMS]
    cff_probe, cff_b85_cfb, cff_unpack_s1, cff_s1_fetch, cff_s1_disp = cff_pool[:5]
    cff_decoys = cff_pool[5 : 5 + num_decoy_states]

    if is_luau:
        # Zero getfenv/setfenv on --target=luau (uses _ENV directly + native Luau buffer primitives)
        iife_pairs: List[Tuple[str, str]] = [
            (v_bxor, "bit32.bxor"),
            (v_band, "bit32.band"),
            (v_lshift, "bit32.lshift"),
            (v_rshift, "bit32.rshift"),
            (v_bcreate, "buffer.create"),
            (v_bru8, "buffer.readu8"),
            (v_bwu8, "buffer.writeu8"),
            (v_bru32, "buffer.readu32"),
            (v_byte, "string.byte"),
            (v_char, "string.char"),
            (v_sub, "string.sub"),
            (v_gsub, "string.gsub"),
            (v_pcall, "pcall"),
            (v_type, "type"),
            (v_tonum, "tonumber"),
            (v_sel, "select"),
            (v_unpack, "unpack or table.unpack"),
            (v_dbginfo, "debug and debug.info"),
            (v_isyield, "coroutine and coroutine.isyieldable"),
            (v_mflr, "math.floor"),
            (v_err, "error"),
            (v_smt, "setmetatable"),
            (v_gmt, "getmetatable"),
            (v_rset, "rawset"),
            (v_rget, "rawget"),
            (v_env, "_ENV"),
            (v_str_lib, "string"),
            (v_tbl_lib, "table"),
            (v_args, "{...}"),
        ]
    else:
        iife_pairs = [
            (v_bxor, "bit32 and bit32.bxor"),
            (v_band, "bit32 and bit32.band"),
            (v_lshift, "bit32 and bit32.lshift"),
            (v_rshift, "bit32 and bit32.rshift"),
            (v_byte, "string.byte"),
            (v_char, "string.char"),
            (v_sub, "string.sub"),
            (v_gsub, "string.gsub"),
            (v_pcall, "pcall"),
            (v_type, "type"),
            (v_tonum, "tonumber"),
            (v_sel, "select"),
            (v_unpack, "unpack or table.unpack"),
            (v_dbginfo, "debug and debug.info"),
            (v_isyield, "coroutine and coroutine.isyieldable"),
            (v_mflr, "math and math.floor"),
            (v_err, "error"),
            (v_smt, "setmetatable"),
            (v_gmt, "getmetatable"),
            (v_rset, "rawset"),
            (v_rget, "rawget"),
            (v_getfenv, "getfenv"),
            (v_setfenv, "setfenv"),
            (v_str_lib, "string"),
            (v_tbl_lib, "table"),
            (v_args, "{...}"),
        ]

    dummy_candidates = [
        "math.ldexp",
        "math.frexp",
        "math.abs",
        "math.ceil",
        "coroutine and coroutine.running",
        str(rand_safe(13, 991)),
        str(rand_safe(1025, 8191)),
    ]
    rng.shuffle(dummy_candidates)
    num_dummies = rng.randint(2, 3)
    dummy_vars = [v_dum1, v_dum2, v_dum3][:num_dummies]
    for dv, d_expr in zip(dummy_vars, dummy_candidates[:num_dummies]):
        iife_pairs.append((dv, d_expr))

    rng.shuffle(iife_pairs)
    v_tail_fn = next(id_it)
    iife_params_str = ",".join([*(p for p, _ in iife_pairs), v_tail_fn])
    iife_args_str = ",".join([*(a for _, a in iife_pairs), f"function({b_j},{b_t8})return {b_j} end"])

    lua51_fallback_stmt = ""
    if not is_luau:
        lua51_fallback_stmt = (
            f"if not {v_bxor} then "
            f"local {b_t1}={{}};"
            f"for {b_i}=0,255 do local {b_t2}={{}};{b_t1}[{b_i}]={b_t2};"
            f"for {b_j}=0,255 do local {b_r},{b_k},{b_t3},{b_t4}=0,1,{b_i},{b_j};"
            f"while {b_t3}>0 or {b_t4}>0 do local {b_t5},{b_t6}={b_t3}%2,{b_t4}%2;"
            f"if {b_t5}~={b_t6} then {b_r}={b_r}+{b_k} end;"
            f"{b_t3}=({b_t3}-{b_t5})/2;{b_t4}=({b_t4}-{b_t6})/2;{b_k}={b_k}*2 end;"
            f"{b_t2}[{b_j}]={b_r} end end;"
            f"{v_bxor}=function({b_i},{b_j})"
            f"{b_i}={v_mflr}({b_i}%4294967296);{b_j}={v_mflr}({b_j}%4294967296);"
            f"local {b_r},{b_k}=0,1;"
            f"while {b_i}>0 or {b_j}>0 do local {b_t3},{b_t4}={b_i}%256,{b_j}%256;"
            f"{b_r}={b_r}+{b_t1}[{b_t3}][{b_t4}]*{b_k};"
            f"{b_i}=({b_i}-{b_t3})/256;{b_j}=({b_j}-{b_t4})/256;{b_k}={b_k}*256 end;"
            f"return {b_r} end;"
            f"{v_band}=function({b_i},{b_j})"
            f"{b_i}={v_mflr}({b_i}%4294967296);{b_j}={v_mflr}({b_j}%4294967296);"
            f"return(({b_i}+{b_j})-{v_bxor}({b_i},{b_j}))/2 end;"
            f"{v_lshift}=function({b_i},{b_j})return({v_mflr}({b_i}%4294967296)*(2^{b_j}))%4294967296 end;"
            f"{v_rshift}=function({b_i},{b_j})return {v_mflr}({v_mflr}({b_i}%4294967296)/(2^{b_j}))end;"
            f"end;"
        )

    probe_nums_str = "{" + ",".join(str(x) for x in enc_probe_nums) + "}"
    dom_nums_str = "{" + ",".join(str(x) for x in enc_dom_nums) + "}"
    alpha_nums_str = "{" + ",".join(str(x) for x in enc_alpha_nums) + "}"
    slices_tbl_str = "{" + ",".join(f'"{s}"' for s in stored_slices) + "}"
    slice_ord_str = "{" + ",".join(str(idx) for idx in slice_read_order) + "}"

    yip_list_str = (
        f"{{{v_type},{v_pcall},{v_byte},{v_char},{v_sub},{v_gsub},{v_tonum},{v_sel},{v_unpack},"
        f"{v_smt},{v_gmt},{v_rset},{v_rget},{v_mflr},{v_err},"
        f"{v_bxor},{v_band},{v_lshift},{v_rshift},{v_dbginfo},{v_isyield},"
        f"{v_bcreate},{v_bru8},{v_bwu8},{v_bru32}}}"
        if is_luau
        else f"{{{v_type},{v_pcall},{v_byte},{v_char},{v_sub},{v_gsub},{v_tonum},{v_sel},{v_unpack},"
        f"{v_smt},{v_gmt},{v_rset},{v_rget},{v_mflr},{v_err}}}"
    )

    # Frame 1..4 call-stack depth + outer-closure identity anti-wrap & anti-beautify check!
    isyield_and_stack_lua = (
        f"local {b_t7},{b_t8}=false,nil;"
        f"if {v_type}({v_isyield})=={v_type}({v_pcall})then {b_t7},{b_t8}={v_pcall}({v_isyield})end;"
        f"local {b_k}=(not {b_t7} or {v_type}({b_t8})~={v_type}(true))and 733 or 0;"
        f"local {b_t7}=0;"
        f"if {v_type}({b_t2})=={v_type}({v_pcall})and {v_type}({v_gsub})=={v_type}({v_pcall})then "
        f"local ofn={b_t2}(1,{v_char}(102));"
        f"local slq,slqf,xq={v_char}(115,108),{v_char}(115,108,102),{v_char}(120);"
        f"{v_pcall}({v_gsub},xq,xq,function()"
        f"local q1,u1={b_t2}(1,slq);local q2,u2={b_t2}(2,slq);local q3,u3={b_t2}(3,slq);local q4,u4,f4={b_t2}(4,slqf);"
        f"if {v_type}(q1)=={v_type}(slq)and not(#q1==3 and {v_byte}(q1,1)==91 and {v_byte}(q1,2)==67 and {v_byte}(q1,3)==93)and {v_type}(u1)=={v_type}(1)and u1>=1 then {b_t7}={b_t7}+u1*{st_w1} end;"
        f"if {v_type}(q2)=={v_type}(slq)and #q2==3 and {v_byte}(q2,1)==91 and {v_byte}(q2,2)==67 and u2==-1 then {b_t7}={b_t7}+{st_w2} end;"
        f"if {v_type}(q3)=={v_type}(slq)and #q3==3 and {v_byte}(q3,1)==91 and {v_byte}(q3,2)==67 and u3==-1 then {b_t7}={b_t7}+{st_w3} end;"
        f"if {v_type}(q4)=={v_type}(slq)and not(#q4==3 and {v_byte}(q4,1)==91 and {v_byte}(q4,2)==67 and {v_byte}(q4,3)==93)and {v_type}(u4)=={v_type}(1)and u4>=1 and f4~=nil and f4==ofn then {b_t7}={b_t7}+u4*{st_w4} end;"
        f"return xq end)end;"
        if is_luau
        else f"local {b_k},{b_t7}=0,0;"
    )

    can_l51_expr = (
        f"{v_byte}(p2,1)+{can_l51_adj}+(p3>0 and p3*11 or 0)"
        if can_l51_adj >= 0
        else f"{v_byte}(p2,1)-{-can_l51_adj}+(p3>0 and p3*11 or 0)"
    )
    can_dump_expr = (
        f"{v_byte}(s2,1)+{can_dump_adj}"
        if can_dump_adj >= 0
        else f"{v_byte}(s2,1)-{-can_dump_adj}"
    )

    sp_sh1, sp_sh2, sp_sh3 = sp_shifts
    s1_sh1, s1_sh2, s1_sh3 = s1_shifts
    g_sh1, g_sh2, g_sh3 = g_shifts

    remote_fetch_lua = ""
    if is_luau and remote_key_url:
        r_xor = rng.randint(19, 249)
        r_step = rng.randint(3, 121) * 2 + 1
        enc_rurl = [((b ^ r_xor) + (idx + 1) * r_step) & 0xFF for idx, b in enumerate(remote_key_url.encode("utf-8"))]
        rurl_str = "{" + ",".join(str(x) for x in enc_rurl) + "}"
        remote_fetch_lua = (
            f"local rem_s,ru,rb_ch=0,{rurl_str},{{}};"
            f"for ki=1,#ru do rb_ch[ki]={v_bxor}((ru[ki]-ki*{r_step})%256,{r_xor}) end;"
            f"local rn={v_char}({v_unpack}(rb_ch,1,#rb_ch));"
            f"local ok_h,rh={v_pcall}(function()return gobj[{b_t1}[53]](gobj,rn)end);"
            f"if ok_h and {v_type}(rh)=={v_type}(rn)then rem_s=({v_tonum}(rh)or 0)%4294967296 end;"
            f"rb_sig={v_bxor}(rb_sig,rem_s);"
        )

    if is_luau:
        game_key_lua = (
            f"do "
            f"local gobj,wobj,f_to={b_r}[{b_t1}[15]],{b_r}[{b_t1}[17]],{b_r}[{b_t1}[18]];"
            f"if {v_type}(gobj)=={b_t1}[16]then "
            f"local ok_g,gid0={v_pcall}(function()return {v_tonum}(gobj[{b_t1}[23]])end);"
            f"local ok_l,is_l={v_pcall}(function()return gobj[{b_t1}[55]](gobj)end);"
            f"local t_tsk,t_os={b_r}[{b_t1}[36]],{b_r}[{b_t1}[38]];"
            f"if ((ok_g and gid0==0)or(ok_l and is_l==false))and {v_type}(t_tsk)=={v_type}({v_ctx})and {v_type}(t_os)=={v_type}({v_ctx})then "
            f"local fw,fc=t_tsk[{b_t1}[37]],t_os[{b_t1}[39]];"
            f"if {v_type}(fw)=={v_type}({v_pcall})and {v_type}(fc)=={v_type}({v_pcall})then "
            f"local ok_t,t0={v_pcall}(fc);"
            f"if ok_t and {v_type}(t0)=={v_type}(1)then "
            f"while true do "
            f"local ok_c,now={v_pcall}(fc);"
            f"local ok_i,cg={v_pcall}(function()return {v_tonum}(gobj[{b_t1}[23]])end);"
            f"local ok_li,cli={v_pcall}(function()return gobj[{b_t1}[55]](gobj)end);"
            f"if not ok_c or not ok_i or(cg~=0 and(not ok_li or cli~=false))or(now-t0)>=3 then break end;"
            f"{v_pcall}(fw,0.05)end end end end end;"
            f"if gobj~=nil and {v_type}(gobj)~={b_t1}[16]then xpen=xpen+1297 end;"
            f"local rb_ok=({v_type}(gobj)=={b_t1}[16])and({v_type}(wobj)=={b_t1}[16]);"
            f"if rb_ok and f_to~=nil then "
            f"if {v_type}(f_to)~={v_type}({v_pcall})or {b_j}(f_to)~=wref then rb_ok=false "
            f"else local o1,r1={v_pcall}(f_to,gobj);local o2,r2={v_pcall}(f_to,wobj);"
            f"if not o1 or not o2 or r1~={b_t1}[19]or r2~={b_t1}[19]then rb_ok=false end end end;"
            f"local rb_sig,gid=0,0;"
            f"if rb_ok then {v_pcall}(function()"
            f"local cng,cnw=gobj[{b_t1}[20]],wobj[{b_t1}[20]];"
            f"if {v_type}(cng)~={v_type}({b_t1}[1])or {v_type}(cnw)~={v_type}({b_t1}[1])then return end;"
            f"local function sh24(s)local h=5381;for ki=1,#s do h=(h*33+{v_byte}(s,ki))%16777216 end;return h end;"
            f"local hg,hw=sh24(cng),sh24(cnw);"
            f"local kc={b_r}[{b_t1}[24]][{b_t1}[25]];"
            f"local vrc,vrs,vkx=kc[{b_t1}[26]][{b_t1}[29]],kc[{b_t1}[27]][{b_t1}[29]],kc[{b_t1}[28]][{b_t1}[29]];"
            f"local vmg={v_mflr}({b_r}[{b_t1}[30]][{b_t1}[31]](3,4,12)[{b_t1}[32]]);"
            f"local vud={b_r}[{b_t1}[33]][{b_t1}[34]](390,146)[{b_t1}[28]][{b_t1}[35]];"
            f"gid={v_tonum}(gobj[{b_t1}[23]])or 0;"
            f"rb_sig={v_bxor}((hg*257+hw)%4294967296,((vrc*1021+vrs)*521+vkx*131+vmg*4099+vud*17)%4294967296);"
            f"local function fch(pr,nm)"
            f"if not pr then return nil end;"
            f"local ok_f,c_ch={v_pcall}(function()return pr[{b_t1}[42]](pr,nm)end);"
            f"if not ok_f or c_ch==nil or {v_type}(c_ch)~={b_t1}[16]then return nil end;"
            f"if f_to~=nil then local o_t,r_t={v_pcall}(f_to,c_ch);if not o_t or r_t~={b_t1}[19]then return nil end end;"
            f"return c_ch end;"
            f"local ok_rs,rs={v_pcall}(function()return gobj[{b_t1}[40]](gobj,{b_t1}[41])end);"
            f"if not ok_rs or {v_type}(rs)~={b_t1}[16]then rs=nil end;"
            f"local p_h,p_n=5381,0;"
            f"local function dom_acc(ch,bw,hh,nn)"
            f"if ch then local nm=ch[{b_t1}[54]];if {v_type}(nm)=={v_type}(cng)then return(hh*33+sh24(nm)+bw)%4294967296,nn+1 end end;"
            f"return hh,nn end;"
            f"local c_lib=fch(rs,{b_t1}[43]);p_h,p_n=dom_acc(c_lib,1,p_h,p_n);"
            f"p_h,p_n=dom_acc(fch(c_lib,{b_t1}[44]),2,p_h,p_n);"
            f"p_h,p_n=dom_acc(fch(c_lib,{b_t1}[45]),4,p_h,p_n);"
            f"p_h,p_n=dom_acc(fch(rs,{b_t1}[46]),8,p_h,p_n);"
            f"p_h,p_n=dom_acc(fch(rs,{b_t1}[47]),16,p_h,p_n);"
            f"p_h,p_n=dom_acc(fch(wobj,{b_t1}[48]),32,p_h,p_n);"
            f"local s_h,s_n=5381,0;"
            f"local c_cl=fch(rs,{b_t1}[44]);s_h,s_n=dom_acc(c_cl,64,s_h,s_n);"
            f"s_h,s_n=dom_acc(fch(c_cl,{b_t1}[49]),128,s_h,s_n);"
            f"local c_wld=fch(wobj,{b_t1}[50]);s_h,s_n=dom_acc(c_wld,256,s_h,s_n);"
            f"local c_ar=fch(c_wld,{b_t1}[51]);s_h,s_n=dom_acc(c_ar,512,s_h,s_n);"
            f"s_h,s_n=dom_acc(fch(c_ar,{b_t1}[52]),1024,s_h,s_n);"
            f"local dom_sig=(p_n==6)and p_h or((s_n==5)and s_h or {v_bxor}((p_h*17)%4294967296,(s_h*31)%4294967296));"
            f"rb_sig={v_bxor}(rb_sig,dom_sig);"
            f"{remote_fetch_lua}"
            f"end)end;"
            f"local glo=gid%67108864;local ghi={v_mflr}(gid/67108864)%134217728;"
            f"local gbase=(glo*65537+ghi*257)%4294967296;"
            f"local gh={v_bxor}(gbase,{v_bxor}(rb_sig,{g_salt}));"
            f"if gh==0 then gh=1831565813 end;"
            f"gh={v_bxor}(gh,{v_lshift}(gh,{g_sh1}));gh={v_bxor}(gh,{v_rshift}(gh,{g_sh2}));gh={v_bxor}(gh,{v_lshift}(gh,{g_sh3}));"
            f"gh=(gh*{g_lcg_m}+rb_sig+{g_lcg_c})%4294967296;"
            f"gh={v_bxor}(gh,{v_lshift}(gh,{g_sh1}));gh={v_bxor}(gh,{v_rshift}(gh,{g_sh2}));gh={v_bxor}(gh,{v_lshift}(gh,{g_sh3}));"
            f"gh=(gh*{g_lcg_m}+ghi+{g_lcg_c})%4294967296;"
            f"local ug=gh%{PRIME_P};"
            f"k_game=(((({poly_c2}*ug)%{PRIME_P})*ug)%{PRIME_P}+({poly_c1}*ug)%{PRIME_P}+{poly_c0})%{PRIME_P};"
            f"local gh2={v_bxor}(gbase,{v_bxor}(rb_sig,{g_salt2}));"
            f"if gh2==0 then gh2=1831565813 end;"
            f"gh2={v_bxor}(gh2,{v_lshift}(gh2,{g_sh1}));gh2={v_bxor}(gh2,{v_rshift}(gh2,{g_sh2}));gh2={v_bxor}(gh2,{v_lshift}(gh2,{g_sh3}));"
            f"gh2=(gh2*{g_lcg_m}+rb_sig+{g_lcg_c})%4294967296;"
            f"gh2={v_bxor}(gh2,{v_lshift}(gh2,{g_sh1}));gh2={v_bxor}(gh2,{v_rshift}(gh2,{g_sh2}));gh2={v_bxor}(gh2,{v_lshift}(gh2,{g_sh3}));"
            f"gh2=(gh2*{g_lcg_m}+ghi+{g_lcg_c})%4294967296;"
            f"local ug2=gh2%{PRIME_P2};"
            f"k_game2=(((({poly2_c2}*ug2)%{PRIME_P2})*ug2)%{PRIME_P2}+({poly2_c1}*ug2)%{PRIME_P2}+{poly2_c0})%{PRIME_P2} "
            f"end;"
        )
    else:
        game_key_lua = f"k_game,k_game2={k_env},{k_env2};"

    env_lookup_expr = f"{v_env}" if is_luau else f"({v_type}({v_getfenv})=={v_type}({v_pcall})and {v_getfenv}())or _ENV or _G"

    branch_probe = (
        f"{lua51_fallback_stmt}"
        f"local {b_t1},{b_t2},{b_t3},{b_t4}={{}},{{}},0,{probe_nums_str};"
        f"for {b_i}=1,#{b_t4} do "
        f"local {b_r}={v_bxor}(({b_t4}[{b_i}]-{b_i}*{probe_step})%256,{probe_xor});"
        f"if {b_r}==0 then {b_t1}[#{b_t1}+1]={v_char}({v_unpack}({b_t2},1,{b_t3}));{b_t2},{b_t3}={{}},0 "
        f"else {b_t3}={b_t3}+1;{b_t2}[{b_t3}]={b_r} end end;"
        f"local {b_t5}=0;"
        f"local {b_t6}={v_smt}({{}},{{"
        f"__metatable={mt_lock},"
        f"__index=function(_,{b_j})local {b_r}={v_type}({b_j})=={v_type}(1)and {b_j} or 19;{b_t5}={b_t5}+{b_r};return {b_r}*{mt_idx_m}+{mt_idx_a} end,"
        f"__newindex=function(){b_t5}={b_t5}+{mt_new_a} end"
        f"}});"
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
        f"if {v_type}({b_t2})=={v_type}({v_pcall})then "
        f"local s1,s2,s3,s4,s5={v_pcall}({b_t2},{b_t8},{v_char}(115,108,97));"
        f"if s1 and {v_type}(s2)=={v_type}({v_char}(65))and #s2>=2 and {v_type}(s3)=={v_type}(1)and {v_type}(s4)=={v_type}(1)then "
        f"return {v_byte}(s2,1)*{cf_w1}+{v_byte}(s2,2)*{cf_w2}+#s2+(s3<0 and 1 or(s3+65537))+s4*{cf_w3}+(s5 and {cf_w4} or 0)end;"
        f"return 0 "
        f"elseif {b_t3} then "
        f"local s1,s2={v_pcall}({b_t3},{b_t8},{v_char}(83));"
        f"if s1 and {v_type}(s2)=={v_type}({v_ctx})then "
        f"local p1,p2,p3=s2[{b_t1}[11]],s2[{b_t1}[12]],s2[{b_t1}[13]];"
        f"if {v_type}(p1)=={v_type}({v_char}(65))and #p1>=2 and {v_type}(p2)=={v_type}({v_char}(65))and #p2>=1 and {v_type}(p3)=={v_type}(1)then "
        f"return {v_byte}(p1,1)*{cf_w1}+{v_byte}(p2,1)*{cf_w2}+#p1+(p3<0 and 1 or(p3+65537))+#p2*{cf_w4} end end;"
        f"return 0 "
        f"elseif {v_type}({b_t5})=={v_type}({v_pcall})then "
        f"local s1,s2={v_pcall}({b_t5},{b_i});"
        f"if s1 and {v_type}(s2)=={v_type}({v_char}(65))and #s2>=1 then "
        f"return(not {v_pcall}({b_t5},{b_t8}))and({v_byte}(s2,1)*{cf_dump_q}+{cf_dump_r})or 0 end;"
        f"return 0 else return 0 end end;"
        f"local {b_t8}=0;"
        f"if {v_type}({b_t2})=={v_type}({v_pcall})then "
        f"local s1,_,s3,s4,s5={v_pcall}({b_t2},{b_i},{v_char}(115,108,97));"
        f"if s1 and {v_type}(s3)=={v_type}(1)and {v_type}(s4)=={v_type}(1)then {b_t8}=(s3>0 and s3*{can_w1} or 0)+s4*{can_w2}+(s5 and 99 or {can_w3})end "
        f"elseif {b_t3} then "
        f"local s1,s2={v_pcall}({b_t3},{b_i},{v_char}(83));"
        f"if s1 and {v_type}(s2)=={v_type}({v_ctx})then local p2,p3=s2[{b_t1}[12]],s2[{b_t1}[13]];"
        f"if {v_type}(p2)=={v_type}({v_char}(65))and #p2>=1 and {v_type}(p3)=={v_type}(1)then {b_t8}={can_l51_expr} end end "
        f"elseif {v_type}({b_t5})=={v_type}({v_pcall})then "
        f"local s1,s2={v_pcall}({b_t5},{b_i});if s1 and {v_type}(s2)=={v_type}({v_char}(65))and #s2>=1 then {b_t8}={can_dump_expr} end end;"
        f"do "
        f"local yip,seen={yip_list_str},{{}};"
        f"local wref={b_j}({v_pcall});"
        f"local eb={v_type}({b_r}[{b_t1}[5]])=={v_type}({v_pcall})and {b_j}({b_r}[{b_t1}[5]])==wref and {b_r}[{b_t1}[5]]or nil;"
        f"local w1={v_type}({b_r}[{b_t1}[6]])=={v_type}({v_pcall})and {b_j}({b_r}[{b_t1}[6]])==wref and {b_r}[{b_t1}[6]]or nil;"
        f"local r0_a={v_type}({b_r}[{b_t1}[7]])=={v_type}({v_pcall})and {b_j}({b_r}[{b_t1}[7]])==wref and {b_r}[{b_t1}[7]]or nil;"
        f"local r0_b={v_type}({b_r}[{b_t1}[8]])=={v_type}({v_pcall})and {b_j}({b_r}[{b_t1}[8]])==wref and {b_r}[{b_t1}[8]]or nil;"
        f"local r0=r0_a or r0_b;"
        f"local raw_ls={b_r}[{b_t1}[9]]~=nil and {b_r}[{b_t1}[9]]or {b_r}[{b_t1}[10]];"
        f"local raw_tc={v_type}({v_tbl_lib})=={v_type}({v_ctx})and {v_rget}({v_tbl_lib},{b_t1}[14])or nil;"
        f"local s0={v_bxor}({v_ctx}[{k_seed}]or 0,{salt_p2});"
        f"local acc=({v_bxor}(s0,{b_t4})*{sp_lcg_mul}+{b_t8}*{can_mul}+{b_t7}*{stack_mul}+{b_k}+{sp_lcg_inc})%4294967296;"
        f"for idx=1,#yip do "
        f"local fn=yip[idx];local tn={v_type}(fn);"
        f"local tsig=(#tn>0 and {v_byte}(tn,1)or 0)*#tn;"
        f"local dup=seen[fn]and 911 or 0;"
        f"if fn~=nil then seen[fn]=idx end;"
        f"local wp=(tn=={v_type}({v_pcall}))and {b_j}(fn)or 0;"
        f"local ex=0;"
        f"if eb then ex=ex+{v_bxor}((eb(fn)and 173 or 41)+(eb({b_i})and 88 or 24),197)+{v_bxor}({b_j}(eb),wp)end;"
        f"if w1 then ex=ex+{v_bxor}((w1(fn)and 91 or 130)+(w1({b_i})and 67 or 19),197)+{v_bxor}({b_j}(w1),wp)end;"
        f"if r0 then ex=ex+{v_bxor}((r0(fn)and 53 or 144)+(r0({b_i})and 112 or 53),197)+{v_bxor}({b_j}(r0),wp)end;"
        f"local mix={v_band}({v_bxor}(wp+tsig+idx*{sp_idx_m1},ex+dup),16777215);"
        f"acc={v_bxor}(acc,{v_lshift}(acc,{sp_sh1}));acc={v_bxor}(acc,{v_rshift}(acc,{sp_sh2}));acc={v_bxor}(acc,{v_lshift}(acc,{sp_sh3}));"
        f"acc=({v_bxor}(acc,mix)*{sp_lcg_mul}+idx*{sp_idx_m2}+{sp_lcg_inc})%4294967296 end;"
        f"local xpen=0;"
        f"if raw_ls~=nil then if {v_type}(raw_ls)~={v_type}({v_pcall})then xpen=xpen+541 else xpen=xpen+(seen[raw_ls]and 911 or 0);seen[raw_ls]=98 end end;"
        f"if raw_tc~=nil then if {v_type}(raw_tc)~={v_type}({v_pcall})then xpen=xpen+677 else xpen=xpen+(seen[raw_tc]and 911 or 0)+{v_bxor}({b_j}(raw_tc),wref);seen[raw_tc]=99 end end;"
        f"local k_game,k_game2=0,0;"
        f"if {b_j}({v_char})==wref then "
        f"do local dm_a,dm_b,dm_n={dom_nums_str},{{}},0;"
        f"for ki=1,#dm_a do local dr={v_bxor}((dm_a[ki]-ki*{dom_step})%256,{dom_xor});"
        f"if dr==0 then {b_t1}[#{b_t1}+1]={v_char}({v_unpack}(dm_b,1,dm_n));dm_b,dm_n={{}},0 else dm_n=dm_n+1;dm_b[dm_n]=dr end end end;"
        f"{game_key_lua}"
        f"end;"
        f"acc={v_bxor}(acc,k_game);"
        f"acc={v_bxor}(acc,{v_rshift}(acc,16));"
        f"acc=(acc*{sp_lcg_mul}+k_game2+{sp_lcg_inc})%4294967296;"
        f"acc={v_bxor}(acc,{v_rshift}(acc,13));"
        f"acc=(acc*{sp_lcg_mul}+k_game+{sp_lcg_inc}+xpen)%4294967296;"
        f"acc={v_bxor}(acc,{v_rshift}(acc,16));"
        f"if acc==0 then acc=1831565813 end;"
        f"{v_ctx}[{k_seed}],{v_ctx}[{k_gkey}],{v_ctx}[{k_gkey2}]=acc,k_game,k_game2;"
        f"{v_ctx}[{k_argc}]={v_sel}({v_char}(35),{v_unpack}({v_args}));"
        f"end;"
        f"{v_st}=0x{cff_b85_cfb:X}"
    )

    if is_luau:
        b85_alloc_lua = (
            f"local tc_len=0;for {b_i}=1,#{b_t4} do tc_len=tc_len+#{b_t3}[{b_t4}[{b_i}]] end;"
            f"local {b_t5},{b_t6},{b_t8}={v_bcreate}((tc_len/5)*4),0,0;"
        )
        b85_write4_lua = (
            f"{b_t7}={v_bxor}({b_t7},{v_lshift}({b_t7},{s1_sh1}));{b_t7}={v_bxor}({b_t7},{v_rshift}({b_t7},{s1_sh2}));{b_t7}={v_bxor}({b_t7},{v_lshift}({b_t7},{s1_sh3}));"
            f"{v_bwu8}({b_t5},{b_t6},{v_band}({v_bxor}(c0,{b_t7}),255));{b_t6}={b_t6}+1;{b_t7}=({b_t7}*{s1_lcg_mul}+c0+{s1_lcg_inc})%4294967296;"
            f"{b_t7}={v_bxor}({b_t7},{v_lshift}({b_t7},{s1_sh1}));{b_t7}={v_bxor}({b_t7},{v_rshift}({b_t7},{s1_sh2}));{b_t7}={v_bxor}({b_t7},{v_lshift}({b_t7},{s1_sh3}));"
            f"{v_bwu8}({b_t5},{b_t6},{v_band}({v_bxor}(c1,{b_t7}),255));{b_t6}={b_t6}+1;{b_t7}=({b_t7}*{s1_lcg_mul}+c1+{s1_lcg_inc})%4294967296;"
            f"{b_t7}={v_bxor}({b_t7},{v_lshift}({b_t7},{s1_sh1}));{b_t7}={v_bxor}({b_t7},{v_rshift}({b_t7},{s1_sh2}));{b_t7}={v_bxor}({b_t7},{v_lshift}({b_t7},{s1_sh3}));"
            f"{v_bwu8}({b_t5},{b_t6},{v_band}({v_bxor}(c2,{b_t7}),255));{b_t6}={b_t6}+1;{b_t7}=({b_t7}*{s1_lcg_mul}+c2+{s1_lcg_inc})%4294967296;"
            f"{b_t7}={v_bxor}({b_t7},{v_lshift}({b_t7},{s1_sh1}));{b_t7}={v_bxor}({b_t7},{v_rshift}({b_t7},{s1_sh2}));{b_t7}={v_bxor}({b_t7},{v_lshift}({b_t7},{s1_sh3}));"
            f"{v_bwu8}({b_t5},{b_t6},{v_band}({v_bxor}(c3,{b_t7}),255));{b_t6}={b_t6}+1;{b_t7}=({b_t7}*{s1_lcg_mul}+c3+{s1_lcg_inc})%4294967296;"
        )
        unpack_hdr_lua = (
            f"if {b_t2}>=32 then "
            f"local {b_t4}={v_bru32}({b_t1},0);"
            f"local {b_t5}={v_bru8}({b_t1},4)+{v_bru8}({b_t1},5)*256;"
            f"if {b_t4}>=28 and {b_t4}+4<={b_t2} and {b_t5}>=1 and {b_t5}<=64 and 14+{b_t5}*24<={b_t4} then "
            f"{b_t7}={v_bru32}({b_t1},{b_t4});"
            f"local pos=6;"
            f"for {b_i}=1,{b_t5} do "
            f"local ins={{}};"
            f"for {b_j}=1,6 do ins[{b_j}]={v_bru32}({b_t1},pos);pos=pos+4 end;"
            f"{b_t3}[{b_i}]=ins end "
            f"end end;"
        )
        slice_crc_read_lua = f"{v_bru8}(pb,{b_i}-1)"
        op_extract_lua = (
            f"local pb,plen={v_ctx}[{k_plain}],{v_ctx}[{k_plen}]or 0;"
            f"local slen={b_t5};if not pb or {b_t4}<1 or slen<0 or({b_t4}+slen-1)>plen then slen=0 end;"
            f"local s2,k={v_bcreate}(slen),0;"
            f"for {b_i}={b_t4},{b_t4}+slen-1 do {v_bwu8}(s2,k,{v_bru8}(pb,{b_i}-1));k=k+1 end;"
            f"{v_ctx}[{k_plain}]=nil;{b_t1}[{b_t3}]={{s2,slen}}"
        )
    else:
        b85_alloc_lua = f"local {b_t5},{b_t6},{b_t8}={{}},0,0;"
        b85_write4_lua = (
            f"{b_t7}={v_bxor}({b_t7},{v_lshift}({b_t7},{s1_sh1}));{b_t7}={v_bxor}({b_t7},{v_rshift}({b_t7},{s1_sh2}));{b_t7}={v_bxor}({b_t7},{v_lshift}({b_t7},{s1_sh3}));"
            f"{b_t6}={b_t6}+1;{b_t5}[{b_t6}]={v_band}({v_bxor}(c0,{b_t7}),255);{b_t7}=({b_t7}*{s1_lcg_mul}+c0+{s1_lcg_inc})%4294967296;"
            f"{b_t7}={v_bxor}({b_t7},{v_lshift}({b_t7},{s1_sh1}));{b_t7}={v_bxor}({b_t7},{v_rshift}({b_t7},{s1_sh2}));{b_t7}={v_bxor}({b_t7},{v_lshift}({b_t7},{s1_sh3}));"
            f"{b_t6}={b_t6}+1;{b_t5}[{b_t6}]={v_band}({v_bxor}(c1,{b_t7}),255);{b_t7}=({b_t7}*{s1_lcg_mul}+c1+{s1_lcg_inc})%4294967296;"
            f"{b_t7}={v_bxor}({b_t7},{v_lshift}({b_t7},{s1_sh1}));{b_t7}={v_bxor}({b_t7},{v_rshift}({b_t7},{s1_sh2}));{b_t7}={v_bxor}({b_t7},{v_lshift}({b_t7},{s1_sh3}));"
            f"{b_t6}={b_t6}+1;{b_t5}[{b_t6}]={v_band}({v_bxor}(c2,{b_t7}),255);{b_t7}=({b_t7}*{s1_lcg_mul}+c2+{s1_lcg_inc})%4294967296;"
            f"{b_t7}={v_bxor}({b_t7},{v_lshift}({b_t7},{s1_sh1}));{b_t7}={v_bxor}({b_t7},{v_rshift}({b_t7},{s1_sh2}));{b_t7}={v_bxor}({b_t7},{v_lshift}({b_t7},{s1_sh3}));"
            f"{b_t6}={b_t6}+1;{b_t5}[{b_t6}]={v_band}({v_bxor}(c3,{b_t7}),255);{b_t7}=({b_t7}*{s1_lcg_mul}+c3+{s1_lcg_inc})%4294967296;"
        )
        unpack_hdr_lua = (
            f"if {b_t2}>=32 then "
            f"local {b_t4}={b_t1}[1]+{b_t1}[2]*256+{b_t1}[3]*65536+{b_t1}[4]*16777216;"
            f"local {b_t5}={b_t1}[5]+{b_t1}[6]*256;"
            f"if {b_t4}>=28 and {b_t4}+4<={b_t2} and {b_t5}>=1 and {b_t5}<=64 and 14+{b_t5}*24<={b_t4} then "
            f"local {b_t8}={b_t4}+1;"
            f"{b_t7}={b_t1}[{b_t8}]+{b_t1}[{b_t8}+1]*256+{b_t1}[{b_t8}+2]*65536+{b_t1}[{b_t8}+3]*16777216;"
            f"local pos=7;"
            f"for {b_i}=1,{b_t5} do "
            f"local ins={{}};"
            f"for {b_j}=1,6 do "
            f"ins[{b_j}]={b_t1}[pos]+{b_t1}[pos+1]*256+{b_t1}[pos+2]*65536+{b_t1}[pos+3]*16777216;"
            f"pos=pos+4 end;"
            f"{b_t3}[{b_i}]=ins end "
            f"end end;"
        )
        slice_crc_read_lua = f"(pb[{b_i}]or 0)"
        op_extract_lua = (
            f"local pb,plen,s2,k={v_ctx}[{k_plain}],{v_ctx}[{k_plen}]or 0,{{}},0;"
            f"local slen={b_t5};if not pb or {b_t4}<1 or slen<0 or({b_t4}+slen-1)>plen then slen=0 end;"
            f"for {b_i}={b_t4},{b_t4}+slen-1 do k=k+1;s2[k]=pb[{b_i}]or 0 end;"
            f"{v_ctx}[{k_plain}]=nil;{b_t1}[{b_t3}]={{s2,slen}}"
        )

    branch_b85_cfb = (
        f"local {b_t1},{b_t2},{b_t3},{b_t4}={{}},{alpha_nums_str},{slices_tbl_str},{slice_ord_str};"
        f"for {b_i}=1,85 do {b_t1}[({b_t2}[{b_i}]-{b_i}*{alpha_mul}-{alpha_add})%256]={b_i}-1 end;"
        f"local {b_t7}={v_bxor}({v_ctx}[{k_seed}]or 0,{salt_p3});"
        f"{b_t7}={v_bxor}({b_t7},{v_rshift}({b_t7},15));"
        f"{b_t7}=({b_t7}*{cfb_mix_mul}+{salt_p3})%4294967296;"
        f"{b_t7}={v_bxor}({b_t7},{v_rshift}({b_t7},16));"
        f"if {b_t7}==0 then {b_t7}=1831565813 end;"
        f"{v_ctx}[{k_seed}]={b_t7};"
        f"{b85_alloc_lua}"
        f"local {b_k},{b_r}=0,0;"
        f"for {b_i}=1,#{b_t4} do "
        f"local sl={b_t3}[{b_t4}[{b_i}]];"
        f"for {b_j}=1,#sl do "
        f"local dv=(({b_t1}[{v_byte}(sl,{b_j})]or 0)-({b_r}%85))%85;"
        f"{b_k}={b_k}*85+dv;{b_t8}={b_t8}+1;"
        f"if {b_t8}==5 then "
        f"local c0,c1,c2,c3={v_band}({v_rshift}({b_k},24),255),{v_band}({v_rshift}({b_k},16),255),{v_band}({v_rshift}({b_k},8),255),{v_band}({b_k},255);"
        f"{b85_write4_lua}"
        f"{b_k},{b_t8},{b_r}=0,0,{b_r}+1 "
        f"end end end;"
        f"{v_ctx}[{k_plain}],{v_ctx}[{k_plen}]={b_t5},{b_t6};"
        f"{v_st}=0x{cff_unpack_s1:X}"
    )

    branch_unpack_s1 = (
        f"local {b_t1},{b_t2},{b_t3},{b_t7}={v_ctx}[{k_plain}],{v_ctx}[{k_plen}],{{}},0;"
        f"for {b_i}=0,255 do {v_anchor}[{b_i}]={b_i} end;"
        f"local {b_k}={v_ctx}[{k_seed}]or 1;"
        f"for {b_i}=255,1,-1 do "
        f"{b_k}={v_bxor}({b_k},{v_lshift}({b_k},{s1_sh1}));{b_k}={v_bxor}({b_k},{v_rshift}({b_k},{s1_sh2}));{b_k}={v_bxor}({b_k},{v_lshift}({b_k},{s1_sh3}));"
        f"{b_k}=({b_k}*{s1_lcg_mul}+{s1_lcg_inc})%4294967296;"
        f"local {b_r}={b_k}%({b_i}+1);{v_anchor}[{b_i}],{v_anchor}[{b_r}]={v_anchor}[{b_r}],{v_anchor}[{b_i}] end;"
        f"{unpack_hdr_lua}"
        f"{v_ctx}[{k_mac}],{v_ctx}[{k_s1code}],{v_ctx}[{k_reg}],{v_ctx}[{k_pc}],{v_ctx}[{k_vmfn}]={b_t7},{b_t3},{{}},1,{minified_rt};"
        f"{v_st}=0x{cff_s1_fetch:X}"
    )

    branch_s1_fetch = (
        f"local {b_t1}={v_ctx}[{k_s1code}][{v_ctx}[{k_pc}]];"
        f"if not {b_t1} then {v_st}=0 else {v_ctx}[{k_insn}]={b_t1};{v_st}=0x{cff_s1_disp:X} end"
    )

    s1_handlers: Dict[int, str] = {
        s1_op_ids["OP_INIT"]: (
            f"{b_t1}[{b_t3}]={b_t4};{b_t1}[{b_t5}]={b_t6}"
        ),
        s1_op_ids["OP_FOLD_MAC"]: (
            f"local mc={v_ctx}[{k_mac}]or 0;"
            f"{b_t1}[{b_t3}]={v_bxor}({b_t1}[{b_t3}]or 0,{v_bxor}(mc,{b_t4}));"
            f"{b_t1}[{b_t5}]={v_bxor}({b_t1}[{b_t5}]or 0,(mc*{s1_mac_mul}+{b_t6})%4294967296)"
        ),
        s1_op_ids["OP_MBA"]: (
            f"local m=(({b_t4}+{b_t5})-2*{v_band}({b_t4},{b_t5}))%4294967296;"
            f"{b_t1}[{b_t3}]={v_bxor}({v_bxor}(m,{b_t6}),{b_t1}[{reg_k2}]or 0)"
        ),
        s1_op_ids["OP_MIX"]: (
            f"{b_t1}[{b_t3}]=({b_t4}*{s1_mix_mul}+{b_t5}+{b_t6})%4294967296"
        ),
        s1_op_ids["OP_ROT_MIX"]: (
            f"local u,w={b_t1}[{b_t4}]or 0,{b_t1}[{b_t6}]or 0;"
            f"local v={v_bxor}((u*{s1_mix_mul}+{b_t5})%4294967296,{v_rshift}(w,7)+{v_lshift}({v_band}(w,127),25));"
            f"{b_t1}[{b_t3}]={v_bxor}({b_t1}[{b_t3}]or 0,v)"
        ),
        s1_op_ids["OP_SLICE_CRC"]: (
            f"local pb,plen,crc={v_ctx}[{k_plain}],{v_ctx}[{k_plen}]or 0,{b_t1}[{reg_fnv}]or 0;"
            f"local lo,hi={b_t3},{b_t4};if lo<1 then lo=1 end;if hi>plen then hi=plen end;"
            f"if pb then for {b_i}=lo,hi do crc=({v_bxor}(crc,{slice_crc_read_lua})*{s1_fnv_mul}+{s1_fnv_inc})%4294967296 end end;"
            f"local rk1,rk2,rk3,rk4={reg_k1},{reg_k2},{reg_k3},{reg_k4};"
            f"local ok1,ok2,ok3,ok4={b_t1}[rk1]or 0,{b_t1}[rk2]or 0,{b_t1}[rk3]or 0,{b_t1}[rk4]or 0;"
            f"local nk={v_bxor}((ok1*{s1_state_mul}+({b_t1}[{b_t6}]or 0))%4294967296,(crc+{b_t5})%4294967296);"
            f"{b_t1}[rk1]={v_bxor}(ok2,{v_rshift}(crc,3));"
            f"{b_t1}[rk2]={v_bxor}(ok3,{b_t5});"
            f"{b_t1}[rk3]={v_bxor}(ok4,{v_lshift}(nk,5));"
            f"{b_t1}[rk4]=nk"
        ),
        s1_op_ids["OP_XOR_PAIR"]: (
            f"{b_t1}[{b_t3}]={v_bxor}({b_t1}[{b_t3}]or 0,{b_t4});"
            f"{b_t1}[{b_t5}]={v_bxor}({b_t1}[{b_t5}]or 0,{b_t6})"
        ),
        s1_op_ids["OP_EXTRACT"]: op_extract_lua,
        s1_op_ids["OP_EXEC"]: (
            f"local s2p={b_t1}[{b_t4}];{b_t1}[{b_t4}]=nil;"
            f"local s2,slen=s2p and s2p[1],s2p and s2p[2]or 0;"
            f"if not s2 or slen<8 then {b_t1}[{b_t3}]={{[0]=0}} else "
            f"local gk,gk2={v_ctx}[{k_gkey}]or 0,{v_ctx}[{k_gkey2}]or 0;"
            f"local w1={b_t1}[{reg_k1}]or 0;"
            f"local w2={v_bxor}({b_t1}[{reg_k2}]or 0,gk);"
            f"local w3={v_bxor}({v_bxor}({b_t1}[{reg_k3}]or 0,{b_t5}),gk2);"
            f"local w4={v_bxor}({v_bxor}({b_t1}[{reg_k4}]or 0,{b_t6}),(gk*{gk_mul2}+gk2)%4294967296);"
            f"local pk=function(...)return{{[0]={v_sel}({v_char}(35),...),...}}end;"
            f"{b_t1}[{b_t3}]=pk({v_ctx}[{k_vmfn}](s2,slen,w1,w2,w3,w4,{v_bxor},{v_band},{v_lshift},{v_rshift},{v_unpack}({v_args},1,{v_ctx}[{k_argc}])))end"
        ),
        s1_op_ids["OP_RET"]: (
            f"local rv={b_t1}[{b_t3}];if not rv then return end;return {v_unpack}(rv,1,rv[0])"
        ),
    }

    sorted_s1_ops = sorted(s1_handlers.items(), key=lambda kv: kv[0])

    def emit_s1_tree(items: List[Tuple[int, str]]) -> str:
        if len(items) == 1:
            op_code, body = items[0]
            return f"if {b_t2}=={op_code} then {body} end"
        mid = len(items) // 2
        split_val = items[mid - 1][0]
        return (
            f"if {b_t2}<={split_val} then "
            f"{emit_s1_tree(items[:mid])} else {emit_s1_tree(items[mid:])} end"
        )

    branch_s1_disp = (
        f"local {b_t1},{b_t7}={v_ctx}[{k_reg}],{v_ctx}[{k_insn}];"
        f"local {b_t8}={b_t1}[{reg_k1}]or 0;"
        f"local {b_t2}={v_anchor}[{v_bxor}({b_t7}[{slot_op}],({b_t7}[{slot_guard}]+{b_t8}%256)%256)];"
        f"local {b_t3},{b_t4},{b_t5},{b_t6}={b_t7}[{slot_a}],{b_t7}[{slot_b}],{b_t7}[{slot_c}],{b_t7}[{slot_d}];"
        f"{emit_s1_tree(sorted_s1_ops)};"
        f"{v_ctx}[{k_pc}]={v_ctx}[{k_pc}]+1;{v_st}=0x{cff_s1_fetch:X}"
    )

    decoy_pairs: List[Tuple[int, str]] = []
    for d_idx, d_state in enumerate(cff_decoys):
        dm1 = rng.randint(275_001, 485_000) * 4 + 1
        da1 = rng.randint(100_001, 900_000_001) * 2 + 1
        dx1 = rand_safe(1025, 65535)
        next_d = cff_decoys[d_idx + 1] if (d_idx + 1 < len(cff_decoys) and rng.randint(0, 1) == 1) else 0
        next_str = f"0x{next_d:X}" if next_d != 0 else "0"
        if d_idx % 2 == 0:
            decoy_body = (
                f"local {b_t1}={v_bxor}({v_ctx}[{k_seed}]or 1,{dx1});"
                f"{v_ctx}[{k_seed}]=({b_t1}*{dm1}+{da1})%4294967296;{v_st}={next_str}"
            )
        else:
            sh_d = rng.randint(3, 19)
            decoy_body = (
                f"local {b_t1}={v_ctx}[{k_mac}]or {dx1};"
                f"{v_ctx}[{k_mac}]={v_bxor}({v_lshift}({b_t1},{sh_d}),({b_t1}*{dm1}+{da1})%4294967296);{v_st}={next_str}"
            )
        decoy_pairs.append((d_state, decoy_body))

    # Shuffle Stage-1 CFF branches while placing `cff_unpack_s1` (which embeds Stage-2 `minified_rt`)
    # in the back half after `cff_probe` so Stage-2-only beautification can also be tested independently!
    front_branches: List[Tuple[int, str]] = [
        (cff_probe, branch_probe),
        (cff_b85_cfb, branch_b85_cfb),
        (cff_s1_fetch, branch_s1_fetch),
        (cff_s1_disp, branch_s1_disp),
        *decoy_pairs[:1],
    ]
    back_branches: List[Tuple[int, str]] = [
        (cff_unpack_s1, branch_unpack_s1),
        *decoy_pairs[1:],
    ]
    rng.shuffle(front_branches)
    rng.shuffle(back_branches)
    cff_branches = front_branches + back_branches

    if_parts: List[str] = []
    for idx, (st_val, st_body) in enumerate(cff_branches):
        kw = "if" if idx == 0 else "elseif"
        if_parts.append(f"{kw} {v_st}==0x{st_val:X} then {st_body} ")
    if_parts.append(f"else {v_st}=0 end")
    cff_if_chain = "".join(if_parts)

    vm_body = (
        f"return(function({iife_params_str})"
        f"local {v_st},{v_ctx},{v_anchor}=0x{cff_probe:X},{{[{k_seed}]={salt_p1}}},{{}};"
        f"while {v_st}~=0 do {cff_if_chain} end "
        f"end)({iife_args_str})"
    )
    vm_body = vm_body.replace("\r", " ").replace("\n", " ")
    assert "\n" not in vm_body.strip() and "\r" not in vm_body.strip()

    output = f"{vm_body}\n"

    if FORBIDDEN_ANCHOR_RE.search(output):
        raise RuntimeError(f"Forbidden AnchorPoint=UDim2 pattern found in obfuscated output for {rel_path}")

    for magic in FORBIDDEN_MAGIC_NUMS:
        if re.search(rf"(?<![0-9]){magic}(?![0-9])", output):
            return compile_polymorphic_vm(
                clean_source, rel_path, bridge, file_seed=file_seed + 13, target=target,
                game_ids=game_ids, remote_key_url=remote_key_url, remote_key_shard=remote_key_shard
            )

    if STATIC_CONST_ARITH_RE.search(output):
        return compile_polymorphic_vm(
            clean_source, rel_path, bridge, file_seed=file_seed + 17, target=target,
            game_ids=game_ids, remote_key_url=remote_key_url, remote_key_shard=remote_key_shard
        )

    return output


def count_top_level_locals(source: str) -> int:
    return len(re.findall(r"\blocal\b", source))


def verify_obfuscated_file(
    rel_path: str,
    clean_source: str,
    obf_source: str,
    bridge: PrometheusBridge,
    target: str = "luau",
) -> Dict[str, object]:
    non_empty_lines = [ln for ln in obf_source.splitlines() if ln.strip()]
    if len(non_empty_lines) != 1 or "\n" in obf_source.strip():
        raise AssertionError(f"[{rel_path}] Expected strictly 1 single line, got {len(non_empty_lines)} lines!")

    first_line = non_empty_lines[0].strip()
    if first_line.startswith("--") or "STEPH_COMPONENT" in obf_source or "STEPH_PROMETHEUS_VM" in obf_source:
        raise AssertionError(f"[{rel_path}] Header signature or comment found in obfuscated output!")

    if FORBIDDEN_ANCHOR_RE.search(obf_source):
        raise AssertionError(f"[{rel_path}] Contains forbidden AnchorPoint=UDim2 pattern!")

    if rel_path in obf_source:
        raise AssertionError(f"[{rel_path}] Filename leaked inside obfuscated output!")

    if target == "luau" and re.search(r"for\s+[A-Za-z_][A-Za-z0-9_]*\s*=\s*0\s*,\s*15\s+do", obf_source):
        raise AssertionError(f"[{rel_path}] Lua 5.1 bitwise fallback found in --target=luau output!")

    forbidden_strings: List[str] = [
        "Detected",
        "VM integrity check failed",
        "unknown VM opcode",
        "loadstring",
        "getinfo",
        "short_src",
        "linedefined",
        "iscclosure",
        "islclosure",
        "ishooked",
        "isfunctionhooked",
        "getupvalue",
        "setupvalue",
        "getupvalues",
        "getconstants",
        "getprotos",
        "userdata",
        "DataModel",
        "Workspace",
        "GameId",
        "RightControl",
        "RightShift",
        "fromOffset",
        "__UPV_",
        "Breakables_PlayerDealDamage",
        "ReplicatedStorage",
        "FindFirstChild",
        "GetService",
        "GuardAreas",
        "EggState",
        "__DIRECTORY",
        "__THINGS",
        "__PS99CLEAN",
        "PumpkinTycoon",
        "BuyButtons",
        "3.4.3",
    ]
    if target == "luau":
        forbidden_strings.extend(["getfenv", "setfenv"])
    for leak in forbidden_strings:
        if leak in obf_source:
            raise AssertionError(f"[{rel_path}] Forbidden plaintext string {leak!r} leaked in obfuscated output!")

    for magic in FORBIDDEN_MAGIC_NUMS:
        if re.search(rf"(?<![0-9]){magic}(?![0-9])", obf_source):
            raise AssertionError(f"[{rel_path}] Magic probe constant {magic} found in generated source!")

    static_arith_matches = STATIC_CONST_ARITH_RE.findall(obf_source)
    if static_arith_matches:
        raise AssertionError(
            f"[{rel_path}] Found static constant-foldable arithmetic expressions: {static_arith_matches[:5]}"
        )

    stmts, max_scope_locals = bridge.verify_luau_syntax(obf_source, rel_path)
    if max_scope_locals >= 55:
        raise AssertionError(
            f"[{rel_path}] Max function scope local count too high: {max_scope_locals} >= 55 (limit 200)"
        )

    g1, g2 = load_target_game_ids(REPO_DIR)

    test_rt = lua51.LuaRuntime()
    verify_fn = test_rt.eval(
        f"""
        (function()
            {TEST_LUAU_ENV_LUA}
            return function(vm_code, label, gid1, gid2, is_luau_mode)
                local host_c_set, _, make_rbx_env = _install_luau_test_env(gid1, gid1, gid2)
                local orig_char = string.char
                local orig_bxor = bit32.bxor
                local orig_bru8 = buffer.readu8
                local orig_concat = table.concat
                local orig_loadstring = loadstring
                local orig_pcall = pcall

                -- Compile with NO chunkname argument (False-Positive #2 verification!)
                local fn_no_chunk, err0 = orig_loadstring(vm_code)
                if not fn_no_chunk then
                    error("Outer VM compile error (no chunkname): " .. tostring(err0), 0)
                end

                local fn, err = orig_loadstring(vm_code, "=" .. label)
                if not fn then
                    error("Outer VM compile error: " .. tostring(err), 0)
                end

                -- 1a. Execute with GameId #1 (PS99 + deep DOM) and NO chunkname argument!
                local game_g1 = false
                make_rbx_env(gid1, function() game_g1 = true end)
                local ok_g1, res_g1 = orig_pcall(fn_no_chunk)

                -- 1b. Execute with GameId #2 (Steal an Egg + deep DOM) + Lua-wrapped UNC shims!
                local game_g2 = false
                make_rbx_env(gid2, function() game_g2 = true end)
                _G.getconstants = function() return {{}} end
                _G.getupvalues = function() return {{}} end
                _G.getprotos = function() return {{}} end
                _G.iscclosure = function() return true end
                _G.islclosure = function() return false end
                _G.ishooked = function() return false end
                local dumped_ls = nil
                loadstring = function(s, ...)
                    dumped_ls = s
                    return orig_loadstring(s, ...)
                end
                local ok_g2, res_g2 = orig_pcall(fn)
                loadstring = orig_loadstring
                _G.getconstants, _G.getupvalues, _G.getprotos = nil, nil, nil
                _G.iscclosure, _G.islclosure, _G.ishooked = nil, nil, nil

                -- 2. Execute with table.concat = nil (zero table.concat reliance)
                local game_nil_tc = false
                make_rbx_env(gid1, function() game_nil_tc = true end)
                table.concat = nil
                local ok_nil_tc, res_nil_tc = orig_pcall(fn)
                table.concat = orig_concat

                -- 3. Execute with Lua hook on string.char (must poison!)
                local game_hook = false
                make_rbx_env(gid1, function() game_hook = true end)
                string.char = function(...) return orig_char(...) end
                local ok_sc, res_sc = orig_pcall(fn)
                string.char = orig_char

                -- 4. Execute with Lua hook on bit32.bxor (must poison!)
                bit32.bxor = function(a, b, ...) return orig_bxor(a, b, ...) end
                local ok_bx, res_bx = orig_pcall(fn)
                bit32.bxor = orig_bxor

                -- 4b. Execute with Lua hook on buffer.readu8 (must poison on --target=luau!)
                local buf_hook_hit = false
                make_rbx_env(gid1, function() buf_hook_hit = true end)
                buffer.readu8 = function(u, off) return orig_bru8(u, off) end
                local ok_br, res_br = orig_pcall(fn)
                buffer.readu8 = orig_bru8

                -- 5. Execute with Lua hook on table.concat (must poison!)
                local dumped_tc = nil
                table.concat = function(t, ...)
                    local r = orig_concat(t, ...)
                    if type(r) == "string" and #r > 64 then
                        dumped_tc = r
                    end
                    return r
                end
                local ok_tc, res_tc = orig_pcall(fn)
                table.concat = orig_concat

                -- 6. Execute with `_G.game = nil` (must fail closed!)
                _G.game = nil
                local ok_nil_g, res_nil_g = orig_pcall(fn)

                -- 7. Execute with wrong GameId `123456` (must fail closed!)
                local wrong_gid_hit = false
                make_rbx_env(123456, function() wrong_gid_hit = true end)
                local ok_bad_g, res_bad_g = orig_pcall(fn)

                -- 8. Execute with table-proxy `_G.game` (must fail closed!)
                local proxy_touched = false
                _G.game = setmetatable({{}}, {{
                    __index = function(_, k)
                        proxy_touched = true
                        error("STAGE2_PROXY_" .. tostring(k), 0)
                    end
                }})
                local ok_px, res_px = orig_pcall(fn)
                _G.game = nil

                -- 9. Execute with valid GameId (`gid1`) but MISSING target-game DOM (`no_dom = true`) -> must fail closed!
                local nodom_hit = false
                make_rbx_env(gid1, function() nodom_hit = true end, {{ no_dom = true }})
                local ok_nd, res_nd = orig_pcall(fn)

                -- 10. Execute with same-line wrapper on string.gsub (frame-4 anti-wrap check must fail closed!)
                local wrap_hit = false
                make_rbx_env(gid1, function() wrap_hit = true end)
                local orig_gsub = string.gsub
                string.gsub = function(...) return orig_gsub(...) end
                local ok_wr, res_wr = orig_pcall(fn)
                string.gsub = orig_gsub

                return ok_g1, type(res_g1), tostring(res_g1), game_g1,
                       ok_g2, type(res_g2), tostring(res_g2), game_g2, (dumped_ls == nil),
                       ok_nil_tc, type(res_nil_tc), game_nil_tc,
                       (not game_hook) and ok_sc and res_sc == nil,
                       (not game_hook) and ok_bx and res_bx == nil,
                       (not is_luau_mode) or ((not buf_hook_hit) and ok_br and res_br == nil),
                       dumped_tc == nil and (not game_hook) and ok_tc and res_tc == nil,
                       ok_nil_g and res_nil_g == nil,
                       (not wrong_gid_hit) and ok_bad_g and res_bad_g == nil,
                       (not proxy_touched) and ok_px and res_px == nil,
                       (not is_luau_mode) or ((not nodom_hit) and ok_nd and res_nd == nil),
                       (not is_luau_mode) or ((not wrap_hit) and ok_wr and res_wr == nil)
            end
        end)()
        """
    )
    (
        ok_g1,
        res_type,
        res_str,
        game_g1,
        ok_g2,
        res_g2_type,
        res_g2_str,
        game_g2,
        ls_zero_dump,
        ok_nil_tc,
        res_nil_tc_type,
        game_nil_tc,
        sc_poisoned,
        bx_poisoned,
        br_poisoned,
        tc_poisoned,
        nil_game_closed,
        bad_gid_closed,
        proxy_poisoned,
        nodom_closed,
        wrap_closed,
    ) = verify_fn(obf_source, rel_path, g1, g2, target == "luau")

    if not ls_zero_dump:
        raise AssertionError(f"[{rel_path}] Stage-2 leaked code into loadstring!")
    if not sc_poisoned:
        raise AssertionError(f"[{rel_path}] Failed string.char anti-hook silent seed-poisoning test!")
    if not bx_poisoned:
        raise AssertionError(f"[{rel_path}] Failed bit32.bxor anti-hook silent seed-poisoning test!")
    if not br_poisoned:
        raise AssertionError(f"[{rel_path}] Failed buffer.readu8 anti-hook silent seed-poisoning test!")
    if not tc_poisoned:
        raise AssertionError(f"[{rel_path}] Failed table.concat anti-hook silent seed-poisoning test!")
    if target == "luau":
        if not nil_game_closed:
            raise AssertionError(f"[{rel_path}] Failed _G.game = nil fail-closed test!")
        if not bad_gid_closed:
            raise AssertionError(f"[{rel_path}] Failed wrong GameId fail-closed test!")
        if not proxy_poisoned:
            raise AssertionError(f"[{rel_path}] Failed _G.game table-proxy silent seed-poisoning test!")
        if not nodom_closed:
            raise AssertionError(f"[{rel_path}] Failed missing target-game DOM (offline GameId-only) fail-closed test!")
        if not wrap_closed:
            raise AssertionError(f"[{rel_path}] Failed same-line string.gsub wrapper fail-closed test!")

    if rel_path == "manifest.lua":
        if (
            not ok_g1 or res_type != "table"
            or not ok_g2 or res_g2_type != "table"
            or not ok_nil_tc or res_nil_tc_type != "table"
        ):
            raise AssertionError(
                f"[manifest.lua] Expected VM to return table on both GameIds, got g1=({ok_g1},{res_type}) g2=({ok_g2},{res_g2_type})"
            )
    elif rel_path.startswith("modules/") or rel_path in ("lib/ui.lua", "lib/config.lua"):
        if (
            not ok_g1 or res_type != "function"
            or not ok_g2 or res_g2_type != "function"
            or not ok_nil_tc or res_nil_tc_type != "function"
        ):
            raise AssertionError(
                f"[{rel_path}] Expected VM to return builder function on both GameIds, got g1=({ok_g1},{res_type}) g2=({ok_g2},{res_g2_type})"
            )
    else:
        g1_entered = game_g1 or (not ok_g1 and ("attempt to index" in res_str or "attempt to call" in res_str or "STAGE2_GAME_" in res_str))
        g2_entered = game_g2 or (not ok_g2 and ("attempt to index" in res_g2_str or "attempt to call" in res_g2_str or "STAGE2_GAME_" in res_g2_str))
        if not g1_entered or not g2_entered:
            raise AssertionError(
                f"[{rel_path}] Expected Stage-2 entry on both GameIds, got g1=({ok_g1},{res_str}) g2=({ok_g2},{res_g2_str})"
            )
        if not game_nil_tc and ok_nil_tc and res_nil_tc_type == "nil":
            raise AssertionError(f"[{rel_path}] Failed Stage-2 execution when table.concat = nil!")
        res_type = "vm_entered(luau)"

    return {
        "file": rel_path,
        "max_scope_locals": max_scope_locals,
        "clean_bytes": len(clean_source),
        "obf_bytes": len(obf_source),
        "return_type": res_type,
        "ast_stmts": stmts,
    }


def sync_to_workspace(repo_dir: str = REPO_DIR, rel_files: Optional[List[str]] = None) -> List[str]:
    synced: List[str] = []
    files = rel_files if rel_files is not None else get_target_files(repo_dir, monolith_only=True)
    try:
        for rel in files:
            src = os.path.join(repo_dir, rel)
            if not os.path.isfile(src):
                continue
            dst = os.path.join(WORKSPACE_DIR, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(src, dst)
            synced.append(rel)
    except PermissionError:
        print(f"      [WARN] Skipped workspace sync to {WORKSPACE_DIR} (sandbox write restriction).", flush=True)
    return synced


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Steph HUB Prometheus Vmify Polymorphic Luau Dual-VM Obfuscator v8.0"
    )
    parser.add_argument("--repo", default=REPO_DIR, help="Path to pet99bynhmt repository")
    parser.add_argument(
        "--target",
        choices=["luau", "lua51"],
        default="luau",
        help="Target VM runtime dialect (default: luau, zero getfenv/setfenv + native Luau buffer)",
    )
    parser.add_argument("--backup-only", action="store_true", help="Only back up unobfuscated source files")
    parser.add_argument("--restore", action="store_true", help="Restore unobfuscated source files into repo")
    parser.add_argument("--verify-only", action="store_true", help="Verify existing obfuscated files in repo")
    parser.add_argument("--no-workspace-sync", action="store_true", help="Skip copying obfuscated files to workspace")
    parser.add_argument("--seed", type=int, default=None, help="Optional deterministic base seed")
    parser.add_argument(
        "--bundle",
        dest="bundle",
        action="store_true",
        default=True,
        help="Bundle unobf/ modules via tools/bundler.py into standalone main.lua monolith (default: enabled)",
    )
    parser.add_argument(
        "--no-bundle",
        dest="bundle",
        action="store_false",
        help="Disable bundling main.lua into the monolith",
    )
    parser.add_argument(
        "--all-files",
        dest="monolith_only",
        action="store_false",
        default=True,
        help="Compile all 23 split files instead of single-file main.lua monolith (dev/testing)",
    )
    parser.add_argument(
        "--bundle-out",
        default=None,
        help="Optional extra output path for single-file bundled+obfuscated Luau script",
    )
    parser.add_argument(
        "--remote-key-url",
        default=None,
        help="Optional Cloudflare Worker URL returning a dynamic 32-bit key shard via game:HttpGet",
    )
    parser.add_argument(
        "--remote-key-shard",
        default=None,
        help="32-bit integer/hex shard returned by --remote-key-url (e.g. 0xA1B2C3D4)",
    )
    args = parser.parse_args()
    rem_shard = int(str(args.remote_key_shard), 0) if args.remote_key_shard is not None else 0

    t_start = time.time()

    if args.restore:
        restore_clean_sources(args.repo)
        return 0

    print("[1/4] Loading & backing up all 23 clean unobfuscated sources first...", flush=True)
    all_clean_sources = backup_and_load_clean_sources(args.repo, monolith_only=False)
    print(
        f"      Saved {len(all_clean_sources)} unobfuscated files to:\n"
        f"      - {WORKSPACE_SRC_DIR}\n"
        f"      - {UNOBF_EXTERNAL_DIR}\n"
        f"      - {UNOBF_LOCAL_DIR}",
        flush=True,
    )

    if args.backup_only:
        return 0

    bridge = PrometheusBridge()
    game_ids = load_target_game_ids(args.repo)

    if args.monolith_only and args.bundle:
        compile_inputs: Dict[str, str] = {"main.lua": all_clean_sources["main.lua"]}
    else:
        compile_inputs = dict(all_clean_sources)

    if args.bundle or args.bundle_out:
        tools_dir = os.path.join(args.repo, "tools")
        if tools_dir not in sys.path:
            sys.path.insert(0, tools_dir)
        from bundler import bundle_from_dir

        unobf_dir = os.path.join(args.repo, "unobf")
        bundled_main_src = bundle_from_dir(unobf_dir, entry="main")
        if args.bundle:
            compile_inputs["main.lua"] = bundled_main_src

        if args.bundle_out:
            bundle_seed = (args.seed + 99991) if args.seed is not None else None
            print(f"[BUNDLE] Compiling unified 23-module bundle (--target={args.target}) -> {args.bundle_out}...", flush=True)
            obf_bundle = compile_polymorphic_vm(
                bundled_main_src,
                "bundled_stephhub.lua",
                bridge,
                file_seed=bundle_seed,
                target=args.target,
                game_ids=game_ids,
                remote_key_url=args.remote_key_url,
                remote_key_shard=rem_shard,
            )
            os.makedirs(os.path.dirname(os.path.abspath(args.bundle_out)), exist_ok=True)
            with open(args.bundle_out, "w", encoding="utf-8", newline="\n") as f:
                f.write(obf_bundle)
            if not args.remote_key_url:
                rep_b = verify_obfuscated_file("bundled_stephhub.lua", bundled_main_src, obf_bundle, bridge, target=args.target)
                print(
                    f"      PASS bundled_stephhub.lua | max_loc={rep_b['max_scope_locals']:2d} (<55) | "
                    f"clean={rep_b['clean_bytes']:7d}B -> vm_v8.0={rep_b['obf_bytes']:7d}B | ret={rep_b['return_type']}",
                    flush=True,
                )

    if not args.verify_only:
        dist_tag = "Monolith-Only `main.lua` " if (args.monolith_only and args.bundle) else f"All {len(compile_inputs)} Files "
        print(
            f"[2/4] Compiling {dist_tag}with Dual-VM v8.0 (--target={args.target}: "
            f"Deep Game-DOM Key + Multi-Disp CFF + Lazy _rproto + 9 _hmode Clusters + Luau buffer + 24-LRU)...",
            flush=True,
        )
        for idx, (rel, src_to_compile) in enumerate(compile_inputs.items()):
            file_seed = (args.seed + idx * 7919) if args.seed is not None else None
            obf_src = compile_polymorphic_vm(
                src_to_compile,
                rel,
                bridge,
                file_seed=file_seed,
                target=args.target,
                game_ids=game_ids,
                remote_key_url=args.remote_key_url,
                remote_key_shard=rem_shard,
            )
            out_path = os.path.join(args.repo, rel)
            os.makedirs(os.path.dirname(out_path), exist_ok=True)
            with open(out_path, "w", encoding="utf-8", newline="\n") as f:
                f.write(obf_src)

    reports: List[Dict[str, object]] = []
    if not args.remote_key_url:
        print(
            f"[3/4] Verifying {len(compile_inputs)} obfuscated file(s) in Luau ({args.target}) + Deep Game-DOM + Anti-Hook + LuaU AST harness...",
            flush=True,
        )
        for rel, src_compiled in compile_inputs.items():
            obf_path = os.path.join(args.repo, rel)
            with open(obf_path, "r", encoding="utf-8") as f:
                obf_src = f.read()
            rep = verify_obfuscated_file(rel, src_compiled, obf_src, bridge, target=args.target)
            reports.append(rep)
            tag = "MONOLITH_V8" if (rel == "main.lua" and args.bundle) else "POLY_B85_V8"
            print(
                f"      PASS {rel:24s} | max_loc={rep['max_scope_locals']:2d} (<55) | "
                f"clean={rep['clean_bytes']:7d}B -> vm_v8.0={rep['obf_bytes']:7d}B | "
                f"mode={tag} | ret={rep['return_type']}",
                flush=True,
            )

    if not args.no_workspace_sync:
        print(f"[4/4] Syncing {len(compile_inputs)} verified obfuscated file(s) to {WORKSPACE_DIR}...", flush=True)
        sync_to_workspace(args.repo, list(compile_inputs.keys()))

    print(f"[DONE] Verified {len(reports)}/{len(compile_inputs)} v8.0 VM-obfuscated file(s) in {time.time() - t_start:.2f}s.", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
