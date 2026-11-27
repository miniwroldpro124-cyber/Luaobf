#!/usr/bin/env python3
"""
Steph HUB - v7.0 Comprehensive Luau Bundler, Game-Bound Key, S-Box & Dual-VM Verification Suite (`verify_v6_luau_obf.py`)
=========================================================================================================================
Audits all specification pillars across `README.md`, `tools/bundler.py`, `tools/Prometheus/src/prometheus/vm/*`,
`tools/prometheus_vm_obf.py`, and all 23 obfuscated `.lua` repository files (including the default `--bundle` monolith `main.lua`):

1. Section 1 — Bundler, Default `main.lua` Monolith & Public README
2. Section 2 — Payload Encryption (Shuffled Base85 + Unified Stream + Xorshift32 CFB)
3. Section 3 — Polymorphic Bootstrap, Single-Line Invariant & `--target=luau` AST
4. Section 4 — Anti-Pre-Hooking, Executor UNC/Chunkname Safety, Game-Bound F_P Key, Anti-Beautify,
               Zero `_ck` Algebra, Keyed S-Box `_op_perm`, Merged `_hmode` Clusters & Lazy `K`
"""

from __future__ import annotations

import argparse
import glob
import importlib.util
import math
import os
import re
import sys
import time
from collections import Counter
from typing import Dict, List, Optional, Set, Tuple

from lupa import lua51

THIS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_DIR = os.path.dirname(THIS_DIR)
UNOBF_DIR = os.path.join(REPO_DIR, "unobf")
UNOBF_EXTERNAL_DIR = r"C:\Users\LaptopAT\.gemini\antigravity\scratch\pet99bynhmt_unobf"
WORKSPACE_SRC_DIR = r"C:\Users\LaptopAT\AppData\Local\Real\workspace\stephhub-src"
PROM_SRC_DIR = os.path.join(REPO_DIR, "tools", "Prometheus", "src")


def load_target_game_ids(repo_dir: str = REPO_DIR) -> Tuple[int, int]:
    """
    Dynamically reads valid Universe `GameId`s from gitignored `unobf/main.lua`
    as `(ps99_gid, sae_gid)` without hardcoding literal GameId integers in `tools/*.py`.
    """
    candidates = [
        os.path.join(repo_dir, "unobf", "main.lua"),
        os.path.join(UNOBF_DIR, "main.lua"),
        os.path.join(UNOBF_EXTERNAL_DIR, "main.lua"),
        os.path.join(WORKSPACE_SRC_DIR, "main.lua"),
        os.path.join(WORKSPACE_SRC_DIR, "main.unobf.lua"),
    ]
    ps99_gid: Optional[int] = None
    sae_gid: Optional[int] = None
    found: List[int] = []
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
            if val not in found:
                found.append(val)
        if ps99_gid and sae_gid:
            return ps99_gid, sae_gid
        if len(found) >= 2:
            return found[0], found[1]
    raise RuntimeError("Could not parse target Universe GameIds from unobf/main.lua!")


_TARGET_GID_1, _TARGET_GID_2 = load_target_game_ids(REPO_DIR)


# =============================================================================
# Luau + C-Marked Roblox Runtime Environment in Lua 5.1 (`lupa`)
# =============================================================================
LUAU_ENV_BOOTSTRAP = (
    f"local _DEFAULT_GID_1 = {_TARGET_GID_1}\n"
    f"local _DEFAULT_GID_2 = {_TARGET_GID_2}\n"
    + r"""
local _REAL_DEBUG = debug
local _REAL_GETINFO = debug and debug.getinfo
local _REAL_DUMP = string.dump
local _REAL_OS = os
local _MOD32 = 4294967296
local _XOR8 = {}
for _i = 0, 255 do
    local _row = {}
    _XOR8[_i] = _row
    for _j = 0, 255 do
        local _r, _p, _a, _b = 0, 1, _i, _j
        while _a > 0 or _b > 0 do
            local _ra, _rb = _a % 2, _b % 2
            if _ra ~= _rb then _r = _r + _p end
            _a = (_a - _ra) / 2
            _b = (_b - _rb) / 2
            _p = _p * 2
        end
        _row[_j] = _r
    end
end
local _AND8 = {}
for _i = 0, 255 do
    local _row = {}
    _AND8[_i] = _row
    for _j = 0, 255 do
        _row[_j] = ((_i + _j) - _XOR8[_i][_j]) / 2
    end
end
local _POW2 = {}
for _k = 0, 31 do _POW2[_k] = 2 ^ _k end

local function install_luau_env(opts)
    opts = opts or {}
    _ENV = _G
    local orig_debug = _REAL_DEBUG
    local orig_getinfo = _REAL_GETINFO
    local orig_dump = _REAL_DUMP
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
    local orig_os_clock = (_REAL_OS and _REAL_OS.clock) or function() return 1.0 end

    local MOD32 = _MOD32
    local XOR8 = _XOR8
    local AND8 = _AND8
    local POW2 = _POW2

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
        for i = 1, n do
            r = bxor2(r, orig_select(i, ...))
        end
        return r
    end

    local b_band = function(a, b, ...)
        if b == nil then
            if a == nil then return 4294967295 end
            return orig_floor(a % MOD32)
        end
        local r = band2(a, b)
        local n = orig_select("#", ...)
        for i = 1, n do
            r = band2(r, orig_select(i, ...))
        end
        return r
    end

    local b_bor = function(a, b, ...)
        if b == nil then
            if a == nil then return 0 end
            return orig_floor(a % MOD32)
        end
        local r = bor2(a, b)
        local n = orig_select("#", ...)
        for i = 1, n do
            r = bor2(r, orig_select(i, ...))
        end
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

    local b_arshift = function(a, disp)
        a = orig_floor(a % MOD32)
        disp = orig_floor(disp)
        if disp < 0 then
            return b_lshift(a, -disp)
        end
        local sign = a >= 2147483648
        if disp >= 32 then
            return sign and 4294967295 or 0
        end
        local shifted = orig_floor(a / POW2[disp])
        if sign and disp > 0 then
            shifted = shifted + (MOD32 - POW2[32 - disp])
        end
        return shifted
    end

    local b_lrotate = function(a, disp)
        a = orig_floor(a % MOD32)
        disp = orig_floor(disp) % 32
        if disp == 0 then return a end
        return bor2(b_lshift(a, disp), b_rshift(a, 32 - disp))
    end

    local b_rrotate = function(a, disp)
        a = orig_floor(a % MOD32)
        disp = orig_floor(disp) % 32
        if disp == 0 then return a end
        return bor2(b_rshift(a, disp), b_lshift(a, 32 - disp))
    end

    local b_btest = function(...)
        return b_band(...) ~= 0
    end

    local b_extract = function(n, field, width)
        width = width or 1
        n = orig_floor(n % MOD32)
        return orig_floor(n / POW2[field]) % (2 ^ width)
    end

    local b_replace = function(n, v, field, width)
        width = width or 1
        local mask = ((2 ^ width) - 1) * POW2[field]
        n = orig_floor(n % MOD32)
        v = (orig_floor(v % (2 ^ width)) * POW2[field]) % MOD32
        return bor2(band2(n, 4294967295 - mask), v)
    end

    bit32 = {
        bxor = b_bxor,
        band = b_band,
        bor = b_bor,
        bnot = b_bnot,
        lshift = b_lshift,
        rshift = b_rshift,
        arshift = b_arshift,
        lrotate = b_lrotate,
        rrotate = b_rrotate,
        btest = b_btest,
        extract = b_extract,
        replace = b_replace,
    }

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
    if type(coroutine) == "table" then
        coroutine.isyieldable = c_isyieldable
    end

    local t_create = function(n, val)
        local out = {}
        if val ~= nil and type(n) == "number" and n > 0 then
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
        [b_bxor] = true, [b_band] = true, [b_bor] = true, [b_bnot] = true,
        [b_lshift] = true, [b_rshift] = true, [b_arshift] = true,
        [b_lrotate] = true, [b_rrotate] = true, [b_btest] = true,
        [b_extract] = true, [b_replace] = true,
        [buf_create] = true, [buf_len] = true,
        [buf_readu8] = true, [buf_writeu8] = true,
        [buf_readu32] = true, [buf_writeu32] = true,
        [c_isyieldable] = true,
        [t_create] = true,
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
    _G.os = { clock = orig_os_clock, time = (_REAL_OS and _REAL_OS.time) or function() return 1 end }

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

    local function make_rbx_env(gid, on_stage2_hit, custom_props)
        custom_props = custom_props or {}
        local no_dom = custom_props.no_dom == true
        local rs_kids = {}
        local ws_kids = {}

        if not no_dom then
            if gid == _DEFAULT_GID_1 then
                local lib_kids = {
                    Client = make_inst("Client", "Folder"),
                    Directory = make_inst("Directory", "ModuleScript"),
                }
                rs_kids.Library = make_inst("Library", "ModuleScript", lib_kids)
                rs_kids.Network = make_inst("Network", "Folder")
                rs_kids.__DIRECTORY = make_inst("__DIRECTORY", "Folder")
                ws_kids.__THINGS = make_inst("__THINGS", "Folder")
            elseif gid == _DEFAULT_GID_2 then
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
        local get_svc = function(self_gm, svc)
            if svc == "ReplicatedStorage" then return rs_obj end
            if custom_props.GetService then
                if on_stage2_hit then on_stage2_hit("GetService:" .. tostring(svc)) end
                return custom_props.GetService(self_gm, svc)
            end
            if on_stage2_hit then on_stage2_hit("GetService:" .. tostring(svc)) end
            error("STAGE2_GAME_SVC_" .. tostring(svc), 0)
        end
        local is_loaded = function() return true end
        local http_get = function(_, url)
            if custom_props.http_get_map and custom_props.http_get_map[url] ~= nil then
                return custom_props.http_get_map[url]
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
            if custom_props and custom_props[k] ~= nil then
                if on_stage2_hit then on_stage2_hit(k) end
                return custom_props[k]
            end
            if on_stage2_hit then on_stage2_hit(k) end
            error("STAGE2_GAME_" .. tostring(k), 0)
        end
        _G.workspace = ws
        _G.game = gm
        return gm, ws
    end

    if not opts.no_roblox then
        make_rbx_env(opts.game_id or _DEFAULT_GID_1, opts.on_stage2_hit, opts.game_props)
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
            s = "[C]"
            l = -1
            a = 0
            va = true
            n = (gi and gi.name) or ""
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

    return host_c_set, orig_debug, make_rbx_env, rbx_instances, buf_store
end
"""
)


def _read_unobf_file(repo_dir: str, rel: str) -> Optional[str]:
    for base in (os.path.join(repo_dir, "unobf"), UNOBF_EXTERNAL_DIR, WORKSPACE_SRC_DIR):
        p = os.path.join(base, rel)
        if os.path.isfile(p):
            try:
                with open(p, "r", encoding="utf-8") as f:
                    return f.read()
            except OSError:
                continue
    return None


def get_target_files(repo_dir: str = REPO_DIR) -> List[str]:
    targets = []
    for rel in (
        "main.lua",
        "Stehp-Hub.lua",
        "ps99_engine_v3.lua",
        "manifest.lua",
        "games/steal_an_egg.lua",
        "games/ps99.lua",
    ):
        if os.path.isfile(os.path.join(repo_dir, rel)):
            targets.append(rel)
    for pattern in ("lib/*.lua", "modules/*.lua"):
        for path in sorted(glob.glob(os.path.join(repo_dir, pattern))):
            rel = os.path.relpath(path, repo_dir).replace("\\", "/")
            if rel not in targets:
                targets.append(rel)
    return targets


def load_python_module(mod_name: str, file_path: str):
    spec = importlib.util.spec_from_file_location(mod_name, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not load module {mod_name} from {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    counts = Counter(data)
    ent = 0.0
    for c in counts.values():
        p = c / n
        ent -= p * math.log2(p)
    return ent


def max_autocorrelation(data: bytes, max_lag: int = 128) -> Tuple[float, int]:
    n = min(len(data), 32768)
    if n < max_lag * 4:
        max_lag = max(1, n // 4)
    arr = list(data[:n])
    mean = sum(arr) / n
    centered = [x - mean for x in arr]
    var = sum(x * x for x in centered)
    if var <= 1e-12:
        return 1.0, 1
    best_abs = 0.0
    best_lag = 1
    for lag in range(1, max_lag + 1):
        cov = 0.0
        limit = n - lag
        for i in range(limit):
            cov += centered[i] * centered[i + lag]
        r = abs(cov / var)
        if r > best_abs:
            best_abs = r
            best_lag = lag
    return best_abs, best_lag


def xorshift32_cfb_encrypt_ref(plaintext: bytes, seed: int) -> bytes:
    state = seed & 0xFFFFFFFF
    if state == 0:
        state = 0x6D2B79F5
    out = bytearray(len(plaintext))
    for i, p in enumerate(plaintext):
        state = (state ^ ((state << 13) & 0xFFFFFFFF)) & 0xFFFFFFFF
        state = (state ^ (state >> 17)) & 0xFFFFFFFF
        state = (state ^ ((state << 5) & 0xFFFFFFFF)) & 0xFFFFFFFF
        c = (p ^ state) & 0xFF
        out[i] = c
        state = (state * 1664525 + c + 1013904223) & 0xFFFFFFFF
    return bytes(out)


def xorshift32_cfb_decrypt_ref(ciphertext: bytes, seed: int) -> bytes:
    state = seed & 0xFFFFFFFF
    if state == 0:
        state = 0x6D2B79F5
    out = bytearray(len(ciphertext))
    for i, c in enumerate(ciphertext):
        state = (state ^ ((state << 13) & 0xFFFFFFFF)) & 0xFFFFFFFF
        state = (state ^ (state >> 17)) & 0xFFFFFFFF
        state = (state ^ ((state << 5) & 0xFFFFFFFF)) & 0xFFFFFFFF
        p = (c ^ state) & 0xFF
        out[i] = p
        state = (state * 1664525 + c + 1013904223) & 0xFFFFFFFF
    return bytes(out)


# =============================================================================
# SECTION 1: Bundler, Default `main.lua` Monolith & Public README
# =============================================================================
def verify_section1_bundler_and_readme(repo_dir: str, files: Dict[str, str], obf_mod) -> List[str]:
    errors: List[str] = []

    # 1A. README.md Audit
    readme_path = os.path.join(repo_dir, "README.md")
    if not os.path.isfile(readme_path):
        errors.append("[README] README.md does not exist")
    else:
        with open(readme_path, "r", encoding="utf-8") as f:
            readme = f.read()

        expected_snippet = (
            'loadstring(game:HttpGet("https://raw.githubusercontent.com/miniwroldpro124-cyber/pet99bynhmt/main/main.lua"))()'
        )
        if expected_snippet not in readme:
            errors.append("[README] Missing exact loadstring(game:HttpGet(...))() launch snippet")

        if "|" in readme:
            for req_hotkey in ("Steal an Egg", "RightShift", "RightControl", "Pet Simulator 99", "unload"):
                if req_hotkey not in readme:
                    errors.append(f"[README] Missing hotkey table entry: {req_hotkey!r}")

        forbidden_readme_terms = (
            "Repository layout",
            "lib/",
            "modules/",
            "ps99_engine_v3",
            "manifest.lua",
            "Stehp-Hub.lua",
            "steal_an_egg.lua",
            "ps99.lua",
            "tools/",
            "unobf",
            "Prometheus",
            "sponge",
            "Behavior",
            "version-check",
        )
        for bad in forbidden_readme_terms:
            if bad.lower() in readme.lower():
                errors.append(f"[README] Forbidden internal detail leaked in README.md: {bad!r}")

        bullet_lines = [
            ln.strip()
            for ln in readme.splitlines()
            if re.match(r"^\s*[-*+]\s+", ln)
        ]
        if bullet_lines:
            errors.append(f"[README] Found unexpected behavior bullet lines: {bullet_lines[:3]}")

    # 1A-2. Verify `main.lua` on disk IS the default `--bundle` 23-module monolith!
    main_disk = files.get("main.lua", "")
    if len(main_disk) < 250_000:
        errors.append(
            f"[DEFAULT-BUNDLE] Expected main.lua on disk to be the 23-module bundled monolith (>250KB), got {len(main_disk)}B!"
        )

    # 1B. Bundler (`tools/bundler.py`) Audit
    bundler_path = os.path.join(repo_dir, "tools", "bundler.py")
    if not os.path.isfile(bundler_path):
        errors.append("[BUNDLER] tools/bundler.py does not exist")
        return errors

    bundler = load_python_module("steph_bundler", bundler_path)
    try:
        bundler.run_self_test(src_dir=os.path.join(repo_dir, "unobf"))
    except Exception as exc:
        errors.append(f"[BUNDLER] bundler.py --self-test failed: {exc}")
        return errors

    full_bundle = bundler.bundle_from_dir(os.path.join(repo_dir, "unobf"), entry="main")
    if not full_bundle.startswith("local __modules = {\n"):
        errors.append("[BUNDLER] Output does not start with `local __modules = {`")
    if "\nlocal __cache = {}\n" not in full_bundle:
        errors.append("[BUNDLER] Output missing `local __cache = {}`")
    if "\nlocal function __require(" not in full_bundle:
        errors.append("[BUNDLER] Output missing `local function __require(...)`")
    if not full_bundle.rstrip().endswith('return __require("main")'):
        errors.append('[BUNDLER] Output does not end with `return __require("main")`')

    # 1C. End-to-End Bundled + Dual-VM v7.0 Obfuscated Execution Test
    synth_sources = {
        "lib/config.lua": (
            "_G.__v6_cfg_loads = (_G.__v6_cfg_loads or 0) + 1\n"
            "return { tag = 'v7_cfg', loads = _G.__v6_cfg_loads }\n"
        ),
        "lib/ui.lua": (
            'local cfg = require("lib/config")\n'
            "return function(x) return cfg.tag .. ':' .. tostring(x) end\n"
        ),
        "main.lua": (
            'local c1 = require("lib/config")\n'
            'local c2 = require("lib/config.lua")\n'
            'local ui = require("lib/ui")\n'
            "local rbxMod = require(_G.__v6_mock_modulescript)\n"
            "return {\n"
            "    same_cfg = (c1 == c2),\n"
            "    loads = _G.__v6_cfg_loads,\n"
            "    ui_out = ui(42),\n"
            "    rbx_out = rbxMod.SavedTag,\n"
            "    native_req_hits = _G.__v6_native_req_hits,\n"
            "}\n"
        ),
    }
    bundled_synth = bundler.bundle_sources(synth_sources, entry="main")

    try:
        bridge = obf_mod.PrometheusBridge()
        obf_bundled_synth = obf_mod.compile_polymorphic_vm(
            bundled_synth, "bundled_synth.lua", bridge, file_seed=777123, target="luau"
        )

        rt = lua51.LuaRuntime()
        exec_bundled = rt.eval(
            f"""
            (function()
                {LUAU_ENV_BOOTSTRAP}
                local host_c_set = install_luau_env()
                local native_req = function(inst)
                    _G.__v6_native_req_hits = (_G.__v6_native_req_hits or 0) + 1
                    if type(inst) == "table" and inst.ClassName == "ModuleScript" then
                        return {{ SavedTag = "RBX_OK:" .. tostring(inst.Name) }}
                    end
                    error("unexpected native require: " .. tostring(inst))
                end
                host_c_set[native_req] = true
                _G.require = native_req
                _G.__v6_mock_modulescript = {{ ClassName = "ModuleScript", Name = "Library.Client.Save" }}
                return function(code)
                    local fn, err = loadstring(code)
                    if not fn then return false, tostring(err) end
                    return pcall(fn)
                end
            end)()
            """
        )
        ok_b, res_b = exec_bundled(obf_bundled_synth)
        if not ok_b or res_b is None:
            errors.append(f"[BUNDLER+OBF] Bundled+obfuscated synthetic app failed execution: ok={ok_b}, res={res_b}")
        else:
            if not bool(res_b["same_cfg"]) or int(res_b["loads"]) != 1:
                errors.append(
                    f"[BUNDLER+OBF] Module caching broken after obfuscation: same={res_b['same_cfg']} loads={res_b['loads']}"
                )
            if str(res_b["ui_out"]) != "v7_cfg:42":
                errors.append(f"[BUNDLER+OBF] Unexpected cross-module output: {res_b['ui_out']}")
            if str(res_b["rbx_out"]) != "RBX_OK:Library.Client.Save" or int(res_b["native_req_hits"]) != 1:
                errors.append(
                    f"[BUNDLER+OBF] Native Roblox ModuleScript require passthrough broken: rbx={res_b['rbx_out']}"
                )

        # Verify on-disk `main.lua` monolith reaches Stage-2 `__require('main')` on BOTH target GameIds!
        rt_full = lua51.LuaRuntime()
        probe_full = rt_full.eval(
            f"""
            (function()
                {LUAU_ENV_BOOTSTRAP}
                local _, _, make_rbx_env = install_luau_env()
                return function(code, gid)
                    local game_touched = false
                    make_rbx_env(gid, function() game_touched = true end)
                    local fn, err = loadstring(code)
                    if not fn then return false, false, tostring(err) end
                    local ok, res = pcall(fn)
                    return ok, game_touched, tostring(res)
                end
            end)()
            """
        )
        for gid_idx, gid_val in enumerate((_TARGET_GID_1, _TARGET_GID_2), start=1):
            _, game_touched, err_msg = probe_full(main_disk, gid_val)
            if not game_touched:
                errors.append(
                    f"[BUNDLER+OBF] On-disk 23-module main.lua monolith did not reach Stage-2 on GameId #{gid_idx}! err={err_msg}"
                )
    except Exception as exc:
        errors.append(f"[BUNDLER+OBF] Exception during bundled obfuscation test: {exc}")

    return errors


# =============================================================================
# SECTION 2: Payload Encryption (Base85 + Unified Stream + Xorshift32 CFB)
# =============================================================================
LUA_STRING_RE = re.compile(r'"((?:\\.|[^"\\])*)"|\'((?:\\.|[^\'\\])*)\'')


def _unescape_lua_string_to_bytes(raw_lit: str) -> bytes:
    out = bytearray()
    i = 0
    n = len(raw_lit)
    while i < n:
        ch = raw_lit[i]
        if ch != "\\":
            out.extend(ch.encode("utf-8"))
            i += 1
        else:
            i += 1
            if i >= n:
                break
            esc = raw_lit[i]
            if esc == "n":
                out.append(10); i += 1
            elif esc == "r":
                out.append(13); i += 1
            elif esc == "t":
                out.append(9); i += 1
            elif esc == "a":
                out.append(7); i += 1
            elif esc == "b":
                out.append(8); i += 1
            elif esc == "f":
                out.append(12); i += 1
            elif esc == "v":
                out.append(11); i += 1
            elif esc in ("\\", '"', "'"):
                out.append(ord(esc)); i += 1
            elif esc == "z":
                i += 1
                while i < n and raw_lit[i] in " \t\r\n":
                    i += 1
            elif esc == "x" and i + 2 < n:
                out.append(int(raw_lit[i + 1 : i + 3], 16))
                i += 3
            elif esc.isdigit():
                j = i
                while j < n and j < i + 3 and raw_lit[j].isdigit():
                    j += 1
                out.append(int(raw_lit[i:j], 10) & 0xFF)
                i = j
            else:
                out.append(ord(esc) & 0xFF); i += 1
    return bytes(out)


def extract_string_literals(lua_src: str) -> List[bytes]:
    res: List[bytes] = []
    for m in LUA_STRING_RE.finditer(lua_src):
        body = m.group(1) if m.group(1) is not None else m.group(2)
        res.append(_unescape_lua_string_to_bytes(body))
    return res


def verify_section2_payload_encryption(repo_dir: str, files: Dict[str, str], obf_mod) -> List[str]:
    errors: List[str] = []

    max_val = 0xFFFFFFFF * 1664525 + 255 + 1013904223
    if max_val >= (1 << 53):
        errors.append(f"[CFB] IEEE-754 float64 precision bound violated: {max_val}")

    zero_plain = b"\x00" * 65536
    test_seed = 0x9E3779B9
    c_zero = xorshift32_cfb_encrypt_ref(zero_plain, test_seed)
    p_roundtrip = xorshift32_cfb_decrypt_ref(c_zero, test_seed)
    if p_roundtrip != zero_plain:
        errors.append("[CFB] Reference Xorshift32 + CFB roundtrip failed")

    ent_zero = shannon_entropy(c_zero)
    if ent_zero <= 7.8:
        errors.append(f"[CFB] Chosen-plaintext zero-stream entropy {ent_zero:.4f} <= 7.8 bits/byte")

    max_ac_zero, lag_zero = max_autocorrelation(c_zero, max_lag=128)
    if max_ac_zero > 0.05:
        errors.append(f"[CFB] Periodic autocorrelation spike {max_ac_zero:.4f} at lag={lag_zero}")

    for bit_pos in (0, 1, 7, 15, 24, 31):
        flipped_seed = test_seed ^ (1 << bit_pos)
        dec_wrong = xorshift32_cfb_decrypt_ref(c_zero, flipped_seed)
        changed_bytes = sum(1 for a, b in zip(zero_plain, dec_wrong) if a != b)
        ratio = changed_bytes / len(zero_plain)
        if ratio < 0.99:
            errors.append(
                f"[CFB] 1-bit seed flip at bit {bit_pos} only changed {ratio * 100:.2f}% of downstream bytes (< 99%)"
            )

    obf_py_path = os.path.join(repo_dir, "tools", "prometheus_vm_obf.py")
    with open(obf_py_path, "r", encoding="utf-8") as f:
        obf_py_src = f.read()

    if "1664525" not in obf_py_src or "1013904223" not in obf_py_src:
        errors.append("[CFB] Xorshift32+CFB constants (1664525, 1013904223) missing from tools/prometheus_vm_obf.py!")
    if "SAFE_B64_POOL" in obf_py_src or "custom_b64_encode_with_prexor" in obf_py_src:
        errors.append("[BASE85] Legacy padded Base64 still in prometheus_vm_obf.py!")

    for rel, src in files.items():
        lits = extract_string_literals(src)
        long_lits = [b for b in lits if len(b) >= 64]
        if not long_lits:
            errors.append(f"[{rel}] No Base85 payload string literals (>=64B) found!")
            continue

        combined_b85 = b"".join(long_lits)
        unique_chars = set(combined_b85)
        if len(combined_b85) >= 600 and not (70 <= len(unique_chars) <= 85):
            errors.append(
                f"[{rel}] Expected Base85 payload to use ~85 printable chars (70..85 unique), got {len(unique_chars)}"
            )
        b85_stream_slices = [
            b for b in lits if len(b) >= 32 and all(32 <= x <= 126 for x in b) and not (len(b) == 85 and len(set(b)) == 85)
        ]
        if len(b85_stream_slices) >= 4:
            tail2 = [sl[-2:] for sl in b85_stream_slices if len(sl) >= 2]
            if len(tail2) >= 4 and len(set(tail2)) == 1:
                errors.append(f"[{rel}] All payload slices end with identical 2-char padding tail {tail2[0]!r}!")

    try:
        bridge = obf_mod.PrometheusBridge()
        engine_clean = _read_unobf_file(repo_dir, "ps99_engine_v3.lua") or _read_unobf_file(repo_dir, "main.lua") or ""
        manifest_clean = _read_unobf_file(repo_dir, "manifest.lua") or "return { Version = '8.0', Name = 'Steph HUB' }\n"

        obf_m1 = obf_mod.compile_polymorphic_vm(manifest_clean, "manifest.lua", bridge, file_seed=1010101, target="luau")
        obf_m2 = obf_mod.compile_polymorphic_vm(manifest_clean, "manifest.lua", bridge, file_seed=2020202, target="luau")
        if obf_m1 == obf_m2:
            errors.append("[BASE85] Two builds with different seeds produced identical output!")

        lits_m1 = [b for b in extract_string_literals(obf_m1) if len(b) >= 40]
        lits_m2 = [b for b in extract_string_literals(obf_m2) if len(b) >= 40]
        if set(lits_m1) & set(lits_m2):
            errors.append("[BASE85] Two builds with different seeds shared identical payload ciphertext literals!")

        sample_plain = engine_clean.encode("utf-8")
        sample_cipher = obf_mod.encrypt_xorshift32_cfb(sample_plain, 0x13579BDF)
        ent_real = shannon_entropy(sample_cipher)
        if ent_real <= 7.8:
            errors.append(f"[CFB] Real module ciphertext entropy {ent_real:.4f} <= 7.8 bits/byte")
        ac_real, lag_r = max_autocorrelation(sample_cipher, 128)
        if ac_real > 0.05:
            errors.append(f"[CFB] Real module ciphertext autocorrelation spike {ac_real:.4f} at lag {lag_r}")
        dec_flipped = obf_mod.decrypt_xorshift32_cfb(sample_cipher, 0x13579BDF ^ 1)
        diff_ratio = sum(1 for a, b in zip(sample_plain, dec_flipped) if a != b) / len(sample_plain)
        if diff_ratio < 0.99:
            errors.append(f"[CFB] obf_mod decryptor 1-bit seed flip changed only {diff_ratio * 100:.2f}%")

        eng_obf = files.get("ps99_engine_v3.lua") or files.get("main.lua", "")
        eng_slices = [
            b for b in extract_string_literals(eng_obf)
            if len(b) >= 64 and all(32 <= x <= 126 for x in b) and not (len(b) == 85 and len(set(b)) == 85)
        ]
        if eng_slices:
            joined_eng_b85 = b"".join(eng_slices)
            if len(set(joined_eng_b85)) != 85:
                errors.append(f"[BASE85] Monolith Base85 payload alphabet has {len(set(joined_eng_b85))} unique chars!")
            else:
                b85_char_ent = shannon_entropy(joined_eng_b85)
                if b85_char_ent < 6.35:
                    errors.append(f"[BASE85] Monolith Base85 char entropy {b85_char_ent:.4f} < 6.35")
                ac_b85, lag_b85 = max_autocorrelation(joined_eng_b85, 128)
                if ac_b85 > 0.05:
                    errors.append(f"[BASE85] Periodic autocorrelation spike {ac_b85:.4f} at lag={lag_b85}")
    except Exception as exc:
        errors.append(f"[SECTION 2] Unexpected error in encryption verification: {exc}")

    return errors


# =============================================================================
# SECTION 3: Polymorphic Bootstrap, Single-Line Invariant & `--target=luau`
# =============================================================================
LUA51_XOR_FALLBACK_RE = re.compile(r"for\s+[A-Za-z_][A-Za-z0-9_]*\s*=\s*0\s*,\s*15\s+do")
FIXED_HEADER_PREAMBLE_RE = re.compile(r"^return\s*\(\s*function\s*\(\s*\.\.\.\s*\)\s*local\s+[^=]+=type\s*,\s*pcall")


def verify_section3_polymorphic_bootstrap(repo_dir: str, files: Dict[str, str], obf_mod) -> List[str]:
    errors: List[str] = []

    escaped_prom = PROM_SRC_DIR.replace("\\", "\\\\")
    ast_rt = lua51.LuaRuntime()
    inspect_ast_fn = ast_rt.eval(
        f"""
        (function()
            arg = {{}}
            package.path = "{escaped_prom}\\\\?.lua;" .. package.path
            local Prometheus = require("prometheus")
            local Parser = require("prometheus.parser")
            Prometheus.Logger.logLevel = Prometheus.Logger.LogLevel.Error

            local function exprSig(e)
                if not e then return "nil" end
                if e.kind == "IndexExpression" then
                    return exprSig(e.base) .. "." .. exprSig(e.index)
                elseif e.kind == "StringExpression" then
                    return tostring(e.value)
                elseif e.kind == "NumberExpression" then
                    return "num:" .. tostring(e.value)
                elseif e.kind == "VariableExpression" or e.kind == "GlobalVariableExpression" then
                    if e.scope and e.scope.variables and e.id then
                        return tostring(e.scope.variables[e.id] or e.kind)
                    end
                    return tostring(e.kind)
                elseif e.kind == "AndExpression" then
                    return "(" .. exprSig(e.lhs) .. "&&" .. exprSig(e.rhs) .. ")"
                elseif e.kind == "OrExpression" then
                    return "(" .. exprSig(e.lhs) .. "||" .. exprSig(e.rhs) .. ")"
                else
                    return tostring(e.kind)
                end
            end

            return function(code, label)
                local ast = Parser:new({{ LuaVersion = "LuaU" }}):parse(code, label)
                local stmts = ast.body.statements
                if #stmts ~= 1 or stmts[1].kind ~= "ReturnStatement" then
                    return {{ ok = false, err = "Root chunk must be a single ReturnStatement, got " .. tostring(#stmts) }}
                end
                local ret = stmts[1]
                if not ret.args or #ret.args ~= 1 or ret.args[1].kind ~= "FunctionCallExpression" then
                    return {{ ok = false, err = "ReturnStatement must wrap outer IIFE FunctionCallExpression" }}
                end
                local call = ret.args[1]
                local fn = call.base
                if not fn or fn.kind ~= "FunctionLiteralExpression" then
                    return {{ ok = false, err = "Outer call base must be FunctionLiteralExpression" }}
                end

                local param_count = #(fn.args or {{}})
                local call_arg_sigs = {{}}
                for i, a in ipairs(call.args or {{}}) do
                    call_arg_sigs[i] = exprSig(a)
                end

                local body_stmts = fn.body.statements or {{}}
                local first_kinds = {{}}
                for i = 1, math.min(#body_stmts, 5) do
                    first_kinds[i] = body_stmts[i].kind
                end

                local while_pos = nil
                local state_consts = {{}}
                for i, s in ipairs(body_stmts) do
                    if s.kind == "WhileStatement" then
                        while_pos = i
                        local ws = s.body and s.body.statements or {{}}
                        for _, inner in ipairs(ws) do
                            if inner.kind == "IfStatement" then
                                if inner.condition and inner.condition.rhs then
                                    state_consts[#state_consts + 1] = exprSig(inner.condition.rhs)
                                end
                                for _, eif in ipairs(inner.elseifs or {{}}) do
                                    if eif.condition and eif.condition.rhs then
                                        state_consts[#state_consts + 1] = exprSig(eif.condition.rhs)
                                    end
                                end
                            end
                        end
                        break
                    end
                end

                return {{
                    ok = true,
                    param_count = param_count,
                    call_arg_count = #(call.args or {{}}),
                    call_arg_sig = table.concat(call_arg_sigs, "|"),
                    while_pos = while_pos or -1,
                    state_sig = table.concat(state_consts, "|"),
                    first_kinds = table.concat(first_kinds, ","),
                }}
            end
        end)()
        """
    )

    for rel, src in files.items():
        if "\n" in src.strip() or "\r" in src.strip():
            errors.append(f"[{rel}] Output is NOT strictly 1 single line (`linedefined == 1` invariant violated)!")

        src_code_only = re.sub(r'"[^"]*"', '""', src)
        if LUA51_XOR_FALLBACK_RE.search(src_code_only) or "%16][" in src_code_only or "-%16)/16" in src_code_only or "/16;" in src_code_only:
            errors.append(f"[{rel}] Lua 5.1 16x16 XOR bitwise fallback loop still present in --target=luau output!")

        if FIXED_HEADER_PREAMBLE_RE.search(src.strip()):
            errors.append(f"[{rel}] Legacy fixed preamble still present!")

        if not src.lstrip().startswith("return(function(") and not src.lstrip().startswith("return (function("):
            errors.append(f"[{rel}] Outer bootstrap does not start with `return(function(...)`")

        rep = inspect_ast_fn(src, rel)
        if not rep["ok"]:
            errors.append(f"[{rel}] AST bootstrap failure: {rep['err']}")
            continue

        if int(rep["param_count"]) < 10 or int(rep["call_arg_count"]) < 10:
            errors.append(f"[{rel}] Expected >=10 outer IIFE params, got {rep['param_count']}")

        wpos = int(rep["while_pos"])
        if wpos < 1 or wpos > 3:
            errors.append(f"[{rel}] Expected CFF while loop at stmt 1..3, got {wpos}")

        if "bit32" not in str(rep["call_arg_sig"]):
            errors.append(f"[{rel}] Expected native Luau `bit32.*` in outer IIFE call args")
        if "buffer" not in str(rep["call_arg_sig"]):
            errors.append(f"[{rel}] Expected native Luau `buffer.*` in outer IIFE call args")
        if "getfenv" in src_code_only or "setfenv" in src_code_only:
            errors.append(f"[{rel}] Forbidden `getfenv`/`setfenv` present in --target=luau output (breaks Luau fastcalls)!")
        if "_ENV" not in src_code_only:
            errors.append(f"[{rel}] Expected direct `_ENV` binding in --target=luau output!")

    try:
        bridge = obf_mod.PrometheusBridge()
        manifest_clean = _read_unobf_file(repo_dir, "manifest.lua") or "return { Version = '8.0', Name = 'Steph HUB' }\n"

        b1 = obf_mod.compile_polymorphic_vm(manifest_clean, "manifest.lua", bridge, file_seed=31337, target="luau")
        b2 = obf_mod.compile_polymorphic_vm(manifest_clean, "manifest.lua", bridge, file_seed=90001, target="luau")
        r1 = inspect_ast_fn(b1, "manifest_s1.lua")
        r2 = inspect_ast_fn(b2, "manifest_s2.lua")
        if r1["ok"] and r2["ok"]:
            if str(r1["call_arg_sig"]) == str(r2["call_arg_sig"]):
                errors.append("[BOOTSTRAP] Outer IIFE argument order did NOT change across seeds!")
            if str(r1["state_sig"]) == str(r2["state_sig"]):
                errors.append("[BOOTSTRAP] Outer CFF state constants did NOT change across seeds!")
    except Exception as exc:
        errors.append(f"[BOOTSTRAP] Cross-seed AST comparison failed: {exc}")

    return errors


# =============================================================================
# SECTION 4: v7.0 Anti-Hook, Executor Safety, Game-Bound F_P Key, Anti-Beautify,
#            Keyed S-Box `_op_perm`, Merged `_hmode` Clusters & Lazy `K`
# =============================================================================
def _beautify_stage1(vm_code: str) -> str:
    # Insert newlines across the first 40 semicolons (inside Stage-1 bootstrap/probe)
    return vm_code.replace(";", ";\n", 40)


def _beautify_stage2_only(vm_code: str) -> str:
    # `branch_unpack_s1` sits in the back half of `vm_code` and embeds `=function(<9 params>,...)`.
    # Insert newlines ONLY in the final 30% of the single-line string (deep inside Stage-2 `_rproto`/`_invoke_hid`/`loop`),
    # leaving Stage-1 `branch_probe` (`s3 == 1`, `u1 == 1`) 100% untouched on line 1!
    cut = int(len(vm_code) * 0.70)
    head = vm_code[:cut]
    tail = vm_code[cut:]
    tail_beautified = re.sub(r"\bend\b", "end\n", tail, count=35)
    if "\n" not in tail_beautified:
        tail_beautified = tail.replace(";", ";\n", 35)
    return head + tail_beautified


def verify_section4_antihook_lazy_polymorphism(repo_dir: str, files: Dict[str, str], obf_mod) -> List[str]:
    errors: List[str] = []

    # 4.0 Verify zero hardcoded target GameId literals in tools/*.py!
    gid_strs = (str(_TARGET_GID_1), str(_TARGET_GID_2))
    for tool_rel in (
        "tools/prometheus_vm_obf.py",
        "tools/verify_v5_sponge.py",
        "tools/verify_gc_and_upvalues.py",
        "tools/verify_v6_luau_obf.py",
    ):
        tp = os.path.join(repo_dir, tool_rel)
        if os.path.isfile(tp):
            with open(tp, "r", encoding="utf-8") as f:
                tsrc = f.read()
            for gs in gid_strs:
                if gs in tsrc:
                    errors.append(f"[NO-HARDCODE-GID] Hardcoded GameId {gs} found in {tool_rel}!")

    # Verify zero `_ck` dispatch algebra in `prometheus_vm_obf.py`!
    with open(os.path.join(repo_dir, "tools", "prometheus_vm_obf.py"), "r", encoding="utf-8") as f:
        obf_py_src = f.read()
    for bad_ck in ("_bxor(_ck,", "(_ck +", "(_ck -", "local _ck ="):
        if bad_ck in obf_py_src:
            errors.append(f"[NO-CK-ALGEBRA] Legacy `{bad_ck}` dispatch algebra still present in prometheus_vm_obf.py!")

    forbidden_diag = (
        "Detected",
        "hook detected",
        "tamper",
        "VM integrity",
        "unknown VM opcode",
    )
    for rel, src in files.items():
        for diag in forbidden_diag:
            if diag.lower() in src.lower():
                errors.append(f"[{rel}] Forbidden diagnostic string {diag!r} found in generated source!")

    rt = lua51.LuaRuntime()
    hook_harness = rt.eval(
        f"""
        (function()
            {LUAU_ENV_BOOTSTRAP}

            return function(vm_code, label, hook_mode)
                local host_c_set, _, make_rbx_env = install_luau_env()
                local orig_char = string.char
                local orig_gsub = string.gsub
                local orig_bxor = bit32.bxor
                local orig_bru8 = buffer.readu8
                local orig_pcall = pcall
                local orig_concat = table.concat
                local orig_loadstring = loadstring

                local leaked_plain = false
                local max_concat_len = 0
                local game_touched = false

                local function check_leak(s)
                    if type(s) == "string" and #s >= 6 then
                        if string.find(s, "Steal an Egg", 1, true)
                           or string.find(s, "Pet Sim 99", 1, true)
                           or string.find(s, "MainFarm", 1, true)
                           or string.find(s, "ReplicatedStorage", 1, true)
                           or string.find(s, "modules/farm.lua", 1, true)
                           or string.find(s, "Coins Flag", 1, true) then
                            leaked_plain = true
                        end
                    end
                end

                make_rbx_env(_DEFAULT_GID_1, function() game_touched = true end)

                local fn, comp_err
                if hook_mode == "no_chunkname" then
                    fn, comp_err = orig_loadstring(vm_code)
                elseif hook_mode == "empty_short_src" then
                    fn, comp_err = orig_loadstring(vm_code, "=")
                else
                    fn, comp_err = orig_loadstring(vm_code, "=" .. label)
                end
                if not fn then
                    return false, "compile_error", tostring(comp_err), false, false, 0
                end

                if hook_mode == "second_game_id" then
                    make_rbx_env(_DEFAULT_GID_2, function() game_touched = true end)
                elseif hook_mode == "nil_game" then
                    _G.game = nil
                elseif hook_mode == "wrong_game_id_zero" then
                    make_rbx_env(0, function() game_touched = true end)
                elseif hook_mode == "wrong_game_id_other" then
                    make_rbx_env(123456, function() game_touched = true end)
                elseif hook_mode == "missing_game_dom" then
                    make_rbx_env(_DEFAULT_GID_1, function() game_touched = true end, {{ no_dom = true }})
                elseif hook_mode == "hook_buffer_readu8" then
                    buffer.readu8 = function(u, o) return orig_bru8(u, o) end
                elseif hook_mode == "hook_string_gsub" then
                    string.gsub = function(...) return orig_gsub(...) end
                elseif hook_mode == "unc_lua_shims" then
                    _G.getconstants = function() return {{}} end
                    _G.getupvalues = function() return {{}} end
                    _G.getprotos = function() return {{}} end
                    _G.getupvalue = function() return nil end
                    _G.setupvalue = function() end
                    _G.iscclosure = function() return true end
                    _G.islclosure = function() return false end
                    _G.ishooked = function() return false end
                    _G.isfunctionhooked = function() return false end
                    loadstring = function(s, c)
                        check_leak(s)
                        return orig_loadstring(s, c or "=unc_ls")
                    end
                elseif hook_mode == "hook_string_char" then
                    string.char = function(...)
                        local s = orig_char(...)
                        check_leak(s)
                        return s
                    end
                elseif hook_mode == "hook_bit32_bxor" then
                    bit32.bxor = function(a, b, ...)
                        return orig_bxor(a, b, ...)
                    end
                elseif hook_mode == "hook_pcall" then
                    pcall = function(f, ...)
                        return orig_pcall(f, ...)
                    end
                elseif hook_mode == "hook_table_concat" then
                    table.concat = function(t, ...)
                        local s = orig_concat(t, ...)
                        check_leak(s)
                        return s
                    end
                elseif hook_mode == "spy_c_table_concat" then
                    local c_spy_concat = function(t, ...)
                        local s = orig_concat(t, ...)
                        if type(s) == "string" and #s > max_concat_len then
                            max_concat_len = #s
                        end
                        return s
                    end
                    host_c_set[c_spy_concat] = true
                    table.concat = c_spy_concat
                elseif hook_mode == "nil_table_concat" then
                    table.concat = nil
                end

                local ok, res = orig_pcall(fn)

                if (hook_mode == "spy_c_table_concat" or hook_mode == "nil_table_concat") and ok and type(res) == "function" then
                    local dummy = setmetatable({{}}, {{
                        __index = function() return function() return dummy end end,
                        __call = function() return dummy end,
                    }})
                    orig_pcall(res, dummy, dummy)
                end

                string.char = orig_char
                string.gsub = orig_gsub
                bit32.bxor = orig_bxor
                buffer.readu8 = orig_bru8
                pcall = orig_pcall
                table.concat = orig_concat
                loadstring = orig_loadstring
                _G.getconstants, _G.getupvalues, _G.getprotos = nil, nil, nil
                _G.getupvalue, _G.setupvalue = nil, nil
                _G.iscclosure, _G.islclosure, _G.ishooked, _G.isfunctionhooked = nil, nil, nil, nil
                _G.game = nil

                return ok, type(res), tostring(res), leaked_plain, game_touched, max_concat_len
            end
        end)()
        """
    )

    def assert_valid_exec(tag: str, rel: str, ok: bool, rtype: str, rstr: str, game_touched: bool) -> None:
        s2_entered = (
            bool(game_touched)
            or (not ok and ("attempt to index" in rstr or "STAGE2_GAME_" in rstr))
            or (tag == "NIL-CONCAT" and rel == "games/steal_an_egg.lua" and not ok and "attempt to call" in rstr)
        )
        if rel == "manifest.lua" and (not ok or rtype != "table"):
            errors.append(f"[{tag}] [{rel}] Expected table, got ok={ok} type={rtype} ({rstr})")
        elif (rel.startswith("modules/") or rel in ("lib/ui.lua", "lib/config.lua")) and (not ok or rtype != "function"):
            errors.append(f"[{tag}] [{rel}] Expected function, got ok={ok} type={rtype} ({rstr})")
        elif rel in ("main.lua", "Stehp-Hub.lua", "ps99_engine_v3.lua", "games/steal_an_egg.lua") and not s2_entered:
            errors.append(f"[{tag}] [{rel}] Did not enter Stage-2 game logic: ok={ok} ({rstr})")

    def assert_failed_closed(tag: str, rel: str, ok: bool, rtype: str, rstr: str, leaked: bool, game_touched: bool) -> None:
        if leaked:
            errors.append(f"[{tag}] [{rel}] Plaintext string leaked during tamper/negative test!")
        if game_touched:
            errors.append(f"[{tag}] [{rel}] Stage-2 payload executed and touched game despite invalid env/tamper!")
        if rel == "manifest.lua" and ok and rtype == "table":
            errors.append(f"[{tag}] [manifest.lua] Decrypted manifest table despite invalid env/tamper!")
        if (rel == "lib/config.lua" or rel.startswith("modules/")) and ok and rtype == "function":
            errors.append(f"[{tag}] [{rel}] Returned Stage-2 builder function despite invalid env/tamper!")
        if ok and rtype != "nil":
            errors.append(f"[{tag}] [{rel}] Expected nil return on fail-closed, got {rtype} ({rstr})")
        if not ok and ("detected" in rstr.lower() or "hook" in rstr.lower() or "tamper" in rstr.lower()):
            errors.append(f"[{tag}] [{rel}] Non-silent diagnostic error thrown: {rstr}")

    test_files: Dict[str, str] = dict(files)
    synth_bridge = None
    for req_rel in ("manifest.lua", "lib/config.lua", "modules/farm.lua", "games/steal_an_egg.lua"):
        if req_rel not in test_files:
            clean_s = _read_unobf_file(repo_dir, req_rel)
            if clean_s is not None:
                if synth_bridge is None:
                    synth_bridge = obf_mod.PrometheusBridge()
                test_files[req_rel] = obf_mod.compile_polymorphic_vm(
                    clean_s, req_rel, synth_bridge, file_seed=424242 + len(req_rel) * 97, target="luau"
                )

    audit_targets = [
        rel for rel in ("manifest.lua", "lib/config.lua", "modules/farm.lua", "main.lua", "games/steal_an_egg.lua")
        if rel in test_files
    ]

    # 4A. Core C-primitive + buffer + frame-4 string.gsub Lua wrapper hooks MUST poison silently
    for hmode in (
        "hook_string_char",
        "hook_bit32_bxor",
        "hook_buffer_readu8",
        "hook_pcall",
        "hook_string_gsub",
        "hook_table_concat",
    ):
        for rel in audit_targets:
            ok, rtype, rstr, leaked, game_touched, _ = hook_harness(test_files[rel], rel, hmode)
            assert_failed_closed(f"ANTI-HOOK:{hmode}", rel, ok, rtype, rstr, bool(leaked), bool(game_touched))

    # 4B. Game-bound + Deep Target-Game DOM negative tests MUST fail closed!
    for neg_mode in ("nil_game", "wrong_game_id_zero", "wrong_game_id_other", "missing_game_dom"):
        for rel in audit_targets:
            ok, rtype, rstr, leaked, game_touched, _ = hook_harness(test_files[rel], rel, neg_mode)
            assert_failed_closed(f"GAME-BOUND:{neg_mode}", rel, ok, rtype, rstr, bool(leaked), bool(game_touched))

    # 4B-2. Optional Remote 32-Bit Key Shard (`--remote-key-url` / `--remote-key-shard` + `tools/cf_key_worker.js`)
    cf_worker_path = os.path.join(repo_dir, "tools", "cf_key_worker.js")
    if not os.path.isfile(cf_worker_path):
        errors.append("[REMOTE-KEY] Missing Cloudflare Worker template tools/cf_key_worker.js!")
    else:
        try:
            if synth_bridge is None:
                synth_bridge = obf_mod.PrometheusBridge()
            m_clean = _read_unobf_file(repo_dir, "manifest.lua") or "return { Version = '8.0' }\n"
            rem_url = "https://steph-key.example.workers.dev/k?t=v8test"
            rem_shard = 0xA5C391E7
            obf_rem = obf_mod.compile_polymorphic_vm(
                m_clean,
                "manifest.lua",
                synth_bridge,
                file_seed=808080,
                target="luau",
                remote_key_url=rem_url,
                remote_key_shard=rem_shard,
            )
            if rem_url in obf_rem or "workers.dev" in obf_rem:
                errors.append("[REMOTE-KEY] Remote key URL leaked in plaintext inside obfuscated output!")
            rem_rt = lua51.LuaRuntime()
            rem_runner = rem_rt.eval(
                f"""
                (function()
                    {LUAU_ENV_BOOTSTRAP}
                    local _, _, make_rbx_env = install_luau_env()
                    return function(code, resp_str)
                        local map = resp_str and {{ ["{rem_url}"] = resp_str }} or {{}}
                        make_rbx_env(_DEFAULT_GID_1, nil, {{ http_get_map = map }})
                        local fn = assert(loadstring(code))
                        local ok, res = pcall(fn)
                        return ok, type(res)
                    end
                end)()
                """
            )
            ok_bad_sh, t_bad_sh = rem_runner(obf_rem, "0x19F3A7C1")
            if ok_bad_sh and t_bad_sh == "table":
                errors.append("[REMOTE-KEY] Wrong remote key shard unexpectedly unlocked manifest.lua!")
            ok_good_sh, t_good_sh = rem_runner(obf_rem, "0xA5C391E7")
            if not ok_good_sh or t_good_sh != "table":
                errors.append(f"[REMOTE-KEY] Valid remote key shard failed to unlock manifest.lua: ({ok_good_sh}, {t_good_sh})")
        except Exception as exc:
            errors.append(f"[REMOTE-KEY] Exception testing optional remote key shard: {exc}")

    # 4C. Executor compatibility positive tests:
    for pos_mode in ("no_chunkname", "empty_short_src", "unc_lua_shims", "second_game_id"):
        for rel in audit_targets:
            ok, rtype, rstr, leaked, game_touched, _ = hook_harness(test_files[rel], rel, pos_mode)
            if leaked:
                errors.append(f"[{pos_mode}] [{rel}] Unexpected leak flagged in loadstring shim!")
            assert_valid_exec(f"EXEC-SAFE:{pos_mode}", rel, bool(ok), str(rtype), str(rstr), bool(game_touched))

    # 4D. Multi-Point Anti-Beautify Tests (Stage-1 beautify AND Stage-2-only beautify!)
    for rel in ("main.lua", "manifest.lua", "lib/config.lua", "modules/farm.lua", "games/steal_an_egg.lua"):
        if rel not in test_files:
            continue
        s1_beau = _beautify_stage1(test_files[rel])
        ok1, rt1, rs1, lk1, gt1, _ = hook_harness(s1_beau, rel, "no_chunkname")
        assert_failed_closed("ANTI-BEAUTIFY:STAGE1", rel, bool(ok1), str(rt1), str(rs1), bool(lk1), bool(gt1))

        s2_beau = _beautify_stage2_only(test_files[rel])
        ok2, rt2, rs2, lk2, gt2, _ = hook_harness(s2_beau, rel, "no_chunkname")
        assert_failed_closed("ANTI-BEAUTIFY:STAGE2-ONLY", rel, bool(ok2), str(rt2), str(rs2), bool(lk2), bool(gt2))

    # 4E. Zero `table.concat` reliance across all audited modules + monolith
    for rel, src in test_files.items():
        ok_spy, rtype_spy, rstr_spy, _, game_spy, max_tc_len = hook_harness(src, rel, "spy_c_table_concat")
        tc_limit = 96 if rel in ("games/ps99.lua", "games/steal_an_egg.lua", "main.lua", "Stehp-Hub.lua") else 64
        if int(max_tc_len) > tc_limit:
            errors.append(
                f"[NO-CONCAT] [{rel}] table.concat received a {max_tc_len}-byte string (> {tc_limit}B)!"
            )
        assert_valid_exec("SPY-CONCAT", rel, bool(ok_spy), str(rtype_spy), str(rstr_spy), bool(game_spy))

        ok_nil, rtype_nil, rstr_nil, _, game_nil, _ = hook_harness(src, rel, "nil_table_concat")
        assert_valid_exec("NIL-CONCAT", rel, bool(ok_nil), str(rtype_nil), str(rstr_nil), bool(game_nil))

    # 4F. Lazy Constant Decryption Audit (`modules/farm.lua`)
    lazy_rt = lua51.LuaRuntime()
    lazy_check_fn = lazy_rt.eval(
        f"""
        (function()
            {LUAU_ENV_BOOTSTRAP}
            return function(vm_code, label, target_secret)
                local _, orig_dbg = install_luau_env()
                local gmt = orig_dbg.getmetatable
                local getupv = orig_dbg.getupvalue
                local getinfo = orig_dbg.getinfo
                local getreg = orig_dbg.getregistry

                local fn, err = loadstring(vm_code)
                if not fn then return false, "loadstring: " .. tostring(err) end
                local ok, res = pcall(fn)
                if not ok or type(res) ~= "function" then
                    return false, "expected builder function, got " .. tostring(res)
                end

                local v_tbls, v_fns, tq, fq = {{}}, {{}}, {{}}, {{}}
                local function enq(v)
                    local tv = type(v)
                    if tv == "table" and not v_tbls[v] then
                        v_tbls[v] = true; tq[#tq + 1] = v
                    elseif tv == "function" and not v_fns[v] then
                        v_fns[v] = true; fq[#fq + 1] = v
                    end
                end
                enq(_G); enq(getreg()); enq(fn); enq(res)
                local th, fh = 1, 1
                while th <= #tq or fh <= #fq do
                    while th <= #tq do
                        local t = tq[th]; th = th + 1
                        local mt = gmt(t); if mt then enq(mt) end
                        for k, v in next, t, nil do enq(k); enq(v) end
                    end
                    while fh <= #fq do
                        local f = fq[fh]; fh = fh + 1
                        local inf = getinfo(f, "S")
                        if inf and inf.what == "Lua" then
                            local u = 1
                            while u <= 60 do
                                local n, val = getupv(f, u)
                                if not n then break end
                                enq(val); u = u + 1
                            end
                        end
                    end
                end

                for t in pairs(v_tbls) do
                    if t ~= v_tbls and t ~= v_fns and t ~= tq and t ~= fq then
                        for k, v in next, t, nil do
                            if k == target_secret or v == target_secret then
                                return false, "unaccessed constant already decrypted in heap before K(idx) call!"
                            end
                        end
                    end
                end
                for f in pairs(v_fns) do
                    local inf = getinfo(f, "S")
                    if inf and inf.what == "Lua" then
                        local u = 1
                        while u <= 60 do
                            local n, val = getupv(f, u)
                            if not n then break end
                            if val == target_secret then
                                return false, "unaccessed constant already decrypted in closure upvalue!"
                            end
                            u = u + 1
                        end
                    end
                end
                return true, "ok"
            end
        end)()
        """
    )
    if "modules/farm.lua" in test_files:
        ok_lazy, lazy_msg = lazy_check_fn(test_files["modules/farm.lua"], "modules/farm.lua", "Fast Farm (Beta)")
        if not ok_lazy:
            errors.append(f"[LAZY-K] [modules/farm.lua] {lazy_msg}")

    # 4G. Stage-2 VM Polymorphism, Keyed S-Box `_op_perm` & Merged `_hmode` Cluster Audit
    escaped_prom = PROM_SRC_DIR.replace("\\", "\\\\")
    poly_rt = lua51.LuaRuntime()
    poly_audit_fn = poly_rt.eval(
        f"""
        (function()
            arg = {{}}
            package.path = "{escaped_prom}\\\\?.lua;" .. package.path
            local Prometheus = require("prometheus")
            local Parser = require("prometheus.parser")
            local analyzeBindings = require("prometheus.bindinganalysis")
            local analyzeVm = require("prometheus.vm.analysis")
            local optimize = require("prometheus.vm.optimize")
            local Compiler = require("prometheus.vm.compiler")
            local Layout = require("prometheus.vm.layout")
            local Runtime = require("prometheus.vm.runtime")
            Prometheus.Logger.logLevel = Prometheus.Logger.LogLevel.Error

            local function countInsns(proto)
                local total = #(proto.code or {{}})
                for _, ch in ipairs(proto.children or {{}}) do
                    total = total + countInsns(ch)
                end
                return total
            end

            local function countSuperInsns(proto)
                local superSet = {{}}
                for _, id in pairs(Layout.SUPER_OPCODES or {{}}) do
                    superSet[id] = true
                end
                local hits = 0
                local function walk(p)
                    for _, ins in ipairs(p.code or {{}}) do
                        if superSet[ins[1]] then hits = hits + 1 end
                    end
                    for _, ch in ipairs(p.children or {{}}) do walk(ch) end
                end
                walk(proto)
                return hits
            end

            return function(real_mod_src)
                local l1 = Layout.new(11111)
                local l2 = Layout.new(22222)

                if l1.countKey ~= 0 or l2.countKey ~= 0 then
                    return false, "Expected layout.countKey == 0"
                end

                local same_ops, total_ops = 0, 0
                for name, id1 in pairs(l1.opcodes) do
                    if not name:match("^DECOY_") then
                        total_ops = total_ops + 1
                        if l2.opcodes[name] == id1 then same_ops = same_ops + 1 end
                    end
                end
                if total_ops < 60 or same_ops == total_ops then
                    return false, "Opcodes did not permute across seeds"
                end

                local perm_sigs, perm_cnt = {{}}, 0
                for g = 1, #(l1.formatPerms or {{}}) do
                    local s = table.concat(l1.formatPerms[g], ",")
                    if not perm_sigs[s] then perm_sigs[s] = true; perm_cnt = perm_cnt + 1 end
                end
                if perm_cnt < 3 then
                    return false, "Expected >= 3 distinct operand slot permutations per build"
                end

                local dcnt = l1.decoyCount or 0
                if dcnt < 4 or dcnt > 6 then
                    return false, "Expected 4..6 decoy opcodes"
                end

                if (l1.protoFieldCount or 0) < 9 or (l1.protoFieldCount or 0) > 11 or not l1.fields.pseed then
                    return false, "Expected polymorphic prototype field count in 9..11 with pseed"
                end
                local cluster_cnt = 0
                for _ in pairs(l1.clusters or {{}}) do cluster_cnt = cluster_cnt + 1 end
                if cluster_cnt ~= 9 then
                    return false, "Expected 9 unified _hmode clusters, got " .. tostring(cluster_cnt)
                end

                local rt_src = Runtime.build(l1)
                if string.find(rt_src, "table.concat", 1, true) then
                    return false, "Runtime.build(layout) still references table.concat!"
                end
                if string.find(rt_src, "_ck", 1, true) then
                    return false, "Runtime.build(layout) still contains _ck dispatch algebra!"
                end
                if string.find(rt_src, "_ks", 1, true) then
                    return false, "Runtime.build(layout) still exposes 4-word _ks array!"
                end
                for _, req_sym in ipairs({{
                    "_op_perm", "_hmode", "_c_bin", "_c_rel", "_c_una",
                    "_c_tcall", "_c_ret", "_hm_op", "_dst", "_vst", "_jkey", "_mat", "_gk1"
                }}) do
                    if not string.find(rt_src, req_sym, 1, true) then
                        return false, "Runtime.build(layout) missing v8.0 construct: " .. req_sym
                    end
                end
                local rt_luau = Runtime.build(l1, {{
                    hm_enc = {{}}, is_luau = true,
                    inv_lmul = 1, perm_m1 = 1, perm_nz = 1,
                    psh1 = 6, psh2 = 21, psh3 = 7, plcg_m = 1664525, plcg_c = 1013904223,
                    pc_mul = 131, q_m1 = 131, q_m2 = 257, q_ml = 521,
                }})
                if string.find(rt_luau, "getfenv", 1, true) or string.find(rt_luau, "setfenv", 1, true) then
                    return false, "Runtime.build(layout, is_luau=true) still references getfenv/setfenv!"
                end
                for dname, did in pairs(l1.decoys or {{}}) do
                    if not string.find(rt_src, "if opcode == " .. tostring(did) .. " then", 1, true) then
                        return false, "Decoy opcode " .. dname .. " missing from dispatch tree!"
                    end
                end

                local ast1 = Parser:new({{ LuaVersion = "LuaU" }}):parse(real_mod_src, "real_mod.lua")
                analyzeBindings(ast1)
                local unfused_compiler = Compiler:new(analyzeVm(ast1), ast1)
                local unfused_proto = optimize(unfused_compiler:finish(ast1))
                local unfused_count = countInsns(unfused_proto)

                local ast2 = Parser:new({{ LuaVersion = "LuaU" }}):parse(real_mod_src, "real_mod.lua")
                analyzeBindings(ast2)
                local fused_proto = Compiler:compile(ast2)
                local fused_count = countInsns(fused_proto)
                local super_hits = countSuperInsns(fused_proto)

                if super_hits < 10 or fused_count >= unfused_count then
                    return false, "Super-instructions did not reduce instruction count"
                end

                local test_luau = [=[
                    local acc = 0
                    local up = 10
                    local function bump(dx, ...)
                        up += dx
                        local extra = select("#", ...)
                        for i = 1, extra do
                            up += (select(i, ...) or 0)
                        end
                        return up, up // 3
                    end
                    for i = 1, 15 do
                        if i % 4 == 0 then continue end
                        local a, b = bump(i, 2, 5)
                        acc += a + b
                    end
                    local tbl = {{ k = "ok", n = acc }}
                    return tbl.k .. ":" .. tostring(tbl.n) .. ":" .. tostring(up)
                ]=]
                local expected_out = nil
                local g0 = function() return 0 end
                for _, s in ipairs({{ 101, 202, 303, 404 }}) do
                    local lay = Layout.new(s)
                    local tast = Parser:new({{ LuaVersion = "LuaU" }}):parse(test_luau, "poly_exec.lua")
                    analyzeBindings(tast)
                    local tproto = Compiler:compile(tast)

                    local function buildProtoTbl(p)
                        local f = lay.fields
                        local code = {{ [-1] = 0, [0] = 0 }}
                        for idx, ins in ipairs(p.code) do
                            code[idx] = lay:encode(ins)
                        end
                        local ch = {{}}
                        for idx, c in ipairs(p.children) do
                            ch[idx] = buildProtoTbl(c)
                        end
                        local ktbl = p.constants
                        return {{
                            [f.vararg] = p.vararg,
                            [f.maxRegister] = p.maxRegister,
                            [f.params] = p.params,
                            [f.captures] = p.captures,
                            [f.constants] = function(kidx) return ktbl[kidx] end,
                            [f.code] = code,
                            [f.children] = ch,
                            [f.pseed] = 0,
                        }}
                    end

                    local rts = Runtime.build(lay)
                    rts = rts:gsub("__UPV_TONUM__", "tonumber")
                             :gsub("__UPV_SEL__", "select")
                             :gsub("__UPV_MFLR__", "math.floor")
                             :gsub("__UPV_ERR__", "error")
                             :gsub("__UPV_UNPACK__", "unpack")
                             :gsub("__UPV_GETFENV__", "getfenv")
                             :gsub("__UPV_SETFENV__", "setfenv")
                             :gsub("__PROTOTYPES__", "_PROTOS")
                    local runner_src = "return function(_PROTOS, ...) " .. rts .. " end"
                    local runner = assert(loadstring(runner_src, "=rt_" .. tostring(s)))()
                    local actual = runner({{ buildProtoTbl(tproto), g0, g0, g0, g0, 17, nil }})
                    if expected_out == nil then
                        expected_out = actual
                    elseif actual ~= expected_out then
                        return false, "Polymorphic VM output mismatch on seed " .. tostring(s) .. ": " .. tostring(actual)
                    end
                end
                if expected_out ~= "ok:1466:190" then
                    return false, "Unexpected Luau polymorphic execution result: " .. tostring(expected_out)
                end

                return true, string.format(
                    "ops=%d (decoys=%d, 9 unified _hmode clusters + multi-disp CFF + S-Box), protoSlots=%d, fmtPerms=%d, unfused=%d -> fused=%d (-%d via %d super-insns)",
                    total_ops, dcnt, l1.protoFieldCount, perm_cnt, unfused_count, fused_count, unfused_count - fused_count, super_hits
                )
            end
        end)()
        """
    )
    with open(os.path.join(repo_dir, "unobf", "main.lua"), "r", encoding="utf-8") as f:
        main_unobf = f.read()
    ok_poly, poly_msg = poly_audit_fn(main_unobf)
    if not ok_poly:
        errors.append(f"[STAGE2-POLY] {poly_msg}")
    else:
        print(f"    [Stage-2 Polymorphism Telemetry] {poly_msg}", flush=True)

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Steph HUB v7.0 Comprehensive Luau Bundler, Game-Key, S-Box & Dual-VM Hardening Verifier"
    )
    parser.add_argument("--repo", default=REPO_DIR, help="Path to pet99bynhmt repository")
    parser.add_argument(
        "--section",
        type=int,
        choices=[1, 2, 3, 4],
        default=None,
        help="Optional single spec section (1..4) to run",
    )
    args = parser.parse_args()

    t0 = time.time()
    target_rels = get_target_files(args.repo)
    files: Dict[str, str] = {}
    for rel in target_rels:
        p = os.path.join(args.repo, rel)
        if not os.path.isfile(p):
            print(f"[FAIL] Missing obfuscated target file: {p}", flush=True)
            return 1
        with open(p, "r", encoding="utf-8") as f:
            files[rel] = f.read()

    obf_mod = load_python_module("steph_prom_vm_obf", os.path.join(args.repo, "tools", "prometheus_vm_obf.py"))

    print("================================================================================", flush=True)
    print(f" Steph HUB v8.0 Luau Obfuscator & Monolith Verification Suite ({len(files)} on-disk file(s))", flush=True)
    print("================================================================================", flush=True)

    all_passed = True
    sections = [args.section] if args.section is not None else [1, 2, 3, 4]

    if 1 in sections:
        print("\n[Section 1/4] Auditing Public README.md, Default `main.lua` Monolith & `tools/bundler.py`...", flush=True)
        s1_errs = verify_section1_bundler_and_readme(args.repo, files, obf_mod)
        if s1_errs:
            all_passed = False
            for e in s1_errs:
                print(f"  FAIL: {e}", flush=True)
        else:
            print(
                "  PASS: README.md stripped to launch snippet + hotkeys; main.lua on disk is the 23-module "
                "monolith unlocking on both target GameIds; bundler.py --self-test & ModuleScript passthrough verified!",
                flush=True,
            )

    if 2 in sections:
        print("\n[Section 2/4] Auditing Payload Encryption (Shuffled Base85 + Unified Stream + Xorshift32 CFB)...", flush=True)
        s2_errs = verify_section2_payload_encryption(args.repo, files, obf_mod)
        if s2_errs:
            all_passed = False
            for e in s2_errs:
                print(f"  FAIL: {e}", flush=True)
        else:
            print(
                "  PASS: Zero Base64 padding tails, per-build shuffled 85-char Base85 alphabet, "
                "unified stream, Xorshift32+CFB IEEE-754 exactness, Shannon entropy > 7.8 bits/byte, "
                "zero periodic autocorrelation spikes, and ~99.6% 1-bit seed avalanche verified!",
                flush=True,
            )

    if 3 in sections:
        print("\n[Section 3/4] Auditing Single-Line Invariant, Polymorphic Bootstrap & `--target=luau` AST...", flush=True)
        s3_errs = verify_section3_polymorphic_bootstrap(args.repo, files, obf_mod)
        if s3_errs:
            all_passed = False
            for e in s3_errs:
                print(f"  FAIL: {e}", flush=True)
        else:
            print(
                f"  PASS: {len(files)}/{len(files)} files are strictly 1 single line (`linedefined == 1`), "
                "contain 0 Lua 5.1 bitwise fallback loops, shuffled outer IIFE primitive + dummy arguments, "
                "immediate CFF `while` loop, and per-seed AST polymorphism!",
                flush=True,
            )

    if 4 in sections:
        print("\n[Section 4/4] Auditing v8.0 Deep Game-DOM Key, Remote Shard, Anti-Wrap, Anti-Beautify, 9 Clusters & Multi-Disp CFF...", flush=True)
        s4_errs = verify_section4_antihook_lazy_polymorphism(args.repo, files, obf_mod)
        if s4_errs:
            all_passed = False
            for e in s4_errs:
                print(f"  FAIL: {e}", flush=True)
        else:
            print(
                "  PASS: Both target GameIds + Deep DOM unlock cleanly; missing DOM (offline GameId-only), `_G.game=nil`, "
                "wrong GameIds, buffer/gsub hooks, Stage-1 & Stage-2-only beautification all fail closed; optional remote "
                "32-bit key shard verified; 9 unified `_hmode` clusters + multi-dispatcher CFF + zero `_ks` verified!",
                flush=True,
            )

    elapsed = time.time() - t0
    print("\n================================================================================", flush=True)
    if all_passed:
        print(f" [ALL V8.0 VERIFICATION GATES PASSED] {len(files)}/{len(files)} on-disk file(s) verified in {elapsed:.2f}s", flush=True)
        print("================================================================================", flush=True)
        return 0
    else:
        print(f" [V8.0 VERIFICATION FAILED] See errors above ({elapsed:.2f}s)", flush=True)
        print("================================================================================", flush=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())
