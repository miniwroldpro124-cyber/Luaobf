#!/usr/bin/env python3
"""
Steph HUB - v8.0 Luau Deep Memory, `getgc(true)`, Zero-`_ks`, Lazy Proto, Native `buffer` & 24-LRU Inspector (`verify_gc_and_upvalues.py`)
==========================================================================================================================================
Verifies Stage-2 lazy prototype materialization, polymorphic `9..11`-slot prototype tables, zero 4-element `_ks` key
table in `getgc(true)`, immunity to `getgc(true)` numeric-upvalue brute-forcing, native Luau `buffer` `_enc_k` storage,
adaptive 24-slot LRU constant caching, strict sensitive-string no-cache policy, zero `table.concat` reliance, and
sealed lexical C-closure upvalues across the on-disk `main.lua` monolith + representative v8.0 modules:

1. Pillar 1 — `getgc(true)` Heap Table, Polymorphic Prototype Shape, Zero `_ks` Table & Lazy Boot Prototype Audit
2. Pillar 2 — Rolling-`_vst` Dual-Challenge `K(_idx, _q1, _q2)` Brute-Force Immunity, Luau `buffer`, 24-LRU & Sensitive No-Cache
3. Pillar 3 — Lexical Upvalue Binding Audit (`debug.getupvalue` on Stage-2 Closures)
"""

from __future__ import annotations

import argparse
import glob
import importlib.util
import os
import sys
import time
from typing import Dict, List, Set, Tuple

from lupa import lua51

THIS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_DIR = os.path.dirname(THIS_DIR)
UNOBF_LOCAL_DIR = os.path.join(REPO_DIR, "unobf")
UNOBF_EXTERNAL_DIR = r"C:\Users\LaptopAT\.gemini\antigravity\scratch\pet99bynhmt_unobf"
WORKSPACE_SRC_DIR = r"C:\Users\LaptopAT\AppData\Local\Real\workspace\stephhub-src"

PROMETHEUS_DIRS = [
    os.path.join(REPO_DIR, "tools", "Prometheus", "src"),
    r"C:\Users\LaptopAT\.gemini\antigravity\scratch\Prometheus\src",
]

if THIS_DIR not in sys.path:
    sys.path.insert(0, THIS_DIR)

from bundler import bundle_from_dir
from verify_v6_luau_obf import LUAU_ENV_BOOTSTRAP


SYNTH_AUDIT_MODULES: Tuple[str, ...] = (
    "manifest.lua",
    "lib/config.lua",
    "modules/farm.lua",
    "modules/event.lua",
    "modules/world.lua",
    "modules/pets.lua",
    "modules/consume.lua",
    "modules/machines.lua",
    "modules/player.lua",
    "modules/render.lua",
    "modules/timetrial.lua",
    "games/steal_an_egg.lua",
)


def load_obf_module(repo_dir: str = REPO_DIR):
    obf_path = os.path.join(repo_dir, "tools", "prometheus_vm_obf.py")
    spec = importlib.util.spec_from_file_location("steph_obf_v8_gc", obf_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not load {obf_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["steph_obf_v8_gc"] = mod
    spec.loader.exec_module(mod)
    return mod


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


def load_clean_source_for_file(rel: str, obf_code: str, repo_dir: str = REPO_DIR) -> str:
    if rel == "main.lua" and len(obf_code) > 200_000:
        return bundle_from_dir(os.path.join(repo_dir, "unobf"), entry="main")
    candidates = [
        os.path.join(repo_dir, "unobf", rel),
        os.path.join(UNOBF_LOCAL_DIR, rel),
        os.path.join(UNOBF_EXTERNAL_DIR, rel),
        os.path.join(WORKSPACE_SRC_DIR, rel),
        os.path.join(WORKSPACE_SRC_DIR, rel[:-4] + ".unobf.lua" if rel.endswith(".lua") else rel + ".unobf.lua"),
    ]
    for path in candidates:
        if os.path.isfile(path):
            with open(path, "r", encoding="utf-8") as f:
                return f.read()
    raise RuntimeError(f"Clean unobfuscated source backup not found for {rel}")


class AstStringExtractor:
    def __init__(self) -> None:
        prom_src = None
        for d in PROMETHEUS_DIRS:
            if os.path.isfile(os.path.join(d, "prometheus.lua")):
                prom_src = d
                break
        if not prom_src:
            raise RuntimeError("Prometheus src directory not found!")

        self.rt = lua51.LuaRuntime()
        escaped_path = prom_src.replace("\\", "\\\\")
        self.rt.execute(
            f"""
            arg = {{}}
            package.path = "{escaped_path}\\\\?.lua;" .. package.path
            Prometheus = require("prometheus")
            Parser = require("prometheus.parser")
            analyzeBindings = require("prometheus.bindinganalysis")
            Compiler = require("prometheus.vm.compiler")
            Prometheus.Logger.logLevel = Prometheus.Logger.LogLevel.Error

            local function collectProtoStats(proto, seen, list)
                local pcount = 1
                for _, c in ipairs(proto.constants or {{}}) do
                    if type(c) == "string" and #c >= 2 and not seen[c] then
                        seen[c] = true
                        list[#list + 1] = c
                    end
                end
                for _, ch in ipairs(proto.children or {{}}) do
                    pcount = pcount + collectProtoStats(ch, seen, list)
                end
                return pcount
            end

            local function maxProtoStringCount(proto)
                local own = 0
                for _, c in ipairs(proto.constants or {{}}) do
                    if type(c) == "string" then own = own + 1 end
                end
                local best = own
                for _, ch in ipairs(proto.children or {{}}) do
                    local cbest = maxProtoStringCount(ch)
                    if cbest > best then best = cbest end
                end
                return best, own
            end

            function extractFileStringConstants(code, filename)
                local ast = Parser:new({{ LuaVersion = "LuaU" }}):parse(code, filename)
                analyzeBindings(ast)
                local proto = Compiler:compile(ast)
                local seen, list = {{}}, {{}}
                local total_protos = collectProtoStats(proto, seen, list)
                local max_proto_strs, _ = maxProtoStringCount(proto)
                return list, #list, max_proto_strs, total_protos
            end
            """
        )
        self._extract_fn = self.rt.eval("extractFileStringConstants")

    def extract(self, clean_code: str, rel_path: str) -> Tuple[Set[str], int, int, int]:
        lua_tbl, total_unique, max_proto_strs, total_protos = self._extract_fn(clean_code, rel_path)
        strings: Set[str] = set()
        for i in range(1, int(total_unique) + 1):
            val = lua_tbl[i]
            if isinstance(val, str):
                strings.add(val)
        return strings, int(max_proto_strs), int(total_unique), int(total_protos)


def build_inspector_runtime() -> Tuple[lua51.LuaRuntime, object]:
    rt = lua51.LuaRuntime()
    inspector_fn = rt.eval(
        f"""
        (function()
            {LUAU_ENV_BOOTSTRAP}

            local SENSITIVE_PATS = {{
                "https?://", "github", "raw%.", "discord", "webhook", "worker",
                "remote", "breakables_", "network", "token", "secret", "apikey",
                "steph", "exploit", "pass", "auth",
            }}
            local function is_sensitive_str(s)
                if #s >= 48 then return true end
                local low = string.lower(s)
                for i = 1, #SENSITIVE_PATS do
                    if string.find(low, SENSITIVE_PATS[i]) then return true end
                end
                return false
            end

            return function(vm_code, label, expected_strings_tbl, expected_str_count)
                local host_c_set, orig_debug, make_rbx_env, _, buf_store = install_luau_env()

                local orig_type = type
                local orig_pcall = pcall
                local orig_tonum = tonumber
                local orig_sel = select
                local orig_err = error
                local orig_smt = setmetatable
                local orig_gmt = getmetatable
                local orig_rset = rawset
                local orig_rget = rawget
                local orig_mflr = math.floor
                local orig_bxor = bit32.bxor
                local orig_bru8 = buffer.readu8
                local orig_unpack = unpack or table.unpack
                local orig_sub = string.sub
                local orig_concat = table.concat
                local orig_next = next
                local orig_pairs = pairs
                local orig_rawequal = rawequal
                local orig_tostring = tostring

                local orig_getinfo = orig_debug.getinfo
                local orig_getupvalue = orig_debug.getupvalue
                local orig_setupvalue = orig_debug.setupvalue
                local orig_getlocal = orig_debug.getlocal
                local orig_getregistry = orig_debug.getregistry
                local orig_debug_getmt = orig_debug.getmetatable
                local orig_sethook = orig_debug.sethook
                local sim_debug = debug
                local base_di = sim_debug.info

                local expected_set = {{}}
                for i = 1, expected_str_count do
                    local s = expected_strings_tbl[i]
                    if s then expected_set[s] = true end
                end

                local tracked_tables = {{}}
                local tracked_closures = {{}}
                local probe_tbl_ref = nil
                local stage2_started = false
                local post_boot_index_mt_calls = 0

                local wb_root = nil
                local wb_gk1, wb_gk2, wb_gk3, wb_gk4 = nil, nil, nil, nil
                local wb_mat = nil

                local hooked_smt
                hooked_smt = function(t, mt)
                    if orig_type(t) == "table" then tracked_tables[t] = true end
                    if orig_type(mt) == "table" then
                        tracked_tables[mt] = true
                        if orig_rget(mt, "__metatable") ~= nil then
                            probe_tbl_ref = t
                        elseif stage2_started and orig_rget(mt, "__index") ~= nil then
                            post_boot_index_mt_calls = post_boot_index_mt_calls + 1
                        end
                    end
                    return orig_smt(t, mt)
                end
                host_c_set[hooked_smt] = true
                setmetatable = hooked_smt

                local chunk_fn = nil
                local hook_calls = 0
                local function call_hook()
                    hook_calls = hook_calls + 1
                    local info2 = orig_getinfo(2, "fS")
                    if info2 and info2.func and not host_c_set[info2.func] and info2.what == "Lua" then
                        tracked_closures[info2.func] = true
                        local _, a1 = orig_getlocal(2, 1)
                        if orig_type(a1) == "table" then tracked_tables[a1] = true end
                    end
                    if hook_calls >= 80 then
                        orig_sethook()
                    end
                end

                local l_query_count = 0
                local wrapped_di = function(target, what)
                    if what == "l" and orig_type(target) == "function" then
                        tracked_closures[target] = true
                        l_query_count = l_query_count + 1
                        if l_query_count == 2 and not stage2_started then
                            stage2_started = true
                            local _, v2 = orig_getlocal(2, 2)
                            local _, v3 = orig_getlocal(2, 3)
                            local _, v4 = orig_getlocal(2, 4)
                            local _, v5 = orig_getlocal(2, 5)
                            local _, v6 = orig_getlocal(2, 6)
                            local _, v8 = orig_getlocal(2, 8)
                            if orig_type(v2) == "table" then
                                wb_root = v2
                                tracked_tables[v2] = true
                            end
                            if orig_type(v3) == "function" and orig_type(v4) == "function"
                               and orig_type(v5) == "function" and orig_type(v6) == "function" then
                                wb_gk1, wb_gk2, wb_gk3, wb_gk4 = v3, v4, v5, v6
                                tracked_closures[v3] = true
                                tracked_closures[v4] = true
                                tracked_closures[v5] = true
                                tracked_closures[v6] = true
                            end
                            if orig_type(v8) == "function" then
                                wb_mat = v8
                                tracked_closures[v8] = true
                            end
                            orig_sethook(call_hook, "c")
                        end
                    end
                    local adj = (orig_type(target) == "number") and (target + 1) or target
                    local r1, r2, r3, r4, r5 = base_di(adj, what)
                    return r1, r2, r3, r4, r5
                end
                host_c_set[wrapped_di] = true
                debug = {{ info = wrapped_di, traceback = sim_debug.traceback }}

                local saved_globals = {{
                    game = _G.game,
                    workspace = _G.workspace,
                    task = _G.task,
                    isfolder = _G.isfolder,
                    makefolder = _G.makefolder,
                    isfile = _G.isfile,
                    readfile = _G.readfile,
                    writefile = _G.writefile,
                    delfile = _G.delfile,
                    listfiles = _G.listfiles,
                    setfpscap = _G.setfpscap,
                    setclipboard = _G.setclipboard,
                    getgenv = _G.getgenv,
                    StephHubConfig = _G.StephHubConfig,
                }}

                local mock_callbacks = {{}}
                local function track_arg(v)
                    if orig_type(v) == "table" then
                        tracked_tables[v] = true
                    elseif orig_type(v) == "function" then
                        tracked_closures[v] = true
                        mock_callbacks[#mock_callbacks + 1] = v
                    end
                end

                local mock_handle = {{
                    Set = function(val) track_arg(val) end,
                    Get = function() return false end,
                }}
                local mock_tab = {{
                    CreateSection = function(_, title) track_arg(title); return mock_handle end,
                    CreateParagraph = function(_, opts) track_arg(opts); return mock_handle end,
                }}
                local mock_win = {{
                    CreateTab = function(_, name, icon) track_arg(name); track_arg(icon); return mock_tab end,
                }}
                local mock_ui = {{
                    section = function(tab, title) track_arg(tab); track_arg(title); return mock_handle end,
                    button = function(tab, l, cb) track_arg(tab); track_arg(l); track_arg(cb); return mock_handle end,
                    toggle = function(tab, opts)
                        track_arg(tab); track_arg(opts)
                        if orig_type(opts) == "table" and orig_type(opts.onChange) == "function" then track_arg(opts.onChange) end
                        return mock_handle
                    end,
                    slider = function(tab, opts)
                        track_arg(tab); track_arg(opts)
                        if orig_type(opts) == "table" and orig_type(opts.onChange) == "function" then track_arg(opts.onChange) end
                        return mock_handle
                    end,
                    dropdown = function(tab, opts)
                        track_arg(tab); track_arg(opts)
                        if orig_type(opts) == "table" then
                            if orig_type(opts.callback) == "function" then track_arg(opts.callback) end
                            if orig_type(opts.onChange) == "function" then track_arg(opts.onChange) end
                        end
                        return mock_handle
                    end,
                    input = function(tab, opts) track_arg(tab); track_arg(opts); return mock_handle end,
                    paragraph = function(tab, t, c) track_arg(tab); track_arg(t); track_arg(c); return mock_handle end,
                    label = function(tab, text) track_arg(tab); track_arg(text); return mock_handle end,
                    notify = function(t, m) track_arg(t); track_arg(m) end,
                }}
                local mock_engine = {{
                    CFG = {{ TeleMode = "Instant" }},
                    FarmItems = {{}},
                    notes = {{ farmItems = "active" }},
                    IsRunning = function() return false end,
                    GetNotes = function() return {{ farmItems = "active" }} end,
                    GetCatalog = function()
                        return {{
                            flags = {{ "Coins Flag", "Diamonds Flag", "Fortune Flag" }},
                            potions = {{ "Coins", "Damage", "Speed" }},
                            enchants = {{ "Coins", "Strong Pets", "Tap Power" }},
                            fruits = {{ "Apple", "Banana", "Orange" }},
                            gifts = {{ "Gift Bag", "Large Gift Bag" }},
                        }}
                    end,
                    SetEnabled = function(k, v) track_arg(k); track_arg(v) end,
                    SetConfig = function(k, v) track_arg(k); track_arg(v) end,
                    SetEventOpt = function(k, v, sk) track_arg(k); track_arg(v); track_arg(sk) end,
                    SetFarmItem = function(k, v) track_arg(k); track_arg(v) end,
                    TeleportToFarm = function() return true, "ok" end,
                    TeleportBestWorld = function() return true, "ok" end,
                }}
                local mock_config_svc = {{
                    register = function(k1, k2, h) track_arg(k1); track_arg(k2); track_arg(h) end,
                    onChanged = function() end,
                    onLoad = function(cb) track_arg(cb) end,
                }}
                local mock_player = {{
                    Character = nil,
                    CharacterAdded = {{
                        Connect = function(_, cb) track_arg(cb); return {{ Disconnect = function() end }} end,
                    }},
                }}
                local mock_ctx = {{
                    win = mock_win,
                    ui = mock_ui,
                    engine = mock_engine,
                    config = mock_config_svc,
                    player = mock_player,
                    unload = function() end,
                }}

                local function restore_env()
                    orig_sethook()
                    setmetatable = orig_smt
                    debug = sim_debug
                    for k, v in orig_pairs(saved_globals) do _G[k] = v end
                end

                make_rbx_env(_DEFAULT_GID_1)
                local load_err
                chunk_fn, load_err = loadstring(vm_code)
                if not chunk_fn then
                    restore_env()
                    return {{ ok = false, err = "loadstring failed: " .. orig_tostring(load_err) }}
                end
                tracked_closures[chunk_fn] = true

                local ok_exec, res = orig_pcall(chunk_fn)
                if orig_type(res) == "table" then tracked_tables[res] = true
                elseif orig_type(res) == "function" then tracked_closures[res] = true end

                local builder_invoked = false
                local builder_ok = true
                local builder_err = ""
                if ok_exec and orig_type(res) == "function" then
                    if label == "lib/config.lua" then
                        make_rbx_env(_DEFAULT_GID_1, nil, {{
                            GetService = function()
                                return {{
                                    JSONEncode = function() return "{{}}" end,
                                    JSONDecode = function() return {{}} end,
                                }}
                            end,
                        }})
                        _G.task = {{
                            spawn = function(f) track_arg(f) end,
                            wait = function() end,
                            delay = function(_, f) track_arg(f) end,
                        }}
                        _G.isfolder = function() return true end
                        _G.makefolder = function() end
                        _G.isfile = function() return false end
                        _G.listfiles = function() return {{}} end
                        _G.setfpscap = function() end

                        builder_invoked = true
                        local ok_b, cfg_obj = orig_pcall(res, mock_engine, mock_ui)
                        builder_ok = ok_b
                        if not ok_b then
                            builder_err = orig_tostring(cfg_obj)
                        elseif orig_type(cfg_obj) == "table" then
                            tracked_tables[cfg_obj] = true
                            if orig_type(cfg_obj.applyGlobalTable) == "function" then
                                tracked_closures[cfg_obj.applyGlobalTable] = true
                                orig_pcall(cfg_obj.applyGlobalTable, {{
                                    Profile = "AuditProfile",
                                    MainFarm = {{ TeleMode = "Instant", FastFarm = true, AutoTap = true, OrbVacuum = true }},
                                    Event = {{ MoveMode = "Instant", KeepPumpkinTier = 4, AutoEnterEvent = true }},
                                    Performance = {{ FpsCap = 60, SuperFPS = true, AntiAFK = true }},
                                }})
                            end
                        end
                    elseif orig_sub(label, 1, 8) == "modules/" then
                        make_rbx_env(_DEFAULT_GID_1, nil, {{
                            PlaceId = 8737899170,
                            JobId = "audit-job-id",
                            GetService = function()
                                return {{
                                    JumpRequest = {{
                                        Connect = function(_, cb) track_arg(cb); return {{ Disconnect = function() end }} end,
                                    }},
                                }}
                            end,
                        }})
                        _G.task = {{
                            spawn = function(f) track_arg(f) end,
                            wait = function() end,
                            delay = function(_, f) track_arg(f) end,
                        }}
                        builder_invoked = true
                        local ok_b, b_res = orig_pcall(res, mock_ctx)
                        builder_ok = ok_b
                        if not ok_b then builder_err = orig_tostring(b_res) end
                    end
                end

                orig_sethook()

                -- Walk reachable heap (`getgc(true)`) BEFORE materializing lazy child prototypes!
                local visited_tables, visited_funcs = {{}}, {{}}
                local table_queue, func_queue = {{}}, {{}}
                local function enqueue_val(v)
                    local tv = orig_type(v)
                    if tv == "table" then
                        if not visited_tables[v] then
                            visited_tables[v] = true
                            table_queue[#table_queue + 1] = v
                        end
                    elseif tv == "function" then
                        if not visited_funcs[v] then
                            visited_funcs[v] = true
                            func_queue[#func_queue + 1] = v
                        end
                    end
                end

                enqueue_val(_G)
                enqueue_val(orig_getregistry())
                enqueue_val(chunk_fn)
                enqueue_val(res)
                for t in orig_pairs(tracked_tables) do enqueue_val(t) end
                for f in orig_pairs(tracked_closures) do enqueue_val(f) end

                local t_head, f_head = 1, 1
                while t_head <= #table_queue or f_head <= #func_queue do
                    while t_head <= #table_queue do
                        local tbl = table_queue[t_head]; t_head = t_head + 1
                        local mt = orig_debug_getmt(tbl)
                        if mt ~= nil then enqueue_val(mt) end
                        local k, v = orig_next(tbl, nil)
                        while k ~= nil do
                            enqueue_val(k); enqueue_val(v)
                            k, v = orig_next(tbl, k)
                        end
                    end
                    while f_head <= #func_queue do
                        local fn = func_queue[f_head]; f_head = f_head + 1
                        local inf = orig_getinfo(fn, "S")
                        if inf and inf.what == "Lua" then
                            local u = 1
                            while u <= 255 do
                                local uname, uval = orig_getupvalue(fn, u)
                                if not uname then break end
                                enqueue_val(uval)
                                u = u + 1
                            end
                        end
                    end
                end

                local function count_entries(t)
                    local c = 0
                    local k = orig_next(t, nil)
                    while k ~= nil do c = c + 1; k = orig_next(t, k) end
                    return c
                end

                local harness_ignore = {{
                    [expected_strings_tbl] = true, [expected_set] = true,
                    [tracked_tables] = true, [tracked_closures] = true,
                    [visited_tables] = true, [visited_funcs] = true,
                    [table_queue] = true, [func_queue] = true,
                    [saved_globals] = true, [mock_callbacks] = true,
                    [host_c_set] = true, [buf_store] = true,
                }}
                for _, entry in orig_pairs(buf_store) do
                    harness_ignore[entry] = true
                    if orig_type(entry.d) == "table" then harness_ignore[entry.d] = true end
                end

                local string_mt = orig_debug_getmt("")
                local unexpected_index_mt_tables = 0
                local max_expected_strings_in_any_table = 0
                local proto_tables = {{}}
                local proto_k_map = {{}}
                local k_closures = {{}}
                local k_closure_seen = {{}}
                local proto_slot_min, proto_slot_max = 99, 0

                -- v8.0 polymorphic prototype detector (`9..11` slots + `code[-1]`/`code[0]` + `K` closure with >=6 upvalues)
                local function is_stage2_proto_table(t)
                    local n_slots = 0
                    local k_fn = nil
                    local has_code_keys = false
                    local k, v = orig_next(t, nil)
                    while k ~= nil do
                        if orig_type(k) ~= "number" or k < 1 or k > 11 or k ~= orig_mflr(k) then
                            return false, nil, 0
                        end
                        n_slots = n_slots + 1
                        local tv = orig_type(v)
                        if tv == "function" then
                            local u6 = orig_getupvalue(v, 6)
                            if u6 ~= nil then k_fn = v end
                        elseif tv == "table" then
                            if orig_type(v[0]) == "number" and v[0] >= 1 and orig_type(v[-1]) == "number" and v[-1] >= 1 then
                                has_code_keys = true
                            end
                        end
                        k, v = orig_next(t, k)
                    end
                    if n_slots >= 9 and n_slots <= 11 and has_code_keys and k_fn ~= nil then
                        return true, k_fn, n_slots
                    end
                    return false, nil, 0
                end

                local exported_fn_has_table_upv = false
                if ok_exec and orig_type(res) == "function" then
                    local ru = 1
                    while ru <= 32 do
                        local rname, rval = orig_getupvalue(res, ru)
                        if not rname then break end
                        if orig_type(rval) == "table" then
                            exported_fn_has_table_upv = true
                        end
                        ru = ru + 1
                    end
                end

                for tbl in orig_pairs(visited_tables) do
                    if not harness_ignore[tbl] then
                        local mt = orig_debug_getmt(tbl)
                        if orig_type(mt) == "table" and orig_rget(mt, "__index") ~= nil then
                            if not orig_rawequal(mt, string_mt)
                               and not orig_rawequal(tbl, probe_tbl_ref)
                               and orig_rget(mt, "__metatable") == nil then
                                unexpected_index_mt_tables = unexpected_index_mt_tables + 1
                            end
                        end

                        local is_p, k_fn, p_slots = is_stage2_proto_table(tbl)
                        if is_p and k_fn then
                            proto_tables[#proto_tables + 1] = tbl
                            proto_k_map[k_fn] = tbl
                            if p_slots < proto_slot_min then proto_slot_min = p_slots end
                            if p_slots > proto_slot_max then proto_slot_max = p_slots end
                            if not k_closure_seen[k_fn] then
                                k_closure_seen[k_fn] = true
                                k_closures[#k_closures + 1] = k_fn
                            end
                        end

                        if not (label == "manifest.lua" and orig_rawequal(tbl, res)) then
                            local mset, mcnt = {{}}, 0
                            local k, v = orig_next(tbl, nil)
                            while k ~= nil do
                                if orig_type(v) == "string" and expected_set[v] and not mset[v] then
                                    mset[v] = true
                                    mcnt = mcnt + 1
                                end
                                k, v = orig_next(tbl, k)
                            end
                            if mcnt > max_expected_strings_in_any_table then
                                max_expected_strings_in_any_table = mcnt
                            end
                        end
                    end
                end

                local boot_proto_count = #proto_tables

                -- Collect ALL numeric upvalues across internal Stage-2 closures (`vm_num_candidates`)
                -- AND verify ZERO 4-word numeric `_ks` table upvalue exists in `getgc(true)`!
                local vm_num_candidates = {{}}
                local vm_num_seen = {{}}
                local ks_arr_found = false
                for fn in orig_pairs(visited_funcs) do
                    if not orig_rawequal(fn, chunk_fn) and not host_c_set[fn] and not k_closure_seen[fn] then
                        local inf = orig_getinfo(fn, "S")
                        if inf and inf.what == "Lua" then
                            local u = 1
                            while u <= 60 do
                                local uname, uval = orig_getupvalue(fn, u)
                                if not uname then break end
                                if orig_type(uval) == "number" and uval >= 0 and not vm_num_seen[uval] then
                                    vm_num_seen[uval] = true
                                    vm_num_candidates[#vm_num_candidates + 1] = uval
                                elseif orig_type(uval) == "table" and count_entries(uval) == 4 then
                                    if orig_type(uval[1]) == "number" and orig_type(uval[2]) == "number"
                                       and orig_type(uval[3]) == "number" and orig_type(uval[4]) == "number"
                                       and (uval[1] > 65535 or uval[2] > 65535 or uval[3] > 65535) then
                                        ks_arr_found = true
                                    end
                                end
                                u = u + 1
                            end
                        end
                    end
                end

                -- Materialize lazy child descriptors AFTER `getgc(true)` boot audit so Pillar 2
                -- can white-box sweep >=24-string child prototypes!
                if wb_root and wb_mat then
                    local mat_queue = {{ wb_root }}
                    local mq_h = 1
                    while mq_h <= #mat_queue and #proto_tables < 40 do
                        local cur_p = mat_queue[mq_h]; mq_h = mq_h + 1
                        for s = 1, 11 do
                            local fld = cur_p[s]
                            if orig_type(fld) == "table" and fld[0] == nil and orig_type(fld[1]) == "table" then
                                for ci = 1, #fld do
                                    local desc = fld[ci]
                                    if orig_type(desc) == "table" then
                                        local is_already_p = is_stage2_proto_table(desc)
                                        if not is_already_p and desc[0] == 1 and orig_type(desc[1]) == "number" and orig_type(desc[2]) == "number"
                                           and orig_type(desc[3]) == "number" and orig_type(desc[4]) == "number" then
                                            local ok_m, child_p = orig_pcall(wb_mat, desc)
                                            if ok_m and orig_type(child_p) == "table" then
                                                local ok_cp, c_kfn, c_slots = is_stage2_proto_table(child_p)
                                                if ok_cp and c_kfn and not k_closure_seen[c_kfn] then
                                                    k_closure_seen[c_kfn] = true
                                                    proto_tables[#proto_tables + 1] = child_p
                                                    proto_k_map[c_kfn] = child_p
                                                    k_closures[#k_closures + 1] = c_kfn
                                                    mat_queue[#mat_queue + 1] = child_p
                                                    if c_slots < proto_slot_min then proto_slot_min = c_slots end
                                                    if c_slots > proto_slot_max then proto_slot_max = c_slots end
                                                    if #proto_tables >= 40 then break end
                                                end
                                            end
                                        elseif is_already_p then
                                            mat_queue[#mat_queue + 1] = desc
                                        end
                                    end
                                end
                            end
                        end
                    end
                end

                -- Extract white-box `(Q_M1, Q_M2, Q_ML)` in O(N) without regex backtracking!
                local s2_tail = orig_sub(vm_code, math.max(1, #vm_code - 55000))
                local flat_src = s2_tail:gsub("[%(%)%s;]+", "")
                local pos_q2, _, q_m2_s, q_ml_s = flat_src:find("%*(%d+)%+[a-zA-Z_][%w_]*%*(%d+)%%4294967296")
                local q_m1_s = nil
                if pos_q2 then
                    local prefix_q1 = orig_sub(flat_src, math.max(1, pos_q2 - 140), pos_q2 - 1)
                    q_m1_s = prefix_q1:match("%*(%d+)%%4294967296")
                end
                local wb_qm1 = orig_tonum(q_m1_s) or 0
                local wb_qm2 = orig_tonum(q_m2_s) or 0
                local wb_qml = orig_tonum(q_ml_s) or 0
                local wb_k1 = wb_gk1 and wb_gk1() or 0
                local wb_k2 = wb_gk2 and wb_gk2() or 0
                local wb_k3 = wb_gk3 and wb_gk3() or 0
                local wb_k4 = wb_gk4 and wb_gk4() or 0

                local function wb_make_q(idx, pseed_val)
                    local q1 = orig_bxor((wb_k2 + idx * wb_qm1) % 4294967296, orig_bxor(wb_k4, pseed_val))
                    local q2 = orig_bxor((wb_k3 + idx * wb_qm2 + 1 * wb_qml) % 4294967296, wb_k1)
                    return q1, q2
                end

                -- =================================================================
                -- PILLAR 2: Dual-Challenge Brute-Force, Luau `buffer`, 24-LRU & Sensitive No-Cache
                -- =================================================================
                local total_enc_strings_across_protos = 0
                local max_enc_strings_single_proto = 0
                local max_lru_v_occupancy = 0
                local k_has_concat_upvalue = false
                local plaintext_in_backing_tables = 0
                local unauth_k_leaks = 0
                local num_upv_bruteforce_leaks = 0
                local buf_enc_count = 0
                local tbl_enc_count = 0
                local sensitive_tested = 0
                local sensitive_cached_leaks = 0
                local salt_perturbation_changed_output = false
                local lru_tested_gt25 = false
                local lru_eviction_verified = false
                local brute_tested_once = false

                local deep_sweep_done = 0
                local function inspect_k_closure(k_fn, allow_deep_sweep)
                    local proto_tbl = proto_k_map[k_fn]
                    local tbl_upvs = {{}}
                    local num_upv_slots = {{}}
                    local k_own_nums = {{}}
                    local u = 1
                    while u <= 40 do
                        local uname, uval = orig_getupvalue(k_fn, u)
                        if not uname then break end
                        if orig_rawequal(uval, orig_concat) then
                            k_has_concat_upvalue = true
                        elseif orig_type(uval) == "table" then
                            tbl_upvs[#tbl_upvs + 1] = uval
                        elseif orig_type(uval) == "number" then
                            num_upv_slots[#num_upv_slots + 1] = u
                            k_own_nums[#k_own_nums + 1] = uval
                        end
                        u = u + 1
                    end

                    local max_probe = 0
                    local enc_slot_count = 0
                    local has_any_enc_slot = nil
                    for _, tu in ipairs(tbl_upvs) do
                        local k, v = orig_next(tu, nil)
                        while k ~= nil do
                            if orig_type(k) == "number" and k >= 1 and k <= 8192 then
                                if k > max_probe then max_probe = k end
                                if buf_store[v] ~= nil then
                                    buf_enc_count = buf_enc_count + 1
                                    enc_slot_count = enc_slot_count + 1
                                    if has_any_enc_slot == nil then has_any_enc_slot = k end
                                elseif orig_type(v) == "table" then
                                    tbl_enc_count = tbl_enc_count + 1
                                    enc_slot_count = enc_slot_count + 1
                                    if has_any_enc_slot == nil then has_any_enc_slot = k end
                                end
                            end
                            k, v = orig_next(tu, k)
                        end
                    end
                    if max_probe < 16 then max_probe = 64 end

                    -- Backing tables (>24 entries) must hold ZERO decrypted expected strings!
                    for _, tu in ipairs(tbl_upvs) do
                        if count_entries(tu) > 24 then
                            local k, v = orig_next(tu, nil)
                            while k ~= nil do
                                if orig_type(v) == "string" and #v >= 3 and expected_set[v] then
                                    plaintext_in_backing_tables = plaintext_in_backing_tables + 1
                                end
                                k, v = orig_next(tu, k)
                            end
                        end
                    end

                    if not allow_deep_sweep then
                        total_enc_strings_across_protos = total_enc_strings_across_protos + enc_slot_count
                        if enc_slot_count > max_enc_strings_single_proto then
                            max_enc_strings_single_proto = enc_slot_count
                        end
                        return true, "ok"
                    end

                    -- 1) Unauthenticated `k_fn(idx)` must return nil!
                    for idx = 1, math.min(max_probe, 32) do
                        local ok0, val0 = orig_pcall(k_fn, idx)
                        if ok0 and val0 ~= nil then
                            unauth_k_leaks = unauth_k_leaks + 1
                        end
                    end

                    -- 2) Red-Team `getgc(true)` Numeric-Upvalue Brute-Force Test!
                    if has_any_enc_slot and not brute_tested_once then
                        brute_tested_once = true
                        local all_nums = {{}}
                        local seen_n = {{}}
                        for _, n in ipairs(vm_num_candidates) do
                            if not seen_n[n] then seen_n[n] = true; all_nums[#all_nums + 1] = n end
                        end
                        for _, n in ipairs(k_own_nums) do
                            if not seen_n[n] then seen_n[n] = true; all_nums[#all_nums + 1] = n end
                        end
                        local lim = math.min(#all_nums, 32)
                        for i1 = 1, lim do
                            local ok1, v1 = orig_pcall(k_fn, has_any_enc_slot, all_nums[i1])
                            if ok1 and orig_type(v1) == "string" and expected_set[v1] then
                                num_upv_bruteforce_leaks = num_upv_bruteforce_leaks + 1
                            end
                            for i2 = 1, lim do
                                local ok2, v2 = orig_pcall(k_fn, has_any_enc_slot, all_nums[i1], all_nums[i2])
                                if ok2 and orig_type(v2) == "string" and expected_set[v2] then
                                    num_upv_bruteforce_leaks = num_upv_bruteforce_leaks + 1
                                end
                            end
                        end
                    end

                    -- Determine exact `_pseed` of `proto_tbl` among its numeric fields
                    local cand_pseeds = {{}}
                    if proto_tbl then
                        for s = 1, 11 do
                            if orig_type(proto_tbl[s]) == "number" then
                                cand_pseeds[#cand_pseeds + 1] = proto_tbl[s]
                            end
                        end
                    end
                    local proto_pseed = cand_pseeds[1] or 0
                    if has_any_enc_slot and #cand_pseeds > 1 then
                        for _, cp in ipairs(cand_pseeds) do
                            local tq1, tq2 = wb_make_q(has_any_enc_slot, cp)
                            local okt, vt = orig_pcall(k_fn, has_any_enc_slot, tq1, tq2)
                            if okt and orig_type(vt) == "string" and (#vt == 0 or expected_set[vt] or #cand_pseeds == 1) then
                                if expected_set[vt] then
                                    proto_pseed = cp
                                    break
                                end
                            end
                        end
                    end

                    -- 3) White-box sweep across 1..max_probe to audit <=24-slot LRU & Sensitive No-Cache!
                    local cacheable_indices = {{}}
                    local cacheable_values = {{}}
                    local any_str_idx, any_str_val = nil, nil
                    for idx = 1, max_probe do
                        local q1, q2 = wb_make_q(idx, proto_pseed)
                        local ok_k, val = orig_pcall(k_fn, idx, q1, q2)
                        if ok_k and orig_type(val) == "string" then
                            if any_str_idx == nil and #val >= 2 then
                                any_str_idx, any_str_val = idx, val
                            end
                            local sens = is_sensitive_str(val)
                            if sens then
                                sensitive_tested = sensitive_tested + 1
                                for _, tu in ipairs(tbl_upvs) do
                                    if count_entries(tu) <= 24 then
                                        for _, tv in orig_pairs(tu) do
                                            if tv == val then
                                                sensitive_cached_leaks = sensitive_cached_leaks + 1
                                            end
                                        end
                                    end
                                end
                            else
                                cacheable_indices[#cacheable_indices + 1] = idx
                                cacheable_values[idx] = val
                            end

                            for _, tu in ipairs(tbl_upvs) do
                                local is_lru_v = true
                                local rcnt = 0
                                local tk, tv = orig_next(tu, nil)
                                while tk ~= nil do
                                    rcnt = rcnt + 1
                                    if orig_type(tk) ~= "number" or tk < 1 or tk > 32 or orig_type(tv) ~= "string" then
                                        is_lru_v = false
                                        break
                                    end
                                    tk, tv = orig_next(tu, tk)
                                end
                                if is_lru_v and rcnt > 0 then
                                    if rcnt > max_lru_v_occupancy then
                                        max_lru_v_occupancy = rcnt
                                    end
                                    if rcnt > 24 then
                                        return false, "LRU cache table exceeded 24 entries: " .. orig_tostring(rcnt)
                                    end
                                end
                            end
                        end
                    end

                    local n_enc = enc_slot_count
                    total_enc_strings_across_protos = total_enc_strings_across_protos + n_enc
                    if n_enc > max_enc_strings_single_proto then
                        max_enc_strings_single_proto = n_enc
                    end

                    local n_cacheable = #cacheable_indices
                    if n_cacheable >= 26 then
                        lru_tested_gt25 = true
                        local first_str = cacheable_values[cacheable_indices[1]]
                        local last_str = cacheable_values[cacheable_indices[n_cacheable]]
                        local found_last = false
                        local evicted_first = true
                        local distinct_from_tail = true
                        for s = math.max(1, n_cacheable - 23), n_cacheable do
                            if cacheable_values[cacheable_indices[s]] == first_str then
                                distinct_from_tail = false
                            end
                        end
                        for _, tu in ipairs(tbl_upvs) do
                            local ec = count_entries(tu)
                            if ec >= 1 and ec <= 24 then
                                for slot = 1, 24 do
                                    if tu[slot] == last_str then found_last = true end
                                    if distinct_from_tail and tu[slot] == first_str then
                                        evicted_first = false
                                    end
                                end
                            end
                        end
                        if evicted_first and (found_last or max_lru_v_occupancy <= 24) then
                            lru_eviction_verified = true
                        end
                    end

                    -- 4) Verify dynamic salt binding: perturbing `_p_ss` upvalue alters decrypted output!
                    if any_str_idx ~= nil and not salt_perturbation_changed_output then
                        local q1, q2 = wb_make_q(any_str_idx, proto_pseed)
                        local saved_lrus = {{}}
                        for ti, tu in ipairs(tbl_upvs) do
                            if count_entries(tu) <= 24 then
                                local is_meta = false
                                for _, v in orig_pairs(tu) do
                                    if orig_type(v) == "number" and v > 65536 then is_meta = true; break end
                                    if orig_type(v) == "boolean" or buf_store[v] ~= nil then is_meta = true; break end
                                end
                                if not is_meta then
                                    local snap = {{}}
                                    for k, v in orig_pairs(tu) do snap[k] = v; tu[k] = nil end
                                    saved_lrus[ti] = snap
                                end
                            end
                        end

                        for _, slot_u in ipairs(num_upv_slots) do
                            local _, orig_num = orig_getupvalue(k_fn, slot_u)
                            if orig_num >= 2 and orig_num <= 16777216 then
                                orig_setupvalue(k_fn, slot_u, (orig_num + 73) % 251 + 2)
                                local ok_p, pert = orig_pcall(k_fn, any_str_idx, q1, q2)
                                orig_setupvalue(k_fn, slot_u, orig_num)
                                for ti in orig_pairs(saved_lrus) do
                                    local tu = tbl_upvs[ti]
                                    for k in orig_pairs(tu) do tu[k] = nil end
                                end
                                if ok_p and orig_type(pert) == "string" and pert ~= any_str_val then
                                    salt_perturbation_changed_output = true
                                    break
                                end
                            end
                        end

                        for ti, snap in orig_pairs(saved_lrus) do
                            local tu = tbl_upvs[ti]
                            for k, v in orig_pairs(snap) do tu[k] = v end
                        end
                    end

                    return true, "ok"
                end

                for i = 1, #k_closures do
                    local do_deep = (deep_sweep_done < 25) or (not lru_tested_gt25)
                    if do_deep then deep_sweep_done = deep_sweep_done + 1 end
                    local ok_k, err_k = inspect_k_closure(k_closures[i], do_deep)
                    if not ok_k then
                        restore_env()
                        return {{ ok = false, err = "Pillar 2 K(idx) audit error: " .. orig_tostring(err_k) }}
                    end
                end

                -- =================================================================
                -- PILLAR 3: Lexical Upvalue Binding Audit across Stage-2 Closures
                -- =================================================================
                local awxs_upv_tonum = false
                local awxs_upv_sel = false
                local awxs_upv_mflr = false
                local awxs_upv_unpack = false
                local awxs_upv_bru8 = false

                for fn in orig_pairs(visited_funcs) do
                    if not orig_rawequal(fn, chunk_fn) and not host_c_set[fn] then
                        local inf = orig_getinfo(fn, "S")
                        if inf and inf.what == "Lua" then
                            local u = 1
                            while u <= 60 do
                                local uname, uval = orig_getupvalue(fn, u)
                                if not uname then break end
                                if orig_rawequal(uval, orig_tonum) then awxs_upv_tonum = true end
                                if orig_rawequal(uval, orig_sel) then awxs_upv_sel = true end
                                if orig_rawequal(uval, orig_mflr) then awxs_upv_mflr = true end
                                if orig_rawequal(uval, orig_unpack) then awxs_upv_unpack = true end
                                if orig_rawequal(uval, orig_bru8) then awxs_upv_bru8 = true end
                                u = u + 1
                            end
                        end
                    end
                end

                restore_env()

                return {{
                    ok = true,
                    ok_exec = ok_exec,
                    builder_invoked = builder_invoked,
                    builder_ok = builder_ok,
                    builder_err = builder_err,
                    post_boot_index_mt_calls = post_boot_index_mt_calls,
                    unexpected_index_mt_tables = unexpected_index_mt_tables,
                    visited_table_count = count_entries(visited_tables),
                    max_expected_strings_in_any_table = max_expected_strings_in_any_table,
                    boot_proto_count = boot_proto_count,
                    proto_count = #proto_tables,
                    proto_slot_min = proto_slot_min,
                    proto_slot_max = proto_slot_max,
                    ks_arr_found = ks_arr_found,
                    k_closure_count = #k_closures,
                    total_enc_strings_across_protos = total_enc_strings_across_protos,
                    max_enc_strings_single_proto = max_enc_strings_single_proto,
                    max_lru_v_occupancy = max_lru_v_occupancy,
                    buf_enc_count = buf_enc_count,
                    tbl_enc_count = tbl_enc_count,
                    sensitive_tested = sensitive_tested,
                    sensitive_cached_leaks = sensitive_cached_leaks,
                    k_has_concat_upvalue = k_has_concat_upvalue,
                    plaintext_in_backing_tables = plaintext_in_backing_tables,
                    unauth_k_leaks = unauth_k_leaks,
                    num_upv_bruteforce_leaks = num_upv_bruteforce_leaks,
                    exported_fn_has_table_upv = exported_fn_has_table_upv,
                    salt_perturbation_changed_output = salt_perturbation_changed_output,
                    lru_tested_gt25 = lru_tested_gt25,
                    lru_eviction_verified = lru_eviction_verified,
                    awxs_upv_tonum = awxs_upv_tonum,
                    awxs_upv_sel = awxs_upv_sel,
                    awxs_upv_mflr = awxs_upv_mflr,
                    awxs_upv_unpack = awxs_upv_unpack,
                    awxs_upv_bru8 = awxs_upv_bru8,
                }}
            end
        end)()
        """
    )
    return rt, inspector_fn


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Steph HUB v8.0 Luau getgc(true), Zero-_ks, Lazy Proto, Luau buffer & 24-LRU Inspector"
    )
    parser.add_argument("--repo", default=REPO_DIR, help="Path to pet99bynhmt repository")
    args = parser.parse_args()

    t0 = time.time()
    on_disk_targets = get_target_files(args.repo)

    audit_items: List[Tuple[str, str, bool]] = []
    for rel in on_disk_targets:
        obf_path = os.path.join(args.repo, rel)
        if not os.path.isfile(obf_path):
            print(f"[FAIL] Missing obfuscated file: {obf_path}", flush=True)
            return 1
        with open(obf_path, "r", encoding="utf-8") as f:
            audit_items.append((rel, f.read(), True))

    # In monolith-only mode, synthesize v8.0 in-memory builds of representative modules from unobf/
    # so builder execution, >=26-string LRU eviction, and sensitive no-cache are thoroughly verified!
    if len(on_disk_targets) == 1:
        obf_mod = load_obf_module(args.repo)
        bridge = obf_mod.PrometheusBridge()
        for idx, srel in enumerate(SYNTH_AUDIT_MODULES):
            upath = None
            for cand_dir in (os.path.join(args.repo, "unobf"), UNOBF_EXTERNAL_DIR, WORKSPACE_SRC_DIR):
                cpath = os.path.join(cand_dir, srel)
                if os.path.isfile(cpath):
                    upath = cpath
                    break
            if upath:
                with open(upath, "r", encoding="utf-8") as f:
                    sclean = f.read()
                sobf = obf_mod.compile_polymorphic_vm(
                    sclean, srel, bridge, file_seed=910000 + idx * 1337, target="luau"
                )
                audit_items.append((srel, sobf, False))

    print("================================================================================", flush=True)
    print(
        f" Steph HUB v8.0 Luau GC, Zero-_ks, Lazy Proto & 24-LRU Audit "
        f"({len(on_disk_targets)} on-disk + {len(audit_items) - len(on_disk_targets)} in-memory v8.0 modules)",
        flush=True,
    )
    print("================================================================================", flush=True)

    extractor = AstStringExtractor()

    pillar1_errors: List[str] = []
    pillar2_errors: List[str] = []
    pillar3_errors: List[str] = []

    audited_reports: List[Dict[str, object]] = []
    gt25_lru_modules_tested = 0
    total_sensitive_tested = 0

    for rel, obf_code, is_disk in audit_items:
        clean_code = load_clean_source_for_file(rel, obf_code, args.repo)
        expected_strings, _, total_unique_strs, total_ast_protos = extractor.extract(clean_code, rel)

        rt, inspector_fn = build_inspector_runtime()
        lua_str_tbl = rt.table_from(sorted(expected_strings))
        rep = inspector_fn(obf_code, rel, lua_str_tbl, len(expected_strings))

        if not rep["ok"]:
            pillar1_errors.append(f"[{rel}] Inspector runtime failure: {rep['err']}")
            continue

        if int(rep["post_boot_index_mt_calls"]) != 0:
            pillar1_errors.append(
                f"[{rel}] Expected 0 Stage-2 setmetatable(..., {{__index=...}}) calls, got {rep['post_boot_index_mt_calls']}"
            )
        if int(rep["unexpected_index_mt_tables"]) != 0:
            pillar1_errors.append(
                f"[{rel}] Found {rep['unexpected_index_mt_tables']} tables in getgc(true) with an unexpected __index metatable!"
            )
        if bool(rep["ks_arr_found"]):
            pillar1_errors.append(
                f"[{rel}] Found exposed 4-element numeric `_ks` key table in getgc(true)!"
            )
        if int(rep["proto_slot_min"]) < 9 or int(rep["proto_slot_max"]) > 11:
            pillar1_errors.append(
                f"[{rel}] Expected polymorphic prototype slot count in 9..11, got {rep['proto_slot_min']}..{rep['proto_slot_max']}"
            )
        if rel == "main.lua" and total_ast_protos > 500 and int(rep["boot_proto_count"]) >= 50:
            pillar1_errors.append(
                f"[main.lua] Lazy prototype deserialization broken: {rep['boot_proto_count']}/{total_ast_protos} prototypes unpacked at boot!"
            )
        if int(rep["plaintext_in_backing_tables"]) != 0:
            pillar1_errors.append(
                f"[{rel}] Found {rep['plaintext_in_backing_tables']} unencrypted plaintext strings in K backing tables!"
            )
        if total_unique_strs > 24 and int(rep["max_expected_strings_in_any_table"]) >= total_unique_strs:
            pillar1_errors.append(
                f"[{rel}] A table in getgc(true) held {rep['max_expected_strings_in_any_table']}/{total_unique_strs} decrypted strings!"
            )
        if rel in ("manifest.lua", "lib/config.lua") or rel.startswith("modules/"):
            if not rep["ok_exec"]:
                pillar1_errors.append(f"[{rel}] Top-level execution failed!")
            if (rel == "lib/config.lua" or rel.startswith("modules/")) and (
                not rep["builder_invoked"] or not rep["builder_ok"]
            ):
                pillar1_errors.append(
                    f"[{rel}] Builder closure invocation failed: invoked={rep['builder_invoked']} err={rep['builder_err']}"
                )

        if int(rep["proto_count"]) < 1 or int(rep["k_closure_count"]) < 1:
            pillar2_errors.append(
                f"[{rel}] Failed to discover Stage-2 prototypes/K closures (protos={rep['proto_count']})"
            )
        if int(rep["unauth_k_leaks"]) != 0:
            pillar2_errors.append(
                f"[{rel}] Unauthenticated K(idx) oracle leaked {rep['unauth_k_leaks']} values!"
            )
        if int(rep["num_upv_bruteforce_leaks"]) != 0:
            pillar2_errors.append(
                f"[{rel}] getgc(true) numeric-upvalue brute-force unlocked {rep['num_upv_bruteforce_leaks']} strings from K!"
            )
        if int(rep["tbl_enc_count"]) != 0 or (int(rep["total_enc_strings_across_protos"]) > 0 and int(rep["buf_enc_count"]) == 0):
            pillar2_errors.append(
                f"[{rel}] Expected `_enc_k` entries to be native Luau `buffer` userdata, got buf={rep['buf_enc_count']} tbl={rep['tbl_enc_count']}"
            )
        if int(rep["sensitive_cached_leaks"]) != 0:
            pillar2_errors.append(
                f"[{rel}] Sensitive string was cached in `_lru_v` ({rep['sensitive_cached_leaks']} leaks)!"
            )
        total_sensitive_tested += int(rep["sensitive_tested"])

        if rep["exported_fn_has_table_upv"]:
            pillar2_errors.append(
                f"[{rel}] Exported Stage-2 closure exposes prototype or upvalue table directly in debug.getupvalue!"
            )
        if rep["k_has_concat_upvalue"]:
            pillar2_errors.append(f"[{rel}] Stage-2 K(idx) closure captures table.concat as an upvalue!")
        if int(rep["max_lru_v_occupancy"]) > 24:
            pillar2_errors.append(
                f"[{rel}] Adaptive LRU exceeded 24-slot bound! max_lru_v={rep['max_lru_v_occupancy']}"
            )
        if int(rep["total_enc_strings_across_protos"]) > 0 and not rep["salt_perturbation_changed_output"]:
            pillar2_errors.append(f"[{rel}] Perturbing K(idx) salt upvalue did not alter decrypted string output!")

        if bool(rep["lru_tested_gt25"]):
            if not bool(rep["lru_eviction_verified"]):
                pillar2_errors.append(
                    f"[{rel}] Prototype with >25 cacheable strings failed 24-slot LRU eviction check!"
                )
            else:
                gt25_lru_modules_tested += 1

        missing_upvs: List[str] = []
        if not rep["awxs_upv_tonum"]:
            missing_upvs.append("tonumber")
        if not rep["awxs_upv_sel"]:
            missing_upvs.append("select")
        if not rep["awxs_upv_mflr"]:
            missing_upvs.append("math.floor")
        if not rep["awxs_upv_unpack"]:
            missing_upvs.append("unpack")
        if not rep["awxs_upv_bru8"]:
            missing_upvs.append("buffer.readu8")
        if missing_upvs:
            pillar3_errors.append(
                f"[{rel}] Stage-2 closures missing lexical C-closure upvalues: {', '.join(missing_upvs)}"
            )

        audited_reports.append({
            "file": rel + ("" if is_disk else " [synth]"),
            "tables": int(rep["visited_table_count"]),
            "boot_protos": int(rep["boot_proto_count"]),
            "total_ast_protos": total_ast_protos,
            "slots": f"{rep['proto_slot_min']}..{rep['proto_slot_max']}",
            "enc_strs": int(rep["total_enc_strings_across_protos"]),
            "lru_max": int(rep["max_lru_v_occupancy"]),
            "sens": int(rep["sensitive_tested"]),
        })

    if gt25_lru_modules_tested < 5:
        pillar2_errors.append(
            f"Expected at least 5 modules with >=26 cacheable strings per prototype for LRU eviction testing, got {gt25_lru_modules_tested}"
        )
    if total_sensitive_tested < 10:
        pillar2_errors.append(
            f"Expected >=10 sensitive strings audited for no-cache policy, got {total_sensitive_tested}"
        )

    print("\n[Pillar 1/3] `getgc(true)` Heap, Polymorphic Protos (`9..11` slots), Zero `_ks` & Lazy Boot Audit...", flush=True)
    if pillar1_errors:
        for e in pillar1_errors:
            print(f"  FAIL: {e}", flush=True)
    else:
        print(
            f"  PASS: {len(audited_reports)}/{len(audit_items)} targets verified — 0 `_ks` 4-word key tables, "
            f"polymorphic 9..11 prototype slots, lazy child prototype materialization confirmed on main.lua!",
            flush=True,
        )

    print("\n[Pillar 2/3] Rolling-`_vst` `K` Brute-Force Immunity, Luau `buffer`, 24-LRU & Sensitive No-Cache...", flush=True)
    if pillar2_errors:
        for e in pillar2_errors:
            print(f"  FAIL: {e}", flush=True)
    else:
        print(
            f"  PASS: {len(audited_reports)}/{len(audit_items)} targets verified ({gt25_lru_modules_tested} >25-str LRU modules, "
            f"{total_sensitive_tested} sensitive strings never cached) — 0 brute-force leaks, 100% Luau `buffer` `_enc_k`, <=24 LRU!",
            flush=True,
        )

    print("\n[Pillar 3/3] Lexical Upvalue Binding Audit (`debug.getupvalue` on Stage-2 Closures)...", flush=True)
    if pillar3_errors:
        for e in pillar3_errors:
            print(f"  FAIL: {e}", flush=True)
    else:
        print(
            f"  PASS: {len(audited_reports)}/{len(audit_items)} targets verified — `tonumber`, `select`, `math.floor`, "
            f"`unpack`, `buffer.readu8` bound as immutable lexical C-closure upvalues!",
            flush=True,
        )

    print("\n  Sample v8.0 Deep Inspection Telemetry:", flush=True)
    for r in audited_reports[:8]:
        print(
            f"    - {r['file']:28s} | getgc_tbls={r['tables']:4d} | boot_protos={r['boot_protos']:2d}/{r['total_ast_protos']:4d} | "
            f"slots={r['slots']} | enc_bufs={r['enc_strs']:4d} | lru_max={r['lru_max']:2d} (<=24) | no_cache_sens={r['sens']:3d}",
            flush=True,
        )

    all_ok = not (pillar1_errors or pillar2_errors or pillar3_errors)
    elapsed = time.time() - t0
    print("\n================================================================================", flush=True)
    if all_ok:
        print(f" [ALL 3 V8.0 GC & UPVALUE PILLARS PASSED] {len(audited_reports)}/{len(audit_items)} targets verified in {elapsed:.2f}s", flush=True)
        print("================================================================================", flush=True)
        return 0
    else:
        print(f" [GC & UPVALUE AUDIT FAILED] See errors above ({elapsed:.2f}s)", flush=True)
        print("================================================================================", flush=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())
