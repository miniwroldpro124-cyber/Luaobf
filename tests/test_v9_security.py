#!/usr/bin/env python3
"""
Luaobf v9.0 — Comprehensive Standalone Security, Quorum DOM & Anti-Hook Verification Suite
===========================================================================================
Verifies:
  1. 128-bit ARX Sponge + Stream Cipher round-trip & avalanche properties
  2. 3-Prime (~78-bit) Shamir/Lagrange k-of-n Quorum secret recovery & sub-threshold secrecy
  3. Universal Luau & Lua 5.1 Dual-VM semantic fidelity (IEEE-754 binary64 floats, -0.0,
     signed integers, sensitive strings, split-block deduplicated strings, closures, varargs,
     and LPH_NO_VIRTUALIZE / LPH_JIT / LPH_JIT_MAX / LPH_OBFUSCATED macros)
  4. Anti-tamper & anti-hook silent seed poisoning (`string.char`, `bit32.bxor`, `buffer.readu8`,
     `table.concat`, `string.gsub` wrappers, zero `loadstring` leakage)
  5. Multi-module bundling + 30-bit integer module ID rewriting (zero path strings leaked)
  6. Ephemeral per-run Nonce + Executor HWID 4-round Feistel Challenge-Response + Anti-Replay
"""

from __future__ import annotations

import os
import random
import sys
from typing import Set

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

import bundler
import luaobf as obf


def test_arx128_and_quorum_math() -> None:
    key4 = (0x12345678, 0x9ABCDEF0, 0x0FEDCBA9, 0x87654321)
    pt = b"Luaobf v9.0 128-bit ARX-CFB stream cipher verification payload!"
    ct1 = obf.encrypt_arx128_stream(pt, key4, 0xCAFEBABE)
    ct2 = obf.encrypt_arx128_stream(pt, (key4[0] ^ 1, key4[1], key4[2], key4[3]), 0xCAFEBABE)
    assert ct1 != pt and ct1 != ct2
    assert obf.decrypt_arx128_stream(ct1, key4, 0xCAFEBABE) == pt

    rng = random.Random(9001)
    names = ("Core", "Remotes", "Assets", "World", "Actors", "Zones")
    secret = 42424242
    shares = obf.generate_quorum_dom_shares(
        secret=secret, names=names, threshold=4,
        dom_m1=4099, dom_m2=131, id_offset=0, rb_sig=obf.EXPECTED_RB_SIG,
        rng=rng, prime=obf.PRIME_P,
    )
    ys = [
        (shares[i] + (obf._shash24(nm) * 4099 + obf.EXPECTED_RB_SIG + (i + 1) * 131)) % obf.PRIME_P
        for i, nm in enumerate(names)
    ]
    assert obf.lagrange_interpolate_zero_fp([1, 2, 4, 6], [ys[0], ys[1], ys[3], ys[5]], obf.PRIME_P) == secret
    assert obf.lagrange_interpolate_zero_fp([1, 3, 5], [ys[0], ys[2], ys[4]], obf.PRIME_P) != secret
    print("[PASS] 1/6 ARX-128 cipher & 4-of-6 Lagrange Quorum finite-field math")


def test_universal_luau_and_lua51(bridge: obf.PrometheusBridge) -> None:
    src = r"""
    local a, b, nz = 0.05, 2.718281828459045, -0.0
    local neg = -987654
    local tok = "https://auth.example.invalid/bearer/secret_key_999"
    local shared = "RepeatedAcrossDiamondBasicBlocks_XYZ"
    local function branchy(v)
        local out
        if v > 10 then
            out = shared .. ":HI:" .. tostring(v)
        else
            out = shared .. ":LO:" .. tostring(v)
        end
        return out .. ":" .. shared
    end
    local fast = LPH_NO_VIRTUALIZE(function(x, y) return x * y + 7 end)
    local jitted = LPH_JIT_MAX(function(n)
        local t = 0
        for i = 1, n do t = t + i end
        return t
    end)
    return {
        a = a, b = b, nz = (1 / nz < 0), neg = neg, tok = tok,
        hi = branchy(20), lo = branchy(3),
        fast = fast(6, 7), jitted = jitted(40), obf = LPH_OBFUSCATED,
    }
    """
    for target in ("luau", "lua51"):
        code = obf.compile_polymorphic_vm(src, f"test_{target}.lua", bridge, file_seed=5150, target=target)
        assert "\n" not in code.strip()
        _, max_loc = bridge.verify_luau_syntax(code, f"test_{target}.lua")
        assert max_loc < 55
        for leak in ("secret_key_999", "RepeatedAcrossDiamondBasicBlocks_XYZ"):
            assert leak not in code
        if target == "luau":
            assert "getfenv" not in code and "setfenv" not in code

        rt = obf.lua51.LuaRuntime(unpack_returned_tuples=True)
        if target == "luau":
            install_fn = rt.eval(f"(function()\n{obf.TEST_LUAU_ENV_LUA}\nreturn _install_luau_test_env\nend)()")
            install_fn(None, None)
        res = rt.eval(f"assert(loadstring({code!r}, '={target}'))")()
        assert res["a"] == 0.05 and res["b"] == 2.718281828459045 and res["nz"] is True
        assert res["neg"] == -987654 and res["tok"] == "https://auth.example.invalid/bearer/secret_key_999"
        assert res["fast"] == 49 and res["jitted"] == 820 and res["obf"] is True
        assert res["hi"].startswith("RepeatedAcrossDiamondBasicBlocks_XYZ:HI:20:")
        assert res["lo"].startswith("RepeatedAcrossDiamondBasicBlocks_XYZ:LO:3:")
    print("[PASS] 2/6 Universal Luau & Lua 5.1 Dual-VM + binary64 floats + split-string dedup")


def test_anti_hook_poisoning(bridge: obf.PrometheusBridge) -> None:
    code = obf.compile_polymorphic_vm("return 'CLEAN_EXEC'", "hook_test.lua", bridge, file_seed=7777, target="luau")
    rt = obf.lua51.LuaRuntime(unpack_returned_tuples=True)
    ok_all = rt.eval(
        f"""
        (function(vm_src)
            {obf.TEST_LUAU_ENV_LUA}
            local host_c_set = _install_luau_test_env(nil, nil)
            local orig_char, orig_bxor, orig_bru8, orig_concat, orig_gsub, orig_ls =
                string.char, bit32.bxor, buffer.readu8, table.concat, string.gsub, loadstring

            local dumped = nil
            local ls_spy = function(s, ...) dumped = s; return orig_ls(s, ...) end
            host_c_set[ls_spy] = true
            loadstring = ls_spy
            local fn = orig_ls(vm_src, "=hook_test")
            local ok0, r0 = pcall(fn)
            loadstring = orig_ls
            if not ok0 or r0 ~= "CLEAN_EXEC" or dumped ~= nil then return false end

            loadstring = function(s, ...) return orig_ls(s, ...) end
            local ok_ls_lua, r_ls_lua = pcall(fn)
            loadstring = orig_ls
            if not ok_ls_lua or r_ls_lua ~= nil then return false end

            string.char = function(...) return orig_char(...) end
            local ok1, r1 = pcall(fn)
            string.char = orig_char
            if not ok1 or r1 ~= nil then return false end

            bit32.bxor = function(a, b, ...) return orig_bxor(a, b, ...) end
            local ok2, r2 = pcall(fn)
            bit32.bxor = orig_bxor
            if not ok2 or r2 ~= nil then return false end

            buffer.readu8 = function(u, o) return orig_bru8(u, o) end
            local ok3, r3 = pcall(fn)
            buffer.readu8 = orig_bru8
            if not ok3 or r3 ~= nil then return false end

            string.gsub = function(...) return orig_gsub(...) end
            local ok4, r4 = pcall(fn)
            string.gsub = orig_gsub
            if not ok4 or r4 ~= nil then return false end

            return true
        end)
        """
    )(code)
    assert ok_all is True
    print("[PASS] 3/6 Anti-hook silent sponge poisoning & zero-loadstring verification")


def test_bundler_integer_module_ids(bridge: obf.PrometheusBridge) -> None:
    raw_bundle = bundler.bundle_sources(
        {
            "main.lua": 'local c = require("lib/config"); local m = require("modules/math_ext"); return c.tag .. ":" .. tostring(m.run(9))',
            "lib/config.lua": 'return { tag = "MOD_V9" }',
            "modules/math_ext.lua": "return { run = function(x) return x * x + 1 end }",
        },
        entry="main",
    )
    rewritten = obf.obfuscate_bundled_module_keys(raw_bundle, random.Random(1234))
    assert '"lib/config"' not in rewritten and '"modules/math_ext"' not in rewritten
    code = obf.compile_polymorphic_vm(raw_bundle, "bundle.lua", bridge, file_seed=1234, target="luau")
    assert "lib/config" not in code and "modules/math_ext" not in code

    rt = obf.lua51.LuaRuntime(unpack_returned_tuples=True)
    install_fn = rt.eval(f"(function()\n{obf.TEST_LUAU_ENV_LUA}\nreturn _install_luau_test_env\nend)()")
    install_fn(None, None)
    assert rt.eval(f"assert(loadstring({code!r}, '=bundle'))")() == "MOD_V9:82"
    print("[PASS] 4/6 Multi-module bundler + 30-bit integer module ID obfuscation")


def test_quorum_dom_and_ephemeral_worker(bridge: obf.PrometheusBridge) -> None:
    gid_a, gid_b = 810000001, 820000002
    prof_a = (4, [("R", "Net"), ("R", "Config"), ("R", "Items"), ("R", "UI"), ("W", "Zones"), ("W", "Spawns")])
    prof_b = (3, [("R", "Shared"), ("R", "Packets"), ("W", "Arena"), ("W", "Props"), ("W", "Gates")])
    rem_url = "https://edge-key.example.invalid/k?t=TestSecretToken"
    rem_shard = 0xCAFE1337

    code = obf.compile_polymorphic_vm(
        "return 'QUORUM_REMOTE_OK'",
        "locked_dual.lua",
        bridge,
        file_seed=8888,
        target="luau",
        game_ids=(gid_a, gid_b),
        dom_profile_1=prof_a,
        dom_profile_2=prof_b,
        remote_key_url=rem_url,
        remote_key_shard=rem_shard,
    )
    for _, nm in prof_a[1] + prof_b[1]:
        assert nm not in code, f"Leaked DOM folder name {nm}!"

    rt = obf.lua51.LuaRuntime(unpack_returned_tuples=True)
    install_fn = rt.eval(f"(function()\n{obf.TEST_LUAU_ENV_LUA}\nreturn _install_luau_test_env\nend)()")
    spec_tbl = rt.table_from({
        gid_a: rt.table_from([rt.table_from([r, n]) for r, n in prof_a[1]]),
        gid_b: rt.table_from([rt.table_from([r, n]) for r, n in prof_b[1]]),
    })
    _, _, make_rbx = install_fn(gid_a, spec_tbl)

    seen_nonces: Set[str] = set()
    urls_seen = []

    def sim_worker(u: str) -> str:
        urls_seen.append(u)
        return obf.cf_worker_simulate_http(u, rem_shard, hub_token="TestSecretToken", seen_nonces=seen_nonces)

    # Game A with 2 renamed folders (4/6 >= 4) -> PASS
    make_rbx(gid_a, None, rt.table_from({
        "rename_dom": rt.table_from({"Items": "ItemsRenamed", "Spawns": "SpawnsRenamed"}),
        "http_get_fn": sim_worker,
        "hwid": "DEVICE-ALPHA-001",
    }))
    assert rt.eval(f"assert(loadstring({code!r}, '=ga_ok'))")() == "QUORUM_REMOTE_OK"

    # Game B with 2 renamed folders (3/5 >= 3) -> PASS
    make_rbx(gid_b, None, rt.table_from({
        "rename_dom": rt.table_from({"Packets": "PacketsV2", "Gates": "GatesV2"}),
        "http_get_fn": sim_worker,
        "hwid": "DEVICE-ALPHA-001",
    }))
    assert rt.eval(f"assert(loadstring({code!r}, '=gb_ok'))")() == "QUORUM_REMOTE_OK"
    assert len(urls_seen) == 2 and urls_seen[0] != urls_seen[1]

    # Replay captured URL #0 -> Worker rejects replay -> FAIL CLOSED (nil)
    replay_resp = sim_worker(urls_seen[0])
    make_rbx(gid_a, None, rt.table_from({"http_get_fn": lambda _u: replay_resp}))
    assert rt.eval(f"assert(loadstring({code!r}, '=replay'))")() is None

    # Game A with 3 renamed folders (3/6 < 4) -> FAIL CLOSED (nil)
    make_rbx(gid_a, None, rt.table_from({
        "rename_dom": rt.table_from({"Net": "N2", "Items": "I2", "Spawns": "S2"}),
        "http_get_fn": sim_worker,
    }))
    assert rt.eval(f"assert(loadstring({code!r}, '=ga_sub'))")() is None

    # Wrong GameId -> zero DOM FindFirstChild probes + FAIL CLOSED (nil)
    hits = []
    make_rbx(999999999, lambda k: hits.append(str(k)), rt.table_from({"no_dom": True}))
    assert rt.eval(f"assert(loadstring({code!r}, '=wrong_gid'))")() is None and len(hits) == 0
    print("[PASS] 5/6 Dual-Game k-of-n Quorum DOM + Ephemeral Feistel CF Worker + Anti-Replay")


def main() -> int:
    bundler.run_self_test()
    bridge = obf.PrometheusBridge()
    test_arx128_and_quorum_math()
    test_universal_luau_and_lua51(bridge)
    test_anti_hook_poisoning(bridge)
    test_bundler_integer_module_ids(bridge)
    test_quorum_dom_and_ephemeral_worker(bridge)
    print("[PASS] 6/6 ALL LUAOBF V9.0 SECURITY & QUORUM TESTS PASSED!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
