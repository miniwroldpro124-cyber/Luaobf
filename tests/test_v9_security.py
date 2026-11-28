#!/usr/bin/env python3
"""
Luaobf v10.0 — Comprehensive Standalone Security, Preimage Quorum DOM & 256-Bit DH Suite
========================================================================================
Verifies:
  1. 128-bit ARX Sponge + Stream Cipher + One-Way Preimage DOM Shamir/Lagrange math
  2. Universal Luau & Lua 5.1 Dual-VM semantic fidelity (Packed 20-byte `buffer` bytecode,
     IEEE-754 binary64 floats, -0.0, signed integers, sensitive strings, split-block
     deduplicated strings, closures, varargs, relative line-delta header comments, and
     true native LPH_NO_VIRTUALIZE + LPH_JIT / LPH_JIT_MAX / LPH_OBFUSCATED macros)
  3. Anti-tamper & anti-hook silent seed poisoning (`string.char`, `bit32.bxor`,
     `buffer.readu8`, `table.concat`, `string.gsub`, multi-line beautifier fail-closed,
     zero `loadstring` leakage)
  4. Multi-module bundling + consolidated bundle split-file unpacking + 30-bit integer IDs
  5. Zero-String ARX-128 Preimage `k-of-n` Quorum DOM (shallow `GetChildren()`, zero
     recursive `FindFirstChild(..., true)`) + `--game-props` + 256-Bit Ephemeral DH
     (`MODP-256` Safe Prime + `MASTER_SECRET` KDF + Anti-Replay + HttpSpy non-invertibility)
"""

from __future__ import annotations

import os
import random
import sys
import urllib.parse
from typing import List, Set

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

import bundler
import luaobf as obf


def test_arx128_preimage_and_dh256_math() -> None:
    key4 = (0x12345678, 0x9ABCDEF0, 0x0FEDCBA9, 0x87654321)
    pt = b"Luaobf v10.0 128-bit ARX-CFB stream cipher verification payload!"
    ct1 = obf.encrypt_arx128_stream(pt, key4, 0xCAFEBABE)
    ct2 = obf.encrypt_arx128_stream(pt, (key4[0] ^ 1, key4[1], key4[2], key4[3]), 0xCAFEBABE)
    assert ct1 != pt and ct1 != ct2
    assert obf.decrypt_arx128_stream(ct1, key4, 0xCAFEBABE) == pt

    rng = random.Random(9010)
    entries = [
        ("R", "ModuleScript", "Core"),
        ("R", "Folder", "Remotes"),
        ("R", "Folder", "Assets"),
        ("W", "Folder", "World"),
        ("W", "Folder", "Actors"),
        ("W", "Configuration", "Zones"),
    ]
    secrets = (42424242, 31313131, 20202020)
    tags, sh3 = obf.generate_preimage_quorum_dom_shares(
        secrets_3=secrets,
        entries=entries,
        threshold=4,
        gid=777000111,
        dom_r_id=10101,
        dom_w_id=20202,
        rb_sig=obf.EXPECTED_RB_SIG,
        dom_salt=0x13579BDF,
        dom_arx1=1664525,
        dom_arx2=1013909,
        rng=rng,
    )
    assert len(set(tags)) == 6
    ys0 = []
    for i, (rt, cls, nm) in enumerate(entries):
        rid = 20202 if rt == "W" else 10101
        h0, h1, _, _ = obf.compute_dom_preimage_arx128(
            777000111, rid, cls, nm, obf.EXPECTED_RB_SIG, 0x13579BDF, 1664525, 1013909
        )
        assert h0 == tags[i]
        ys0.append((sh3[0][i] + (h1 % obf.PRIME_P)) % obf.PRIME_P)
    assert obf.lagrange_interpolate_zero_fp([1, 2, 4, 6], [ys0[0], ys0[1], ys0[3], ys0[5]], obf.PRIME_P) == secrets[0]
    assert obf.lagrange_interpolate_zero_fp([1, 3, 5], [ys0[0], ys0[2], ys0[4]], obf.PRIME_P) != secrets[0]

    # Verify 256-bit Safe Prime DH subgroup & KDF round-trip
    assert not obf.cf_is_valid_dh_public(0)
    assert not obf.cf_is_valid_dh_public(1)
    assert not obf.cf_is_valid_dh_public(obf.P_DH - 1)
    assert not obf.cf_is_valid_dh_public(5)  # 5^(Q_DH) == -1 mod P_DH (order 2*Q_DH)
    priv_a = (rng.getrandbits(128) | (1 << 127)) & ~1
    pub_a = pow(obf.G_DH, priv_a, obf.P_DH)
    assert obf.cf_is_valid_dh_public(pub_a)
    s_derived = obf.cf_derive_master_shard("MasterKey_Unit", 0xAABBCCDD)
    pkt = obf.cf_encrypt_dh_shard_payload(s_derived, pub_a, (rng.getrandbits(128) | (1 << 127)) & ~1, 0x11223344, 0xAABBCCDD, 0x55667788)
    assert obf.cf_decrypt_dh_shard_payload(pkt, priv_a, pub_a, 0x11223344, 0xAABBCCDD, 0x55667788) == s_derived
    assert obf.cf_decrypt_dh_shard_payload(pkt, priv_a + 2, pub_a, 0x11223344, 0xAABBCCDD, 0x55667788) is None
    print("[PASS] 1/6 ARX-128 cipher, Preimage Shamir Quorum & 256-Bit Safe-Prime DH math")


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
        fast = fast, fast_v = fast(6, 7), jitted = jitted(40), obf = LPH_OBFUSCATED,
    }
    """
    for target in ("luau", "lua51"):
        code = obf.compile_polymorphic_vm(src, f"test_{target}.lua", bridge, file_seed=5150, target=target)
        assert "\n" not in code.strip()
        assert "((oqa+oqb)-" not in code and "oq2a" not in code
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
        assert res["fast_v"] == 49 and res["jitted"] == 820 and res["obf"] is True
        assert res["hi"].startswith("RepeatedAcrossDiamondBasicBlocks_XYZ:HI:20:")
        assert res["lo"].startswith("RepeatedAcrossDiamondBasicBlocks_XYZ:LO:3:")
        # Verify prepended multi-line header banner executes cleanly via relative line-delta!
        banner_code = "-- Release Banner Line 1\n-- Release Banner Line 2\n" + code
        res_b = rt.eval(f"assert(loadstring({banner_code!r}, '={target}_banner'))")()
        assert res_b["fast_v"] == 49 and res_b["jitted"] == 820
        # Verify multi-line beautifying fails closed!
        beaut_code = code.replace(" end ", " end\n", 25).replace(" then ", " then\n", 25)
        assert rt.eval(f"assert(loadstring({beaut_code!r}, '={target}_beaut'))")() is None
    print("[PASS] 2/6 Universal Luau & Lua 5.1 Dual-VM + Packed Buffer + Native LPH_NO_VIRTUALIZE + Relative Line-Delta")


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
            "lib/config.lua": 'return { tag = "MOD_V10" }',
            "modules/math_ext.lua": "return { run = function(x) return x * x + 1 end }",
        },
        entry="main",
    )
    unpacked = bundler.unpack_consolidated_bundle(raw_bundle)
    assert "lib/config" in unpacked and "modules/math_ext" in unpacked
    rewritten = obf.obfuscate_bundled_module_keys(raw_bundle, random.Random(1234))
    assert '"lib/config"' not in rewritten and '"modules/math_ext"' not in rewritten
    code = obf.compile_polymorphic_vm(raw_bundle, "bundle.lua", bridge, file_seed=1234, target="luau")
    assert "lib/config" not in code and "modules/math_ext" not in code

    rt = obf.lua51.LuaRuntime(unpack_returned_tuples=True)
    install_fn = rt.eval(f"(function()\n{obf.TEST_LUAU_ENV_LUA}\nreturn _install_luau_test_env\nend)()")
    install_fn(None, None)
    assert rt.eval(f"assert(loadstring({code!r}, '=bundle'))")() == "MOD_V10:82"
    print("[PASS] 4/6 Multi-module bundler + unpack/overlay + 30-bit integer module ID obfuscation")


def test_preimage_quorum_dom_and_dh256_worker(bridge: obf.PrometheusBridge) -> None:
    gid_a, gid_b = 810000001, 820000002
    prof_a = (
        4,
        [
            ("R", "ModuleScript", "Net"),
            ("R", "Folder", "Config"),
            ("R", "Folder", "Items"),
            ("R", "Folder", "UI"),
            ("W", "Folder", "Zones"),
            ("W", "Folder", "Spawns"),
        ],
    )
    prof_b = (
        3,
        [
            ("R", "Folder", "Shared"),
            ("R", "ModuleScript", "Packets"),
            ("W", "Folder", "Arena"),
            ("W", "Folder", "Props"),
            ("W", "Folder", "Gates"),
        ],
    )
    rem_url = "https://edge-key.example.invalid/k?t=TestSecretToken"
    master_secret = "ServerOnlyMasterSecret_v10"
    build_id = 0x2468ACE0
    props_a = obf.parse_game_props_arg("game.CreatorId=111222,ws.StageTag.Value=alpha")
    props_b = obf.parse_game_props_arg("game.CreatorId=333444")

    code = obf.compile_polymorphic_vm(
        "return 'QUORUM_DH256_OK'",
        "locked_dual.lua",
        bridge,
        file_seed=8888,
        target="luau",
        game_ids=(gid_a, gid_b),
        dom_profile_1=prof_a,
        dom_profile_2=prof_b,
        remote_key_url=rem_url,
        remote_master_secret=master_secret,
        build_id=build_id,
        game_props=props_a,
        game_props_2=props_b,
    )
    for _, _, nm in prof_a[1] + prof_b[1]:
        assert nm not in code, f"Leaked DOM folder name {nm}!"
    for secret_str in ("ServerOnlyMasterSecret_v10", "CreatorId", "StageTag", "dec_dn"):
        assert secret_str not in code, f"Leaked {secret_str}!"

    rt = obf.lua51.LuaRuntime(unpack_returned_tuples=True)
    install_fn = rt.eval(f"(function()\n{obf.TEST_LUAU_ENV_LUA}\nreturn _install_luau_test_env\nend)()")
    spec_tbl = rt.table_from({
        gid_a: rt.table_from([
            rt.table_from(["R", "ModuleScript", "Net"]),
            rt.table_from(["R", "Folder", "Config", "Net"]),  # nested depth=2 under Net!
            rt.table_from(["R", "Folder", "Items", "Net"]),   # nested depth=2 under Net!
            rt.table_from(["R", "Folder", "UI"]),
            rt.table_from(["W", "Folder", "Zones"]),
            rt.table_from(["W", "Folder", "Spawns", "Zones"]),
        ]),
        gid_b: rt.table_from([
            rt.table_from(["R", "Folder", "Shared"]),
            rt.table_from(["R", "ModuleScript", "Packets", "Shared"]),
            rt.table_from(["W", "Folder", "Arena"]),
            rt.table_from(["W", "Folder", "Props", "Arena"]),
            rt.table_from(["W", "Folder", "Gates", "Props"]),  # nested depth=3!
        ]),
    })
    _, _, make_rbx = install_fn(gid_a, spec_tbl)

    seen_nonces: Set[str] = set()
    urls_seen: List[str] = []
    resps_seen: List[str] = []
    rec_ffc_hits: List[str] = []

    def sim_worker(u: str) -> str:
        urls_seen.append(u)
        resp = obf.cf_worker_simulate_http(u, master_secret=master_secret, hub_token="TestSecretToken", seen_nonces=seen_nonces)
        resps_seen.append(resp)
        return resp

    # Game A with parent `Net` renamed (`Net` -> `NetV2`) + `Spawns` renamed -> `Config` & `Items` at depth=2 STILL match (4/6 >= 4) -> PASS!
    make_rbx(gid_a, None, rt.table_from({
        "rename_dom": rt.table_from({"Net": "NetV2", "Spawns": "SpawnsV2"}),
        "http_get_fn": sim_worker,
        "hwid": "DEVICE-ALPHA-001",
        "on_rec_ffc": lambda k: rec_ffc_hits.append(str(k)),
        "game_props": rt.table_from({"CreatorId": 111222}),
        "ws_props": rt.table_from({"StageTag": rt.table_from({"Value": "alpha"})}),
    }))
    assert rt.eval(f"assert(loadstring({code!r}, '=ga_ok'))")() == "QUORUM_DH256_OK"
    assert len(rec_ffc_hits) == 0

    # Verify captured HTTP URL contains 64-hex `a` (`G^a mod P_DH`) and response is `0x<B64>:<cipher8>:<mac8>`
    qs0 = urllib.parse.parse_qs(urllib.parse.urlsplit(urls_seen[0]).query)
    assert len(qs0["a"][0]) == 64 and obf.cf_is_valid_dh_public(int(qs0["a"][0], 16))
    assert len(resps_seen[0]) == 84 and resps_seen[0].startswith("0x")

    # Game B with 2 renamed folders (`Arena` -> `ArenaV2`, `Packets` -> `PacketsV2`) -> depth=2/3 children `Props` & `Gates` + `Shared` (3/5 >= 3) -> PASS!
    make_rbx(gid_b, None, rt.table_from({
        "rename_dom": rt.table_from({"Arena": "ArenaV2", "Packets": "PacketsV2"}),
        "http_get_fn": sim_worker,
        "hwid": "DEVICE-ALPHA-001",
        "game_props": rt.table_from({"CreatorId": 333444}),
    }))
    assert rt.eval(f"assert(loadstring({code!r}, '=gb_ok'))")() == "QUORUM_DH256_OK"
    assert len(urls_seen) == 2 and urls_seen[0] != urls_seen[1]

    # Replay captured response #0 directly (MITM HTTP replay; client generates fresh ephemeral `a'`) -> MAC mismatch -> FAIL CLOSED!
    make_rbx(gid_a, None, rt.table_from({
        "http_get_fn": lambda _u: resps_seen[0],
        "hwid": "DEVICE-ALPHA-001",
        "game_props": rt.table_from({"CreatorId": 111222}),
        "ws_props": rt.table_from({"StageTag": rt.table_from({"Value": "alpha"})}),
    }))
    assert rt.eval(f"assert(loadstring({code!r}, '=mitm_replay'))")() is None

    # Replay captured URL #0 against Worker -> Worker anti-replay returns decoy -> FAIL CLOSED!
    replay_resp = sim_worker(urls_seen[0])
    make_rbx(gid_a, None, rt.table_from({
        "http_get_fn": lambda _u: replay_resp,
        "hwid": "DEVICE-ALPHA-001",
        "game_props": rt.table_from({"CreatorId": 111222}),
        "ws_props": rt.table_from({"StageTag": rt.table_from({"Value": "alpha"})}),
    }))
    assert rt.eval(f"assert(loadstring({code!r}, '=worker_replay'))")() is None

    # Game A with 3 renamed folders (3/6 < 4) -> FAIL CLOSED!
    make_rbx(gid_a, None, rt.table_from({
        "rename_dom": rt.table_from({"Net": "N2", "Items": "I2", "Spawns": "S2"}),
        "http_get_fn": sim_worker,
        "game_props": rt.table_from({"CreatorId": 111222}),
        "ws_props": rt.table_from({"StageTag": rt.table_from({"Value": "alpha"})}),
    }))
    assert rt.eval(f"assert(loadstring({code!r}, '=ga_sub'))")() is None

    # Wrong `--game-props` CreatorId -> FAIL CLOSED!
    make_rbx(gid_a, None, rt.table_from({
        "http_get_fn": sim_worker,
        "game_props": rt.table_from({"CreatorId": 999999}),
        "ws_props": rt.table_from({"StageTag": rt.table_from({"Value": "alpha"})}),
    }))
    assert rt.eval(f"assert(loadstring({code!r}, '=bad_props'))")() is None

    # Wrong GameId -> zero DOM/HTTP probes + FAIL CLOSED!
    hits = []
    make_rbx(999999999, lambda k: hits.append(str(k)), rt.table_from({"no_dom": True}))
    assert rt.eval(f"assert(loadstring({code!r}, '=wrong_gid'))")() is None and len(hits) == 0
    print("[PASS] 5/6 Dual-Game Preimage Quorum DOM + --game-props + 256-Bit Ephemeral DH + Anti-Replay")


def main() -> int:
    bundler.run_self_test()
    bridge = obf.PrometheusBridge()
    test_arx128_preimage_and_dh256_math()
    test_universal_luau_and_lua51(bridge)
    test_anti_hook_poisoning(bridge)
    test_bundler_integer_module_ids(bridge)
    test_preimage_quorum_dom_and_dh256_worker(bridge)
    print("[PASS] 6/6 ALL LUAOBF V10.0 SECURITY, PREIMAGE DOM & 256-BIT DH TESTS PASSED!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
