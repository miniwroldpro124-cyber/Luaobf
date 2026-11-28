#!/usr/bin/env python3
"""
Luaobf v10.0 — Standalone Hot-Loop Throughput, Native LPH_NO_VIRTUALIZE & GC Benchmark
======================================================================================
"""

from __future__ import annotations

import os
import sys
import time

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

import luaobf as obf


def main() -> int:
    t0 = time.time()
    bridge = obf.PrometheusBridge()

    hot_src = r"""
    local function bench_arith(n)
        local acc = 17
        for i = 1, n do
            acc = (acc + i * 3 - (i % 7)) % 1000003
        end
        return acc
    end

    local function bench_table(n)
        local t = { 11, 23, 37, 41, 53, 67, 79, 83 }
        local acc = 0
        for i = 1, n do
            local idx = (i % 8) + 1
            local v = (t[idx] + i) % 65521
            t[idx] = v
            acc = acc + v
        end
        return acc
    end

    local function helper(a, b) return a * 3 + b end
    local function bench_calls(n)
        local acc = 0
        for i = 1, n do
            acc = (acc + helper(i, acc % 97)) % 1000003
        end
        return acc
    end

    local bench_jit = LPH_JIT_MAX(function(n)
        local acc = 17
        for i = 1, n do
            acc = (acc + i * 3 - (i % 7)) % 1000003
        end
        return acc
    end)

    local bench_native = LPH_NO_VIRTUALIZE(function(n)
        local acc = 17
        for i = 1, n do
            acc = (acc + i * 3 - (i % 7)) % 1000003
        end
        return acc
    end)

    return { arith = bench_arith, tbl = bench_table, calls = bench_calls, jit = bench_jit, native = bench_native }
    """
    obf_hot = obf.compile_polymorphic_vm(hot_src, "hot.lua", bridge, file_seed=9091, target="luau")
    _, max_loc = bridge.verify_luau_syntax(obf_hot, "hot.lua")
    assert max_loc < 55

    rt = obf.lua51.LuaRuntime(unpack_returned_tuples=True)
    install_fn = rt.eval(f"(function()\n{obf.TEST_LUAU_ENV_LUA}\nreturn _install_luau_test_env\nend)()")
    install_fn(None, None)
    rt.execute("LPH_JIT_MAX = function(f) return f end; LPH_NO_VIRTUALIZE = function(f) return f end")
    clean_tbl = rt.eval(f"assert(loadstring({hot_src!r}, '=clean'))")()
    obf_tbl = rt.eval(f"assert(loadstring({obf_hot!r}, '=obf'))")()

    print("=== Luaobf v10.0 Hot-Loop & Native LPH_NO_VIRTUALIZE Throughput ===")
    for name, iters, ops_per_iter in (
        ("arith", 15000, 7),
        ("tbl", 12000, 9),
        ("calls", 8000, 8),
        ("jit", 15000, 7),
        ("native", 200000, 7),
    ):
        exp = clean_tbl[name](iters)
        obf_tbl[name](8)
        s = time.perf_counter()
        got = obf_tbl[name](iters)
        dt = max(1e-6, time.perf_counter() - s)
        assert got == exp, f"Mismatch in {name}: {got} != {exp}"
        ops_sec = int((iters * ops_per_iter) / dt)
        print(f"  {name:8s}: {ops_sec:11,d} ops/sec ({iters:,d} iters in {dt * 1000:.2f} ms)")

    gc_src = r"""
    return function(n)
        local acc = 0
        for i = 1, n do
            local fn = function(x) return x + i end
            acc = acc + fn(2)
        end
        return acc
    end
    """
    obf_gc = obf.compile_polymorphic_vm(gc_src, "gc.lua", bridge, file_seed=9092, target="luau")
    gc_res = rt.eval(
        f"""
        (function(vm_code)
            local runner = assert(loadstring(vm_code, "=gc"))()
            collectgarbage("collect"); collectgarbage("collect")
            local kb0 = collectgarbage("count")
            local r1 = runner(5000)
            collectgarbage("collect"); collectgarbage("collect")
            local kb1 = collectgarbage("count")
            local r2 = runner(5000)
            collectgarbage("collect"); collectgarbage("collect")
            local kb2 = collectgarbage("count")
            return r1 == r2, kb0, kb1, kb2, (kb2 - kb1)
        end)
        """
    )(obf_gc)
    ok_gc, kb0, kb1, kb2, delta_kb = gc_res
    assert ok_gc is True and abs(float(delta_kb)) < 96.0, f"Closure GC leak: delta={delta_kb:.2f} KiB"
    print("=== Luaobf v10.0 Weak `_reg_closures` GC Retention (2 x 5,000 Transient Closures) ===")
    print(f"  heap_before={kb0:.1f} KiB -> wave1_gc={kb1:.1f} KiB -> wave2_gc={kb2:.1f} KiB (delta={delta_kb:+.2f} KiB)")
    print(f"[PASS] Benchmark suite completed in {time.time() - t0:.2f}s.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
