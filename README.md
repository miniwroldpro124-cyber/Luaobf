# Luaobf v9.0 — Polymorphic Luau / Lua 5.1 Dual-VM Obfuscator

**Luaobf v9.0** is a standalone two-stage polymorphic virtualizing obfuscator and multi-module bundler built for **Roblox Luau** and **Lua 5.1**, combining an outer anti-tamper Stage-1 register VM with a CFG-scrambled Stage-2 Prometheus Vmify engine.

---

## Key v9.0 Architecture Features

### 1. Stage-1 Outer VM & 128-Bit ARX Anti-Tamper Sponge
- **128-Bit (4x `uint32`) ARX Sponge with Miyaguchi-Preneel Feedforward**: Replaces single-word seeds with a non-invertible 4-word IEEE-754-exact ARX sponge `(K0, K1, K2, K3)` absorbing C-closure reflection (`debug.info` / `string.dump`), call-stack & line-number verification, metatable lock canaries, `buffer` read/write vectors, and positive behavioral C-primitive test digests.
- **Whitened Binary Header & 128-Bit ARX-CFB Stream Cipher**: Stage-1 instruction counts, inner byte lengths, and Stage-2 payload lengths are whitened against `(K1, K2, K3)` with zero known-plaintext header bytes, encrypted in 4-byte CFB blocks, and encoded into PRNG-shuffled Base85 slices with per-build randomized 85-character alphabets.
- **Full 4-Word `(w1..w4)` Key Mixing & Opaque CFF Decoys**: All four Stage-2 entry keys `(w1, w2, w3, w4)` mix FNV/ARX payload slice CRCs with `(G1..G4)` environment shares; Stage-1 decoy CFF states are wired via algebraic opaque predicates (`x(x+1) mod 2`).

### 2. Stage-2 CFG-Scrambled Register VM (`tools/Prometheus/src/prometheus/vm`)
- **Selective 3-Tier CFG Permutation & Non-Linear ARX Rolling `_vst`**: Physically permutes basic blocks, injects quadratic-residue / parity opaque predicates + dead decoy blocks, and steps a 32-bit ARX rolling state `_vst = ((_vst * 1664525 + 1013904223) % 2^32) ^ (_vst >> 13)` across every instruction with join-only `VSTMIX` + jump-target edge convergence.
- **Per-Prototype 128-Bit ARX Stream Cipher & Binary64 Floats**: Independently stream-encrypts `root` and every lazy `_rproto` child prototype slice, packs floating-point constants as raw 8-byte IEEE-754 binary64 (zero ASCII `tonumber` oracle), applies 7-bit nonlinear ARX integer masks, verifies precomputed 16-bit one-way `_ktbl` constant tags, and deduplicates split multi-block string buffers via `t_ref` state deltas.
- **Dense `0..255` `_hm_enc`, Inline MBA Unmasking & Weak `_reg_closures` GC**: Populates all 256 `_hm_enc` slots densely across 9 AST-identical handler clusters + 10 hot-loop super-instructions, inlines all MBA operand unmasking (`max_scope_locals < 35`), and stores VM closures in a weak-keyed registry (`__mode = "k"`) so transient loop closures are 100% garbage-collected.
- **Performance Macros**: Built-in compile-time lowering for `LPH_NO_VIRTUALIZE(fn)`, `LPH_JIT(fn)`, `LPH_JIT_MAX(fn)`, and `LPH_OBFUSCATED`.

### 3. Optional Fault-Tolerant `k-of-n` Quorum DOM & Ephemeral Cloudflare Worker Lock
- **Shamir / Lagrange `k-of-n` Quorum Game-DOM Binding**: Locks scripts to 1 or 2 Roblox Universe `GameId`s and interpolates a 3-prime (~78-bit) secret over $\mathbb{F}_{67108859} \times \mathbb{F}_{67108837} \times \mathbb{F}_{67108819}$ from any $k$-of-$n$ `GameId`-encrypted `ReplicatedStorage` / `Workspace` anchors — tolerating upstream folder renames while failing closed offline.
- **Ephemeral Nonce + HWID Challenge-Response (`cf_key_worker.js`)**: Per-run 32-bit client nonce + executor HWID (`gethwid` / `GetClientId`) 4-round balanced Feistel PRF challenge-response with sliding-window rate limiting and replay rejection.

---

## Requirements

- **Python 3.10+** with [`lupa`](https://pypi.org/project/lupa/) (`pip install lupa`)

---

## Quickstart CLI Usage

### 1. Obfuscate a Single Luau Script (Universal Mode)
```bash
python luaobf.py input.lua -o output.obf.lua
```

### 2. Bundle & Obfuscate a Multi-Module Directory (Rewrites Module Paths to 30-Bit Integer IDs)
```bash
python luaobf.py --bundle-dir ./src --entry main -o dist/main.obf.lua
```

### 3. Lock to Roblox `GameId` + `3-of-5` Quorum DOM + Ephemeral Cloudflare Worker
```bash
python luaobf.py --bundle-dir ./src --entry main -o dist/main.obf.lua \
  --game-ids 1234567890 \
  --dom-quorum "3:rs:Core,rs:Remotes,rs:Assets,ws:Map,ws:Actors" \
  --remote-key-url "https://your-worker.workers.dev/k?t=YOUR_HUB_TOKEN" \
  --remote-key-shard 0xA1B2C3D4
```

### 4. Run Self-Tests & Benchmarks
```bash
python luaobf.py --self-test
python bundler.py --self-test
python tests/test_v9_security.py
python tests/benchmark_v9.py
```

---

## Repository Layout

- `luaobf.py` — Standalone v9.0 Dual-VM obfuscator CLI & Python API
- `bundler.py` — Standalone Luau multi-module bundler (`__modules` / `__cache` / `__require`)
- `cf_key_worker.js` — Cloudflare Worker for ephemeral per-run nonce + HWID Feistel challenge-response
- `tools/Prometheus/src/` — Stage-2 Luau AST parser, binding analyzer, CFG-scrambling compiler, layout & VM runtime
- `tests/test_v9_security.py` — End-to-end cryptographic, anti-hook, bundler, Quorum DOM & CF Worker test suite
- `tests/benchmark_v9.py` — Stage-2 hot-loop throughput & 10,000-closure weak-table GC retention benchmark
