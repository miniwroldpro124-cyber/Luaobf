# Luaobf v10.0 — Polymorphic Luau / Lua 5.1 Dual-VM Obfuscator

**Luaobf v10.0** is a standalone two-stage polymorphic virtualizing obfuscator and multi-module bundler built for **Roblox Luau** and **Lua 5.1**, combining an outer anti-tamper Stage-1 register VM with a packed `buffer` CFG-scrambled Stage-2 Prometheus Vmify engine.

---

## Key v10.0 Architecture Features

### 1. Stage-1 Outer VM, 128-Bit ARX Anti-Tamper Sponge & Fermat Opaque Predicates
- **128-Bit (4x `uint32`) ARX Sponge with Miyaguchi-Preneel Feedforward**: Absorbs C-closure reflection (`debug.info` / `string.dump`), relative call-stack & line-delta verification (allowing harmless `-- banner\n` headers while failing closed on multi-line beautifying), metatable lock canaries, `buffer` read/write vectors, and positive behavioral C-primitive test digests.
- **Whitened Binary Header & 128-Bit ARX-CFB Stream Cipher**: Stage-1 instruction counts, inner byte lengths, and Stage-2 payload lengths are whitened against `(K1, K2, K3)` with zero known-plaintext header bytes, encrypted in 4-byte CFB blocks, and encoded into PRNG-shuffled Base85 slices with per-build randomized alphabets and LCG constants.
- **Fermat Modular-Exponentiation Opaque Predicates & Live-Cyclic Decoy CFF**: Replaces algebraic bitwise identities with Fermat's Little Theorem (`pow_mod(x, p - 1, p) == 1` over per-build primes $p \in [40009, 65521]$) coupled with live runtime metatable/`pcall`/`gsub` behavioral invariants and decoy CFF states wired back into live CFF states.

### 2. Stage-2 Packed 20-Byte `buffer` Register VM & True Native `LPH_NO_VIRTUALIZE` (`tools/Prometheus/src/prometheus/vm`)
- **Packed 20-Byte `buffer` Bytecode (`_cbuf`) & Hot-Loop Super-Instructions**: Deserializes Stage-2 instructions directly into a flat 20-byte-per-PC Luau `buffer` (`buffer.readu32` / `buffer.writeu32`, zero `{op, a, b, c}` instruction table allocations on heap), featuring rotated `FORLOOP`, 24 immediate/clear super-instructions, single-turn cluster dispatch, and weak-keyed `_reg_closures` (`__mode = "k"`).
- **True Native `LPH_NO_VIRTUALIZE` Passthrough**: Lowers self-contained `LPH_NO_VIRTUALIZE(function(...) ... end)` functions directly to native Luau closures (`_native_fns`, zero `loadstring`, ~175M ops/sec) alongside `LPH_JIT(fn)`, `LPH_JIT_MAX(fn)`, and `LPH_OBFUSCATED`.
- **5-Way Polymorphic MBA & Per-Build Randomized `_vst` LCG**: Employs 5 distinct 32-bit MBA unmasking identities (`bxor`, `band`, `bor`, `+`, `-`), per-build randomized `_vst` ARX/LCG multipliers, per-prototype 128-bit ARX stream encryption, raw binary64 floats, and precomputed 16-bit one-way `_ktbl` constant tags.

### 3. Zero-String ARX-128 Preimage Quorum DOM Lock & 256-Bit Ephemeral Diffie-Hellman Worker
- **Zero-String One-Way ARX-128 Preimage Shares + Shallow `GetChildren()`**: Never stores target folder names in plaintext or `GameId`-decryptable form and eliminates recursive `FindFirstChild(..., true)` scans. Traverses only shallow container instances (`depth = 1..3`, `Folder` / `ModuleScript` / `Configuration`), matches 32-bit one-way preimage tags `h0`, and unmasks $k$-of-$n$ Shamir shares over $\mathbb{F}_{67108859} \times \mathbb{F}_{67108837} \times \mathbb{F}_{67108819}$ via unexposed `(h1, h2, h3)` words + optional `--game-props` live property binding.
- **256-Bit Ephemeral Diffie-Hellman (`MODP-256` Safe Prime) + Durable Object / KV Anti-Replay (`cf_key_worker.js`)**: Computes per-run ephemeral key agreement over safe prime $P_{\text{DH}} = 2^{256} - 36113$ ($G_{\text{DH}} = 2$), derives per-build shards on the edge via server-only `MASTER_SECRET` KDF, authenticates ciphertexts via ARX-128 Encrypt-then-MAC, and enforces global multi-PoP replay & sliding-window rate limits via Cloudflare Durable Objects (`KeyReplayGateDO`), KV (`REPLAY_KV`), or isolate `Map`.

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

### 3. Lock to Roblox `GameId` + `3-of-5` Preimage Quorum DOM + `--game-props` + 256-Bit Ephemeral DH Worker
```bash
python luaobf.py --bundle-dir ./src --entry main -o dist/main.obf.lua \
  --game-ids 1234567890 \
  --dom-quorum "3:rs:ModuleScript:Core,rs:Remotes,rs:Assets,ws:Map,ws:Actors" \
  --game-props "game.CreatorId=987654" \
  --remote-key-url "https://your-worker.workers.dev/k?t=YOUR_HUB_TOKEN" \
  --remote-master-secret "YOUR_SERVER_MASTER_SECRET" \
  --build-id 0x20261001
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

- `luaobf.py` — Standalone v10.0 Dual-VM obfuscator CLI & Python API
- `bundler.py` — Standalone Luau multi-module bundler (`__modules` / `__cache` / `__require` + consolidated unpack/overlay)
- `cf_key_worker.js` — Cloudflare Worker for 256-bit Ephemeral Diffie-Hellman + `MASTER_SECRET` KDF + Durable Object / KV anti-replay
- `tools/Prometheus/src/` — Stage-2 Luau AST parser, binding analyzer, CFG-scrambling compiler, layout & packed `buffer` VM runtime
- `tests/test_v9_security.py` — End-to-end cryptographic, anti-hook, bundler, Preimage Quorum DOM & 256-bit DH Worker test suite
- `tests/benchmark_v9.py` — Stage-2 hot-loop, native `LPH_NO_VIRTUALIZE` & 10,000-closure weak-table GC retention benchmark
