# Luaobf v11.2 — Polymorphic Luau / Lua 5.1 Dual-VM Obfuscator & X25519 Edge Streaming Engine

**Luaobf v11.2** is a standalone two-stage polymorphic virtualizing obfuscator, multi-module bundler, and zero-static-bytecode Cloudflare Edge streaming platform for **Roblox Luau** and **Lua 5.1**, verified end-to-end with **RFC 7748 X25519**, **RFC 8439 ChaCha20**, **RFC 7693 BLAKE2s-128**, and native `luau` (`-O2 --codegen`) harnesses.

---

## Key v11.2 Architecture Features

### 1. X25519 (`Curve25519` RFC 7748) `Noise-IK`, ChaCha20 + BLAKE2s-128 AEAD & Zero-`loadstring` Binary Streaming
- **Stage-1 Wrapped Streaming Loader Stub (`--loader-stub-out`)**: Emits a single-line Stage-1/Stage-2 VM wrapped loader stub (~160 KB wrapped, or ~16 KB with `--no-wrap-stub`) with **0 bytes** of application logic on GitHub. Runs C-closure anti-hook checks, relative line-delta verification, Level-Order BFS DOM proof, BLAKE2s Client Proof-of-Work (`PoW`), 12-round BLAKE2s ephemeral RNG keygen, RFC 7748 Curve25519 (`X25519`) key agreement pinned to $P_{\text{srv}}$, and an embedded zero-`loadstring` Stage-2 binary runner (`__V11_VM_RUN`).
- **Hardened Cloudflare Edge Worker (`cf_key_worker.js`)**:
  - **RFC 8439 ChaCha20 + RFC 7693 BLAKE2s-128 Encrypt-then-MAC AEAD** (128-bit tags with constant-time compare + AAD), **128-bit BLAKE2s session tickets**, fail-closed `MASTER_SECRET` (`503` if unset), legacy `v10` MODP-256 route disabled by default (`ALLOW_LEGACY_V10="true"` opt-in), and `<= 300s` timestamp drift enforcement on `/v11/init`.
  - **Full ACL & Immediate Revocation on ALL 5 Routes**: `BANNED_HWIDS`, `ALLOWED_HWIDS`, and `ALLOWED_USER_KEYS` enforced on `/v11/init`, `/v11/resume`, `/v11/module`, `/v11/split`, and `/v11/heartbeat`.
  - **32-Shard Durable Object Anti-Replay (`gate-shard:00..1f`)** with self-rescheduling `alarm()` GC, action-filtered `/v11/split?act=<id>`, and Dual-Worker Failover (`--fallback-worker-url`).

### 2. Polyglot Path-Sensitive `_cbuf` Bytecode, Runtime `OP_RSEED` & Native Luau `LPH_NO_VIRTUALIZE`
- **Hardened Stage-2 VM (`_cbuf`)**: Flat 20-byte Luau `buffer` instruction storage, key-bound initial rolling `_vst` (`_k1v ^ _k3v ^ vst_init_mask`), runtime-bound `OP_RSEED` opaque predicates (`_pseed`/`_hsalt`/`_ln_base`), single-eval 2-tier polymorphic MBA unmasking, `table.create` register pre-allocation, `buffer.tostring` string decoding, and per-build `secrets.randbits(32)` polymorphism.
- **Native `LPH_NO_VIRTUALIZE` with Full Luau Syntax**: Preserves Luau syntax (`+=`, `continue`, etc.) under `--target=luau` with zero `loadstring` and zero VM overhead.

### 3. Deep Coupled 96-Bit Watermark Carrier (`--wm-carrier`) & Frozen Anti-RemoteSpy Shield
- **Zero-Prefix Deep Watermarking**: Server never leaks plaintext `local _WM0=` headers or `"wm"` JSON fields. Embeds 96-bit BLAKE2s-authenticated `[wm0, wm1, wm2]` directly into Stage-2 `dummyFields` + `_vst` compensation (`--wm-carrier`) or 16-byte binary blob headers patched in-place — tampering any watermark byte corrupts decoding and fails closed.
- **Frozen In-Game Anti-RemoteSpy Shield (`anti_remotespy.lua`, `--anti-remotespy`)**: Captures native C-closures (`FireServer`, `InvokeServer`, `GetService`, `FindFirstChild`) via `cloneref`, audits `getrawmetatable(game).__namecall` and `__index`, freezes `_Shield` via `table.freeze`, and keeps it local without `_G` exposure.

---

## Requirements

- **Python 3.10+** with [`lupa`](https://pypi.org/project/lupa/) (`pip install lupa`)
- Optional: **Node.js 18+** (for live `cf_key_worker.js` tests) and **Roblox open-source `luau` / `luau-compile` CLI** (for `tools/verify_luau_cli.py`)

---

## Quickstart CLI Usage

### 1. Obfuscate a Single Luau Script (Standalone Monolith Mode)
```bash
python luaobf.py input.lua -o output.obf.lua --anti-remotespy
```

### 2. Generate a Stage-1 Wrapped X25519 (`Noise-IK`) Streaming Loader Stub (0 App Bytes on GitHub)
```bash
# 1) Derive static server X25519 keypair from your MASTER_SECRET
python watermark_forensics.py gen-keypair --secret "YOUR_MASTER_SECRET"

# 2) Build wrapped loader stub with Dual-Worker failover + PoW + embedded __V11_VM_RUN
python luaobf.py --loader-stub-out dist/loader.lua \
  --remote-key-url "https://primary.workers.dev" \
  --fallback-worker-url "https://backup.workers.dev" \
  --server-pub-key "<64-char-hex-P_srv>" \
  --pow-bits 12 \
  --canary-telemetry \
  --build-id 0x20261101
```

### 3. Extract Leaker Identity from a Leaked Script or Binary Blob
```bash
python watermark_forensics.py extract leaked_dump.bin --secret "YOUR_MASTER_SECRET"
```

### 4. Run All Self-Tests, Benchmarks & Native `luau -O2 --codegen` Suite
```bash
python luaobf.py --self-test
python bundler.py --self-test
python watermark_forensics.py --self-test
python tests/test_v9_security.py
python tests/benchmark_v9.py
python tools/verify_luau_cli.py --repo .
```

---

## Repository Layout

- `luaobf.py` — Standalone v11.0 Dual-VM obfuscator, X25519 Thin Loader Stub generator & Python API
- `bundler.py` — Standalone Luau multi-module bundler (`__modules` / `__cache` / `__require`)
- `cf_key_worker.js` — Cloudflare Worker v11.0 (`X25519 Noise-IK`, 32-shard `KeyReplayGateDO` + `alarm()`, `/v11/init`, `/v11/resume`, `/v11/module`, `/v11/split`, `/v11/heartbeat`, `/v11/diag`)
- `watermark_forensics.py` — RFC 7748 X25519 keypair generator, 96-bit leak watermark extractor & Cloudflare ACL CLI
- `anti_remotespy.lua` — In-Game Anti-RemoteSpy (`cloneref`, direct C `FireServer`/`InvokeServer`, `__namecall` hook detection)
- `tools/Prometheus/src/` — Stage-2 Luau AST parser, CFG-scrambling Polyglot `_cbuf` compiler & runtime
- `tools/verify_luau_cli.py` — Real native `luau` (`-O2 --codegen`) & `luau-compile` verification suite
- `tests/test_v9_security.py` & `tests/benchmark_v9.py` — Security & throughput test suites
