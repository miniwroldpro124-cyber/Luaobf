# Luaobf v11.0 — Polymorphic Luau / Lua 5.1 Dual-VM Obfuscator & X25519 Edge Streaming Engine

**Luaobf v11.0** is a standalone two-stage polymorphic virtualizing obfuscator, multi-module bundler, and zero-static-bytecode Cloudflare Edge streaming platform for **Roblox Luau** and **Lua 5.1**, verified end-to-end on the **genuine native Roblox `luau` (`-O2 --codegen`) and `luau-compile` binaries**.

---

## Key v11.0 Architecture Features

### 1. X25519 (`Curve25519` RFC 7748) `Noise-IK` Streaming & ~12 KB Thin Loader Stub
- **Zero Static Stage-2 Bytecode on GitHub (`--loader-stub-out`)**: Generates a ~12 KB single-line mangled loader stub with **0 bytes** of application modules or Stage-2 VM. Performs Stage-1 C-closure anti-hook checks, relative line-delta verification, Level-Order BFS DOM proof, Client Proof-of-Work (`PoW`), and RFC 7748 Curve25519 (`X25519`, $P = 2^{255}-19$, $A24 = 121665$) key agreement pinned to the static server public key $P_{\text{srv}}$.
- **Cloudflare Edge Worker (`cf_key_worker.js`)**:
  - **32-Shard Durable Object Anti-Replay (`gate-shard:00..1f`)** with **self-rescheduling `alarm()`** garbage collection (eliminating per-IP DO cold-start floods and memory leaks).
  - **`/v11/init`** (Noise-IK first-packet auth + HWID/UserKey whitelist + PoW + 96-bit steganographic watermark), **`/v11/resume`** (fast `SessionTicket` server-hop rejoin), **`/v11/module`** (Lazy Remote Module Streaming), **`/v11/split`** (Split-Execution remote/action vault), **`/v11/heartbeat`** (3-minute rolling session-key rotation), and **`/v11/diag`** (silent encrypted canary telemetry).
  - **Dual-Worker Failover** (`--fallback-worker-url`) for zero-downtime edge delivery.

### 2. Polyglot Path-Sensitive Overlapping `_cbuf` Bytecode & Native `LPH_NO_VIRTUALIZE`
- **Overlapping / Polyglot 20-Byte Luau `buffer` Bytecode (`_cbuf`)**: Couples `_cbuf` instruction & operand unmasking (`_im`) to the live path-sensitive rolling `_vst` at fetch time. Opaque-false conditional branches in `'full'`-tier functions jump into shared live physical PCs with perturbed `_vst`, causing the same 20 bytes in `_cbuf` to decode into two distinct valid instruction interpretations depending on control-flow history.
- **Native `luau -O2 --codegen` Performance**: Measured directly on genuine `luau.exe -O2 --codegen`:
  - **Stage-2 VM Throughput**: `~1.72M ops/sec`
  - **True Native `LPH_NO_VIRTUALIZE`**: `~673.5M ops/sec` (zero `loadstring`, zero wrapper)
  - **10,000-Closure Weak `_reg_closures` GC**: `+1.0 KiB` delta (zero memory leak)

### 3. Level-Order BFS Preimage Quorum DOM (`Model` Support), 96-Bit Watermark Forensics & Anti-RemoteSpy
- **Level-Order BFS Quorum DOM Scan**: Replaces DFS `vcnt < 256` (which could starve sibling folders inside giant `ReplicatedStorage` trees) with Level-Order BFS across `Folder`, `ModuleScript`, `Configuration`, and `Model` containers with early-exit quorum.
- **96-Bit Authenticated HWID/UserKey Watermark & Forensics CLI (`watermark_forensics.py`)**: Embeds tamper-evident 96-bit `[wm0, wm1, wm2]` watermarks per session/user and extracts `(HWID, UserKey, BuildId)` from leaked dumps, plus Cloudflare secret/ACL update helpers.
- **In-Game Anti-RemoteSpy & Anti-HookMetamethod Shield (`anti_remotespy.lua`, `--anti-remotespy`)**: Caches genuine C `FireServer` / `InvokeServer` via `cloneref`, verifies `getrawmetatable(game).__namecall` and `__index` against `debug.info(..., "sl") == "[C], -1"` + `iscclosure` + `isfunctionhooked`, and resolves Split-Exec descriptors.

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

### 2. Generate a ~12 KB X25519 (`Noise-IK`) Thin Streaming Loader Stub (0 Stage-2 Bytes on GitHub)
```bash
# 1) Derive static server X25519 keypair from your MASTER_SECRET
python watermark_forensics.py gen-keypair --master-secret "YOUR_MASTER_SECRET"

# 2) Build ~12 KB thin loader stub with Dual-Worker failover + PoW
python luaobf.py --loader-stub-out dist/loader.lua \
  --remote-key-url "https://primary.workers.dev" \
  --fallback-worker-url "https://backup.workers.dev" \
  --server-pub-key "<64-char-hex-P_srv>" \
  --pow-bits 12 \
  --canary-telemetry \
  --build-id 0x20261101
```

### 3. Extract Leaker Identity from a Dumped Script
```bash
python watermark_forensics.py extract leaked_dump.txt --master-secret "YOUR_MASTER_SECRET" --build-id 0x20261101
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
