#!/usr/bin/env python3
"""
Luaobf v10.0 — Standalone Pre-Obfuscator Luau/Lua Module Bundler.

Combines multiple Lua/Luau source files into a single standalone chunk using an
in-memory `__modules` / `__cache` / `__require` loader table before feeding into
the Luaobf Stage-2 Prometheus Vmify + Stage-1 Polymorphic Dual-VM pipeline.

Public Python API:
  - bundle_sources(sources: dict[str, str], entry: str = "main") -> str
  - bundle_from_dir(src_dir: str, entry: str = "main") -> str

CLI:
  - python bundler.py --src ./src --entry main --out bundle.lua
  - python bundler.py --self-test
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from typing import Dict, List, Set, Tuple

THIS_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = THIS_DIR if os.path.isdir(os.path.join(THIS_DIR, "tools")) else os.path.dirname(THIS_DIR)

PROMETHEUS_DIRS = [
    os.path.join(ROOT_DIR, "tools", "Prometheus", "src"),
    os.path.join(ROOT_DIR, "Prometheus", "src"),
    os.path.join(THIS_DIR, "Prometheus", "src"),
]


def normalize_module_key(path: str) -> str:
    """
    Normalize a module file path or identifier to an extensionless forward-slash key.
    Examples:
      'lib\\config.lua' -> 'lib/config'
      './modules/core.luau' -> 'modules/core'
      'main.lua' -> 'main'
    """
    key = path.strip().replace("\\", "/")
    while key.startswith("./"):
        key = key[2:]
    key = key.lstrip("/")
    if key.endswith(".luau"):
        key = key[:-5]
    elif key.endswith(".lua"):
        key = key[:-4]
    return key


def sanitize_lua_source(source: str) -> str:
    """
    Strip leading UTF-8 BOM and Unix shebang lines if present, and normalize
    line endings to LF without altering internal multiline string literals.
    """
    if source.startswith("\ufeff"):
        source = source[1:]
    source = source.replace("\r\n", "\n").replace("\r", "\n")
    if source.startswith("#!"):
        nl = source.find("\n")
        source = source[nl + 1 :] if nl != -1 else ""
    if source.startswith("\ufeff"):
        source = source[1:]
    return source


def _lua_quote(value: str) -> str:
    escaped = (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\0", "\\0")
    )
    return f'"{escaped}"'


def _build_bundled_lookup_lua(bundled_keys: Set[str]) -> str:
    entries = ", ".join(f"[{_lua_quote(k)}] = true" for k in sorted(bundled_keys))
    return "{" + entries + "}"


def _transform_module_for_bundle(
    key: str,
    code: str,
    bundled_keys: Set[str],
) -> str:
    """
    Optional loader adaptation: if an entrypoint defines `local function httpGet(relative)`
    and `local function compile(source, label)`, resolve bundled modules directly in-memory
    via `require(...)` without network fetches or `loadstring`.
    """
    _ = key
    if "local __BUNDLED_SET =" in code:
        lookup_literal = _build_bundled_lookup_lua(bundled_keys)
        code = re.sub(
            r"local __BUNDLED_SET = \{[^\n]*\}",
            lambda _m: f"local __BUNDLED_SET = {lookup_literal}",
            code,
            count=1,
        )
    elif (
        "local function httpGet(relative)" in code
        and "local function compile(source, label)" in code
    ):
        lookup_literal = _build_bundled_lookup_lua(bundled_keys)
        http_get_injection = (
            f"local __BUNDLED_SET = {lookup_literal}\n"
            "local function __resolveBundled(relative)\n"
            '    if type(relative) ~= "string" then\n'
            "        return nil\n"
            "    end\n"
            '    local k = relative:gsub("\\\\", "/"):gsub("^%./", ""):gsub("^/+", ""):gsub("%?.*$", "")\n'
            "    if __BUNDLED_SET[k] then\n"
            "        return k\n"
            "    end\n"
            '    if k:sub(-4) == ".lua" then\n'
            "        k = k:sub(1, -5)\n"
            '    elseif k:sub(-5) == ".luau" then\n'
            "        k = k:sub(1, -6)\n"
            "    end\n"
            "    if __BUNDLED_SET[k] then\n"
            "        return k\n"
            "    end\n"
            '    local slashKey = k:gsub("%.", "/")\n'
            "    if __BUNDLED_SET[slashKey] then\n"
            "        return slashKey\n"
            "    end\n"
            "    return nil\n"
            "end\n\n"
            "local function httpGet(relative)\n"
            "    local __bkey = __resolveBundled(relative)\n"
            "    if __bkey ~= nil then\n"
            "        return function(...)\n"
            "            return require(__bkey, ...)\n"
            "        end\n"
            "    end"
        )
        code = re.sub(
            r"local\s+function\s+httpGet\s*\(\s*relative\s*\)",
            lambda _m: http_get_injection,
            code,
            count=1,
        )

        compile_injection = (
            "local function compile(source, label)\n"
            '    if type(source) == "function" then\n'
            "        return source\n"
            "    end"
        )
        code = re.sub(
            r"local\s+function\s+compile\s*\(\s*source\s*,\s*label\s*\)",
            lambda _m: compile_injection,
            code,
            count=1,
        )

        code = re.sub(
            r'local\s+chunk\s*=\s*loadstring\s*\(\s*modSource\s*,\s*"="\s*\.\.\s*entry\.file\s*\)',
            lambda _m: 'local chunk = type(modSource) == "function" and modSource or loadstring(modSource, "=" .. entry.file)',
            code,
        )

    return code


def bundle_sources(sources: dict[str, str], entry: str = "main") -> str:
    """
    Bundle a mapping of `{module_path_or_name: luau_source}` into a single
    standalone Luau chunk using the `__modules` / `__cache` / `__require`
    module-table architecture.
    """
    if not sources:
        raise ValueError("sources dictionary must not be empty")

    normalized: Dict[str, str] = {}
    for raw_name, raw_source in sources.items():
        if not isinstance(raw_name, str) or not raw_name.strip():
            raise ValueError(f"Invalid module name: {raw_name!r}")
        if not isinstance(raw_source, str):
            raise TypeError(f"Source for module {raw_name!r} must be str")
        norm_key = normalize_module_key(raw_name)
        if not norm_key:
            raise ValueError(f"Module name normalized to empty string: {raw_name!r}")
        normalized[norm_key] = sanitize_lua_source(raw_source)

    entry_key = normalize_module_key(entry)
    if entry_key not in normalized:
        raise KeyError(
            f"Entry module {entry_key!r} (from {entry!r}) not found in sources: "
            f"{sorted(normalized.keys())}"
        )

    bundled_keys: Set[str] = set(normalized.keys())
    ordered_keys: List[str] = sorted(normalized.keys())

    parts: List[str] = ["local __modules = {"]
    for mod_key in ordered_keys:
        transformed = _transform_module_for_bundle(
            key=mod_key,
            code=normalized[mod_key],
            bundled_keys=bundled_keys,
        )
        body = transformed.rstrip("\r\n")
        parts.append(f"    [{_lua_quote(mod_key)}] = function(require, ...)")
        if body:
            parts.append(body)
        parts.append("    end,")
    parts.append("}")
    parts.append("")
    parts.append("local __cache = {}")
    parts.append("local __nil_sentinel = {}")
    parts.append("local function __require(name, ...)")
    parts.append('    if type(name) ~= "string" then')
    parts.append('        if type(require) == "function" then')
    parts.append("            return require(name, ...)")
    parts.append("        end")
    parts.append('        error("native require is unavailable", 2)')
    parts.append("    end")
    parts.append('    local key = name:gsub("\\\\", "/"):gsub("^%./", ""):gsub("^/+", ""):gsub("%?.*$", "")')
    parts.append("    if __modules[key] == nil then")
    parts.append('        if key:sub(-4) == ".lua" then')
    parts.append("            key = key:sub(1, -5)")
    parts.append('        elseif key:sub(-5) == ".luau" then')
    parts.append("            key = key:sub(1, -6)")
    parts.append("        end")
    parts.append("        if __modules[key] == nil then")
    parts.append('            local dotted = key:gsub("%.", "/")')
    parts.append("            if __modules[dotted] ~= nil then")
    parts.append("                key = dotted")
    parts.append('            elseif __modules[key .. "/init"] ~= nil then')
    parts.append('                key = key .. "/init"')
    parts.append('            elseif __modules[dotted .. "/init"] ~= nil then')
    parts.append('                key = dotted .. "/init"')
    parts.append("            end")
    parts.append("        end")
    parts.append("    end")
    parts.append("    local loader = __modules[key]")
    parts.append("    if loader == nil then")
    parts.append('        if type(require) == "function" then')
    parts.append("            return require(name, ...)")
    parts.append("        end")
    parts.append("        error(\"module '\" .. tostring(name) .. \"' not found\", 2)")
    parts.append("    end")
    parts.append("    if __cache[key] == nil then")
    parts.append("        local res = loader(__require, ...)")
    parts.append("        if res == nil then")
    parts.append("            __cache[key] = __nil_sentinel")
    parts.append("        else")
    parts.append("            __cache[key] = res")
    parts.append("        end")
    parts.append("    end")
    parts.append("    if __cache[key] == __nil_sentinel then")
    parts.append("        return nil")
    parts.append("    end")
    parts.append("    return __cache[key]")
    parts.append("end")
    parts.append("")
    parts.append(f"return __require({_lua_quote(entry_key)}, ...)")
    parts.append("")

    return "\n".join(parts)


def collect_sources_from_dir(src_dir: str) -> dict[str, str]:
    resolved_dir = os.path.abspath(src_dir)
    if not os.path.isdir(resolved_dir):
        raise FileNotFoundError(f"Source directory not found: {src_dir}")

    collected: dict[str, str] = {}
    for root, dirs, files in os.walk(resolved_dir):
        dirs.sort()
        for fname in sorted(files):
            if not (fname.endswith(".lua") or fname.endswith(".luau")):
                continue
            if fname.endswith(".unobf.lua"):
                continue
            full_path = os.path.join(root, fname)
            rel_path = os.path.relpath(full_path, resolved_dir).replace("\\", "/")
            with open(full_path, "r", encoding="utf-8-sig") as f:
                collected[rel_path] = f.read()

    if not collected:
        raise ValueError(f"No .lua or .luau files found in {resolved_dir}")
    return collected


def unpack_consolidated_bundle(monolith_source: str) -> dict[str, str]:
    cleaned = sanitize_lua_source(monolith_source)
    if not cleaned.startswith("local __modules = {\n"):
        return {}
    header_re = re.compile(r'^    \["([^"]+)"\] = function\(require, \.\.\.\)\n', flags=re.M)
    matches = list(header_re.finditer(cleaned))
    if not matches:
        return {}
    footer_idx = cleaned.rfind("\n}\n\nlocal __cache = {}")
    if footer_idx == -1:
        footer_idx = cleaned.rfind("\n}\n")
    extracted: dict[str, str] = {}
    for idx, m in enumerate(matches):
        mod_key = m.group(1)
        body_start = m.end()
        seg_end = matches[idx + 1].start() if (idx + 1 < len(matches)) else (footer_idx + 1 if footer_idx != -1 else len(cleaned))
        chunk = cleaned[body_start:seg_end]
        chunk = re.sub(r"\n?    end,\s*$", "\n", chunk)
        extracted[mod_key] = chunk
    return extracted


def bundle_from_dir(src_dir: str, entry: str = "main") -> str:
    sources = collect_sources_from_dir(src_dir)
    entry_norm = normalize_module_key(entry)
    if len(sources) == 1:
        only_key, only_src = next(iter(sources.items()))
        cleaned = sanitize_lua_source(only_src)
        if normalize_module_key(only_key) == entry_norm and cleaned.startswith("local __modules = {\n"):
            return cleaned

    for raw_k, raw_src in list(sources.items()):
        if normalize_module_key(raw_k) == entry_norm:
            cleaned_entry = sanitize_lua_source(raw_src)
            if cleaned_entry.startswith("local __modules = {\n"):
                merged = unpack_consolidated_bundle(cleaned_entry)
                for sk, sv in sources.items():
                    sk_norm = normalize_module_key(sk)
                    if sk_norm != entry_norm:
                        merged[sk_norm] = sv
                return bundle_sources(merged, entry=entry)
            break

    return bundle_sources(sources, entry=entry)


def verify_luau_syntax(code: str, filename: str = "bundle.lua") -> Tuple[int, int]:
    from lupa import lua51

    prom_src = None
    for candidate in PROMETHEUS_DIRS:
        if os.path.isfile(os.path.join(candidate, "prometheus.lua")):
            prom_src = candidate
            break
    if not prom_src:
        raise RuntimeError("Prometheus src directory not found under tools/Prometheus/src")

    rt = lua51.LuaRuntime()
    escaped_path = prom_src.replace("\\", "\\\\")
    parse_fn = rt.execute(
        f"""
        arg = {{}}
        package.path = "{escaped_path}\\\\?.lua;" .. package.path
        local Prometheus = require("prometheus")
        local Parser = require("prometheus.parser")
        local Compiler = require("prometheus.vm.compiler")
        Prometheus.Logger.logLevel = Prometheus.Logger.LogLevel.Error

        return function(src, name)
            local parser = Parser:new({{ LuaVersion = "LuaU" }})
            local ast = parser:parse(src, name)
            local stmts = (ast and ast.body and ast.body.statements) and #ast.body.statements or 0
            local proto = Compiler:compile(ast)
            local children = (proto and proto.children) and #proto.children or 0
            return stmts, children
        end
        """
    )
    stmts, children = parse_fn(code, filename)
    return int(stmts), int(children)


def run_self_test() -> None:
    from lupa import lua51

    sources_a = {
        "lib/config.lua": (
            "\ufeff#!/usr/bin/env luau\n"
            "_G.__cfg_loads = (_G.__cfg_loads or 0) + 1\n"
            "return { version = '9.0.0', loads = _G.__cfg_loads }\n"
        ),
        "lib/false_mod.lua": (
            "_G.__false_loads = (_G.__false_loads or 0) + 1\n"
            "return false\n"
        ),
        "lib/nil_mod.lua": (
            "_G.__nil_loads = (_G.__nil_loads or 0) + 1\n"
        ),
        "lib/ui.lua": (
            'local cfg1 = require("lib/config")\n'
            'local cfg2 = require("lib/config.lua")\n'
            "return { same = (cfg1 == cfg2), cfg = cfg1 }\n"
        ),
        "main.lua": (
            'local c1 = require("lib/config")\n'
            'local c2 = require("lib/config.lua")\n'
            'local c3 = require("lib.config")\n'
            'local c4 = require("./lib/config.lua")\n'
            'local ui = require("lib/ui")\n'
            'local f1 = require("lib/false_mod")\n'
            'local f2 = require("lib/false_mod.lua")\n'
            'local n1 = require("lib/nil_mod")\n'
            'local n2 = require("lib/nil_mod.lua")\n'
            "return {\n"
            "    same_all = (c1 == c2) and (c2 == c3) and (c3 == c4) and (c1 == ui.cfg) and ui.same,\n"
            "    cfg_loads = _G.__cfg_loads,\n"
            "    false_ok = (f1 == false) and (f2 == false) and (_G.__false_loads == 1),\n"
            "    nil_ok = (n1 == nil) and (n2 == nil) and (_G.__nil_loads == 1),\n"
            "    version = c1.version,\n"
            "}\n"
        ),
    }
    bundled_a = bundle_sources(sources_a, entry="main")
    stmts, children = verify_luau_syntax(bundled_a, "self_test_a.lua")
    rt = lua51.LuaRuntime()
    res = rt.execute(bundled_a)
    assert res["same_all"] is True
    assert res["cfg_loads"] == 1
    assert res["false_ok"] is True
    assert res["nil_ok"] is True
    assert res["version"] == "9.0.0"
    print(f"[PASS] bundler.py --self-test passed (stmts={stmts}, protos={children}).")


def main() -> int:
    parser = argparse.ArgumentParser(description="Luaobf v9.0 Luau Module Bundler")
    parser.add_argument("--src", help="Input source directory containing .lua/.luau modules")
    parser.add_argument("--entry", default="main", help="Entrypoint module name (default: main)")
    parser.add_argument("--out", help="Output bundled .lua file path")
    parser.add_argument("--self-test", action="store_true", help="Run standalone bundler self-tests")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return 0
    if not args.src or not args.out:
        parser.error("--src and --out are required unless --self-test is passed")

    bundled = bundle_from_dir(args.src, entry=args.entry)
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8", newline="\n") as f:
        f.write(bundled)
    print(f"[BUNDLE] Wrote {len(bundled)} bytes -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
