--!nolint
-- Blox Fruits source dumper - Delta client, single file
-- Paste into Delta's executor in-game. No arguments, no config, no other files.
-- Writes bloxfruits_source/ inside the Delta workspace.

local RunService = game:GetService("RunService")

local OUT_ROOT     = "bloxfruits_source"
local MANIFEST     = OUT_ROOT .. "/_manifest.txt"
local FAIL_FILE    = OUT_ROOT .. "/_failures.txt"
local DONE_FILE    = OUT_ROOT .. "/_done.txt"
local INDEX_FILE   = OUT_ROOT .. "/_index.txt"
local REMOTE_FILE  = OUT_ROOT .. "/_remotes.txt"
local TABLE_FILE   = OUT_ROOT .. "/_tables.txt"
local HOT_FILE     = OUT_ROOT .. "/_hotspots.txt"
local CHAN_FILE    = OUT_ROOT .. "/_channels.txt"
local README_FILE  = OUT_ROOT .. "/_README.txt"
local SUMMARY_FILE = OUT_ROOT .. "/_summary.txt"

local PER_FRAME_MS  = 4
local PER_FRAME_MAX = 25
local MAX_PATH      = 140
local MAX_DECOMPILE = 6 * 1024 * 1024
local PRINT_EVERY   = 5.0
local HOT_LINE_CAP  = 4000
local LEDGER_BATCH  = 150
local LEDGER_SECS   = 1.5

if type(writefile) ~= "function" or type(makefolder) ~= "function" then
    error("executor needs writefile + makefolder", 0)
end

local has_decompile = type(decompile) == "function"
local has_getbyte   = type(getscriptbytecode) == "function"
local has_readfile  = type(readfile) == "function"
local has_isfile    = type(isfile) == "function"
local has_isfolder  = type(isfolder) == "function"
local has_append    = type(appendfile) == "function"

local function ensure_dir(path)
    if has_isfolder and isfolder(path) then return true end
    if pcall(makefolder, path) then return true end
    local acc = ""
    for seg in path:gmatch("[^/]+") do
        acc = (acc == "" and seg) or (acc .. "/" .. seg)
        pcall(makefolder, acc)
    end
    return (pcall(makefolder, path))
end

local function write_file(path, data)
    local ok = pcall(writefile, path, data)
    if ok then return true end
    local dir = path:match("^(.*)/[^/]+$")
    if dir then ensure_dir(dir) end
    return (pcall(writefile, path, data))
end

local function append_line(path, line)
    if has_append then return (pcall(appendfile, path, line .. "\n")) end
    local prev = ""
    if has_readfile and has_isfile and isfile(path) then
        local ok, body = pcall(readfile, path)
        if ok and type(body) == "string" then prev = body end
    end
    return (pcall(writefile, path, prev .. line .. "\n"))
end

local function read_or_empty(path)
    if has_readfile and has_isfile and isfile(path) then
        local ok, body = pcall(readfile, path)
        if ok and type(body) == "string" then return body end
    end
    return ""
end

local buffers = {}

local function buffer_flush(path)
    local b = buffers[path]
    if not b or #b.lines == 0 then return end
    local blob = table.concat(b.lines, "\n") .. "\n"
    if has_append then
        pcall(appendfile, path, blob)
    else
        local prev = ""
        if has_readfile and has_isfile and isfile(path) then
            local ok, body = pcall(readfile, path)
            if ok and type(body) == "string" then prev = body end
        end
        pcall(writefile, path, prev .. blob)
    end
    b.lines, b.n, b.t = {}, 0, os.clock()
end

local function buffer_add(path, line)
    local b = buffers[path]
    if not b then b = { lines = {}, n = 0, t = os.clock() }; buffers[path] = b end
    b.lines[#b.lines + 1] = line
    b.n = b.n + 1
    if b.n >= LEDGER_BATCH or (os.clock() - b.t) > LEDGER_SECS then
        buffer_flush(path)
    end
end

local function buffer_flush_all()
    for path in pairs(buffers) do buffer_flush(path) end
end

local function sanitise(segment)
    local s = (segment or ""):gsub("[<>:\"/\\|%?%*%c]", "-"):gsub("^%s+", ""):gsub("%s+$", "")
    if s == "" or s == "." or s == ".." then return "_" end
    return s
end

local function short_hash(s)
    local h = 5381
    for i = 1, #s do h = (h * 33 + s:byte(i)) % 4294967296 end
    return string.format("%07x", h % 0xFFFFFFF)
end

local claim_count = {}

local function finalise(base, ext)
    local n = claim_count[base]
    if not n then
        claim_count[base] = 1
        return base .. ext
    end
    claim_count[base] = n + 1
    return base .. "__" .. (n + 1) .. ext
end

local function clip_and_join(prefix, name, ext)
    local candidate = prefix .. "/" .. name .. ext
    if #candidate <= MAX_PATH then
        return finalise(candidate:sub(1, #candidate - #ext), ext)
    end

    local tag = "_h" .. short_hash(candidate)
    local segs = {}
    for seg in prefix:gmatch("[^/]+") do segs[#segs + 1] = seg end
    local head = table.remove(segs, 1)
    local keep = {}
    for i = 1, math.min(2, #segs) do keep[i] = segs[i] end
    local tail = {}
    for i = 3, #segs do tail[#tail + 1] = segs[i] end

    local base
    while #tail > 0 do
        local p = head .. "/" .. table.concat(keep, "/")
        if #tail > 0 then p = p .. "/" .. table.concat(tail, "/") end
        base = p .. "/"
        if #base + #name + #tag + #ext <= MAX_PATH then break end
        table.remove(tail, 1)
        base = nil
    end
    if not base then base = head .. "/" .. table.concat(keep, "/") .. "/" end

    local room = MAX_PATH - #base - #tag - #ext
    if room < 8 then
        return finalise(head .. "/_deep/" .. tag, ext)
    end
    local stem = #name > room and name:sub(1, room) or name
    return finalise(base .. stem .. tag, ext)
end

local function bytecode_hex(bc)
    return (bc:gsub(".", function(c) return string.format("%02x", c:byte()) end))
end

local function extract(inst)
    if has_decompile then
        local ok, res = pcall(decompile, inst)
        if ok and type(res) == "string" and #res > 0 then return res, "decompile" end
    end
    if has_getbyte then
        local ok_b, bc = pcall(getscriptbytecode, inst)
        if ok_b and type(bc) == "string" and #bc > 0 then
            if #bc <= MAX_DECOMPILE and has_decompile then
                local ok_d, res2 = pcall(decompile, bc)
                if ok_d and type(res2) == "string" and #res2 > 0 then
                    return res2, "decompile(bytecode)"
                end
            end
            local via = #bc > MAX_DECOMPILE and "bytecode-hex(oversize)" or "bytecode-hex"
            return bytecode_hex(bc), via
        end
    end
    local ok_s, src = pcall(function() return inst.Source end)
    if ok_s and type(src) == "string" and #src > 0 then return src, "source-prop" end
    return nil, "unavailable"
end

local function build_header(pretty_path, cls, via, file_name)
    return "-- ===== " .. pretty_path .. " [" .. cls .. "] via " .. via ..
           " (NAME " .. file_name .. ")=====\n\n"
end

local HOOKS = {
    "FireServer", "InvokeServer", "OnClientEvent", "OnServerEvent",
    "HttpService", "GetAsync", "PostAsync",
    "hookfunction", "hookmetamethod", "getrawmetatable", "setreadonly",
    "getgenv", "getrenv", "getreg",
    "Ability", "Skill", "Fruit", "Sword", "Gun", "Melee",
    "Quest", "Beli", "Fragment", "Level", "Sea", "Island", "Boss",
    "Race", "Awaken", "Store", "DevilFruit",
}

local function scan_hotspots(full, src)
    local rows, ln = {}, 0
    for text in src:gmatch("[^\r\n]+") do
        ln = ln + 1
        if ln > HOT_LINE_CAP then break end
        if #text < 400 then
            for _, pat in ipairs(HOOKS) do
                if text:find(pat, 1, true) then
                    rows[#rows + 1] = string.format("%s:%d\t%s", full, ln, pat)
                    break
                end
            end
        end
    end
    return rows
end

local TABLE_KEYS = {
    "Fruits", "Abilities", "Skills", "Swords", "Guns", "Melees",
    "Quests", "Islands", "Bosses", "Races", "FightingStyles",
}

local function table_summary(src)
    for _, key in ipairs(TABLE_KEYS) do
        local block = src:match(key .. "%s*=%s*{(.-)\n%s*}")
            or src:match(key .. "%s*=%s*{(.-)}")
        if block then
            local n = 0
            for _ in block:gmatch("{") do n = n + 1 end
            if n > 0 then return key, n end
        end
    end
    return nil
end

ensure_dir(OUT_ROOT)

if not (has_isfile and isfile(README_FILE)) then
    write_file(README_FILE, table.concat({
        "bloxfruits_source - decompiled client datamodel (Delta)",
        "",
        "tree            one .luau per Script/LocalScript/ModuleScript,",
        "                path mirrors game/<Service>/... and name mirrors the",
        "                instance name, illegal chars replaced with -",
        "_manifest.txt   instance path, class, channel, bytes, disk path",
        "_done.txt       resume ledger, disk paths only, validated on load",
        "_failures.txt   scripts no channel could read",
        "_remotes.txt    RemoteEvent/RemoteFunction/Bindable inventory",
        "_tables.txt     modules ranked by Fruits/Abilities/Quests entry count",
        "_hotspots.txt   path:line for remote/ability/inventory call sites",
        "_channels.txt   which Delta functions exist and what they recovered",
        "_index.txt      script and byte count per service",
        "_summary.txt    run totals",
        "",
        "duplicate names: same-named siblings get __2, __3 appended",
        "clipped paths:  get an _h<hash> tag so they stay distinct",
        "",
        "grep -rn \"FireServer\" bloxfruits_source/game/ReplicatedStorage",
    }, "\n") .. "\n")
end

local done = {}
do
    local by_target = {}
    local manifest_rows = 0
    for row in read_or_empty(MANIFEST):gmatch("[^\r\n]+") do
        local pretty, _, _, size, target = row:match("^(.-)\t([^\t]*)\t([^\t]*)\t(%d+)\t(.+)$")
        if pretty and target then
            by_target[target] = tonumber(size) or 0
            manifest_rows = manifest_rows + 1
        end
    end

    local kept, dropped = 0, 0
    for line in read_or_empty(DONE_FILE):gmatch("[^\r\n]+") do
        local ok = false
        if line:find("%.luau$") and has_isfile and isfile(line) then
            ok = true
            local expected = by_target[line]
            if expected and has_readfile then
                local ok_r, body = pcall(readfile, line)
                if ok_r and type(body) == "string" then
                    ok = (#body >= math.min(expected, 64))
                end
            end
        end
        if ok then done[line] = true; kept = kept + 1 else dropped = dropped + 1 end
    end

    print(string.format("[bf] ledger: %d finished, %d to re-extract, %d manifest rows",
        kept, dropped, manifest_rows))
end

for _, f in ipairs({ MANIFEST, FAIL_FILE, INDEX_FILE, DONE_FILE }) do
    if not (has_isfile and isfile(f)) then pcall(writefile, f, "") end
end

pcall(writefile, REMOTE_FILE, "# remotes - class, path\n")
pcall(writefile, TABLE_FILE, "# tables - key, entries, path (richest first)\n")
pcall(writefile, HOT_FILE, "# hotspots - path:line, token\n")

local SCRIPT_CLASSES = { ModuleScript = true, Script = true, LocalScript = true }
local REMOTE_CLASSES = {
    RemoteEvent = true, RemoteFunction = true,
    UnreliableRemoteEvent = true, BindableEvent = true, BindableFunction = true,
}

local scanned, found, written, failed, skipped = 0, 0, 0, 0, 0
local walk_hits = 0
local by_service = {}
local remote_rows, table_rows, hot_rows = {}, {}, {}
local hot_count = 0

local frame_start    = os.clock()
local run_start      = os.clock()
local last_print     = os.clock()
local window_start   = os.clock()
local window_written = 0
local window_scanned = 0
local rate, scan_rate = 0, 0

local function yield_frame()
    RunService.Heartbeat:Wait()
    frame_start = os.clock()
end

local function budget_spent()
    return (os.clock() - frame_start) * 1000 >= PER_FRAME_MS
end

local function update_rate()
    local dt = os.clock() - window_start
    if dt >= 1.0 then
        rate = math.floor(window_written / dt)
        scan_rate = math.floor(window_scanned / dt)
        window_written, window_scanned, window_start = 0, 0, os.clock()
    end
end

local function progress()
    local mins = math.floor((os.clock() - run_start) / 60)
    return string.format(
        "[bf] %d scanned (%d/s) | %d scripts | %d written (%d/s) | %d skip | %d fail | %dm",
        scanned, scan_rate, found, written, rate, skipped, failed, mins)
end

local function handle_script(inst, pretty, raw_name, parent_prefix, cls)
    local target = clip_and_join(parent_prefix, sanitise(raw_name), ".luau")
    if done[target] then
        found = found + 1
        skipped = skipped + 1
        return
    end
    found = found + 1

    local src, via = extract(inst)

    local file_name = sanitise(raw_name) .. ".luau"
    local body
    if src then
        body = build_header(pretty, cls, via, file_name) .. src
    else
        failed = failed + 1
        buffer_add(FAIL_FILE, pretty .. "\t" .. cls .. "\t" .. via)
        body = build_header(pretty, cls, via, file_name)
            .. "-- extraction unavailable for this script\n"
    end

    if write_file(target, body) then
        written = written + 1
        window_written = window_written + 1
        done[target] = true
        buffer_add(DONE_FILE, target)
        buffer_add(MANIFEST, string.format("%s\t%s\t%s\t%d\t%s", pretty, cls, via, #body, target))

        local svc = pretty:match("^game/([^/]+)") or "_"
        local b = by_service[svc]
        if not b then b = { n = 0, bytes = 0 }; by_service[svc] = b end
        b.n = b.n + 1
        b.bytes = b.bytes + #body

        if src then
            local key, n = table_summary(src)
            if key then table_rows[#table_rows + 1] = { key = key, n = n, pretty = pretty } end
            if #src < 2 * 1024 * 1024 then
                for _, r in ipairs(scan_hotspots(pretty, src)) do
                    hot_rows[#hot_rows + 1] = r
                    hot_count = hot_count + 1
                end
            end
        end
    else
        failed = failed + 1
        buffer_add(FAIL_FILE, pretty .. "\t" .. cls .. "\twrite-failed")
    end
end

local stack = { { node = game, pretty = "game", prefix = OUT_ROOT .. "/game" } }
local depth = 1

while depth > 0 do
    local f = stack[depth]
    if not f.kids then
        local ok_c, kids = pcall(function() return f.node:GetChildren() end)
        f.kids = (ok_c and type(kids) == "table") and kids or {}
        f.i = 0
    end

    f.i = f.i + 1
    local child = f.kids[f.i]
    if not child then
        stack[depth] = nil
        depth = depth - 1
    else
        scanned = scanned + 1
        window_scanned = window_scanned + 1

        local ok_cls, cls = pcall(function() return child.ClassName end)
        local ok_n, nm = pcall(function() return child.Name end)
        if not ok_n or type(nm) ~= "string" or nm == "" then nm = "_" end

        local pretty = f.pretty .. "/" .. nm
        local prefix = f.prefix .. "/" .. sanitise(nm)

        if ok_cls and SCRIPT_CLASSES[cls] then
            walk_hits = walk_hits + 1
            handle_script(child, pretty, nm, f.prefix, cls)
            if (written % PER_FRAME_MAX) == 0 then yield_frame() end
        elseif ok_cls and REMOTE_CLASSES[cls] then
            remote_rows[#remote_rows + 1] = cls .. "\t" .. pretty
        end

        stack[depth + 1] = { node = child, pretty = pretty, prefix = prefix }
        depth = depth + 1

        update_rate()
        if (os.clock() - last_print) >= PRINT_EVERY then
            last_print = os.clock()
            print(progress())
        end
        if budget_spent() then yield_frame() end
    end
end

local channel = { module = 0, nilparent = 0, require = 0 }
local seen_inst = {}

local function safe_name(v)
    local ok, n = pcall(function() return v.Name end)
    if ok and type(n) == "string" and n ~= "" then return n end
    return nil
end

local function parent_segments(inst)
    local segs, cur, d = {}, inst, 0
    local rooted = false
    while cur and d < 64 do
        local ok_c, c = pcall(function() return cur.ClassName end)
        if ok_c and c == "DataModel" then rooted = true; break end
        segs[#segs + 1] = safe_name(cur) or "_"
        local ok_p, p = pcall(function() return cur.Parent end)
        if not ok_p then break end
        cur = p
        d = d + 1
    end
    local out = {}
    for i = #segs, 1, -1 do out[#out + 1] = segs[i] end
    return out, rooted
end

local function ingest(inst, tag)
    if typeof(inst) ~= "Instance" or seen_inst[inst] then return false end
    local cls
    local ok_cls = pcall(function() cls = inst.ClassName end)
    if not ok_cls or not SCRIPT_CLASSES[cls] then return false end
    seen_inst[inst] = true

    local segs, rooted = parent_segments(inst)
    local pretty, prefix

    if #segs == 0 or not rooted then
        local nm = safe_name(inst) or "_"
        pretty = "_orphans/" .. tag .. "/" .. nm
        prefix = OUT_ROOT .. "/_orphans/" .. tag
    else
        pretty = "game/" .. table.concat(segs, "/")
        prefix = OUT_ROOT .. "/game"
        for i = 1, #segs - 1 do prefix = prefix .. "/" .. sanitise(segs[i]) end
    end

    local before = written
    handle_script(inst, pretty, segs[#segs] or (safe_name(inst) or "_"), prefix, cls)
    if written > before then
        channel[tag] = (channel[tag] or 0) + 1
        return true
    end
    return false
end

if type(getloadedmodules) == "function" then
    local ok, mods = pcall(getloadedmodules)
    if ok and type(mods) == "table" then
        for _, m in pairs(mods) do
            ingest(m, "module")
            if written % PER_FRAME_MAX == 0 then yield_frame() end
        end
    end
end

if type(getnilinstances) == "function" then
    local ok, nil_list = pcall(getnilinstances)
    if ok and type(nil_list) == "table" then
        for _, inst in ipairs(nil_list) do
            ingest(inst, "nilparent")
            if budget_spent() then yield_frame() end
        end
    end
end

if type(getscripts) == "function" then
    local ok, scripts = pcall(getscripts)
    if ok and type(scripts) == "table" then
        for _, s in ipairs(scripts) do
            ingest(s, "nilparent")
            if written % PER_FRAME_MAX == 0 then yield_frame() end
        end
    end
end

if type(getreg) == "function" then
    local ok, reg = pcall(getreg)
    if ok and type(reg) == "table" then
        local cache = rawget(reg, "require-cache") or rawget(reg, "__require_cache")
        if type(cache) == "table" then
            for k, v in pairs(cache) do
                local inst = k
                if type(v) == "table" then
                    inst = rawget(v, "instance") or rawget(v, "Instance") or k
                end
                if typeof(inst) == "Instance" then ingest(inst, "require") end
                if written % PER_FRAME_MAX == 0 then yield_frame() end
            end
        end
    end
end

print(string.format("[bf] channels: walk %d, module-cache %d, nil-parent %d, require-cache %d",
    walk_hits, channel.module, channel.nilparent, channel.require))

local caps = {}
local function cap(name, has, note)
    caps[#caps + 1] = string.format("%-22s %-4s %s", name, has and "yes" or "NO", note)
end
cap("decompile", has_decompile, has_decompile and "ok" or "set a decompiler; bytecode-hex otherwise")
cap("getscriptbytecode", has_getbyte, has_getbyte and "ok" or "no hex fallback")
cap("writefile/makefolder", true, "ok")
cap("appendfile", has_append, has_append and "ok" or "rewrites whole file; buffered ledger")
cap("getloadedmodules", type(getloadedmodules) == "function", "recovers loaded modules")
cap("getnilinstances", type(getnilinstances) == "function", "recovers detached instances")
cap("getscripts", type(getscripts) == "function", "running-script list")
cap("getreg", type(getreg) == "function", "raw require cache")
cap("getrawmetatable", type(getrawmetatable) == "function", "locked-container reads")
caps[#caps + 1] = ""
caps[#caps + 1] = string.format("walk reached: %d scripts", walk_hits)
if walk_hits <= 2 and (channel.module + channel.nilparent + channel.require) == 0 then
    caps[#caps + 1] = ""
    caps[#caps + 1] = "only the main client script was reachable. the rest of the game is"
    caps[#caps + 1] = "either not loaded yet or behind a channel this executor lacks."
    caps[#caps + 1] = "walk the map once, then rerun."
end
write_file(CHAN_FILE, table.concat(caps, "\n") .. "\n")
print("[bf] channels/capability report -> " .. CHAN_FILE)

local function rebuild_from_manifest()
    local rows_remote, rows_table, rows_hot = {}, {}, {}
    local nhot, nsvc = 0, {}
    local rows, seen_target = 0, {}
    for row in read_or_empty(MANIFEST):gmatch("[^\r\n]+") do
        local pretty, cls, via, size, target = row:match("^(.-)\t([^\t]*)\t([^\t]*)\t(%d+)\t(.+)$")
        if pretty and target and not seen_target[target] then
            seen_target[target] = true
            rows = rows + 1
            local svc = (pretty:match("^game/([^/]+)")) or (pretty:match("^_orphans/([^/]+)")) or "_"
            local b = nsvc[svc]
            if not b then b = { n = 0, bytes = 0 }; nsvc[svc] = b end
            b.n = b.n + 1
            b.bytes = b.bytes + (tonumber(size) or 0)

            if REMOTE_CLASSES[cls] then
                rows_remote[#rows_remote + 1] = cls .. "\t" .. pretty
            end
            if SCRIPT_CLASSES[cls] and has_readfile then
                local ok, src = pcall(readfile, target)
                if ok and type(src) == "string" then
                    local key, n = table_summary(src)
                    if key then rows_table[#rows_table + 1] = { key = key, n = n, pretty = pretty } end
                    if #src < 2 * 1024 * 1024 then
                        for _, r in ipairs(scan_hotspots(pretty, src)) do
                            rows_hot[#rows_hot + 1] = r
                            nhot = nhot + 1
                        end
                    end
                end
                if budget_spent() then yield_frame() end
            end
        end
    end
    return rows_remote, rows_table, rows_hot, nhot, nsvc, rows
end

buffer_flush_all()
local er, et, eh, en, nsvc, manifest_rows = rebuild_from_manifest()
if manifest_rows > 0 then
    local seen_r = {}
    for _, r in ipairs(remote_rows) do seen_r[r] = true end
    for _, r in ipairs(er) do
        if not seen_r[r] then remote_rows[#remote_rows + 1] = r; seen_r[r] = true end
    end
    if #et > #table_rows then table_rows = et end
    if #eh > #hot_rows then hot_rows = eh; hot_count = en end
    by_service = nsvc
    print(string.format("[bf] index rebuilt from manifest: %d scripts on disk", manifest_rows))
end

table.sort(remote_rows)
if #remote_rows > 0 then append_line(REMOTE_FILE, table.concat(remote_rows, "\n")) end

table.sort(table_rows, function(a, b)
    if a.n ~= b.n then return a.n > b.n end
    return a.pretty < b.pretty
end)
if #table_rows > 0 then
    local out = {}
    for _, t in ipairs(table_rows) do
        out[#out + 1] = string.format("%-14s %-6d %s", t.key, t.n, t.pretty)
    end
    append_line(TABLE_FILE, table.concat(out, "\n"))
end

if #hot_rows > 0 then append_line(HOT_FILE, table.concat(hot_rows, "\n")) end

local idx = { "[bf] index - scripts per service" }
local svc_names = {}
for k in pairs(by_service) do svc_names[#svc_names + 1] = k end
table.sort(svc_names)
for _, k in ipairs(svc_names) do
    idx[#idx + 1] = string.format("%-24s %6d scripts  %12d bytes",
        k, by_service[k].n, by_service[k].bytes)
end
local idx_body = table.concat(idx, "\n") .. "\n"
write_file(INDEX_FILE, idx_body)

buffer_flush(DONE_FILE)
local keep = {}
for target in pairs(done) do keep[#keep + 1] = target end
table.sort(keep)
write_file(DONE_FILE, table.concat(keep, "\n") .. "\n")

local mins = math.floor((os.clock() - run_start) / 60)
local summary = string.format(
    "[bf] done. %d scanned, %d scripts, %d written, %d skipped, %d failed, %dm. "
    .. "remotes %d, tables %d, hotspots %d. tree: %s/",
    scanned, found, written, skipped, failed, mins,
    #remote_rows, #table_rows, hot_count, OUT_ROOT)
print(summary)
print(idx_body)
append_line(SUMMARY_FILE, summary)
