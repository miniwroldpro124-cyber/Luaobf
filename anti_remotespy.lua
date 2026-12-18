-- Luau Obfuscator v11.0 - In-Game Runtime Anti-RemoteSpy & Anti-HookMetamethod Shield
-- ====================================================================================
-- Defends high-value RemoteEvent / RemoteFunction traffic against black-box runtime
-- spies (SimpleSpy, Hydroxide, hookmetamethod(game, "__namecall", ...), hookfunction):
--   1. Clones critical Roblox services via `cloneref` (when executor provides it) so
--      table/userdata reference scans on `game:GetService(...)` miss isolated handles.
--   2. Captures genuine C-closure `FireServer` and `InvokeServer` methods directly from
--      transient `RemoteEvent` / `RemoteFunction` instances at initialization and invokes
--      them directly (`fireC(remote, ...)` instead of `remote:FireServer(...)`), bypassing
--      `__namecall`-only hooks completely.
--   3. Continuously audits `debug.info` / `iscclosure` / `isfunctionhooked` on captured
--      method closures AND inspects `getrawmetatable(game).__namecall` before dispatching
--      sensitive actions; silently drops or routes to decoy no-ops when hooked.
--   4. Supports Split-Execution dynamic remote resolution (`resolveSplitRemote`) fed by
--      session-encrypted Worker `/v11/split` descriptors so raw RemoteEvent names never
--      need to reside statically in client Luau code.

local _Shield = {}
do
    local _type = type
    local _typeof = typeof
    local _pcall = pcall
    local _select = select
    local _byte = string.byte
    local _char = string.char
    local _dinfo = debug and debug.info
    local _isc = iscclosure
    local _ish = isfunctionhooked or ishooked
    local _grmt = getrawmetatable
    local _cref = cloneref

    local function _isNativeC(fn)
        if _type(fn) ~= "function" then
            return false
        end
        if _type(_ish) == "function" then
            local okH, hooked = _pcall(_ish, fn)
            if okH and hooked == true then
                return false
            end
        end
        if _type(_isc) == "function" then
            local okC, isC = _pcall(_isc, fn)
            if okC and isC == false then
                return false
            end
        end
        if _type(_dinfo) == "function" then
            local okI, src, ln = _pcall(_dinfo, fn, _char(115, 108))
            if not okI or _type(src) ~= "string" or #src ~= 3 or _byte(src, 1) ~= 91 or _byte(src, 2) ~= 67 or _byte(src, 3) ~= 93 or ln ~= -1 then
                return false
            end
        end
        return true
    end

    local function _checkNamecallClean(target)
        if _type(_grmt) ~= "function" or target == nil then
            return true
        end
        local okM, mt = _pcall(_grmt, target)
        if not okM or _type(mt) ~= "table" then
            return true
        end
        local nc = rawget(mt, _char(95, 95, 110, 97, 109, 101, 99, 97, 108, 108))
        if nc ~= nil and not _isNativeC(nc) then
            return false
        end
        local idx = rawget(mt, _char(95, 95, 105, 110, 100, 101, 120))
        if _type(idx) == "function" and not _isNativeC(idx) then
            return false
        end
        return true
    end

    local function _safeClone(inst)
        if inst == nil then
            return nil
        end
        if _type(_cref) == "function" and _isNativeC(_cref) then
            local ok, cloned = _pcall(_cref, inst)
            if ok and cloned ~= nil then
                return cloned
            end
        end
        return inst
    end

    local _fireC = nil
    local _invokeC = nil
    local _getSvcC = nil
    local _ffcC = nil

    local function _bindPrimitives()
        local g = game
        if g == nil or (_typeof and _typeof(g) ~= "Instance" and _type(g) ~= "userdata") then
            return false
        end
        if not _checkNamecallClean(g) then
            return false
        end
        local okGs, gs = _pcall(function()
            return g.GetService
        end)
        if okGs and _isNativeC(gs) then
            _getSvcC = gs
        end
        local okFfc, ffc = _pcall(function()
            return g.FindFirstChild
        end)
        if okFfc and _isNativeC(ffc) then
            _ffcC = ffc
        end
        if Instance and _type(Instance.new) == "function" and _isNativeC(Instance.new) then
            local okRe, re = _pcall(Instance.new, "RemoteEvent")
            if okRe and re ~= nil then
                local okFs, fs = _pcall(function() return re.FireServer end)
                if okFs and _isNativeC(fs) then
                    _fireC = fs
                end
                if _ffcC == nil then
                    local okRf2, rf2 = _pcall(function() return re.FindFirstChild end)
                    if okRf2 and _isNativeC(rf2) then
                        _ffcC = rf2
                    end
                end
                _pcall(function() re:Destroy() end)
            end
            local okRf, rf = _pcall(Instance.new, "RemoteFunction")
            if okRf and rf ~= nil then
                local okIs, is = _pcall(function() return rf.InvokeServer end)
                if okIs and _isNativeC(is) then
                    _invokeC = is
                end
                _pcall(function() rf:Destroy() end)
            end
        end
        return true
    end

    _bindPrimitives()

    function _Shield.isClean()
        if not _checkNamecallClean(game) then
            return false
        end
        if _getSvcC ~= nil and not _isNativeC(_getSvcC) then
            return false
        end
        if _ffcC ~= nil and not _isNativeC(_ffcC) then
            return false
        end
        if _fireC ~= nil and not _isNativeC(_fireC) then
            return false
        end
        if _invokeC ~= nil and not _isNativeC(_invokeC) then
            return false
        end
        return true
    end

    function _Shield.getService(serviceName)
        if not _Shield.isClean() then
            return nil
        end
        local g = _safeClone(game)
        if g == nil then
            return nil
        end
        if _getSvcC ~= nil and _isNativeC(_getSvcC) then
            local ok, svc = _pcall(_getSvcC, g, serviceName)
            if ok and svc ~= nil then
                return _safeClone(svc)
            end
        end
        local okM, gs = _pcall(function() return g.GetService end)
        if okM and _isNativeC(gs) then
            _getSvcC = gs
            local okF, svcF = _pcall(gs, g, serviceName)
            return okF and _safeClone(svcF) or nil
        end
        return nil
    end

    function _Shield.fireServer(remote, ...)
        if remote == nil or not _Shield.isClean() then
            return false
        end
        local target = _safeClone(remote)
        local fn = _fireC
        if fn == nil then
            local okM, m = _pcall(function() return target.FireServer end)
            if not okM or not _isNativeC(m) then
                return false
            end
            fn = m
            _fireC = m
        elseif not _isNativeC(fn) then
            return false
        end
        local okCall = _pcall(fn, target, ...)
        return okCall
    end

    function _Shield.invokeServer(remote, ...)
        if remote == nil or not _Shield.isClean() then
            return nil
        end
        local target = _safeClone(remote)
        local fn = _invokeC
        if fn == nil then
            local okM, m = _pcall(function() return target.InvokeServer end)
            if not okM or not _isNativeC(m) then
                return nil
            end
            fn = m
            _invokeC = m
        elseif not _isNativeC(fn) then
            return nil
        end
        local okCall, r1, r2, r3, r4 = _pcall(fn, target, ...)
        if not okCall then
            return nil
        end
        return r1, r2, r3, r4
    end

    -- Resolves a RemoteEvent/RemoteFunction from a Split-Execution descriptor `{ svc = "ReplicatedStorage", path = {"Network", "Tap"} }`
    function _Shield.resolveSplitRemote(desc, rotKey)
        if _type(desc) ~= "table" or not _Shield.isClean() then
            return nil
        end
        local cur = _Shield.getService(desc.svc or "ReplicatedStorage")
        local path = desc.path
        if cur == nil or _type(path) ~= "table" then
            return nil
        end
        for i = 1, #path do
            local seg = path[i]
            if _type(seg) == "table" and _type(rotKey) == "number" then
                local bytes = {}
                local st = (rotKey + i * 4099) % 65536
                for j = 1, #seg do
                    bytes[j] = bit32.bxor(seg[j], (st + j * 131) % 256)
                end
                seg = _char(table.unpack(bytes, 1, #bytes))
            end
            local ffc = _ffcC
            if ffc == nil then
                local okM, m = _pcall(function() return cur.FindFirstChild end)
                if okM and _isNativeC(m) then
                    ffc = m
                    _ffcC = m
                end
            elseif not _isNativeC(ffc) then
                return nil
            end
            if ffc == nil then
                return nil
            end
            local okCh, nxt = _pcall(ffc, cur, seg)
            if not okCh or nxt == nil then
                return nil
            end
            cur = _safeClone(nxt)
        end
        return cur
    end
    if table and _type(table.freeze) == "function" then
        _pcall(table.freeze, _Shield)
    end
end

return _Shield
