-- v8.0 Stage-2 VM Runtime Builder:
--  * 9 Unified Structural & Operator Clusters (46/57 base opcodes merged behind encrypted `_hmode`)
--  * Multi-Dispatcher Interleaved CFF Loop (`ST_FETCH` <-> `ST_DISP_LO`/`ST_DISP_HI` <-> `ST_EXEC`)
--  * Rolling per-prototype state `_vst` threaded across CFF transitions into dual-challenge `K`
--  * Encrypted jump targets (`_jkey` stored in `code[-1]`)
--  * Lazy prototype materialization (`_mat` triggered on first closure call)
--  * Zero 4-word `_ks` table upvalue (4 closure-sealed scalar getters `_gk1.._gk4`)
--  * Zero `getfenv`/`setfenv` on `--target=luau` (uses `_ENV` directly for native fastcalls)
--  * Max locals per function strictly < 45.
local Layout = require("prometheus.vm.layout")

local Runtime = {}

local baseBodies = {
    -- Unified Read Cluster (`rd`: 6 ops, 100% AST-identical leaves)
    LOAD      = [==[_d_op = 1; _hm_op = _hmode[opcode]]==],
    GLOBAL    = [==[_d_op = 1; _hm_op = _hmode[opcode]]==],
    GETUP     = [==[_d_op = 1; _hm_op = _hmode[opcode]]==],
    GETTABLE  = [==[_d_op = 1; _hm_op = _hmode[opcode]]==],
    GETCELL   = [==[_d_op = 1; _hm_op = _hmode[opcode]]==],
    MOVE      = [==[_d_op = 1; _hm_op = _hmode[opcode]]==],

    -- Unified Write/Alloc Cluster (`wr`: 5 ops, 100% AST-identical leaves)
    SETGLOBAL = [==[_d_op = 2; _hm_op = _hmode[opcode]]==],
    SETUP     = [==[_d_op = 2; _hm_op = _hmode[opcode]]==],
    SETTABLE  = [==[_d_op = 2; _hm_op = _hmode[opcode]]==],
    SETCELL   = [==[_d_op = 2; _hm_op = _hmode[opcode]]==],
    TABLE     = [==[_d_op = 2; _hm_op = _hmode[opcode]]==],

    -- Unified Jump/Branch Cluster (`br`: 3 ops, 100% AST-identical leaves + encrypted targets)
    JMP       = [==[_d_op = 3; _hm_op = _hmode[opcode]]==],
    JTRUE     = [==[_d_op = 3; _hm_op = _hmode[opcode]]==],
    JFALSE    = [==[_d_op = 3; _hm_op = _hmode[opcode]]==],

    -- Unified Call Cluster (`call`: 5 ops, 100% AST-identical leaves)
    CALL      = [==[_d_op = 4; _hm_op = _hmode[opcode]]==],
    CALL0     = [==[_d_op = 4; _hm_op = _hmode[opcode]]==],
    CALL1     = [==[_d_op = 4; _hm_op = _hmode[opcode]]==],
    CALL2     = [==[_d_op = 4; _hm_op = _hmode[opcode]]==],
    CALL3     = [==[_d_op = 4; _hm_op = _hmode[opcode]]==],

    -- Unified Tailcall Cluster (`tcall`: 5 ops, 100% AST-identical leaves, preserves tail calls)
    TAILCALL  = [==[return _c_tcall(_hmode[opcode], R, Env, a, b)]==],
    TAILCALL0 = [==[return _c_tcall(_hmode[opcode], R, Env, a, b)]==],
    TAILCALL1 = [==[return _c_tcall(_hmode[opcode], R, Env, a, b)]==],
    TAILCALL2 = [==[return _c_tcall(_hmode[opcode], R, Env, a, b)]==],
    TAILCALL3 = [==[return _c_tcall(_hmode[opcode], R, Env, a, b)]==],

    -- Unified Return Cluster (`ret`: 5 ops, 100% AST-identical leaves)
    RETURN    = [==[return _c_ret(_hmode[opcode], R, a, b, c)]==],
    RETURN0   = [==[return _c_ret(_hmode[opcode], R, a, b, c)]==],
    RETURN1   = [==[return _c_ret(_hmode[opcode], R, a, b, c)]==],
    RETURN2   = [==[return _c_ret(_hmode[opcode], R, a, b, c)]==],
    RETURN3   = [==[return _c_ret(_hmode[opcode], R, a, b, c)]==],

    -- Unified Math/Concat Cluster (`bin`: 8 ops, 100% AST-identical leaves)
    ADD       = [==[R[a] = _c_bin(_hmode[opcode], R[b], R[c])]==],
    SUB       = [==[R[a] = _c_bin(_hmode[opcode], R[b], R[c])]==],
    MUL       = [==[R[a] = _c_bin(_hmode[opcode], R[b], R[c])]==],
    DIV       = [==[R[a] = _c_bin(_hmode[opcode], R[b], R[c])]==],
    IDIV      = [==[R[a] = _c_bin(_hmode[opcode], R[b], R[c])]==],
    MOD       = [==[R[a] = _c_bin(_hmode[opcode], R[b], R[c])]==],
    POW       = [==[R[a] = _c_bin(_hmode[opcode], R[b], R[c])]==],
    CONCAT    = [==[R[a] = _c_bin(_hmode[opcode], R[b], R[c])]==],

    -- Unified Relational Cluster (`rel`: 6 ops, 100% AST-identical leaves)
    LT        = [==[R[a] = _c_rel(_hmode[opcode], R[b], R[c])]==],
    LE        = [==[R[a] = _c_rel(_hmode[opcode], R[b], R[c])]==],
    GT        = [==[R[a] = _c_rel(_hmode[opcode], R[b], R[c])]==],
    GE        = [==[R[a] = _c_rel(_hmode[opcode], R[b], R[c])]==],
    EQ        = [==[R[a] = _c_rel(_hmode[opcode], R[b], R[c])]==],
    NE        = [==[R[a] = _c_rel(_hmode[opcode], R[b], R[c])]==],

    -- Unified Unary Cluster (`una`: 3 ops, 100% AST-identical leaves)
    NOT       = [==[R[a] = _c_una(_hmode[opcode], R[b])]==],
    NEG       = [==[R[a] = _c_una(_hmode[opcode], R[b])]==],
    LEN       = [==[R[a] = _c_una(_hmode[opcode], R[b])]==],

    -- Remaining low-level structural ops
    NIL       = [==[R[a] = nil]==],
    CLEAR     = [==[R[a] = nil]==],
    CLEARS    = [==[
        for x = 1, #a do
            R[a[x]] = nil
        end
    ]==],
    CELL      = [==[x = R[b]; R[a] = { x }]==],
    EXPAND    = [==[
        x = R[c]
        for y = 1, x[__COUNT_KEY__] do
            R[a][b + y - 1] = x[y]
        end
    ]==],
    ARGS      = [==[
        x = { [__COUNT_KEY__] = 0 }
        for d = 1, #b do
            y = b[d]
            x[__COUNT_KEY__] = x[__COUNT_KEY__] + 1
            x[x[__COUNT_KEY__]] = R[y]
        end
        if c ~= 0 then
            y = R[c]
            for d = 1, y[__COUNT_KEY__] do
                x[__COUNT_KEY__] = x[__COUNT_KEY__] + 1
                x[x[__COUNT_KEY__]] = y[d]
            end
        end
        R[a] = x
    ]==],
    TAKE      = [==[R[a] = R[b][c]]==],
    VARARG    = [==[R[a] = V]==],
    CLOSURE   = [==[
        x = P[__FIELD_children__][b]
        z = x[0] and x[5] or x[__FIELD_captures__]
        y = {}
        for d = 1, #z do
            local capture = z[d]
            if capture[1] == 0 then
                y[d] = R[capture[2]]
            else
                y[d] = U[capture[2]]
            end
        end
        R[a] = make(x, y, Env, P[__FIELD_children__], b)
    ]==],
    FORPREP   = [==[
        x = __UPV_TONUM__(R[a])
        if x == nil then __UPV_ERR__("'for' initial value must be a number", 0) end
        R[a] = x
        x = __UPV_TONUM__(R[b])
        if x == nil then __UPV_ERR__("'for' limit must be a number", 0) end
        R[b] = x
        x = __UPV_TONUM__(R[c])
        if x == nil then __UPV_ERR__("'for' step must be a number", 0) end
        R[c] = x
    ]==],
    FORCHECK  = [==[
        if R[d] ~= R[d] then
            R[a] = false
        elseif R[d] > 0 then
            R[a] = R[b] <= R[c]
        else
            R[a] = R[b] >= R[c]
        end
    ]==],

    -- Fused super-instructions with rolling-state dual-challenge K(idx, _q1, _q2)
    LOAD_GETTABLE = [==[
        __SET_Q_C__
        R[d] = K(c, _q1, _q2)
        R[a] = R[b][R[d]]
    ]==],
    LOAD_SETTABLE = [==[
        __SET_Q_C__
        R[d] = K(c, _q1, _q2)
        R[a][R[b]] = R[d]
    ]==],
    LOAD_LOAD = [==[
        __SET_Q_B__
        R[a] = K(b, _q1, _q2)
        __SET_Q_D__
        R[c] = K(d, _q1, _q2)
    ]==],
    MOVE_MOVE = [==[
        R[a] = R[b]
        R[c] = R[d]
    ]==],
    MOVE_CLEAR = [==[
        R[a] = R[b]
        R[c] = nil
    ]==],
    GETUP_LOAD = [==[
        R[a] = U[b][1]
        __SET_Q_D__
        R[c] = K(d, _q1, _q2)
    ]==],
    GLOBAL_MOVE = [==[
        __SET_Q_B__
        R[a] = Env[K(b, _q1, _q2)]
        R[c] = R[d]
    ]==],
}

-- Uniform operand fetch arities per cluster so leaves inside each cluster are 100% AST-identical!
local operandCounts = {
    NIL = 1, CLEAR = 1, VARARG = 1, CLEARS = 1,
    CELL = 2, CLOSURE = 2,
    -- Unified cluster arities (every member of a cluster fetches the exact same count of slots!)
    NOT = 2, NEG = 2, LEN = 2,
    JMP = 2, JFALSE = 2, JTRUE = 2,
    TAILCALL = 2, TAILCALL0 = 2, TAILCALL1 = 2, TAILCALL2 = 2, TAILCALL3 = 2,
    LOAD = 3, GLOBAL = 3, GETUP = 3, GETTABLE = 3, GETCELL = 3, MOVE = 3,
    SETGLOBAL = 3, SETUP = 3, SETTABLE = 3, SETCELL = 3, TABLE = 3,
    RETURN = 3, RETURN0 = 3, RETURN1 = 3, RETURN2 = 3, RETURN3 = 3,
    ADD = 3, SUB = 3, MUL = 3, DIV = 3, IDIV = 3, MOD = 3, POW = 3, CONCAT = 3,
    LT = 3, LE = 3, GT = 3, GE = 3, EQ = 3, NE = 3,
    EXPAND = 3, ARGS = 3, TAKE = 3, FORPREP = 3, MOVE_CLEAR = 3,
    FORCHECK = 4,
    CALL = 4, CALL0 = 4, CALL1 = 4, CALL2 = 4, CALL3 = 4,
    LOAD_GETTABLE = 4, LOAD_SETTABLE = 4, LOAD_LOAD = 4, MOVE_MOVE = 4,
    GETUP_LOAD = 4, GLOBAL_MOVE = 4,
}

-- Realistic cluster-matched decoy templates (indistinguishable from real cluster leaves)
local decoyVariants = {
    { arity = 3, body = [==[R[a] = _c_bin(_hmode[opcode], R[b], R[c])]==] },
    { arity = 3, body = [==[R[a] = _c_rel(_hmode[opcode], R[b], R[c])]==] },
    { arity = 3, body = [==[_d_op = 1; _hm_op = _hmode[opcode]]==] },
    { arity = 3, body = [==[_d_op = 2; _hm_op = _hmode[opcode]]==] },
    { arity = 2, body = [==[_d_op = 3; _hm_op = _hmode[opcode]]==] },
    { arity = 4, body = [==[_d_op = 4; _hm_op = _hmode[opcode]]==] },
    { arity = 2, body = [==[R[a] = _c_una(_hmode[opcode], R[b])]==] },
    { arity = 3, body = [==[__SET_Q_B__; x = K(b, _q1, _q2); R[a][x] = R[c]]==] },
    { arity = 3, body = [==[__SET_Q_B__; x = Env[K(b, _q1, _q2)]; R[a] = x[R[c]]]==] },
    { arity = 4, body = [==[x = R[b]; y = R[c]; R[a] = __UPV_MFLR__(x / y); R[d] = x % y]==] },
    { arity = 2, body = [==[return _c_tcall(_hmode[opcode], R, Env, a, b)]==] },
    { arity = 3, body = [==[return _c_ret(_hmode[opcode], R, a, b, c)]==] },
}

-- Slots that may hold nil or a table (safe to pass through type-checked `_um(w, _im)`)
local template = [=[
return (function(prototypes, ...)
local _root_p, _gk1, _gk2, _gk3, _gk4, _hsalt, _mat = prototypes[1], prototypes[2], prototypes[3], prototypes[4], prototypes[5], prototypes[6] or 0, prototypes[7]
prototypes[1], prototypes[2], prototypes[3], prototypes[4], prototypes[5], prototypes[6], prototypes[7] = nil, nil, nil, nil, nil, nil, nil

local function _um(w) return w end

local function pack(...)
    return { [__COUNT_KEY__] = __UPV_SEL__("#", ...), ... }
end

local _reg_closures, _hid_seq = {}, 0
local make, start

local function _invoke_hid(_hm, _cenv, ...)
    local _ent = _reg_closures[_hm]
    if not _ent then return end
    local _pr = _ent[1]
    if _pr[0] and _mat then
        _pr = _mat(_pr)
        if not _pr then return end
        _ent[1] = _pr
        if _ent[4] then _ent[4][_ent[5]] = _pr end
    end
    return start(_pr, _ent[2], _cenv or _ent[3], ...)
end

__SBOX_AND_HMODE_INIT__

__CLUSTER_HELPERS__

local function loop(P, U, Env, R, V)
    local code, K, _pseed = P[__FIELD_code__], P[__FIELD_constants__], P[__FIELD_pseed__] or 0
    local _ikey, _jkey = code[0] or 0, code[-1] or 0
    local _ln_lp_m = __LOOP_LINE_EXPR__
    local pc, _dst, _vst, _d_op = 1, __ST_FETCH__, 0, 0
    local I, opcode, a, b, c, d, x, y, z, _im, _hm_op, _q1, _q2
    while _dst ~= 0 do
        if _dst == __ST_FETCH__ then
            I = code[pc]
            __FETCH_OPCODE__
            _vst = __VST_FETCH_EXPR__
            _d_op = 0
            if opcode <= __MID_SPLIT__ then
                _dst = __ST_DISP_LO__
            else
                _dst = __ST_DISP_HI__
            end
        elseif _dst == __ST_DISP_LO__ then
            _vst = __VST_LO_IN__
            _vst = __VST_LO_OUT__
            __DISPATCH_LO__
            if _d_op ~= 0 then
                _dst = __ST_EXEC__
            else
                I, opcode, a, b, c, d, x, y, z, _im = nil, nil, nil, nil, nil, nil, nil, nil, nil, nil
                _dst = __ST_FETCH__
            end
        elseif _dst == __ST_DISP_HI__ then
            _vst = __VST_HI_IN__
            _vst = __VST_HI_OUT__
            __DISPATCH_HI__
            if _d_op ~= 0 then
                _dst = __ST_EXEC__
            else
                I, opcode, a, b, c, d, x, y, z, _im = nil, nil, nil, nil, nil, nil, nil, nil, nil, nil
                _dst = __ST_FETCH__
            end
        elseif _dst == __ST_EXEC__ then
            __CLUSTER_EXEC__
            _d_op, _hm_op = 0, nil
            I, opcode, a, b, c, d, x, y, z, _im = nil, nil, nil, nil, nil, nil, nil, nil, nil, nil
            _dst = __ST_FETCH__
        else
            _dst = 0
        end
    end
end

start = function(P, U, Env, ...)
    local R
    local params = P[__FIELD_params__]
    local V
    if not P[__FIELD_vararg__] and #params <= 3 then
        R = {}
        local argc = __UPV_SEL__("#", ...)
        for i = 1, #params do
            local param = params[i]
            local value
            if i <= argc then value = __UPV_SEL__(i, ...) end
            if param[2] then
                R[param[1]] = { value }
            else
                R[param[1]] = value
            end
        end
    else
        local incoming = pack(...)
        R = {}
        for i = 1, #params do
            local param = params[i]
            local value = incoming[i]
            if param[2] then
                R[param[1]] = { value }
            else
                R[param[1]] = value
            end
        end
        V = { [__COUNT_KEY__] = 0 }
        if P[__FIELD_vararg__] then
            local first = #params + 1
            if incoming[__COUNT_KEY__] > #params then
                V[__COUNT_KEY__] = incoming[__COUNT_KEY__] - #params
            end
            for i = 1, V[__COUNT_KEY__] do
                V[i] = incoming[first + i - 1]
            end
        end
        incoming = nil
    end
    return loop(P, U, Env, R, V)
end

make = function(P, U, inheritedEnv, parentChildren, childIdx)
    _hid_seq = _hid_seq + 1
    local _hm = _hid_seq * 8191 + _hsalt
    _reg_closures[_hm] = { P, U, inheritedEnv, parentChildren, childIdx }
    __MAKE_WRAPPER_BODY__
end

local entryEnv = __ENTRY_ENV_EXPR__
if not _root_p then return end
return make(_root_p, {}, entryEnv, nil, nil)(...)
end)(__PROTOTYPES__, ...)
]=]

local operandVars = { "a", "b", "c", "d" }

local function formatOperandFetch(arity, perm)
    if arity == 0 then
        return nil
    end
    local lhs, rhs = {}, {}
    for idx = 1, arity do
        lhs[idx] = operandVars[idx]
        rhs[idx] = "_um(I[" .. tostring(perm[idx]) .. "], _im)"
    end
    return table.concat(lhs, ", ") .. " = " .. table.concat(rhs, ", ")
end

local function indent(source, prefix)
    return prefix .. source:gsub("\n", "\n" .. prefix)
end

local function emitSwitchHelper(fnHeader, items)
    table.sort(items, function(x, y) return x.m < y.m end)
    local lines = { fnHeader }
    for idx, item in ipairs(items) do
        if idx < #items then
            local kw = (idx == 1) and "if" or "elseif"
            lines[#lines + 1] = string.format("    %s _m == %d then %s", kw, item.m, item.expr)
        else
            lines[#lines + 1] = "    else " .. item.expr .. " end"
        end
    end
    lines[#lines + 1] = "end"
    return table.concat(lines, "\n")
end

local function buildClusterHelpers(layout, isLuau)
    local cb = layout.clusters.bin
    local cr = layout.clusters.rel
    local cu = layout.clusters.una
    local ct = layout.clusters.tcall
    local cret = layout.clusters.ret

    local binItems = {}
    for opName, mcode in pairs(cb) do
        local expr
        if opName == "ADD" then expr = "return _u + _v"
        elseif opName == "SUB" then expr = "return _u - _v"
        elseif opName == "MUL" then expr = "return _u * _v"
        elseif opName == "DIV" then expr = "return _u / _v"
        elseif opName == "IDIV" then expr = "return __UPV_MFLR__(_u / _v)"
        elseif opName == "MOD" then expr = "return _u % _v"
        elseif opName == "POW" then expr = "return _u ^ _v"
        elseif opName == "CONCAT" then expr = "return _u .. _v"
        end
        binItems[#binItems + 1] = { m = mcode, expr = expr }
    end

    local relItems = {}
    for opName, mcode in pairs(cr) do
        local expr
        if opName == "LT" then expr = "return _u < _v"
        elseif opName == "LE" then expr = "return _u <= _v"
        elseif opName == "GT" then expr = "return _u > _v"
        elseif opName == "GE" then expr = "return _u >= _v"
        elseif opName == "EQ" then expr = "return _u == _v"
        elseif opName == "NE" then expr = "return _u ~= _v"
        end
        relItems[#relItems + 1] = { m = mcode, expr = expr }
    end

    local unaItems = {}
    for opName, mcode in pairs(cu) do
        local expr
        if opName == "NOT" then expr = "return not _u"
        elseif opName == "NEG" then expr = "return -_u"
        elseif opName == "LEN" then expr = "return #_u"
        end
        unaItems[#unaItems + 1] = { m = mcode, expr = expr }
    end

    -- Unified TAILCALL helper (zero getfenv intercept on --target=luau!)
    local tcallItems = {}
    for opName, mcode in pairs(ct) do
        local expr
        if opName == "TAILCALL" then
            if isLuau then
                expr = "local _f, _y = _r[_a], _r[_b]; return _f(__UPV_UNPACK__(_y, 1, _y[__COUNT_KEY__]))"
            else
                expr = "local _f, _y = _r[_a], _r[_b]; if __UPV_GETFENV__ and _f == __UPV_GETFENV__ and (_y[__COUNT_KEY__] == 0 or _y[1] == nil or _y[1] == 1) then return _e end; return _f(__UPV_UNPACK__(_y, 1, _y[__COUNT_KEY__]))"
            end
        elseif opName == "TAILCALL0" then
            if isLuau then
                expr = "return _r[_a]()"
            else
                expr = "local _f = _r[_a]; if __UPV_GETFENV__ and _f == __UPV_GETFENV__ then return _e end; return _f()"
            end
        elseif opName == "TAILCALL1" then
            if isLuau then
                expr = "return _r[_a](_r[_b[1]])"
            else
                expr = "local _f = _r[_a]; if __UPV_GETFENV__ and _f == __UPV_GETFENV__ and (_r[_b[1]] == nil or _r[_b[1]] == 1) then return _e end; return _f(_r[_b[1]])"
            end
        elseif opName == "TAILCALL2" then
            if isLuau then
                expr = "return _r[_a](_r[_b[1]], _r[_b[2]])"
            else
                expr = "local _f = _r[_a]; if __UPV_GETFENV__ and _f == __UPV_GETFENV__ and (_r[_b[1]] == nil or _r[_b[1]] == 1) then return _e end; return _f(_r[_b[1]], _r[_b[2]])"
            end
        elseif opName == "TAILCALL3" then
            if isLuau then
                expr = "return _r[_a](_r[_b[1]], _r[_b[2]], _r[_b[3]])"
            else
                expr = "local _f = _r[_a]; if __UPV_GETFENV__ and _f == __UPV_GETFENV__ and (_r[_b[1]] == nil or _r[_b[1]] == 1) then return _e end; return _f(_r[_b[1]], _r[_b[2]], _r[_b[3]])"
            end
        end
        tcallItems[#tcallItems + 1] = { m = mcode, expr = expr }
    end

    -- Unified RETURN helper
    local retItems = {}
    for opName, mcode in pairs(cret) do
        local expr
        if opName == "RETURN" then
            expr = "local _x = _r[_a]; return __UPV_UNPACK__(_x, 1, _x[__COUNT_KEY__])"
        elseif opName == "RETURN0" then
            expr = "return"
        elseif opName == "RETURN1" then
            expr = "return _r[_a]"
        elseif opName == "RETURN2" then
            expr = "return _r[_a], _r[_b]"
        elseif opName == "RETURN3" then
            expr = "return _r[_a], _r[_b], _r[_c]"
        end
        retItems[#retItems + 1] = { m = mcode, expr = expr }
    end

    return emitSwitchHelper("local function _c_bin(_m, _u, _v)", binItems) .. "\n"
        .. emitSwitchHelper("local function _c_rel(_m, _u, _v)", relItems) .. "\n"
        .. emitSwitchHelper("local function _c_una(_m, _u)", unaItems) .. "\n"
        .. emitSwitchHelper("local function _c_tcall(_m, _r, _e, _a, _b)", tcallItems) .. "\n"
        .. emitSwitchHelper("local function _c_ret(_m, _r, _a, _b, _c)", retItems)
end

local function makeQAssign(varExpr, opts)
    if not opts then
        return "_q1, _q2 = 0, 0"
    end
    return string.format(
        "_q1 = _bxor((_gk2() + %s * %d) %% 4294967296, _bxor(_gk4(), _vst)); _q2 = _bxor((_gk3() + %s * %d + _ln_lp_m) %% 4294967296, _gk1())",
        varExpr, opts.q_m1, varExpr, opts.q_m2
    )
end

local function expandBodyMacros(rawBody, opts)
    local out = rawBody
    out = out:gsub("__SET_Q_A__", function() return makeQAssign("a", opts) end)
    out = out:gsub("__SET_Q_B__", function() return makeQAssign("b", opts) end)
    out = out:gsub("__SET_Q_C__", function() return makeQAssign("c", opts) end)
    out = out:gsub("__SET_Q_D__", function() return makeQAssign("d", opts) end)
    return out
end

local function buildSplitDispatchTrees(layout, opts)
    local entries = {}
    for name, id in pairs(layout.opcodes) do
        local body = baseBodies[name]
        local arity = operandCounts[name]
        if not body then
            local specIdx = layout.decoySpecs and layout.decoySpecs[name]
            if specIdx then
                local spec = decoyVariants[((specIdx - 1) % #decoyVariants) + 1]
                body = spec.body
                arity = spec.arity
            end
        end
        assert(body and type(id) == "number", "Missing VM handler for opcode " .. tostring(name))
        body = expandBodyMacros(body, opts)
        if arity == nil then arity = 4 end
        local perm = (layout.opcodeOperands and layout.opcodeOperands[name])
            or (layout.operandsById and layout.operandsById[id])
            or layout.operands
            or {2, 3, 4, 5}
        local fetchLine = formatOperandFetch(arity, perm)
        local fullBody = fetchLine and (fetchLine .. "\n" .. body) or body
        entries[#entries + 1] = { id = id, name = name, body = fullBody }
    end

    table.sort(entries, function(left, right) return left.id < right.id end)
    for i = 2, #entries do
        assert(entries[i - 1].id < entries[i].id, "Duplicate VM opcode ID")
    end
    assert(#entries >= 2, "Insufficient VM opcodes registered")

    local function emitNode(first, last, depth)
        local prefix = string.rep("    ", depth)
        if first == last then
            local entry = entries[first]
            return prefix .. "if opcode == " .. tostring(entry.id) .. " then\n"
                .. indent(entry.body, prefix .. "    ") .. "\n"
                .. prefix .. "else\n"
                .. prefix .. "    __UPV_ERR__('unknown VM opcode: ' .. tostring(opcode), 0)\n"
                .. prefix .. "end"
        end
        local middle = math.floor((first + last) / 2)
        local split = entries[middle].id
        return prefix .. "if opcode <= " .. tostring(split) .. " then\n"
            .. emitNode(first, middle, depth + 1) .. "\n"
            .. prefix .. "else\n"
            .. emitNode(middle + 1, last, depth + 1) .. "\n"
            .. prefix .. "end"
    end

    local mid = math.floor(#entries / 2)
    local midSplit = entries[mid].id
    local treeLo = emitNode(1, mid, 0)
    local treeHi = emitNode(mid + 1, #entries, 0)
    return midSplit, treeLo, treeHi
end

local function buildClusterExec(layout, opts, isLuau)
    local crd = layout.clusters.rd
    local cwr = layout.clusters.wr
    local cbr = layout.clusters.br
    local ccl = layout.clusters.call

    -- 1. Unified Read Cluster (`rd`: LOAD, GLOBAL, GETUP, GETTABLE, GETCELL, MOVE)
    local rdItems = {
        { m = crd.LOAD,     expr = makeQAssign("b", opts) .. "; R[a] = K(b, _q1, _q2)" },
        { m = crd.GLOBAL,   expr = makeQAssign("b", opts) .. "; R[a] = Env[K(b, _q1, _q2)]" },
        { m = crd.GETUP,    expr = "R[a] = U[b][1]" },
        { m = crd.GETTABLE, expr = "R[a] = R[b][R[c]]" },
        { m = crd.GETCELL,  expr = "R[a] = R[b][1]" },
        { m = crd.MOVE,     expr = "R[a] = R[b]" },
    }
    table.sort(rdItems, function(x, y) return x.m < y.m end)
    local rdLines = {}
    for idx, it in ipairs(rdItems) do
        if idx < #rdItems then
            local kw = (idx == 1) and "if" or "elseif"
            rdLines[#rdLines + 1] = string.format("%s _hm_op == %d then %s", kw, it.m, it.expr)
        else
            rdLines[#rdLines + 1] = "else " .. it.expr .. " end"
        end
    end

    -- 2. Unified Write/Alloc Cluster (`wr`: SETGLOBAL, SETUP, SETTABLE, SETCELL, TABLE)
    local wrItems = {
        { m = cwr.SETGLOBAL, expr = makeQAssign("a", opts) .. "; Env[K(a, _q1, _q2)] = R[b]" },
        { m = cwr.SETUP,     expr = "U[a][1] = R[b]" },
        { m = cwr.SETTABLE,  expr = "R[a][R[b]] = R[c]" },
        { m = cwr.SETCELL,   expr = "R[a][1] = R[b]" },
        { m = cwr.TABLE,     expr = "R[a] = {}" },
    }
    table.sort(wrItems, function(x, y) return x.m < y.m end)
    local wrLines = {}
    for idx, it in ipairs(wrItems) do
        if idx < #wrItems then
            local kw = (idx == 1) and "if" or "elseif"
            wrLines[#wrLines + 1] = string.format("%s _hm_op == %d then %s", kw, it.m, it.expr)
        else
            wrLines[#wrLines + 1] = "else " .. it.expr .. " end"
        end
    end

    -- 3. Unified Branch Cluster (`br`: JMP, JTRUE, JFALSE) with encrypted jump targets (`_jkey`)!
    local jmpDecodeA = opts and "_bxor(a, _jkey)" or "a"
    local jmpDecodeB = opts and "_bxor(b, _jkey)" or "b"
    local brBlock = string.format([=[
if _hm_op == %d then
    pc = %s
else
    x = R[a]; R[a] = nil
    if (not not x) == (_hm_op == %d) then pc = %s end
end]=], cbr.JMP, jmpDecodeA, cbr.JTRUE, jmpDecodeB)

    -- 4. Unified Call Cluster (`call`: CALL, CALL0..CALL3)
    local function mkCallBranch(invExpr, isVararg, arity)
        if isLuau then
            return "if d == -1 then R[a] = pack(" .. invExpr .. ") elseif d == 1 then R[a] = " .. invExpr .. " else " .. invExpr .. " end"
        end
        local intercept
        if isVararg then
            intercept = "__UPV_GETFENV__ and x == __UPV_GETFENV__ and (y[__COUNT_KEY__] == 0 or y[1] == nil or y[1] == 1)"
        elseif arity == 0 then
            intercept = "__UPV_GETFENV__ and x == __UPV_GETFENV__"
        else
            intercept = "__UPV_GETFENV__ and x == __UPV_GETFENV__ and (R[c[1]] == nil or R[c[1]] == 1)"
        end
        return "if " .. intercept .. " then if d == -1 then R[a] = { [__COUNT_KEY__] = 1, Env } elseif d == 1 then R[a] = Env end elseif d == -1 then R[a] = pack(" .. invExpr .. ") elseif d == 1 then R[a] = " .. invExpr .. " else " .. invExpr .. " end"
    end

    local callItems = {
        { m = ccl.CALL,  expr = "x, y = R[b], R[c]; " .. mkCallBranch("x(__UPV_UNPACK__(y, 1, y[__COUNT_KEY__]))", true, 0) },
        { m = ccl.CALL0, expr = "x = R[b]; " .. mkCallBranch("x()", false, 0) },
        { m = ccl.CALL1, expr = "x = R[b]; " .. mkCallBranch("x(R[c[1]])", false, 1) },
        { m = ccl.CALL2, expr = "x = R[b]; " .. mkCallBranch("x(R[c[1]], R[c[2]])", false, 2) },
        { m = ccl.CALL3, expr = "x = R[b]; " .. mkCallBranch("x(R[c[1]], R[c[2]], R[c[3]])", false, 3) },
    }
    table.sort(callItems, function(x, y) return x.m < y.m end)
    local callLines = {}
    for idx, it in ipairs(callItems) do
        if idx < #callItems then
            local kw = (idx == 1) and "if" or "elseif"
            callLines[#callLines + 1] = string.format("%s _hm_op == %d then %s", kw, it.m, it.expr)
        else
            callLines[#callLines + 1] = "else " .. it.expr .. " end"
        end
    end

    return "if _d_op == 1 then\n"
        .. indent(table.concat(rdLines, "\n"), "    ") .. "\n"
        .. "elseif _d_op == 2 then\n"
        .. indent(table.concat(wrLines, "\n"), "    ") .. "\n"
        .. "elseif _d_op == 3 then\n"
        .. indent(brBlock, "    ") .. "\n"
        .. "else\n"
        .. indent(table.concat(callLines, "\n"), "    ") .. "\n"
        .. "end"
end

function Runtime.build(layout, opts)
    layout = layout or Layout.new()
    local isLuau = opts and opts.is_luau or false
    local midSplit, treeLo, treeHi = buildSplitDispatchTrees(layout, opts)
    local clusterHelpers = buildClusterHelpers(layout, isLuau)
    local clusterExec = buildClusterExec(layout, opts, isLuau)

    local stFetch = (opts and opts.st_fetch) or 0x1A2B
    local stDispLo = (opts and opts.st_disp_lo) or 0x3C4D
    local stDispHi = (opts and opts.st_disp_hi) or 0x5E6F
    local stExec = (opts and opts.st_exec) or 0x7182

    local sboxAndHmodeInit
    local fetchOpcode
    local loopLineExpr
    local vstFetchExpr, vstLoIn, vstLoOut, vstHiIn, vstHiOut
    local makeWrapperBody, entryEnvExpr

    if isLuau then
        makeWrapperBody = "return function(...) return _invoke_hid(_hm, nil, ...) end"
        entryEnvExpr = "__UPV_ENV__"
    else
        makeWrapperBody = [=[
    local wrapper
    if __UPV_GETFENV__ and __UPV_SETFENV__ then
        wrapper = function(...)
            return _invoke_hid(_hm, __UPV_GETFENV__(1), ...)
        end
        __UPV_SETFENV__(wrapper, inheritedEnv)
    else
        wrapper = function(...)
            return _invoke_hid(_hm, nil, ...)
        end
    end
    return wrapper]=]
        entryEnvExpr = "(__UPV_GETFENV__ and __UPV_GETFENV__(1)) or _ENV or _G"
    end

    if opts then
        local encPairs = {}
        local sortedIds = {}
        for id in pairs(opts.hm_enc) do sortedIds[#sortedIds + 1] = id end
        table.sort(sortedIds)
        for _, id in ipairs(sortedIds) do
            encPairs[#encPairs + 1] = string.format("[%d] = %d", id, opts.hm_enc[id])
        end
        local hmEncLiteral = "{ " .. table.concat(encPairs, ", ") .. " }"
        local lnDef = isLuau and "0" or "1"

        sboxAndHmodeInit = string.format([=[
local _op_perm, _hmode = {}, {}
do
    local _hm_enc = %s
    local _ln_inv = (__UPV_DINFO__ and __UPV_DINFO__(_invoke_hid, _l_str)) or %s
    local _ps = _bxor((_gk1() + _ln_inv * %d) %% 4294967296, _bxor(_gk2(), (_gk3() * %d + _gk4()) %% 4294967296))
    if _ps == 0 then _ps = %d end
    for _i = 0, 255 do _op_perm[_i] = _i end
    for _i = 255, 1, -1 do
        _ps = _bxor(_ps, _lshift(_ps, %d))
        _ps = _bxor(_ps, _rshift(_ps, %d))
        _ps = _bxor(_ps, _lshift(_ps, %d))
        _ps = (_ps * %d + %d) %% 4294967296
        local _j = _ps %% (_i + 1)
        _op_perm[_i], _op_perm[_j] = _op_perm[_j], _op_perm[_i]
    end
    for _i = 1, 250 do
        _ps = _bxor(_ps, _lshift(_ps, %d))
        _ps = _bxor(_ps, _rshift(_ps, %d))
        _ps = _bxor(_ps, _lshift(_ps, %d))
        _ps = (_ps * %d + %d) %% 4294967296
        local _ev = _hm_enc[_i]
        if _ev then _hmode[_i] = _bxor(_ev, _ps %% 256) end
    end
end]=],
            hmEncLiteral, lnDef,
            opts.inv_lmul, opts.perm_m1, opts.perm_nz,
            opts.psh1, opts.psh2, opts.psh3, opts.plcg_m, opts.plcg_c,
            opts.psh1, opts.psh2, opts.psh3, opts.plcg_m, opts.plcg_c
        )

        fetchOpcode = string.format(
            "_im = _bxor(_ikey, (pc * %d) %% 65536); pc = pc + 1; opcode = _op_perm[_bxor(I[1], _im %% 256)]",
            opts.pc_mul
        )
        loopLineExpr = string.format(
            "((__UPV_DINFO__ and __UPV_DINFO__(loop, _l_str)) or %s) * %d",
            lnDef, opts.q_ml
        )
        -- Rolling `_vst` threads `_pseed` across ST_FETCH -> ST_DISP_{LO|HI} -> ST_EXEC,
        -- converging to exact `_pseed` ONLY when execution traverses the real CFF path!
        vstFetchExpr = string.format("_bxor(_pseed, _bxor(%d, _ikey))", stFetch)
        vstLoIn      = string.format("_bxor(_vst, _bxor(%d, %d))", stFetch, stDispLo)
        vstLoOut     = string.format("_bxor(_vst, _bxor(%d, _ikey))", stDispLo)
        vstHiIn      = string.format("_bxor(_vst, _bxor(%d, %d))", stFetch, stDispHi)
        vstHiOut     = string.format("_bxor(_vst, _bxor(%d, _ikey))", stDispHi)
    else
        local plainPairs = {}
        local sortedIds = {}
        for id in pairs(layout.hmodeById or {}) do sortedIds[#sortedIds + 1] = id end
        table.sort(sortedIds)
        for _, id in ipairs(sortedIds) do
            plainPairs[#plainPairs + 1] = string.format("[%d] = %d", id, layout.hmodeById[id])
        end
        sboxAndHmodeInit = "local _op_perm, _hmode = {}, { " .. table.concat(plainPairs, ", ") .. " }\n"
            .. "for _i = 0, 255 do _op_perm[_i] = _i end"
        fetchOpcode = "pc = pc + 1; opcode = _op_perm[I[1]]"
        loopLineExpr = "0"
        vstFetchExpr = "0"
        vstLoIn = "0"
        vstLoOut = "0"
        vstHiIn = "0"
        vstHiOut = "0"
    end

    local source = template:gsub("__SBOX_AND_HMODE_INIT__", function() return sboxAndHmodeInit end)
    source = source:gsub("__CLUSTER_HELPERS__", function() return clusterHelpers end)
    source = source:gsub("__LOOP_LINE_EXPR__", function() return loopLineExpr end)
    source = source:gsub("__FETCH_OPCODE__", function() return fetchOpcode end)
    source = source:gsub("__MID_SPLIT__", function() return tostring(midSplit) end)
    source = source:gsub("__ST_FETCH__", function() return tostring(stFetch) end)
    source = source:gsub("__ST_DISP_LO__", function() return tostring(stDispLo) end)
    source = source:gsub("__ST_DISP_HI__", function() return tostring(stDispHi) end)
    source = source:gsub("__ST_EXEC__", function() return tostring(stExec) end)
    source = source:gsub("__VST_FETCH_EXPR__", function() return vstFetchExpr end)
    source = source:gsub("__VST_LO_IN__", function() return vstLoIn end)
    source = source:gsub("__VST_LO_OUT__", function() return vstLoOut end)
    source = source:gsub("__VST_HI_IN__", function() return vstHiIn end)
    source = source:gsub("__VST_HI_OUT__", function() return vstHiOut end)
    source = source:gsub("__DISPATCH_LO__", function() return indent(treeLo, "            ") end)
    source = source:gsub("__DISPATCH_HI__", function() return indent(treeHi, "            ") end)
    source = source:gsub("__CLUSTER_EXEC__", function() return indent(clusterExec, "            ") end)
    source = source:gsub("__MAKE_WRAPPER_BODY__", function() return makeWrapperBody end)
    source = source:gsub("__ENTRY_ENV_EXPR__", function() return entryEnvExpr end)
    source = source:gsub("__FIELD_(%w+)__", function(name)
        return tostring(assert(layout.fields[name], "Missing VM prototype key"))
    end):gsub("__COUNT_KEY__", function()
        return tostring(layout.countKey)
    end)
    return source
end

return Runtime
