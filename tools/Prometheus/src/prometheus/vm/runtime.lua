-- v11.0 Stage-2 VM Runtime Builder:
--  * Path-Sensitive Polyglot 20-byte Luau `buffer` Bytecode (`_cbuf` + live `_vst % 65536` coupled `_im`)
--  * Fused `FORLOOP` + `CLEAR2`/`CLEAR3` + `LOAD_*_CLR` Super-Instructions + Single-Turn Cluster Chaining
--  * True Native Luau `LPH_NO_VIRTUALIZE` Passthrough (`_native_fns[nativeId]`, zero `loadstring`, zero wrapper)
--  * 5-Way Polymorphic 32-Bit MBA Unmasking (`__UPV_BOR__`, `_band`, `_bxor`, `+`, `-`) with single-eval fetch
--  * Per-Build Randomized `_vst` ARX/LCG Constants (`vst_mul`, `vst_inc`, `vst_shr`) + Relative Line-Delta (`_ln_base`)
--  * Weak-Keyed Closure Registry `_reg_closures` (`__mode = "k"`) + max locals per scope strictly < 35.
local Layout = require("prometheus.vm.layout")

local Runtime = {}

local baseBodies = {
    -- Unified Read Cluster (`rd`: 8 ops, 100% AST-identical leaves)
    LOAD      = [==[_d_op = 1; _hm_op = _hmode[opcode]]==],
    LOADI     = [==[_d_op = 1; _hm_op = _hmode[opcode]]==],
    GLOBAL    = [==[_d_op = 1; _hm_op = _hmode[opcode]]==],
    GETUP     = [==[_d_op = 1; _hm_op = _hmode[opcode]]==],
    GETTABLE  = [==[_d_op = 1; _hm_op = _hmode[opcode]]==],
    GETCELL   = [==[_d_op = 1; _hm_op = _hmode[opcode]]==],
    MOVE      = [==[_d_op = 1; _hm_op = _hmode[opcode]]==],
    RSEED     = [==[_d_op = 1; _hm_op = _hmode[opcode]]==],

    -- Unified Write/Alloc Cluster (`wr`: 5 ops, 100% AST-identical leaves)
    SETGLOBAL = [==[_d_op = 2; _hm_op = _hmode[opcode]]==],
    SETUP     = [==[_d_op = 2; _hm_op = _hmode[opcode]]==],
    SETTABLE  = [==[_d_op = 2; _hm_op = _hmode[opcode]]==],
    SETCELL   = [==[_d_op = 2; _hm_op = _hmode[opcode]]==],
    TABLE     = [==[_d_op = 2; _hm_op = _hmode[opcode]]==],

    -- Unified Jump/Branch Cluster (`br`: 3 ops, 100% AST-identical leaves + encrypted targets + `_vst` fixup)
    JMP       = [==[_d_op = 3; _hm_op = _hmode[opcode]]==],
    JTRUE     = [==[_d_op = 3; _hm_op = _hmode[opcode]]==],
    JFALSE    = [==[_d_op = 3; _hm_op = _hmode[opcode]]==],

    -- Unified Call Cluster (`call`: 5 ops, 100% AST-identical leaves)
    CALL      = [==[_d_op = 4; _hm_op = _hmode[opcode]]==],
    CALL0     = [==[_d_op = 4; _hm_op = _hmode[opcode]]==],
    CALL1     = [==[_d_op = 4; _hm_op = _hmode[opcode]]==],
    CALL2     = [==[_d_op = 4; _hm_op = _hmode[opcode]]==],
    CALL3     = [==[_d_op = 4; _hm_op = _hmode[opcode]]==],

    -- Direct Specialized Tailcall Handlers (`tcall`: 5 ops, `_vst`-masked array args)
    TAILCALL  = [==[__TAILCALL_VARARG__]==],
    TAILCALL0 = [==[__TAILCALL_0__]==],
    TAILCALL1 = [==[__TAILCALL_1__]==],
    TAILCALL2 = [==[__TAILCALL_2__]==],
    TAILCALL3 = [==[__TAILCALL_3__]==],

    -- Direct Specialized Return Handlers (`ret`: 5 ops, zero helper call frame)
    RETURN    = [==[x = R[a]; return __UPV_UNPACK__(x, 1, x[__COUNT_KEY__])]==],
    RETURN0   = [==[return]==],
    RETURN1   = [==[return R[a]]==],
    RETURN2   = [==[return R[a], R[b]]==],
    RETURN3   = [==[return R[a], R[b], R[c]]==],

    -- Direct Inline Math/Concat Cluster (`bin`: 8 ops)
    ADD       = [==[R[a] = R[b] + R[c]]==],
    SUB       = [==[R[a] = R[b] - R[c]]==],
    MUL       = [==[R[a] = R[b] * R[c]]==],
    DIV       = [==[R[a] = R[b] / R[c]]==],
    IDIV      = [==[R[a] = __UPV_MFLR__(R[b] / R[c])]==],
    MOD       = [==[R[a] = R[b] % R[c]]==],
    POW       = [==[R[a] = R[b] ^ R[c]]==],
    CONCAT    = [==[R[a] = R[b] .. R[c]]==],

    -- Direct Inline Relational Cluster (`rel`: 6 ops)
    LT        = [==[R[a] = R[b] < R[c]]==],
    LE        = [==[R[a] = R[b] <= R[c]]==],
    GT        = [==[R[a] = R[b] > R[c]]==],
    GE        = [==[R[a] = R[b] >= R[c]]==],
    EQ        = [==[R[a] = R[b] == R[c]]==],
    NE        = [==[R[a] = R[b] ~= R[c]]==],

    -- Direct Inline Unary Cluster (`una`: 3 ops)
    NOT       = [==[R[a] = not R[b]]==],
    NEG       = [==[R[a] = -R[b]]==],
    LEN       = [==[R[a] = #R[b]]==],

    -- Remaining low-level structural ops
    NIL       = [==[R[a] = nil]==],
    CLEAR     = [==[R[a] = nil]==],
    CLEAR2    = [==[R[a], R[b] = nil, nil]==],
    CLEAR3    = [==[R[a], R[b], R[c] = nil, nil, nil]==],
    CLEARS    = [==[
        z = _band(_vst, 65535)
        for x = 1, #a do
            R[_bxor(a[x], _bxor(z, _band(x * 4099, 65535)))] = nil
        end
    ]==],
    VSTMIX    = [==[_vst = _bxor(_vst, a)]==],
    CELL      = [==[R[a] = { R[b] }]==],
    EXPAND    = [==[
        x = R[c]
        for y = 1, x[__COUNT_KEY__] do
            R[a][b + y - 1] = x[y]
        end
        x = nil
    ]==],
    ARGS      = [==[
        z = _band(_vst, 65535)
        x = { [__COUNT_KEY__] = 0 }
        for d = 1, #b do
            y = _bxor(b[d], _bxor(z, _band(d * 4099, 65535)))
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
        x, y = nil, nil
    ]==],
    TAKE      = [==[R[a] = R[b][c]]==],
    VARARG    = [==[R[a] = V]==],
    CLOSURE   = [==[
        x = P[__FIELD_children__][b]
        if x[0] == 2 and _native_fns then
            R[a] = _native_fns[x[1]]
            x = nil
        else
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
            x, y, z = nil, nil, nil
        end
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
    FORLOOP   = [==[
        x = R[a + 2]
        y = R[a] + x
        if x > 0 then
            if y <= R[a + 1] then
                R[a] = y
                if b ~= 0 then R[b] = y end
                pc = _bxor(c, _band(_vst, 65535))
                _vst = _bxor(_vst, d)
            end
        elseif x == x and y >= R[a + 1] then
            R[a] = y
            if b ~= 0 then R[b] = y end
            pc = _bxor(c, _band(_vst, 65535))
            _vst = _bxor(_vst, d)
        end
    ]==],

    -- 16 Fused super-instructions with rolling-state dual-challenge K(idx, _q1, _q2)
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
    MOVE_ADD = [==[
        R[a] = R[b]
        R[c] = R[d] + R[a]
    ]==],
    LOAD_ADD = [==[
        __SET_Q_C__
        R[d] = K(c, _q1, _q2)
        R[a] = R[b] + R[d]
    ]==],
    LOAD_SUB = [==[
        __SET_Q_C__
        R[d] = K(c, _q1, _q2)
        R[a] = R[b] - R[d]
    ]==],
    LOAD_MUL = [==[
        __SET_Q_C__
        R[d] = K(c, _q1, _q2)
        R[a] = R[b] * R[d]
    ]==],
    LOAD_MOD = [==[
        __SET_Q_C__
        R[d] = K(c, _q1, _q2)
        R[a] = R[b] % R[d]
    ]==],
    LOAD_ADD_CLR = [==[
        __SET_Q_C__
        R[a] = R[b] + K(c, _q1, _q2)
        R[d] = nil
    ]==],
    LOAD_SUB_CLR = [==[
        __SET_Q_C__
        R[a] = R[b] - K(c, _q1, _q2)
        R[d] = nil
    ]==],
    LOAD_MUL_CLR = [==[
        __SET_Q_C__
        R[a] = R[b] * K(c, _q1, _q2)
        R[d] = nil
    ]==],
    LOAD_MOD_CLR = [==[
        __SET_Q_C__
        R[a] = R[b] % K(c, _q1, _q2)
        R[d] = nil
    ]==],
    ADDI = [==[
        R[d] = c
        R[a] = R[b] + c
    ]==],
    SUBI = [==[
        R[d] = c
        R[a] = R[b] - c
    ]==],
    MULI = [==[
        R[d] = c
        R[a] = R[b] * c
    ]==],
    MODI = [==[
        R[d] = c
        R[a] = R[b] % c
    ]==],
    ADDI_CLR = [==[
        R[a] = R[b] + c
        R[d] = nil
    ]==],
    SUBI_CLR = [==[
        R[a] = R[b] - c
        R[d] = nil
    ]==],
    MULI_CLR = [==[
        R[a] = R[b] * c
        R[d] = nil
    ]==],
    MODI_CLR = [==[
        R[a] = R[b] % c
        R[d] = nil
    ]==],
}

local operandCounts = {
    NIL = 1, CLEAR = 1, VARARG = 1, CLEARS = 1, VSTMIX = 1,
    CLEAR2 = 2, CELL = 2, CLOSURE = 2,
    NOT = 2, NEG = 2, LEN = 2,
    CLEAR3 = 3, JMP = 3, JFALSE = 3, JTRUE = 3,
    TAILCALL = 2, TAILCALL0 = 2, TAILCALL1 = 2, TAILCALL2 = 2, TAILCALL3 = 2,
    LOAD = 3, LOADI = 3, GLOBAL = 3, GETUP = 3, GETTABLE = 3, GETCELL = 3, MOVE = 3, RSEED = 3,
    SETGLOBAL = 3, SETUP = 3, SETTABLE = 3, SETCELL = 3, TABLE = 3,
    RETURN = 3, RETURN0 = 3, RETURN1 = 3, RETURN2 = 3, RETURN3 = 3,
    ADD = 3, SUB = 3, MUL = 3, DIV = 3, IDIV = 3, MOD = 3, POW = 3, CONCAT = 3,
    LT = 3, LE = 3, GT = 3, GE = 3, EQ = 3, NE = 3,
    EXPAND = 3, ARGS = 3, TAKE = 3, FORPREP = 3, MOVE_CLEAR = 3,
    FORCHECK = 4, FORLOOP = 4,
    CALL = 4, CALL0 = 4, CALL1 = 4, CALL2 = 4, CALL3 = 4,
    LOAD_GETTABLE = 4, LOAD_SETTABLE = 4, LOAD_LOAD = 4, MOVE_MOVE = 4,
    GETUP_LOAD = 4, GLOBAL_MOVE = 4, MOVE_ADD = 4,
    LOAD_ADD = 4, LOAD_SUB = 4, LOAD_MUL = 4, LOAD_MOD = 4,
    LOAD_ADD_CLR = 4, LOAD_SUB_CLR = 4, LOAD_MUL_CLR = 4, LOAD_MOD_CLR = 4,
    ADDI = 4, SUBI = 4, MULI = 4, MODI = 4,
    ADDI_CLR = 4, SUBI_CLR = 4, MULI_CLR = 4, MODI_CLR = 4,
}

local slotSpecs = {
    -- `rd` cluster (8 ops): identical {"pos", "pos", "opt"}
    LOAD      = {"pos", "pos", "opt"},
    LOADI     = {"pos", "pos", "opt"},
    GLOBAL    = {"pos", "pos", "opt"},
    GETUP     = {"pos", "pos", "opt"},
    GETTABLE  = {"pos", "pos", "opt"},
    GETCELL   = {"pos", "pos", "opt"},
    MOVE      = {"pos", "pos", "opt"},
    RSEED     = {"pos", "pos", "opt"},

    -- `wr` cluster (5 ops): identical {"pos", "opt", "opt"}
    SETGLOBAL = {"pos", "opt", "opt"},
    SETUP     = {"pos", "opt", "opt"},
    SETTABLE  = {"pos", "opt", "opt"},
    SETCELL   = {"pos", "opt", "opt"},
    TABLE     = {"pos", "opt", "opt"},

    -- `br` cluster (3 ops): identical {"pos", "pos", "opt"}
    JMP       = {"pos", "pos", "opt"},
    JTRUE     = {"pos", "pos", "opt"},
    JFALSE    = {"pos", "pos", "opt"},

    -- `call` cluster (5 ops): identical {"pos", "pos", "numtbl", "signed"}
    CALL      = {"pos", "pos", "numtbl", "signed"},
    CALL0     = {"pos", "pos", "numtbl", "signed"},
    CALL1     = {"pos", "pos", "numtbl", "signed"},
    CALL2     = {"pos", "pos", "numtbl", "signed"},
    CALL3     = {"pos", "pos", "numtbl", "signed"},

    -- `tcall` cluster (5 ops): identical {"pos", "numtbl"}
    TAILCALL  = {"pos", "numtbl"},
    TAILCALL0 = {"pos", "numtbl"},
    TAILCALL1 = {"pos", "numtbl"},
    TAILCALL2 = {"pos", "numtbl"},
    TAILCALL3 = {"pos", "numtbl"},

    -- `ret` cluster (5 ops): identical {"opt", "opt", "opt"}
    RETURN    = {"opt", "opt", "opt"},
    RETURN0   = {"opt", "opt", "opt"},
    RETURN1   = {"opt", "opt", "opt"},
    RETURN2   = {"opt", "opt", "opt"},
    RETURN3   = {"opt", "opt", "opt"},

    -- `bin` cluster (8 ops): identical {"pos", "pos", "pos"}
    ADD       = {"pos", "pos", "pos"},
    SUB       = {"pos", "pos", "pos"},
    MUL       = {"pos", "pos", "pos"},
    DIV       = {"pos", "pos", "pos"},
    IDIV      = {"pos", "pos", "pos"},
    MOD       = {"pos", "pos", "pos"},
    POW       = {"pos", "pos", "pos"},
    CONCAT    = {"pos", "pos", "pos"},

    -- `rel` cluster (6 ops): identical {"pos", "pos", "pos"}
    LT        = {"pos", "pos", "pos"},
    LE        = {"pos", "pos", "pos"},
    GT        = {"pos", "pos", "pos"},
    GE        = {"pos", "pos", "pos"},
    EQ        = {"pos", "pos", "pos"},
    NE        = {"pos", "pos", "pos"},

    -- `una` cluster (3 ops): identical {"pos", "pos"}
    NOT       = {"pos", "pos"},
    NEG       = {"pos", "pos"},
    LEN       = {"pos", "pos"},

    -- Structural & super-instructions
    NIL           = {"pos"},
    CLEAR         = {"pos"},
    CLEAR2        = {"pos", "pos"},
    CLEAR3        = {"pos", "pos", "pos"},
    CLEARS        = {"raw"},
    VSTMIX        = {"pos"},
    CELL          = {"pos", "pos"},
    EXPAND        = {"pos", "pos", "pos"},
    ARGS          = {"pos", "raw", "pos"},
    TAKE          = {"pos", "pos", "pos"},
    VARARG        = {"pos"},
    CLOSURE       = {"pos", "pos"},
    FORPREP       = {"pos", "pos", "pos"},
    FORCHECK      = {"pos", "pos", "pos", "pos"},
    FORLOOP       = {"pos", "pos", "pos", "pos"},
    LOAD_GETTABLE = {"pos", "pos", "pos", "pos"},
    LOAD_SETTABLE = {"pos", "pos", "pos", "pos"},
    LOAD_LOAD     = {"pos", "pos", "pos", "pos"},
    MOVE_MOVE     = {"pos", "pos", "pos", "pos"},
    MOVE_CLEAR    = {"pos", "pos", "pos"},
    GETUP_LOAD    = {"pos", "pos", "pos", "pos"},
    GLOBAL_MOVE   = {"pos", "pos", "pos", "pos"},
    MOVE_ADD      = {"pos", "pos", "pos", "pos"},
    LOAD_ADD      = {"pos", "pos", "pos", "pos"},
    LOAD_SUB      = {"pos", "pos", "pos", "pos"},
    LOAD_MUL      = {"pos", "pos", "pos", "pos"},
    LOAD_MOD      = {"pos", "pos", "pos", "pos"},
    LOAD_ADD_CLR  = {"pos", "pos", "pos", "pos"},
    LOAD_SUB_CLR  = {"pos", "pos", "pos", "pos"},
    LOAD_MUL_CLR  = {"pos", "pos", "pos", "pos"},
    LOAD_MOD_CLR  = {"pos", "pos", "pos", "pos"},
    ADDI          = {"pos", "pos", "pos", "pos"},
    SUBI          = {"pos", "pos", "pos", "pos"},
    MULI          = {"pos", "pos", "pos", "pos"},
    MODI          = {"pos", "pos", "pos", "pos"},
    ADDI_CLR      = {"pos", "pos", "pos", "pos"},
    SUBI_CLR      = {"pos", "pos", "pos", "pos"},
    MULI_CLR      = {"pos", "pos", "pos", "pos"},
    MODI_CLR      = {"pos", "pos", "pos", "pos"},
}

local decoyVariants = {
    { arity = 3, slots = {"pos", "pos", "pos"},              body = [==[R[a] = R[b] + R[c]]==] },
    { arity = 3, slots = {"pos", "pos", "pos"},              body = [==[R[a] = R[b] == R[c]]==] },
    { arity = 3, slots = {"pos", "pos", "opt"},              body = [==[_d_op = 1; _hm_op = _hmode[opcode]]==] },
    { arity = 3, slots = {"pos", "opt", "opt"},              body = [==[_d_op = 2; _hm_op = _hmode[opcode]]==] },
    { arity = 3, slots = {"pos", "pos", "opt"},              body = [==[_d_op = 3; _hm_op = _hmode[opcode]]==] },
    { arity = 4, slots = {"pos", "pos", "numtbl", "signed"}, body = [==[_d_op = 4; _hm_op = _hmode[opcode]]==] },
    { arity = 2, slots = {"pos", "pos"},                     body = [==[R[a] = not R[b]]==] },
    { arity = 3, slots = {"pos", "pos", "pos"},              body = [==[__SET_Q_B__; x = K(b, _q1, _q2); R[a][x] = R[c]]==] },
    { arity = 3, slots = {"pos", "pos", "pos"},              body = [==[__SET_Q_B__; x = Env[K(b, _q1, _q2)]; R[a] = x[R[c]]]==] },
    { arity = 4, slots = {"pos", "pos", "pos", "pos"},       body = [==[x = R[b]; y = R[c]; R[a] = __UPV_MFLR__(x / y); R[d] = x % y]==] },
    { arity = 2, slots = {"pos", "numtbl"},                  body = [==[return R[a]()]==] },
    { arity = 3, slots = {"opt", "opt", "opt"},              body = [==[return R[a], R[b]]==] },
}

local template = [=[
return (function(prototypes, ...)
local _root_p, _gk1, _gk2, _gk3, _gk4, _hsalt, _mat, _ln_base, _native_fns = prototypes[1], prototypes[2], prototypes[3], prototypes[4], prototypes[5], prototypes[6] or 0, prototypes[7], prototypes[8] or 0, prototypes[9]
prototypes[1], prototypes[2], prototypes[3], prototypes[4], prototypes[5], prototypes[6], prototypes[7], prototypes[8], prototypes[9] = nil, nil, nil, nil, nil, nil, nil, nil, nil

__STANDALONE_BIT_HELPERS__
local function pack(...)
    return { [__COUNT_KEY__] = __UPV_SEL__("#", ...), ... }
end

local _reg_closures = __REG_CLOSURES_INIT__
local make, start

local function _invoke_hid(_wrapper, _cenv, ...)
    local _ent = _reg_closures[_wrapper]
    if not _ent then return end
    local _pr = _ent[1]
    if _pr[0] and _mat then
        local _pc = _ent[4]
        local _cached = _pc and _pc[_ent[5]]
        _pr = (_cached and not _cached[0]) and _cached or _mat(_pr)
        if not _pr then return end
        _ent[1] = _pr
        _ent[6] = _pr[__FIELD_vararg__]
        _ent[7] = _pr[__FIELD_params__]
        if _pc then _pc[_ent[5]] = _pr end
    end
    _ent[9] = _ent[9] + 1
    return start(_pr, _ent[2], _cenv or _ent[3], _ent[6], _ent[7], ...)
end

__SBOX_AND_HMODE_INIT__

local function loop(P, U, Env, R, V)
    local code, K, _pseed = P[__FIELD_code__], P[__FIELD_constants__], P[__FIELD_pseed__] or 0
    __LOOP_LOCALS_INIT__
    local _ln_lp_m = __LOOP_LINE_EXPR__
    local pc, _dst, _vst, _d_op = 1, __ST_FETCH__, __VST_INIT_EXPR__, 0
    __LOOP_REG_LOCALS__
    while _dst ~= 0 do
        if _dst == __ST_DISP_LO__ then
            _vst = __VST_LO_STEP__
            __DISPATCH_LO__
            if _d_op ~= 0 then
                __CLUSTER_EXEC__
                _d_op = 0
            end
            __FETCH_OPCODE__
            if opcode <= __MID_SPLIT__ then
                _dst = __ST_DISP_LO__
            else
                _dst = __ST_DISP_HI__
            end
        elseif _dst == __ST_DISP_HI__ then
            _vst = __VST_HI_STEP__
            __DISPATCH_HI__
            if _d_op ~= 0 then
                __CLUSTER_EXEC__
                _d_op = 0
            end
            __FETCH_OPCODE__
            if opcode <= __MID_SPLIT__ then
                _dst = __ST_DISP_LO__
            else
                _dst = __ST_DISP_HI__
            end
        elseif _dst == __ST_FETCH__ then
            __FETCH_OPCODE__
            _d_op = 0
            if opcode <= __MID_SPLIT__ then
                _dst = __ST_DISP_LO__
            else
                _dst = __ST_DISP_HI__
            end
        else
            _dst = 0
        end
    end
end

start = function(P, U, Env, isVararg, params, ...)
    local R = __REG_ALLOC_EXPR__
    local np = #params
    local V
    if not isVararg and np <= 3 then
        if np > 0 then
            local p1, p2, p3 = ...
            local par = params[1]
            if par[2] then R[par[1]] = { p1 } else R[par[1]] = p1 end
            if np >= 2 then
                par = params[2]
                if par[2] then R[par[1]] = { p2 } else R[par[1]] = p2 end
                if np == 3 then
                    par = params[3]
                    if par[2] then R[par[1]] = { p3 } else R[par[1]] = p3 end
                end
            end
        end
    else
        local incoming = pack(...)
        for i = 1, np do
            local param = params[i]
            local value = incoming[i]
            if param[2] then
                R[param[1]] = { value }
            else
                R[param[1]] = value
            end
        end
        V = { [__COUNT_KEY__] = 0 }
        if isVararg then
            local first = np + 1
            if incoming[__COUNT_KEY__] > np then
                V[__COUNT_KEY__] = incoming[__COUNT_KEY__] - np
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
    __MAKE_WRAPPER_BODY__
end

local entryEnv = __ENTRY_ENV_EXPR__
if not _root_p then return end
return make(_root_p, {}, entryEnv, nil, nil)(...)
end)(__PROTOTYPES__, ...)
]=]

local operandVars = { "a", "b", "c", "d" }

-- 5 distinct 2-3 tier IEEE-754 float64-exact 32-bit unsigned XOR MBA identities with per-build constants
-- When `preXored` is true, `v` has already been XOR-whitened once with `mbaC1`/`mbaC2`, avoiding 2-3x redundant `_bxor` calls in hot loops.
local function formatMbaExpr(v, mbaId, mbaC1, mbaC2, preXored)
    if mbaId == 1 then
        local vx = preXored and v or string.format("_bxor(%s, %d)", v, mbaC1)
        return string.format("((%s + _im1) - 2 * _band(%s, _im1))", vx, vx)
    elseif mbaId == 2 then
        local vx = preXored and v or string.format("_bxor(%s, %d)", v, mbaC2)
        return string.format("(__UPV_BOR__(%s, _im2) - _band(%s, _im2))", vx, vx)
    elseif mbaId == 3 then
        local vx = preXored and v or string.format("_bxor(%s, %d)", v, mbaC1)
        return string.format("(2 * __UPV_BOR__(%s, _im1) - (%s + _im1))", vx, vx)
    elseif mbaId == 4 then
        local vx = preXored and v or string.format("_bxor(%s, %d)", v, mbaC2)
        return string.format("(((%s + _im2) - _band(%s, _im2)) - _band(%s, _im2))", vx, vx, vx)
    else
        local vx = preXored and v or string.format("_bxor(%s, %d)", v, mbaC1)
        return string.format("((__UPV_BOR__(%s, _im1) + _band(%s, _im1)) - 2 * _band(%s, _im1))", vx, vx, vx)
    end
end

local function formatOperandFetch(slots, arity, perm, hasMask, useCbuf, mbaId, mbaC1, mbaC2)
    if arity == 0 then
        return nil
    end
    mbaId = mbaId or 1
    mbaC1 = mbaC1 or 0
    mbaC2 = mbaC2 or 0
    if not hasMask then
        local lhs, rhs = {}, {}
        for idx = 1, arity do
            lhs[idx] = operandVars[idx]
            rhs[idx] = "I[" .. tostring(perm[idx]) .. "]"
        end
        return table.concat(lhs, ", ") .. " = " .. table.concat(rhs, ", ")
    end

    if useCbuf then
        local lhs1, rhs1 = {}, {}
        local lhs2, rhs2 = {}, {}
        local mbaConst = (mbaId == 2 or mbaId == 4) and mbaC2 or mbaC1
        for idx = 1, arity do
            local vname = operandVars[idx]
            local slot = perm[idx]
            local off = (slot - 1) * 4
            local sh = 8 + (slot - 2) * 2
            local kind = (slots and slots[idx]) or "opt"
            lhs1[idx] = vname
            if kind == "raw" then
                rhs1[idx] = string.format("_arrs[pc - 1][%d]", slot)
            else
                -- Evaluate `_bxor(..., mbaConst)` exactly ONCE per operand during fetch!
                rhs1[idx] = string.format("_bxor(__UPV_BRU32__(_cbuf, _base + %d), %d)", off, mbaConst)
                local mba = formatMbaExpr(vname, mbaId, mbaC1, mbaC2, true)
                lhs2[#lhs2 + 1] = vname
                if kind == "pos" then
                    rhs2[#rhs2 + 1] = mba
                elseif kind == "opt" then
                    rhs2[#rhs2 + 1] = string.format("(_band(_rshift(_w0, %d), 3) ~= 0 and %s or nil)", sh, mba)
                elseif kind == "numtbl" then
                    rhs2[#rhs2 + 1] = string.format("(_band(_rshift(_w0, %d), 3) == 3 and _arrs[pc - 1][%d] or %s)", sh, slot, mba)
                elseif kind == "signed" then
                    rhs2[#rhs2 + 1] = string.format("(_band(_rshift(_w0, %d), 3) == 2 and -%s or %s)", sh, mba, mba)
                else
                    rhs2[#rhs2 + 1] = mba
                end
            end
        end
        local line1 = table.concat(lhs1, ", ") .. " = " .. table.concat(rhs1, ", ")
        if #lhs2 == 0 then
            return line1
        end
        local line2 = table.concat(lhs2, ", ") .. " = " .. table.concat(rhs2, ", ")
        return line1 .. "\n" .. line2
    end

    -- Masked Lua-table mode (`--target=lua51` with `opts ~= nil`): single table read per operand + 2-3 tier MBA
    local lhs1, rhs1 = {}, {}
    local lhs2, rhs2 = {}, {}
    for idx = 1, arity do
        local vname = operandVars[idx]
        local slot = perm[idx]
        local kind = (slots and slots[idx]) or "opt"
        lhs1[idx] = vname
        rhs1[idx] = "I[" .. tostring(slot) .. "]"
        if kind ~= "raw" then
            local mba = formatMbaExpr(vname, mbaId, mbaC1, mbaC2)
            lhs2[#lhs2 + 1] = vname
            if kind == "pos" then
                rhs2[#rhs2 + 1] = mba
            elseif kind == "opt" then
                rhs2[#rhs2 + 1] = string.format("(%s and %s)", vname, mba)
            elseif kind == "numtbl" then
                rhs2[#rhs2 + 1] = string.format("(__UPV_TYPE__(%s) == _tnum and %s or %s)", vname, mba, vname)
            elseif kind == "signed" then
                local negArg = "(-" .. vname .. " - 1)"
                rhs2[#rhs2 + 1] = string.format("(%s >= 0 and %s or (-%s))", vname, mba, formatMbaExpr(negArg, mbaId, mbaC1, mbaC2))
            else
                rhs2[#rhs2 + 1] = mba
            end
        end
    end
    local line1 = table.concat(lhs1, ", ") .. " = " .. table.concat(rhs1, ", ")
    if #lhs2 == 0 then
        return line1
    end
    local line2 = table.concat(lhs2, ", ") .. " = " .. table.concat(rhs2, ", ")
    return line1 .. "\n" .. line2
end

local function indent(source, prefix)
    return prefix .. source:gsub("\n", "\n" .. prefix)
end

local function makeQAssign(varExpr, opts)
    if not opts then
        return "_q1, _q2 = 0, 0"
    end
    return string.format(
        "_q1 = _bxor((_k2v + %s * %d) %% 4294967296, _bxor(_k4v, _bxor(_pseed, _vst))); _q2 = _bxor((_k3v + %s * %d + _ln_lp_m) %% 4294967296, _k1v)",
        varExpr, opts.q_m1, varExpr, opts.q_m2
    )
end

local function expandBodyMacros(rawBody, opts, isLuau)
    local out = rawBody
    out = out:gsub("__SET_Q_A__", function() return makeQAssign("a", opts) end)
    out = out:gsub("__SET_Q_B__", function() return makeQAssign("b", opts) end)
    out = out:gsub("__SET_Q_C__", function() return makeQAssign("c", opts) end)
    out = out:gsub("__SET_Q_D__", function() return makeQAssign("d", opts) end)
    if isLuau then
        out = out:gsub("__TAILCALL_VARARG__", "x, y = R[a], R[b]; return x(__UPV_UNPACK__(y, 1, y[__COUNT_KEY__]))")
        out = out:gsub("__TAILCALL_0__", "return R[a]()")
        out = out:gsub("__TAILCALL_1__", "z = _band(_vst, 65535); return R[a](R[_bxor(b[1], _bxor(z, 4099))])")
        out = out:gsub("__TAILCALL_2__", "z = _band(_vst, 65535); return R[a](R[_bxor(b[1], _bxor(z, 4099))], R[_bxor(b[2], _bxor(z, 8198))])")
        out = out:gsub("__TAILCALL_3__", "z = _band(_vst, 65535); return R[a](R[_bxor(b[1], _bxor(z, 4099))], R[_bxor(b[2], _bxor(z, 8198))], R[_bxor(b[3], _bxor(z, 12297))])")
    else
        out = out:gsub("__TAILCALL_VARARG__", "x, y = R[a], R[b]; if __UPV_GETFENV__ and x == __UPV_GETFENV__ and (y[__COUNT_KEY__] == 0 or y[1] == nil or y[1] == 1) then return Env end; return x(__UPV_UNPACK__(y, 1, y[__COUNT_KEY__]))")
        out = out:gsub("__TAILCALL_0__", "x = R[a]; if __UPV_GETFENV__ and x == __UPV_GETFENV__ then return Env end; return x()")
        out = out:gsub("__TAILCALL_1__", "z = _band(_vst, 65535); x = R[a]; y = R[_bxor(b[1], _bxor(z, 4099))]; if __UPV_GETFENV__ and x == __UPV_GETFENV__ and (y == nil or y == 1) then return Env end; return x(y)")
        out = out:gsub("__TAILCALL_2__", "z = _band(_vst, 65535); x = R[a]; y = R[_bxor(b[1], _bxor(z, 4099))]; if __UPV_GETFENV__ and x == __UPV_GETFENV__ and (y == nil or y == 1) then return Env end; return x(y, R[_bxor(b[2], _bxor(z, 8198))])")
        out = out:gsub("__TAILCALL_3__", "z = _band(_vst, 65535); x = R[a]; y = R[_bxor(b[1], _bxor(z, 4099))]; if __UPV_GETFENV__ and x == __UPV_GETFENV__ and (y == nil or y == 1) then return Env end; return x(y, R[_bxor(b[2], _bxor(z, 8198))], R[_bxor(b[3], _bxor(z, 12297))])")
    end
    return out
end

local function buildSplitDispatchTrees(layout, opts, isLuau)
    local useCbuf = (opts ~= nil and isLuau)
    local mbaC1 = (opts and opts.mba_c1) or 0
    local mbaC2 = (opts and opts.mba_c2) or 0
    local entries = {}
    for name, id in pairs(layout.opcodes) do
        local body = baseBodies[name]
        local arity = operandCounts[name]
        local slots = slotSpecs[name]
        if not body then
            local specIdx = layout.decoySpecs and layout.decoySpecs[name]
            if specIdx then
                local spec = decoyVariants[((specIdx - 1) % #decoyVariants) + 1]
                body = spec.body
                arity = spec.arity
                slots = spec.slots
            end
        end
        assert(body and type(id) == "number", "Missing VM handler for opcode " .. tostring(name))
        body = expandBodyMacros(body, opts, isLuau)
        if arity == nil then arity = 4 end
        local perm = (layout.opcodeOperands and layout.opcodeOperands[name])
            or (layout.operandsById and layout.operandsById[id])
            or layout.operands
            or {2, 3, 4, 5}
        local mbaId = (layout.opcodeMba and layout.opcodeMba[name]) or ((id % 5) + 1)
        local fetchLine = formatOperandFetch(slots, arity, perm, opts ~= nil, useCbuf, mbaId, mbaC1, mbaC2)
        local fullBody = fetchLine and (fetchLine .. "\n" .. body) or body

        entries[#entries + 1] = { id = id, name = name, body = fullBody }
    end

    table.sort(entries, function(left, right) return left.id < right.id end)
    for i = 2, #entries do
        assert(entries[i - 1].id < entries[i].id, "Duplicate VM opcode ID")
    end
    assert(#entries >= 2, "Insufficient VM opcodes registered")

    local function makeBogusClusterLeaf(seedId)
        local bogOp = (seedId % 3) + 1
        local cname = (bogOp == 1 and "rd") or (bogOp == 2 and "wr") or "br"
        local bSlots = (bogOp == 2) and slotSpecs.SETUP or slotSpecs.MOVE
        local perms = layout.formatPerms
        local bPerm = (perms and perms[(seedId % #perms) + 1]) or layout.operands or {2, 3, 4, 5}
        local bMba = (layout.clusterMba and layout.clusterMba[cname]) or ((seedId % 5) + 1)
        local bFetch = formatOperandFetch(bSlots, 3, bPerm, opts ~= nil, useCbuf, bMba, mbaC1, mbaC2)
        local bLine = "_d_op = " .. tostring(bogOp) .. "; _hm_op = _hmode[opcode]"
        return bFetch and (bFetch .. "\n" .. bLine) or bLine
    end

    local function emitNode(first, last, depth)
        local prefix = string.rep("    ", depth)
        if first == last then
            local entry = entries[first]
            return prefix .. "if opcode == " .. tostring(entry.id) .. " then\n"
                .. indent(entry.body, prefix .. "    ") .. "\n"
                .. prefix .. "else\n"
                .. indent(makeBogusClusterLeaf(entry.id), prefix .. "    ") .. "\n"
                .. prefix .. "end"
        elseif last == first + 1 then
            local e1, e2 = entries[first], entries[last]
            return prefix .. "if opcode == " .. tostring(e1.id) .. " then\n"
                .. indent(e1.body, prefix .. "    ") .. "\n"
                .. prefix .. "elseif opcode == " .. tostring(e2.id) .. " then\n"
                .. indent(e2.body, prefix .. "    ") .. "\n"
                .. prefix .. "else\n"
                .. indent(makeBogusClusterLeaf(e1.id + e2.id), prefix .. "    ") .. "\n"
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

    -- 1. Unified Read Cluster (`rd`: LOAD, LOADI, GLOBAL, GETUP, GETTABLE, GETCELL, MOVE, RSEED)
    local rdItems = {
        { m = crd.LOAD,     expr = makeQAssign("b", opts) .. "; R[a] = K(b, _q1, _q2)" },
        { m = crd.LOADI,    expr = "R[a] = b" },
        { m = crd.GLOBAL,   expr = makeQAssign("b", opts) .. "; R[a] = Env[K(b, _q1, _q2)]" },
        { m = crd.GETUP,    expr = "R[a] = U[b][1]" },
        { m = crd.GETTABLE, expr = "R[a] = R[b][R[c]]" },
        { m = crd.GETCELL,  expr = "R[a] = R[b][1]" },
        { m = crd.MOVE,     expr = "R[a] = R[b]" },
        { m = crd.RSEED,    expr = "R[a] = _band(_bxor(_pseed, _hsalt + _ln_base + b), 65535)" },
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

    -- 3. Unified Branch Cluster (`br`: JMP, JTRUE, JFALSE) with `_jkey` + basic-block `_vst`-coupled jump targets + `_vst` fixup!
    local jmpDecodeA = opts and "_bxor(a, _bxor(_jkey, _band(_vst, 65535)))" or "_bxor(a, _band(_vst, 65535))"
    local jmpDecodeB = opts and "_bxor(b, _bxor(_jkey, _band(_vst, 65535)))" or "_bxor(b, _band(_vst, 65535))"
    local brBlock = string.format([=[
if _hm_op == %d then
    pc = %s
    _vst = _bxor(_vst, b)
else
    z = not not R[a]; R[a] = nil
    if z == (_hm_op == %d) then
        pc = %s
        _vst = _bxor(_vst, c)
    end
end]=], cbr.JMP, jmpDecodeA, cbr.JTRUE, jmpDecodeB)

    -- 4. Unified Call Cluster (`call`: CALL, CALL0..CALL3) with `_vst`-decrypted `tag==3` arg arrays!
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
            intercept = "__UPV_GETFENV__ and x == __UPV_GETFENV__ and (y == nil or y == 1)"
        end
        return "if " .. intercept .. " then if d == -1 then R[a] = { [__COUNT_KEY__] = 1, Env } elseif d == 1 then R[a] = Env end elseif d == -1 then R[a] = pack(" .. invExpr .. ") elseif d == 1 then R[a] = " .. invExpr .. " else " .. invExpr .. " end"
    end

    local callItems = {
        { m = ccl.CALL,  expr = "x, y = R[b], R[c]; " .. mkCallBranch("x(__UPV_UNPACK__(y, 1, y[__COUNT_KEY__]))", true, 0) },
        { m = ccl.CALL0, expr = "x = R[b]; " .. mkCallBranch("x()", false, 0) },
        { m = ccl.CALL1, expr = "z = _band(_vst, 65535); x = R[b]; y = R[_bxor(c[1], _bxor(z, 4099))]; " .. mkCallBranch("x(y)", false, 1) },
        { m = ccl.CALL2, expr = "z = _band(_vst, 65535); x = R[b]; y = R[_bxor(c[1], _bxor(z, 4099))]; " .. mkCallBranch("x(y, R[_bxor(c[2], _bxor(z, 8198))])", false, 2) },
        { m = ccl.CALL3, expr = "z = _band(_vst, 65535); x = R[b]; y = R[_bxor(c[1], _bxor(z, 4099))]; " .. mkCallBranch("x(y, R[_bxor(c[2], _bxor(z, 8198))], R[_bxor(c[3], _bxor(z, 12297))])", false, 3) },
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
    callLines[#callLines + 1] = "x, y = nil, nil"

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
    local useCbuf = (opts ~= nil and isLuau)
    local midSplit, treeLo, treeHi = buildSplitDispatchTrees(layout, opts, isLuau)
    local clusterExec = buildClusterExec(layout, opts, isLuau)

    local stFetch = (opts and opts.st_fetch) or 0x1A2B
    local stDispLo = (opts and opts.st_disp_lo) or 0x3C4D
    local stDispHi = (opts and opts.st_disp_hi) or 0x5E6F

    local vstMul = (opts and opts.vst_mul) or 1664525
    local vstInc = (opts and opts.vst_inc) or 1013904223
    local vstShr = (opts and opts.vst_shr) or 13
    local vstStepExpr = string.format("_bxor((_vst * %.0f + %.0f) %% 4294967296, _rshift(_vst, %d))", vstMul, vstInc, vstShr)

    local standaloneBitHelpers
    local regClosuresInit
    local sboxAndHmodeInit
    local loopLocalsInit
    local loopRegLocals
    local fetchOpcode
    local loopLineExpr
    local vstLoStep, vstHiStep
    local vstInitExpr, regAllocExpr
    local makeWrapperBody, entryEnvExpr

    if isLuau then
        makeWrapperBody = [=[
    local wrapper
    wrapper = function(...)
        return _invoke_hid(wrapper, nil, ...)
    end
    _reg_closures[wrapper] = { P, U, inheritedEnv, parentChildren, childIdx, not P[0] and P[__FIELD_vararg__] or false, not P[0] and P[__FIELD_params__] or false, _hsalt, 0 }
    return wrapper]=]
        entryEnvExpr = "__UPV_ENV__"
    else
        makeWrapperBody = [=[
    local wrapper
    if __UPV_GETFENV__ and __UPV_SETFENV__ then
        wrapper = function(...)
            return _invoke_hid(wrapper, __UPV_GETFENV__(1), ...)
        end
        __UPV_SETFENV__(wrapper, inheritedEnv)
    else
        wrapper = function(...)
            return _invoke_hid(wrapper, nil, ...)
        end
    end
    _reg_closures[wrapper] = { P, U, inheritedEnv, parentChildren, childIdx, not P[0] and P[__FIELD_vararg__] or false, not P[0] and P[__FIELD_params__] or false, _hsalt, 0 }
    return wrapper]=]
        entryEnvExpr = "(__UPV_GETFENV__ and __UPV_GETFENV__(1)) or _ENV or _G"
    end

    if opts then
        standaloneBitHelpers = ""
        regClosuresInit = '__UPV_SMT__({}, { __mode = __UPV_CHAR__(107) })'

        local encPairs = {}
        local sortedIds = {}
        for id in pairs(opts.hm_enc) do sortedIds[#sortedIds + 1] = id end
        table.sort(sortedIds)
        for _, id in ipairs(sortedIds) do
            encPairs[#encPairs + 1] = string.format("[%d] = %d", id, opts.hm_enc[id])
        end
        local hmEncLiteral = "{ " .. table.concat(encPairs, ", ") .. " }"

        sboxAndHmodeInit = string.format([=[
local _op_perm, _hmode = {}, {}
do
    local _hm_enc = %s
    local _ln_inv = (((__UPV_DINFO__ and __UPV_DINFO__(_invoke_hid, _l_str)) or _ln_base) - _ln_base) %% 65536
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
        if _ev then _hmode[_i] = _bxor(_ev, _ps %% 256) else _hmode[_i] = _ps %% 256 end
    end
    for _i = 251, 256 do
        local _k = (_i == 256) and 0 or _i
        _ps = (_ps * %d + %d) %% 4294967296
        local _ev = _hm_enc[_k]
        _hmode[_k] = _ev and _bxor(_ev, _ps %% 256) or (_ps %% 256)
    end
end]=],
            hmEncLiteral,
            opts.inv_lmul, opts.perm_m1, opts.perm_nz,
            opts.psh1, opts.psh2, opts.psh3, opts.plcg_m, opts.plcg_c,
            opts.psh1, opts.psh2, opts.psh3, opts.plcg_m, opts.plcg_c,
            opts.plcg_m, opts.plcg_c
        )

        local mbaC1 = opts.mba_c1 or 0
        local mbaC2 = opts.mba_c2 or 0
        local vstMask = opts.vst_init_mask or 0
        if opts.wm_carrier then
            vstInitExpr = string.format(
                "_bxor(_k1v, _bxor(_k3v, _bxor(__WM_COMP_%08x__, _bxor(__WM_C0__, _bxor(__WM_C1__, __WM_C2__)))))",
                vstMask
            )
        else
            vstInitExpr = string.format("_bxor(_k1v, _bxor(_k3v, %d))", vstMask)
        end
        regAllocExpr = isLuau and "__UPV_TCREATE__(P[__FIELD_maxRegister__])" or "{}"

        if useCbuf then
            loopLocalsInit = "local _cbuf, _arrs, _ikey, _jkey = code[1], code[2], code[0] or 0, code[-1] or 0\n    local _k1v, _k2v, _k3v, _k4v = _gk1(), _gk2(), _gk3(), _gk4()"
            loopRegLocals = "local _base, _w0, opcode, a, b, c, d, x, y, z, _im, _im1, _im2, _hm_op, _q1, _q2"
            fetchOpcode = string.format(
                "_base = (pc - 1) * 20; _im = _bxor(_ikey, _bxor(_band(pc * %d, 65535), _band(_vst, 127))); _im1 = _bxor(_im, %d); _im2 = _bxor(_im, %d); _w0 = __UPV_BRU32__(_cbuf, _base); pc = pc + 1; opcode = _op_perm[_bxor(_band(_w0, 255), _band(_im, 255))]",
                opts.pc_mul, mbaC1, mbaC2
            )
        else
            loopLocalsInit = "local _ikey, _jkey = code[0] or 0, code[-1] or 0\n    local _k1v, _k2v, _k3v, _k4v = _gk1(), _gk2(), _gk3(), _gk4()"
            loopRegLocals = "local I, opcode, a, b, c, d, x, y, z, _im, _im1, _im2, _hm_op, _q1, _q2"
            fetchOpcode = string.format(
                "I = code[pc]; _im = _bxor(_ikey, _bxor(_band(pc * %d, 65535), _band(_vst, 127))); _im1 = _bxor(_im, %d); _im2 = _bxor(_im, %d); pc = pc + 1; opcode = _op_perm[_bxor(I[1], _band(_im, 255))]",
                opts.pc_mul, mbaC1, mbaC2
            )
        end
        loopLineExpr = string.format(
            "((((__UPV_DINFO__ and __UPV_DINFO__(loop, _l_str)) or _ln_base) - _ln_base) %% 65536) * %d",
            opts.q_ml
        )
        vstLoStep = vstStepExpr
        vstHiStep = vstStepExpr
    else
        standaloneBitHelpers = [=[
local _bxor = (bit32 and bit32.bxor) or function(u, v)
    local r, p = 0, 1
    u, v = __UPV_MFLR__((u or 0) % 4294967296), __UPV_MFLR__((v or 0) % 4294967296)
    while u > 0 or v > 0 do
        local ru, rv = u % 2, v % 2
        if ru ~= rv then r = r + p end
        u, v, p = (u - ru) / 2, (v - rv) / 2, p * 2
    end
    return r
end
local _band = (bit32 and bit32.band) or function(u, v)
    local r, p = 0, 1
    u, v = __UPV_MFLR__((u or 0) % 4294967296), __UPV_MFLR__((v or 0) % 4294967296)
    while u > 0 and v > 0 do
        local ru, rv = u % 2, v % 2
        if ru == 1 and rv == 1 then r = r + p end
        u, v, p = (u - ru) / 2, (v - rv) / 2, p * 2
    end
    return r
end
local _rshift = (bit32 and bit32.rshift) or function(u, k)
    return __UPV_MFLR__(__UPV_MFLR__((u or 0) % 4294967296) / (2 ^ k))
end]=]
        regClosuresInit = 'setmetatable({}, { __mode = "k" })'
        vstInitExpr = "0"
        regAllocExpr = "{}"

        local plainPairs = {}
        local sortedIds = {}
        for id in pairs(layout.hmodeById or {}) do sortedIds[#sortedIds + 1] = id end
        table.sort(sortedIds)
        for _, id in ipairs(sortedIds) do
            plainPairs[#plainPairs + 1] = string.format("[%d] = %d", id, layout.hmodeById[id])
        end
        sboxAndHmodeInit = "local _op_perm, _hmode = {}, { " .. table.concat(plainPairs, ", ") .. " }\n"
            .. "for _i = 0, 255 do _op_perm[_i] = _i end"
        loopLocalsInit = "local _ikey, _jkey = code[0] or 0, code[-1] or 0"
        loopRegLocals = "local I, opcode, a, b, c, d, x, y, z, _im, _hm_op, _q1, _q2"
        fetchOpcode = "I = code[pc]; pc = pc + 1; opcode = _op_perm[I[1]]"
        loopLineExpr = "0"
        vstLoStep = vstStepExpr
        vstHiStep = vstStepExpr
    end

    local source = template:gsub("__STANDALONE_BIT_HELPERS__", function() return standaloneBitHelpers end)
    source = source:gsub("__REG_CLOSURES_INIT__", function() return regClosuresInit end)
    source = source:gsub("__SBOX_AND_HMODE_INIT__", function() return sboxAndHmodeInit end)
    source = source:gsub("__LOOP_LOCALS_INIT__", function() return loopLocalsInit end)
    source = source:gsub("__LOOP_REG_LOCALS__", function() return loopRegLocals end)
    source = source:gsub("__LOOP_LINE_EXPR__", function() return loopLineExpr end)
    source = source:gsub("__FETCH_OPCODE__", function() return fetchOpcode end)
    source = source:gsub("__MID_SPLIT__", function() return tostring(midSplit) end)
    source = source:gsub("__ST_FETCH__", function() return tostring(stFetch) end)
    source = source:gsub("__ST_DISP_LO__", function() return tostring(stDispLo) end)
    source = source:gsub("__ST_DISP_HI__", function() return tostring(stDispHi) end)
    source = source:gsub("__VST_LO_STEP__", function() return vstLoStep end)
    source = source:gsub("__VST_HI_STEP__", function() return vstHiStep end)
    source = source:gsub("__VST_INIT_EXPR__", function() return vstInitExpr end)
    source = source:gsub("__REG_ALLOC_EXPR__", function() return regAllocExpr end)
    source = source:gsub("__DISPATCH_LO__", function() return indent(treeLo, "                ") end)
    source = source:gsub("__DISPATCH_HI__", function() return indent(treeHi, "                ") end)
    source = source:gsub("__CLUSTER_EXEC__", function() return indent(clusterExec, "                ") end)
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
