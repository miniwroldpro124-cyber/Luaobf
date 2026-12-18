-- v11.0 Prometheus VM Compiler:
--  * Scoped AST lowering + uncaptured-local register borrowing + rotated FORLOOP numeric loops
--  * True native Luau LPH_NO_VIRTUALIZE passthrough (`rootProto.nativeSources` + `proto.nativeId`)
--  * Basic-block peephole optimization + 16 jump-safe hot-loop pair & triple super-instructions
--  * Selective 3-tier CFG basic-block physical permutation + algebraic/quadratic-residue/parity opaque predicates
--  * Path-sensitive polyglot `_cbuf` bytecode (`proto.fetchVst`, `proto.polyglotCount`, `proto.polyglotTargets`)
--    with dual-view opaque-false live-block edges (`_polyDelta`) + per-build ARX/LCG rolling `_vst`
local Ast = require('prometheus.ast')
local analyze = require('prometheus.vm.analysis')
local opcodes = require('prometheus.vm.opcodes')
local optimize = require('prometheus.vm.optimize')
local Layout = require('prometheus.vm.layout')

local okUnparser, Unparser = pcall(require, 'prometheus.unparser')
local okParser, Parser = pcall(require, 'prometheus.parser')
local okVisit, visitast = pcall(require, 'prometheus.visitast')

local K = Ast.AstKind
local SUPER = Layout.SUPER_OPCODES

local OP_LOAD = opcodes.LOAD
local OP_LOADI = opcodes.LOADI
local OP_NIL = opcodes.NIL
local OP_MOVE = opcodes.MOVE
local OP_CLEAR = opcodes.CLEAR
local OP_CLEAR2 = opcodes.CLEAR2
local OP_CLEARS = opcodes.CLEARS
local OP_GETUP = opcodes.GETUP
local OP_GLOBAL = opcodes.GLOBAL
local OP_SETGLOBAL = opcodes.SETGLOBAL
local OP_GETTABLE = opcodes.GETTABLE
local OP_SETTABLE = opcodes.SETTABLE
local OP_TABLE = opcodes.TABLE
local OP_EXPAND = opcodes.EXPAND
local OP_CLOSURE = opcodes.CLOSURE
local OP_JMP = opcodes.JMP
local OP_JFALSE = opcodes.JFALSE
local OP_JTRUE = opcodes.JTRUE
local OP_ADD = opcodes.ADD
local OP_SUB = opcodes.SUB
local OP_MUL = opcodes.MUL
local OP_MOD = opcodes.MOD
local OP_LT = opcodes.LT
local OP_EQ = opcodes.EQ
local OP_FORPREP = opcodes.FORPREP
local OP_FORCHECK = opcodes.FORCHECK
local OP_FORLOOP = opcodes.FORLOOP
local OP_VSTMIX = opcodes.VSTMIX
local OP_RSEED = opcodes.RSEED

local OP_LOAD_GETTABLE = SUPER.LOAD_GETTABLE
local OP_LOAD_SETTABLE = SUPER.LOAD_SETTABLE
local OP_LOAD_LOAD = SUPER.LOAD_LOAD
local OP_MOVE_MOVE = SUPER.MOVE_MOVE
local OP_MOVE_CLEAR = SUPER.MOVE_CLEAR
local OP_GETUP_LOAD = SUPER.GETUP_LOAD
local OP_GLOBAL_MOVE = SUPER.GLOBAL_MOVE
local OP_MOVE_ADD = SUPER.MOVE_ADD
local OP_LOAD_ADD = SUPER.LOAD_ADD
local OP_LOAD_SUB = SUPER.LOAD_SUB
local OP_LOAD_MUL = SUPER.LOAD_MUL
local OP_LOAD_MOD = SUPER.LOAD_MOD
local OP_LOAD_ADD_CLR = SUPER.LOAD_ADD_CLR
local OP_LOAD_SUB_CLR = SUPER.LOAD_SUB_CLR
local OP_LOAD_MUL_CLR = SUPER.LOAD_MUL_CLR
local OP_LOAD_MOD_CLR = SUPER.LOAD_MOD_CLR
local OP_ADDI = SUPER.ADDI
local OP_SUBI = SUPER.SUBI
local OP_MULI = SUPER.MULI
local OP_MODI = SUPER.MODI
local OP_ADDI_CLR = SUPER.ADDI_CLR
local OP_SUBI_CLR = SUPER.SUBI_CLR
local OP_MULI_CLR = SUPER.MULI_CLR
local OP_MODI_CLR = SUPER.MODI_CLR

local isTerminal = {
    [opcodes.RETURN] = true,
    [opcodes.RETURN0] = true,
    [opcodes.RETURN1] = true,
    [opcodes.RETURN2] = true,
    [opcodes.RETURN3] = true,
    [opcodes.TAILCALL] = true,
    [opcodes.TAILCALL0] = true,
    [opcodes.TAILCALL1] = true,
    [opcodes.TAILCALL2] = true,
    [opcodes.TAILCALL3] = true,
}

local isControlFlow = {
    [OP_JMP] = true,
    [OP_JFALSE] = true,
    [OP_JTRUE] = true,
    [OP_FORLOOP] = true,
}
for op in pairs(isTerminal) do
    isControlFlow[op] = true
end

local LPH_MACROS = {
    LPH_NO_VIRTUALIZE = 'no_virtualize',
    LPH_JIT = 'jit',
    LPH_JIT_MAX = 'jit_max',
}

local MOD32 = 4294967296
local DEFAULT_VST_MUL = 1664525
local DEFAULT_VST_INC = 1013904223
local DEFAULT_VST_SHR = 13

-- Precompute 8-bit XOR lookup table once at module load for fast 32-bit XOR during compilation.
local XOR8 = {}
for i = 0, 255 do
    local row = {}
    XOR8[i] = row
    for j = 0, 255 do
        local r, p, a, b = 0, 1, i, j
        while a > 0 or b > 0 do
            local ra, rb = a % 2, b % 2
            if ra ~= rb then r = r + p end
            a = (a - ra) / 2
            b = (b - rb) / 2
            p = p * 2
        end
        row[j] = r
    end
end

local function bxor32(a, b)
    a = math.floor(a % MOD32)
    b = math.floor(b % MOD32)
    local a0 = a % 256; a = (a - a0) / 256
    local a1 = a % 256; a = (a - a1) / 256
    local a2 = a % 256; local a3 = (a - a2) / 256
    local b0 = b % 256; b = (b - b0) / 256
    local b1 = b % 256; b = (b - b1) / 256
    local b2 = b % 256; local b3 = (b - b2) / 256
    return XOR8[a0][b0] + XOR8[a1][b1] * 256 + XOR8[a2][b2] * 65536 + XOR8[a3][b3] * 16777216
end

local function lshift32(a, k)
    return (math.floor(a % MOD32) * (2 ^ k)) % MOD32
end

local function rshift32(a, k)
    return math.floor(math.floor(a % MOD32) / (2 ^ k))
end

local function stepPrng32(s, mul, inc)
    s = bxor32(s, lshift32(s, 13))
    s = bxor32(s, rshift32(s, 17))
    s = bxor32(s, lshift32(s, 5))
    s = (s * (mul or DEFAULT_VST_MUL) + (inc or DEFAULT_VST_INC)) % MOD32
    if s == 0 then s = 0x6D2B79F5 end
    return s
end

local function copyInsn(ins)
    local out = {}
    for i = 1, #ins do
        if type(ins[i]) == 'table' then
            local sub = {}
            for j = 1, #ins[i] do sub[j] = ins[i][j] end
            out[i] = sub
        else
            out[i] = ins[i]
        end
    end
    return out
end

-- Classify each prototype into `"skip"`, `"light"`, or `"full"` CFG scrambling tiers:
--  * `"skip"`: `LPH_NO_VIRTUALIZE` / `LPH_JIT` / `LPH_JIT_MAX` hot functions, tiny stubs (< 5 insns),
--              or pure UI/catalog table-construction mega-functions (> 380 insns with minimal branching).
--  * `"light"`: medium-large functions (> 200 insns) or table-heavy builders (block permutation only, minimal bloat).
--  * `"full"`: entry, core logic, network, state-machine, and auth/module functions.
local function classifyProtoTier(proto)
    if proto.jit or proto.jitMax or proto.noVirtualize then
        return 'skip'
    end
    local code = proto.code
    local count = #code
    if count < 5 then
        return 'skip'
    end

    local tableDataOps = 0
    local branchOps = 0
    local loopOps = 0
    for pc = 1, count do
        local op = code[pc][1]
        if op == OP_TABLE or op == OP_SETTABLE or op == OP_LOAD_SETTABLE
            or op == OP_EXPAND or op == OP_LOAD or op == OP_LOADI or op == OP_LOAD_LOAD or op == OP_CLOSURE then
            tableDataOps = tableDataOps + 1
        elseif op == OP_JMP or op == OP_JFALSE or op == OP_JTRUE then
            branchOps = branchOps + 1
        elseif op == OP_FORPREP or op == OP_FORCHECK or op == OP_FORLOOP then
            loopOps = loopOps + 1
            branchOps = branchOps + 1
        end
    end

    -- Pure UI / catalog / module-map table builders: keep monolith < 1.75 MB and mobile load instant
    if count > 320 and (branchOps * 12 < count or tableDataOps * 2 >= count) then
        return 'skip'
    end
    if count > 165 or (count > 45 and tableDataOps * 3 >= count * 2) or loopOps >= 3 then
        return 'light'
    end
    return 'full'
end

-- Phase A: Selective physical basic-block permutation + algebraic/quadratic-residue opaque predicates + dead decoy blocks
local function scrambleCFG(proto)
    local tier = classifyProtoTier(proto)
    proto.cfgTier = tier
    if tier == 'skip' then
        return proto
    end

    local code = proto.code
    local count = #code
    if count < 5 then
        return proto
    end

    local isLeader = {[1] = true}
    for pc = 1, count do
        local ins = code[pc]
        local op = ins[1]
        if op == OP_JMP then
            if ins[2] >= 1 and ins[2] <= count then isLeader[ins[2]] = true end
            if pc < count then isLeader[pc + 1] = true end
        elseif op == OP_JFALSE or op == OP_JTRUE then
            if ins[3] >= 1 and ins[3] <= count then isLeader[ins[3]] = true end
            if pc < count then isLeader[pc + 1] = true end
        elseif op == OP_FORLOOP then
            if ins[4] >= 1 and ins[4] <= count then isLeader[ins[4]] = true end
            if pc < count then isLeader[pc + 1] = true end
        elseif isControlFlow[op] then
            if pc < count then isLeader[pc + 1] = true end
        end
    end

    local starts = {}
    for pc = 1, count do
        if isLeader[pc] then starts[#starts + 1] = pc end
    end
    starts[#starts + 1] = count + 1

    local blocks = {}
    local startToBlock = {}
    for b = 1, #starts - 1 do
        local first, last = starts[b], starts[b + 1] - 1
        local bInsns = {}
        for pc = first, last do
            bInsns[#bInsns + 1] = copyInsn(code[pc])
        end
        local lastOp = bInsns[#bInsns][1]
        local hasFallthrough = (lastOp ~= OP_JMP) and (not isTerminal[lastOp]) and (b < #starts - 1)
        blocks[b] = {
            id = b,
            origStart = first,
            origEnd = last,
            insns = bInsns,
            fallthroughTo = hasFallthrough and (b + 1) or nil,
        }
        startToBlock[first] = b
    end

    local function addConst(val)
        local cs = proto.constants
        for i = 1, #cs do
            if cs[i] == val and type(cs[i]) == type(val) then
                if val ~= 0 or (1 / cs[i]) > 0 then return i end
            end
        end
        cs[#cs + 1] = val
        return #cs
    end

    -- In `"full"` tier, split 1 linear block (>= 16 insns) when `#blocks < 3` so single-block functions also permute physically
    local splitBlocks = {}
    local origBlockMap = {}
    local splitsDone = 0
    local maxSplits = (tier == 'full' and #blocks < 3) and 1 or 0

    for b = 1, #blocks do
        local blk = blocks[b]
        local insns = blk.insns
        local n = #insns
        if splitsDone < maxSplits and n >= 16 then
            splitsDone = splitsDone + 1
            local mid = math.floor(n / 2)
            local part1, part2 = {}, {}
            for i = 1, mid do part1[i] = insns[i] end
            for i = mid + 1, n do part2[#part2 + 1] = insns[i] end
            local id1 = #splitBlocks + 1
            local id2 = #splitBlocks + 2
            origBlockMap[b] = id1
            splitBlocks[id1] = { insns = part1, fallthroughDirect = id2 }
            splitBlocks[id2] = { insns = part2, fallthroughOrig = blk.fallthroughTo }
        else
            local id1 = #splitBlocks + 1
            origBlockMap[b] = id1
            splitBlocks[id1] = { insns = insns, fallthroughOrig = blk.fallthroughTo }
        end
    end

    if #splitBlocks < 2 and tier == 'light' then
        return proto
    end

    for _, sb in ipairs(splitBlocks) do
        if sb.fallthroughDirect then
            sb.fallthroughId = sb.fallthroughDirect
        elseif sb.fallthroughOrig then
            sb.fallthroughId = origBlockMap[sb.fallthroughOrig]
        end
        for _, ins in ipairs(sb.insns) do
            local op = ins[1]
            if op == OP_JMP then
                local tb = startToBlock[ins[2]]
                ins._targetId = tb and origBlockMap[tb] or nil
            elseif op == OP_JFALSE or op == OP_JTRUE then
                local tb = startToBlock[ins[3]]
                ins._targetId = tb and origBlockMap[tb] or nil
            elseif op == OP_FORLOOP then
                local tb = startToBlock[ins[4]]
                ins._targetId = tb and origBlockMap[tb] or nil
            end
        end
    end

    -- Inject path-sensitive polyglot opaque-false edges (targeting existing live blocks with `_polyDelta`)
    -- and optional dead decoy blocks on `"full"` tier functions.
    local canPolyglot = (tier == 'full' and #blocks >= 3)
    local injectOpaque = canPolyglot or (tier == 'full' and count >= 22 and count <= 150 and #blocks >= 2)
    local rA, rB
    local c1, c2, c3, c4, c8
    local deadCount = 0
    local maxPredicates = 0
    local polyPredicates = 0
    local realCount = #splitBlocks

    if injectOpaque then
        local baseReg = proto.maxRegister or 0
        rA = baseReg + 1
        rB = baseReg + 2
        proto.maxRegister = baseReg + 2

        c1 = addConst(1)
        c2 = addConst(2)
        c3 = addConst(3)
        c4 = addConst(4)
        c8 = addConst(8)

        if canPolyglot then
            if count >= 32 and count <= 150 then
                maxPredicates = 2
                if math.random(1, 2) == 1 then
                    polyPredicates = 2
                    deadCount = 0
                else
                    polyPredicates = 1
                    deadCount = 1
                end
            else
                maxPredicates = 1
                polyPredicates = 1
                deadCount = 0
            end
        else
            maxPredicates = 1
            polyPredicates = 0
            deadCount = 1
        end

        for _ = 1, deadCount do
            local dKind = math.random(1, 3)
            local dk = addConst(math.random(19, 4093))
            local backTarget = math.random(1, realCount)
            local clrOp = OP_CLEAR2 or OP_CLEARS
            local dInsns
            if dKind == 1 then
                dInsns = {
                    {OP_LOAD, rA, dk},
                    {OP_ADD, rB, rA, rA},
                    {OP_MUL, rA, rB, rA},
                    OP_CLEAR2 and {OP_CLEAR2, rA, rB} or {clrOp, {rA, rB}},
                    {OP_JMP, 0, _targetId = backTarget},
                }
            elseif dKind == 2 then
                dInsns = {
                    {OP_LOAD, rA, dk},
                    {OP_SUB, rB, rA, rA},
                    OP_CLEAR2 and {OP_CLEAR2, rA, rB} or {clrOp, {rA, rB}},
                    {OP_JMP, 0, _targetId = backTarget},
                }
            else
                dInsns = {
                    {OP_NIL, rA},
                    {OP_MOVE, rB, rA},
                    OP_CLEAR2 and {OP_CLEAR2, rA, rB} or {clrOp, {rA, rB}},
                    {OP_JMP, 0, _targetId = backTarget},
                }
            end
            splitBlocks[#splitBlocks + 1] = { insns = dInsns, isDead = true }
        end
    end

    -- Physically permute all non-entry basic blocks + dead decoy blocks (entry block 1 stays at PC 1)
    local permIds = {1}
    local rest = {}
    for id = 2, #splitBlocks do
        rest[#rest + 1] = id
    end
    for i = #rest, 2, -1 do
        local j = math.random(1, i)
        rest[i], rest[j] = rest[j], rest[i]
    end
    if #rest >= 2 then
        local allSame = true
        for i = 1, #rest do
            if rest[i] ~= i + 1 then allSame = false; break end
        end
        if allSame then
            rest[1], rest[#rest] = rest[#rest], rest[1]
        end
    end
    for i = 1, #rest do
        permIds[#permIds + 1] = rest[i]
    end

    local deadPoolIdx = realCount + 1
    local function nextDeadId()
        local id = deadPoolIdx
        deadPoolIdx = deadPoolIdx + 1
        if deadPoolIdx > #splitBlocks then deadPoolIdx = realCount + 1 end
        return id
    end

    local usedPolyTargets = {}
    local function pickPolyTarget(curBid)
        local fresh, all = {}, {}
        for tid = 2, realCount do
            if tid ~= curBid then
                all[#all + 1] = tid
                if not usedPolyTargets[tid] then
                    fresh[#fresh + 1] = tid
                end
            end
        end
        local pool = (#fresh > 0) and fresh or all
        local chosen = pool[math.random(1, #pool)]
        usedPolyTargets[chosen] = true
        return chosen
    end

    local function randomOddPolyDelta()
        local hiByte = math.random(1, 255)
        local loOdd = math.random(0, 127) * 2 + 1
        return hiByte * 256 + loOdd
    end

    local emitted = {}
    local blockStartPc = {}
    local predicatesEmitted = 0
    local polyEmitted = 0
    local midPos = math.max(2, math.ceil(#permIds / 2))

    for pos, bid in ipairs(permIds) do
        local sb = splitBlocks[bid]
        blockStartPc[bid] = #emitted + 1

        if injectOpaque and not sb.isDead and predicatesEmitted < maxPredicates
            and (bid == 1 or (predicatesEmitted >= 1 and pos >= midPos)) then
            predicatesEmitted = predicatesEmitted + 1
            local usePoly = canPolyglot and (polyEmitted < polyPredicates or deadCount == 0)
            local dTarget
            local polyDelta = nil
            if usePoly then
                polyEmitted = polyEmitted + 1
                dTarget = pickPolyTarget(bid)
                polyDelta = randomOddPolyDelta()
            else
                dTarget = nextDeadId()
            end
            local pKind = math.random(1, 3)
            local rSalt = math.random(17, 65000)
            if pKind == 1 then
                -- Runtime-bound quadratic residue mod 4: (x^2) % 4 == 3 is ALWAYS false for every integer x
                emitted[#emitted + 1] = {OP_RSEED, rA, rSalt}
                emitted[#emitted + 1] = {OP_MUL, rA, rA, rA}
                emitted[#emitted + 1] = {OP_LOAD, rB, c4}
                emitted[#emitted + 1] = {OP_MOD, rA, rA, rB}
                emitted[#emitted + 1] = {OP_LOAD, rB, c3}
                emitted[#emitted + 1] = {OP_EQ, rA, rA, rB}
                emitted[#emitted + 1] = {OP_CLEAR, rB}
                emitted[#emitted + 1] = {OP_JTRUE, rA, 0, _targetId = dTarget, _polyDelta = polyDelta}
            elseif pKind == 2 then
                -- Runtime-bound consecutive product parity: (x^2 + x) % 2 < 1 is ALWAYS true for every integer x
                emitted[#emitted + 1] = {OP_RSEED, rA, rSalt}
                emitted[#emitted + 1] = {OP_MUL, rB, rA, rA}
                emitted[#emitted + 1] = {OP_ADD, rA, rB, rA}
                emitted[#emitted + 1] = {OP_LOAD, rB, c2}
                emitted[#emitted + 1] = {OP_MOD, rA, rA, rB}
                emitted[#emitted + 1] = {OP_LOAD, rB, c1}
                emitted[#emitted + 1] = {OP_LT, rA, rA, rB}
                emitted[#emitted + 1] = {OP_CLEAR, rB}
                emitted[#emitted + 1] = {OP_JFALSE, rA, 0, _targetId = dTarget, _polyDelta = polyDelta}
            else
                -- Runtime-bound odd square mod 8: ((2*x + 1)^2) % 8 == 1 is ALWAYS true for every integer x
                emitted[#emitted + 1] = {OP_RSEED, rA, rSalt}
                emitted[#emitted + 1] = {OP_ADD, rA, rA, rA}
                emitted[#emitted + 1] = {OP_LOAD, rB, c1}
                emitted[#emitted + 1] = {OP_ADD, rA, rA, rB}
                emitted[#emitted + 1] = {OP_MUL, rA, rA, rA}
                emitted[#emitted + 1] = {OP_LOAD, rB, c8}
                emitted[#emitted + 1] = {OP_MOD, rA, rA, rB}
                emitted[#emitted + 1] = {OP_LOAD, rB, c1}
                emitted[#emitted + 1] = {OP_EQ, rA, rA, rB}
                emitted[#emitted + 1] = {OP_CLEAR, rB}
                emitted[#emitted + 1] = {OP_JFALSE, rA, 0, _targetId = dTarget, _polyDelta = polyDelta}
            end
        end

        for _, ins in ipairs(sb.insns) do
            emitted[#emitted + 1] = ins
        end

        if sb.fallthroughId then
            local nextBid = permIds[pos + 1]
            if sb.fallthroughId ~= nextBid then
                emitted[#emitted + 1] = {OP_JMP, 0, _targetId = sb.fallthroughId}
            end
        end
    end

    local endPc = #emitted + 1
    for pc = 1, #emitted do
        local ins = emitted[pc]
        local op = ins[1]
        if ins._targetId then
            local targetPc = blockStartPc[ins._targetId] or endPc
            if op == OP_JMP then
                ins[2] = targetPc
            elseif op == OP_JFALSE or op == OP_JTRUE then
                ins[3] = targetPc
            elseif op == OP_FORLOOP then
                ins[4] = targetPc
            end
            ins._targetId = nil
        elseif op == OP_JMP and ins[2] > count then
            ins[2] = endPc
        elseif (op == OP_JFALSE or op == OP_JTRUE) and ins[3] > count then
            ins[3] = endPc
        elseif op == OP_FORLOOP and ins[4] > count then
            ins[4] = endPc
        end
    end

    proto.code = emitted
    return proto
end

-- Phase B: Per-build randomized ARX/LCG basic-block rolling `_vst` + join-only `VSTMIX` + jump fixups + `vstMap` & `constVst`
local function assignRollingVst(proto, compileOpts)
    local emitted = proto.code
    local nEmitted = #emitted
    local vstMul = (compileOpts and compileOpts.vst_mul) or DEFAULT_VST_MUL
    local vstInc = (compileOpts and compileOpts.vst_inc) or DEFAULT_VST_INC
    local vstShr = (compileOpts and compileOpts.vst_shr) or DEFAULT_VST_SHR
    local pSeed = math.random(1, 0x7FFFFFFF)
    proto.vstSeed = pSeed
    proto.vstMul = vstMul
    proto.vstInc = vstInc
    proto.vstShr = vstShr

    if nEmitted == 0 then
        proto.blockVst = {}
        proto.vstMap = {}
        proto.fetchVst = {}
        proto.constVst = {}
        proto.polyglotCount = 0
        proto.polyglotTargets = 0
        return proto
    end

    local function stepVst(curVst)
        local lcg = (curVst * vstMul + vstInc) % MOD32
        return bxor32(lcg, rshift32(curVst, vstShr))
    end

    -- 1. Collect all jump/branch target PCs (`isJumpTarget[t] == true`).
    local isJumpTarget = {}
    for pc = 1, nEmitted do
        local ins = emitted[pc]
        local op = ins[1]
        if op == OP_JMP then
            local t = ins[2]
            if t >= 1 and t <= nEmitted then isJumpTarget[t] = true end
        elseif op == OP_JFALSE or op == OP_JTRUE then
            local t = ins[3]
            if t >= 1 and t <= nEmitted then isJumpTarget[t] = true end
        elseif op == OP_FORLOOP then
            local t = ins[4]
            if t >= 1 and t <= nEmitted then isJumpTarget[t] = true end
        end
    end

    local finalCode = {}
    local oldPcToNew = {}
    for pc = 1, nEmitted do
        oldPcToNew[pc] = #finalCode + 1
        local ins = emitted[pc]
        finalCode[#finalCode + 1] = ins
        local op = ins[1]
        local canFallthrough = (op ~= OP_JMP) and (not isTerminal[op])
        if pc < nEmitted and isJumpTarget[pc + 1] and canFallthrough then
            finalCode[#finalCode + 1] = {OP_VSTMIX, 0}
        end
    end
    oldPcToNew[nEmitted + 1] = #finalCode + 1

    -- 2. Remap all jump/branch target PCs after `VSTMIX` insertion.
    local nFinal = #finalCode
    for pc = 1, nFinal do
        local ins = finalCode[pc]
        local op = ins[1]
        if op == OP_JMP then
            ins[2] = oldPcToNew[ins[2]] or (nFinal + 1)
        elseif op == OP_JFALSE or op == OP_JTRUE then
            ins[3] = oldPcToNew[ins[3]] or (nFinal + 1)
        elseif op == OP_FORLOOP then
            ins[4] = oldPcToNew[ins[4]] or (nFinal + 1)
        end
    end

    -- 3. Identify basic-block entry leaders where incoming edges must converge to `blockVst[pc]`.
    local fLeader = {[1] = true}
    for pc = 1, nFinal do
        local ins = finalCode[pc]
        local op = ins[1]
        if op == OP_JMP then
            if ins[2] >= 1 and ins[2] <= nFinal then fLeader[ins[2]] = true end
            if pc < nFinal then fLeader[pc + 1] = true end
        elseif op == OP_JFALSE or op == OP_JTRUE then
            if ins[3] >= 1 and ins[3] <= nFinal then fLeader[ins[3]] = true end
        elseif op == OP_FORLOOP then
            if ins[4] >= 1 and ins[4] <= nFinal then fLeader[ins[4]] = true end
        elseif op == OP_VSTMIX or isTerminal[op] then
            if pc < nFinal then fLeader[pc + 1] = true end
        end
    end

    local initVst = (compileOpts and compileOpts.init_vst) or 0
    local rngState = pSeed
    local usedStates = {[initVst] = true}
    local blockVst = {[1] = initVst}
    for pc = 2, nFinal do
        if fLeader[pc] then
            repeat
                rngState = stepPrng32(bxor32(rngState, pc * 2654435761 % MOD32), vstMul, vstInc)
            until not usedStates[rngState]
            usedStates[rngState] = true
            blockVst[pc] = rngState
        end
    end

    -- 4. Single forward pass: record `fetchVst[pc]`, compute live `afterDisp` at every PC, patch edge convergence fixups
    --    onto `JMP[3]`, `JTRUE[4]`/`JFALSE[4]` (with `_polyDelta` XOR on dual-view polyglot edges), `FORLOOP[5]`, and `VSTMIX[2]`,
    --    and populate `proto.fetchVst`, `proto.vstMap`, `proto.constVst`, `proto.polyglotCount` & `proto.polyglotTargets`!
    local fetchVst = {}
    local vstMap = {}
    local constVst = {}
    local seenConstIdx = {}
    local rawBranchTargets = {}
    local branchPolyDeltas = {}
    local polyglotCount = 0
    local curVst = initVst

    for pc = 1, nFinal do
        if blockVst[pc] ~= nil then
            curVst = blockVst[pc]
        end
        fetchVst[pc] = curVst
        local afterDisp = stepVst(curVst)
        vstMap[pc] = afterDisp
        local vst16 = afterDisp % 65536

        local ins = finalCode[pc]
        local op = ins[1]

        -- Encrypt all `tag == 3` array operands (`CLEARS`, `ARGS`, `CALL1..3`, `TAILCALL1..3`) against live `vst16`
        for slotIdx = 2, #ins do
            local arr = ins[slotIdx]
            if type(arr) == 'table' then
                for j = 1, #arr do
                    arr[j] = bxor32(arr[j], bxor32(vst16, (j * 4099) % 65536))
                end
            end
        end

        local function bindConstSlot(slotPos)
            local kidx = ins[slotPos]
            if kidx == nil then return end
            if not seenConstIdx[kidx] then
                seenConstIdx[kidx] = true
                constVst[kidx] = afterDisp
            elseif constVst[kidx] ~= afterDisp then
                local newIdx = #proto.constants + 1
                proto.constants[newIdx] = proto.constants[kidx]
                ins[slotPos] = newIdx
                seenConstIdx[newIdx] = true
                constVst[newIdx] = afterDisp
            end
        end

        if op == OP_LOAD or op == OP_GLOBAL or op == OP_GLOBAL_MOVE then
            bindConstSlot(3)
        elseif op == OP_SETGLOBAL then
            bindConstSlot(2)
        elseif op == OP_LOAD_GETTABLE or op == OP_LOAD_SETTABLE
            or op == OP_LOAD_ADD or op == OP_LOAD_SUB or op == OP_LOAD_MUL or op == OP_LOAD_MOD
            or op == OP_LOAD_ADD_CLR or op == OP_LOAD_SUB_CLR or op == OP_LOAD_MUL_CLR or op == OP_LOAD_MOD_CLR then
            bindConstSlot(4)
        elseif op == OP_LOAD_LOAD then
            bindConstSlot(3)
            bindConstSlot(5)
        elseif op == OP_GETUP_LOAD then
            bindConstSlot(5)
        end

        if op == OP_JMP then
            local rawTarget = ins[2]
            rawBranchTargets[pc] = rawTarget
            local targetState = blockVst[rawTarget] or 0
            ins[2] = bxor32(rawTarget, vst16)
            ins[3] = bxor32(afterDisp, targetState)
            curVst = afterDisp
        elseif op == OP_JFALSE or op == OP_JTRUE then
            local rawTarget = ins[3]
            rawBranchTargets[pc] = rawTarget
            local targetState = blockVst[rawTarget] or 0
            ins[3] = bxor32(rawTarget, vst16)
            local polyDelta = ins._polyDelta
            if polyDelta ~= nil then
                assert(polyDelta >= 1 and polyDelta <= 65535 and (polyDelta % 2) == 1 and (polyDelta % 256) ~= 0,
                    'Invalid polyDelta on polyglot branch')
                ins[4] = bxor32(bxor32(afterDisp, targetState), polyDelta)
                ins._polyDelta = nil
                branchPolyDeltas[pc] = polyDelta
                polyglotCount = polyglotCount + 1
            else
                ins[4] = bxor32(afterDisp, targetState)
            end
            curVst = afterDisp
        elseif op == OP_FORLOOP then
            local rawTarget = ins[4]
            rawBranchTargets[pc] = rawTarget
            local targetState = blockVst[rawTarget] or 0
            ins[4] = bxor32(rawTarget, vst16)
            ins[5] = bxor32(afterDisp, targetState)
            curVst = afterDisp
        elseif op == OP_VSTMIX then
            local nextState = blockVst[pc + 1] or 0
            ins[2] = bxor32(afterDisp, nextState)
            curVst = nextState
        else
            curVst = afterDisp
        end
    end

    -- 5. Verify v11.0 path-sensitive `fetchVst` convergence invariants across all fallthrough & branch edges.
    assert(fetchVst[1] == initVst, 'v11 fetchVst invariant violated at PC 1')
    for pc = 1, nFinal do
        local ins = finalCode[pc]
        local op = ins[1]
        local afterDisp = vstMap[pc]
        if pc < nFinal and op ~= OP_JMP and (not isTerminal[op]) then
            local ftVst = (op == OP_VSTMIX) and bxor32(afterDisp, ins[2]) or afterDisp
            assert(ftVst == fetchVst[pc + 1], 'v11 fallthrough fetchVst invariant violated at PC ' .. tostring(pc))
        end
        local rawTarget = rawBranchTargets[pc]
        if rawTarget ~= nil and rawTarget >= 1 and rawTarget <= nFinal then
            assert(blockVst[rawTarget] ~= nil and blockVst[rawTarget] == fetchVst[rawTarget],
                'v11 branch target fetchVst leader invariant violated at PC ' .. tostring(pc))
            local fixup = (op == OP_JMP and ins[3]) or (op == OP_FORLOOP and ins[5]) or ins[4]
            local expectedAfterBranch = branchPolyDeltas[pc]
                and bxor32(fetchVst[rawTarget], branchPolyDeltas[pc])
                or fetchVst[rawTarget]
            assert(bxor32(afterDisp, fixup) == expectedAfterBranch,
                'v11 branch fixup fetchVst invariant violated at PC ' .. tostring(pc))
        end
    end

    for i = 1, #proto.constants do
        if constVst[i] == nil then
            rngState = stepPrng32(rngState, vstMul, vstInc)
            constVst[i] = rngState
        end
    end

    proto.code = finalCode
    proto.blockVst = blockVst
    proto.fetchVst = fetchVst
    proto.vstMap = vstMap
    proto.constVst = constVst
    proto.polyglotCount = polyglotCount
    proto.polyglotTargets = polyglotCount
    return proto
end

local function obfuscateCFG(proto, compileOpts)
    if proto._v10Done then
        return proto
    end
    proto._v10Done = true
    scrambleCFG(proto)
    return assignRollingVst(proto, compileOpts)
end

local function tryFuseTriple(i1, i2, i3)
    local op1, op2, op3 = i1[1], i2[1], i3[1]
    if isControlFlow[op1] or isControlFlow[op2] or isControlFlow[op3] then
        return nil
    end
    if op1 == OP_LOAD and op3 == OP_CLEAR and i3[2] == i1[2] and i2[4] == i1[2]
        and i2[2] ~= i1[2] and i2[3] ~= i1[2] then
        if op2 == OP_ADD then
            return {OP_LOAD_ADD_CLR, i2[2], i2[3], i1[3], i1[2]}
        elseif op2 == OP_SUB then
            return {OP_LOAD_SUB_CLR, i2[2], i2[3], i1[3], i1[2]}
        elseif op2 == OP_MUL then
            return {OP_LOAD_MUL_CLR, i2[2], i2[3], i1[3], i1[2]}
        elseif op2 == OP_MOD then
            return {OP_LOAD_MOD_CLR, i2[2], i2[3], i1[3], i1[2]}
        end
    elseif op1 == OP_LOADI and op3 == OP_CLEAR and i3[2] == i1[2] and i2[4] == i1[2]
        and i2[2] ~= i1[2] and i2[3] ~= i1[2] then
        if op2 == OP_ADD then
            return {OP_ADDI_CLR, i2[2], i2[3], i1[3], i1[2]}
        elseif op2 == OP_SUB then
            return {OP_SUBI_CLR, i2[2], i2[3], i1[3], i1[2]}
        elseif op2 == OP_MUL then
            return {OP_MULI_CLR, i2[2], i2[3], i1[3], i1[2]}
        elseif op2 == OP_MOD then
            return {OP_MODI_CLR, i2[2], i2[3], i1[3], i1[2]}
        end
    end
    return nil
end

local function tryFusePair(i1, i2)
    local op1, op2 = i1[1], i2[1]
    if isControlFlow[op1] or isControlFlow[op2] then
        return nil
    end
    if op1 == OP_LOAD then
        if op2 == OP_GETTABLE and i2[4] == i1[2] then
            return {OP_LOAD_GETTABLE, i2[2], i2[3], i1[3], i1[2]}
        elseif op2 == OP_SETTABLE and i2[4] == i1[2] then
            return {OP_LOAD_SETTABLE, i2[2], i2[3], i1[3], i1[2]}
        elseif op2 == OP_ADD and i2[4] == i1[2] then
            return {OP_LOAD_ADD, i2[2], i2[3], i1[3], i1[2]}
        elseif op2 == OP_SUB and i2[4] == i1[2] then
            return {OP_LOAD_SUB, i2[2], i2[3], i1[3], i1[2]}
        elseif op2 == OP_MUL and i2[4] == i1[2] then
            return {OP_LOAD_MUL, i2[2], i2[3], i1[3], i1[2]}
        elseif op2 == OP_MOD and i2[4] == i1[2] then
            return {OP_LOAD_MOD, i2[2], i2[3], i1[3], i1[2]}
        elseif op2 == OP_LOAD then
            return {OP_LOAD_LOAD, i1[2], i1[3], i2[2], i2[3]}
        end
    elseif op1 == OP_LOADI then
        if op2 == OP_ADD and i2[4] == i1[2] then
            return {OP_ADDI, i2[2], i2[3], i1[3], i1[2]}
        elseif op2 == OP_SUB and i2[4] == i1[2] then
            return {OP_SUBI, i2[2], i2[3], i1[3], i1[2]}
        elseif op2 == OP_MUL and i2[4] == i1[2] then
            return {OP_MULI, i2[2], i2[3], i1[3], i1[2]}
        elseif op2 == OP_MOD and i2[4] == i1[2] then
            return {OP_MODI, i2[2], i2[3], i1[3], i1[2]}
        end
    elseif op1 == OP_MOVE then
        if op2 == OP_ADD and i2[4] == i1[2] and i2[3] ~= i1[2] then
            return {OP_MOVE_ADD, i1[2], i1[3], i2[2], i2[3]}
        elseif op2 == OP_MOVE then
            return {OP_MOVE_MOVE, i1[2], i1[3], i2[2], i2[3]}
        elseif op2 == OP_CLEAR then
            return {OP_MOVE_CLEAR, i1[2], i1[3], i2[2]}
        end
    elseif op1 == OP_GETUP then
        if op2 == OP_LOAD then
            return {OP_GETUP_LOAD, i1[2], i1[3], i2[2], i2[3]}
        end
    elseif op1 == OP_GLOBAL then
        if op2 == OP_MOVE then
            return {OP_GLOBAL_MOVE, i1[2], i1[3], i2[2], i2[3]}
        end
    end
    return nil
end

local function fuseSuperInstructions(proto, compileOpts)
    for _, child in ipairs(proto.children or {}) do
        fuseSuperInstructions(child, compileOpts)
    end

    local code = proto.code
    local count = #code
    if count >= 2 then
        local isBoundary = {[1] = true, [count + 1] = true}
        for pc = 1, count do
            local ins = code[pc]
            local op = ins[1]
            if op == OP_JMP then
                isBoundary[ins[2]] = true
                isBoundary[pc + 1] = true
            elseif op == OP_JFALSE or op == OP_JTRUE then
                isBoundary[ins[3]] = true
                isBoundary[pc + 1] = true
            elseif op == OP_FORLOOP then
                isBoundary[ins[4]] = true
                isBoundary[pc + 1] = true
            elseif isControlFlow[op] then
                isBoundary[pc + 1] = true
            end
        end

        local fusedCode = {}
        local oldToNew = {}
        local pc = 1
        while pc <= count do
            local newPc = #fusedCode + 1
            if pc + 1 < count and not isBoundary[pc + 1] and not isBoundary[pc + 2] then
                local fused3 = tryFuseTriple(code[pc], code[pc + 1], code[pc + 2])
                if fused3 then
                    fusedCode[newPc] = fused3
                    oldToNew[pc] = newPc
                    oldToNew[pc + 1] = newPc
                    oldToNew[pc + 2] = newPc
                    pc = pc + 3
                else
                    local fused2 = tryFusePair(code[pc], code[pc + 1])
                    if fused2 then
                        fusedCode[newPc] = fused2
                        oldToNew[pc] = newPc
                        oldToNew[pc + 1] = newPc
                        pc = pc + 2
                    else
                        fusedCode[newPc] = code[pc]
                        oldToNew[pc] = newPc
                        pc = pc + 1
                    end
                end
            elseif pc < count and not isBoundary[pc + 1] then
                local fused2 = tryFusePair(code[pc], code[pc + 1])
                if fused2 then
                    fusedCode[newPc] = fused2
                    oldToNew[pc] = newPc
                    oldToNew[pc + 1] = newPc
                    pc = pc + 2
                else
                    fusedCode[newPc] = code[pc]
                    oldToNew[pc] = newPc
                    pc = pc + 1
                end
            else
                fusedCode[newPc] = code[pc]
                oldToNew[pc] = newPc
                pc = pc + 1
            end
        end
        oldToNew[count + 1] = #fusedCode + 1

        for i = 1, #fusedCode do
            local ins = fusedCode[i]
            local op = ins[1]
            if op == OP_JMP then
                ins[2] = assert(oldToNew[ins[2]], 'Unmapped JMP target PC')
            elseif op == OP_JFALSE or op == OP_JTRUE then
                ins[3] = assert(oldToNew[ins[3]], 'Unmapped branch target PC')
            elseif op == OP_FORLOOP then
                ins[4] = assert(oldToNew[ins[4]], 'Unmapped FORLOOP target PC')
            end
        end

        proto.code = fusedCode
    end
    return obfuscateCFG(proto, compileOpts)
end

local function nodeHasMacroGlobal(fnNode)
    if not okVisit or not visitast then return false end
    local found = false
    visitast(fnNode, function(n)
        if n.kind == K.GlobalVariableExpression or n.kind == K.VariableExpression then
            local vname = n.scope and n.scope.variables and n.scope.variables[n.id]
            if vname == 'LPH_OBFUSCATED' or (vname and LPH_MACROS[vname]) then
                found = true
            end
        end
    end, nil)
    return found
end

local Compiler = {}
Compiler.__index = Compiler

function Compiler:new(analysis, node, parent, vmMode, isLuau)
    local mode = vmMode or 'normal'
    local isNoVirt = (mode == 'no_virtualize')
    local isJit = (mode == 'jit' or mode == 'jit_max' or isNoVirt)
    local isJitMax = (mode == 'jit_max' or isNoVirt)
    local proto = {
        code = {}, constants = {}, children = {}, captures = {},
        params = {}, vararg = node.kind == 'TopNode', maxRegister = 0,
        vmMode = mode,
        noVirtualize = isNoVirt,
        jit = isJit,
        jitMax = isJitMax,
    }
    local rootProto = parent and parent.rootProto or proto
    if not parent then
        rootProto.nativeSources = {}
    end
    local effIsLuau = (isLuau ~= nil) and isLuau or (parent and parent.isLuau) or false
    local compiler = setmetatable({
        analysis = analysis, owner = node.body.scope, parent = parent,
        proto = proto,
        rootProto = rootProto,
        isLuau = effIsLuau,
        locals = {}, upvalues = {}, constantIds = {}, registers = {}, freeRegisters = {},
        scopeStack = {}, loops = {},
    }, self)
    for _, arg in ipairs(node.args or {}) do
        if arg.kind == 'VarargExpression' then
            compiler.proto.vararg = true
        else
            compiler.proto.params[#compiler.proto.params + 1] = {
                compiler:localRegister(arg.scope, arg.id),
                compiler:isCaptured(arg.scope, arg.id),
            }
        end
    end
    return compiler
end

function Compiler:lphMacroMode(callNode)
    if not callNode or callNode.kind ~= K.FunctionCallExpression then
        return nil
    end
    if not callNode.args or #callNode.args ~= 1 then
        return nil
    end
    local b = callNode.base
    if not b or (b.kind ~= K.GlobalVariableExpression and b.kind ~= K.VariableExpression) then
        return nil
    end
    local vname = b.scope and b.scope.variables and b.scope.variables[b.id]
    return vname and LPH_MACROS[vname] or nil
end

function Compiler:tryBorrowLocal(node)
    if node and node.kind == K.VariableExpression and node.scope and not node.scope.isGlobal then
        if self.analysis.owners[node.scope] == self.owner and not self:isCaptured(node.scope, node.id) then
            return self:localRegister(node.scope, node.id)
        end
    end
    return nil
end

function Compiler:emit(op, ...)
    local id = opcodes[op] or SUPER[op]
    assert(id, 'Unknown VM instruction: ' .. tostring(op))
    local code = self.proto.code
    code[#code + 1] = {id, ...}
    return #code
end

function Compiler:position()
    return #self.proto.code + 1
end

function Compiler:patch(index, operand, value)
    self.proto.code[index][operand + 1] = value
end

function Compiler:alloc()
    local register = table.remove(self.freeRegisters)
    if not register then
        register = self.proto.maxRegister + 1
        self.proto.maxRegister = register
    end
    assert(not self.registers[register], 'Register already allocated')
    self.registers[register] = 'temporary'
    return register
end

function Compiler:allocConsecutive(count)
    local freeSet = {}
    for _, r in ipairs(self.freeRegisters) do freeSet[r] = true end
    local bestBase = nil
    for r in pairs(freeSet) do
        local ok = true
        for k = 1, count - 1 do
            if not freeSet[r + k] then ok = false; break end
        end
        if ok and (bestBase == nil or r < bestBase) then
            bestBase = r
        end
    end
    if bestBase then
        local newFree = {}
        for _, r in ipairs(self.freeRegisters) do
            if r < bestBase or r >= bestBase + count then
                newFree[#newFree + 1] = r
            end
        end
        self.freeRegisters = newFree
        for k = 0, count - 1 do
            assert(not self.registers[bestBase + k], 'Register already allocated')
            self.registers[bestBase + k] = 'temporary'
        end
        return bestBase
    end
    local base = self.proto.maxRegister + 1
    self.proto.maxRegister = base + count - 1
    for k = 0, count - 1 do
        assert(not self.registers[base + k], 'Register already allocated')
        self.registers[base + k] = 'temporary'
    end
    return base
end

function Compiler:free(register)
    assert(self.registers[register] == 'temporary', 'Cannot release register ' .. tostring(register))
    self:emit('CLEAR', register)
    self.registers[register] = nil
    self.freeRegisters[#self.freeRegisters + 1] = register
end

function Compiler:localRegister(scope, id)
    assert(self.analysis.owners[scope] == self.owner, 'Local belongs to another function')
    self.locals[scope] = self.locals[scope] or {}
    if not self.locals[scope][id] then
        local register = self:alloc()
        self.registers[register] = 'local'
        self.locals[scope][id] = register
    end
    return self.locals[scope][id]
end

function Compiler:isCaptured(scope, id)
    return not not (self.analysis.captured[scope] and self.analysis.captured[scope][id])
end

function Compiler:constant(value)
    assert(value ~= nil, 'Nil is represented by its own instruction')
    local ids = self.constantIds[type(value)]
    if not ids then ids = {}; self.constantIds[type(value)] = ids end
    local key = value
    if type(value) == 'number' and value == 0 then
        key = 1 / value < 0 and 'negative-zero' or 'positive-zero'
    end
    if value == value and ids[key] then return ids[key] end
    local index = #self.proto.constants + 1
    self.proto.constants[index] = value
    if value == value then ids[key] = index end
    return index
end

function Compiler:load(value)
    local register = self:alloc()
    if value == nil then self:emit('NIL', register)
    elseif type(value) == 'number' and value == 0 and 1 / value < 0 then
        self:emit('LOAD', register, self:constant(0))
        self:emit('NEG', register, register)
    elseif type(value) == 'number' and value == math.floor(value) and value >= 0 and value <= 1073741823 then
        self:emit('LOADI', register, value)
    else self:emit('LOAD', register, self:constant(value)) end
    return register
end

function Compiler:capture(scope, id)
    self.upvalues[scope] = self.upvalues[scope] or {}
    local index = self.upvalues[scope][id]
    if index then return index end
    assert(self.parent, 'Unresolved root upvalue')
    local description
    if self.analysis.owners[scope] == self.parent.owner then
        assert(self:isCaptured(scope, id), 'Captured local missing analysis')
        description = {0, self.parent:localRegister(scope, id)}
    else
        description = {1, self.parent:capture(scope, id)}
    end
    index = #self.proto.captures + 1
    self.proto.captures[index] = description
    self.upvalues[scope][id] = index
    return index
end

function Compiler:readVariable(scope, id)
    if scope.isGlobal and scope.variables[id] == 'LPH_OBFUSCATED' then
        return self:load(true)
    end
    local register = self:alloc()
    if scope.isGlobal then
        self:emit('GLOBAL', register, self:constant(scope.variables[id]))
    elseif self.analysis.owners[scope] == self.owner then
        self:emit(self:isCaptured(scope, id) and 'GETCELL' or 'MOVE',
            register, self:localRegister(scope, id))
    else self:emit('GETUP', register, self:capture(scope, id)) end
    return register
end

function Compiler:writeVariable(scope, id, source)
    if scope.isGlobal then
        self:emit('SETGLOBAL', self:constant(scope.variables[id]), source)
    elseif self.analysis.owners[scope] == self.owner then
        self:emit(self:isCaptured(scope, id) and 'SETCELL' or 'MOVE',
            self:localRegister(scope, id), source)
    else self:emit('SETUP', self:capture(scope, id), source) end
end

function Compiler:initVariable(scope, id, source)
    self:emit(self:isCaptured(scope, id) and 'CELL' or 'MOVE',
        self:localRegister(scope, id), source or 0)
end

function Compiler:finish(node)
    self:block(node.body)
    self:emit('RETURN0')
    return self.proto
end

function Compiler:functionLiteral(node, vmMode)
    local inheritMode = vmMode
    if not inheritMode and self.proto.jitMax then
        inheritMode = self.proto.noVirtualize and 'no_virtualize' or 'jit_max'
    end
    local child = Compiler:new(self.analysis, node, self, inheritMode, self.isLuau)
    local proto = child:finish(node)
    if proto.noVirtualize and #proto.captures == 0 and okUnparser and Unparser and not nodeHasMacroGlobal(node) then
        local luaVer = self.isLuau and 'LuaU' or 'Lua51'
        local okSrc, rawExpr = pcall(function()
            local s = Unparser:new({ LuaVersion = luaVer, PrettyPrint = false }):unparseExpression(node, 0)
            local flat = s:gsub('[\r\n]+', ' ')
            if okParser and Parser then
                Parser:new({ LuaVersion = luaVer }):parse('return ' .. flat, 'nv_check')
            end
            return flat
        end)
        if okSrc and type(rawExpr) == 'string' and #rawExpr > 0 then
            local rp = self.rootProto or self.proto
            rp.nativeSources = rp.nativeSources or {}
            local nid = #rp.nativeSources + 1
            rp.nativeSources[nid] = rawExpr
            proto.nativeId = nid
            proto.nativeSource = rawExpr
        end
    end
    local children = self.proto.children
    children[#children + 1] = proto
    local register = self:alloc()
    self:emit('CLOSURE', register, #children)
    return register
end

function Compiler:compile(ast, compileOpts)
    local isLuau = compileOpts and compileOpts.is_luau or false
    local compiler = Compiler:new(analyze(ast), ast, nil, nil, isLuau)
    local optimized = optimize(compiler:finish(ast))
    return fuseSuperInstructions(optimized, compileOpts)
end

require('prometheus.vm.expressions')(Compiler)
require('prometheus.vm.statements')(Compiler)
return Compiler
