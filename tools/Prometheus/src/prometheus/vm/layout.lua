-- v10.0 Per-build opcode permutation, per-opcode operand permutations,
-- 9 unified structural _hmode clusters, 16 jump-safe super-instructions,
-- 5-way polymorphic MBA leaf assignments, polymorphic prototype field layouts (9..11 slots), and decoys.
-- Compiler IR stays semantic.
local opcodes = require('prometheus.vm.opcodes')
local shuffle = require('prometheus.util').shuffle

local realFields = {
    'code',
    'constants',
    'captures',
    'params',
    'vararg',
    'maxRegister',
    'children',
    'pseed',
}

local superNames = {
    'LOAD_GETTABLE',
    'LOAD_SETTABLE',
    'LOAD_LOAD',
    'MOVE_MOVE',
    'MOVE_CLEAR',
    'GETUP_LOAD',
    'GLOBAL_MOVE',
    'MOVE_ADD',
    'LOAD_ADD',
    'LOAD_SUB',
    'LOAD_MUL',
    'LOAD_MOD',
    'LOAD_ADD_CLR',
    'LOAD_SUB_CLR',
    'LOAD_MUL_CLR',
    'LOAD_MOD_CLR',
    'ADDI',
    'SUBI',
    'MULI',
    'MODI',
    'ADDI_CLR',
    'SUBI_CLR',
    'MULI_CLR',
    'MODI_CLR',
}

-- 9 unified structural & operator clusters (47 base opcodes with AST-identical leaves)
local clusterDefs = {
    bin   = {'ADD', 'SUB', 'MUL', 'DIV', 'IDIV', 'MOD', 'POW', 'CONCAT'},
    rel   = {'LT', 'LE', 'GT', 'GE', 'EQ', 'NE'},
    una   = {'NOT', 'NEG', 'LEN'},
    rd    = {'LOAD', 'LOADI', 'GLOBAL', 'GETUP', 'GETTABLE', 'GETCELL', 'MOVE', 'RSEED'},
    wr    = {'SETGLOBAL', 'SETUP', 'SETTABLE', 'SETCELL', 'TABLE'},
    br    = {'JMP', 'JTRUE', 'JFALSE'},
    call  = {'CALL', 'CALL0', 'CALL1', 'CALL2', 'CALL3'},
    tcall = {'TAILCALL', 'TAILCALL0', 'TAILCALL1', 'TAILCALL2', 'TAILCALL3'},
    ret   = {'RETURN', 'RETURN0', 'RETURN1', 'RETURN2', 'RETURN3'},
}

local maxBaseId = 0
for _, id in pairs(opcodes) do
    if id > maxBaseId then maxBaseId = id end
end

local superOpcodes = {}
for idx, name in ipairs(superNames) do
    superOpcodes[name] = maxBaseId + idx
end

local NUM_DECOY_VARIANTS = 12
local NUM_FORMAT_GROUPS = 4
local NUM_MBA_VARIANTS = 5

local function allSlotPermutations()
    local base = {2, 3, 4, 5}
    local out = {}
    local function permute(k)
        if k == 4 then
            out[#out + 1] = {base[1], base[2], base[3], base[4]}
            return
        end
        for i = k, 4 do
            base[k], base[i] = base[i], base[k]
            permute(k + 1)
            base[k], base[i] = base[i], base[k]
        end
    end
    permute(1)
    return out
end

local Layout = {
    SUPER_NAMES = superNames,
    SUPER_OPCODES = superOpcodes,
    CLUSTER_DEFS = clusterDefs,
    NUM_DECOY_VARIANTS = NUM_DECOY_VARIANTS,
    NUM_MBA_VARIANTS = NUM_MBA_VARIANTS,
}
Layout.__index = Layout

function Layout.new(seed, opts)
    if seed ~= nil then
        math.randomseed(seed)
    end
    -- Discard initial low-entropy MSVCRT rand() draws after math.randomseed on Windows.
    for _ = 1, 8 do math.random() end

    local entries = {}
    for name, id in pairs(opcodes) do
        entries[#entries + 1] = {name = name, id = id, kind = 'base'}
    end
    for _, name in ipairs(superNames) do
        entries[#entries + 1] = {name = name, id = superOpcodes[name], kind = 'super'}
    end
    table.sort(entries, function(left, right) return left.id < right.id end)

    -- Allocate 4..6 per-build decoy opcodes with distinct handler variants.
    local decoyCount = math.random(4, 6)
    local variantPool = {}
    for v = 1, NUM_DECOY_VARIANTS do variantPool[v] = v end
    shuffle(variantPool)

    local decoySpecs = {}
    for d = 1, decoyCount do
        local dName = 'DECOY_' .. tostring(d)
        decoySpecs[dName] = variantPool[d]
        entries[#entries + 1] = {name = dName, id = nil, kind = 'decoy'}
    end

    -- Shuffle entry assignment order and draw distinct opcode IDs in 1..250.
    shuffle(entries)
    local idPool = {}
    for codeId = 1, 250 do idPool[codeId] = codeId end
    shuffle(idPool)

    -- Select 4 pairwise-distinct permutations of operand slots {2, 3, 4, 5}.
    local perms24 = shuffle(allSlotPermutations())
    local formatPerms = {}
    for g = 1, NUM_FORMAT_GROUPS do
        local p = perms24[g]
        formatPerms[g] = {p[1], p[2], p[3], p[4]}
    end

    -- Assign 5-way polymorphic MBA unmasking variants per cluster (preserving 100% AST-identical cluster leaves)
    -- and across standalone/super/decoy leaves so all 5 MBA forms appear in every build.
    local mbaPool = {1, 2, 3, 4, 5}
    shuffle(mbaPool)
    local clusterOrder = {'bin', 'rel', 'una', 'rd', 'wr', 'br', 'call', 'tcall', 'ret'}
    local clusterMba = {}
    local opCluster = {}
    for idx, cname in ipairs(clusterOrder) do
        local mbaVar = mbaPool[((idx - 1) % NUM_MBA_VARIANTS) + 1]
        clusterMba[cname] = mbaVar
        for _, opName in ipairs(clusterDefs[cname]) do
            opCluster[opName] = cname
        end
    end

    local layout = setmetatable({
        opcodes = {},
        ids = {},
        names = {},
        operands = {formatPerms[1][1], formatPerms[1][2], formatPerms[1][3], formatPerms[1][4]},
        formatPerms = formatPerms,
        opcodeFormatGroup = {},
        opcodeOperands = {},
        operandsBySemantic = {},
        operandsById = {},
        superOpcodes = superOpcodes,
        decoys = {},
        decoySpecs = decoySpecs,
        decoyCount = decoyCount,
        clusters = {},
        hmodeById = {},
        clusterMba = clusterMba,
        opcodeMba = {},
    }, Layout)

    local nonClusterIdx = 0
    for i, entry in ipairs(entries) do
        local assignedId = idPool[i]
        local fmtGroup = ((i - 1) % NUM_FORMAT_GROUPS) + 1
        local p = formatPerms[fmtGroup]
        local permCopy = {p[1], p[2], p[3], p[4]}

        layout.opcodes[entry.name] = assignedId
        layout.names[assignedId] = entry.name
        layout.opcodeFormatGroup[entry.name] = fmtGroup
        layout.opcodeOperands[entry.name] = permCopy
        layout.operandsById[assignedId] = permCopy

        local cname = opCluster[entry.name]
        if cname then
            layout.opcodeMba[entry.name] = clusterMba[cname]
        else
            nonClusterIdx = nonClusterIdx + 1
            layout.opcodeMba[entry.name] = mbaPool[((nonClusterIdx - 1) % NUM_MBA_VARIANTS) + 1]
        end

        if entry.id ~= nil then
            layout.ids[entry.id] = assignedId
            layout.operandsBySemantic[entry.id] = permCopy
        else
            layout.decoys[entry.name] = assignedId
        end
    end

    -- Assign per-build non-sequential shuffled byte sub-mode codes (11..249) for each of the 9 unified clusters.
    local byteModePool = {}
    for b = 11, 249 do byteModePool[#byteModePool + 1] = b end
    for _, cname in ipairs(clusterOrder) do
        local ops = clusterDefs[cname]
        shuffle(byteModePool)
        local cmap = {}
        for idx, opName in ipairs(ops) do
            local mcode = byteModePool[idx]
            cmap[opName] = mcode
            local opId = layout.opcodes[opName]
            if opId then
                layout.hmodeById[opId] = mcode
            end
        end
        layout.clusters[cname] = cmap
    end

    -- Populate ALL remaining 0..255 slots in hmodeById so `_hm_enc` is 100% dense (zero active-opcode table leak).
    for slotId = 0, 255 do
        if layout.hmodeById[slotId] == nil then
            layout.hmodeById[slotId] = math.random(11, 249)
        end
    end

    -- Polymorphic prototype table shape (8 real fields + 1..3 randomized dummy fields = 9..11 slots).
    local minDummies = (opts and opts.min_dummy_fields) or 1
    if minDummies > 3 then minDummies = 3 end
    local dummyCount = math.random(minDummies, 3)
    local totalSlots = #realFields + dummyCount
    local fieldSlots = {}
    for s = 1, totalSlots do fieldSlots[s] = s end
    shuffle(fieldSlots)

    layout.fields = {}
    for idx, name in ipairs(realFields) do
        layout.fields[name] = fieldSlots[idx]
    end
    layout.dummyFields = {}
    local dummyKindPool = {'num', 'bool', 'tbl', 'fn'}
    for d = 1, dummyCount do
        layout.dummyFields[d] = {
            slot = fieldSlots[#realFields + d],
            kind = dummyKindPool[math.random(1, #dummyKindPool)],
        }
    end
    layout.protoFieldCount = totalSlots

    -- Packed vararg/return tuples use dense [0] = count, 1..count = values.
    layout.countKey = 0
    return layout
end

function Layout:encode(instruction)
    local semId = instruction[1]
    local opId = self.ids[semId] or semId
    local perm = self.operandsBySemantic[semId] or self.operandsById[opId] or self.operands
    local encoded = {opId}
    local length = 1
    for operand = 2, #instruction do
        local value = instruction[operand]
        if value ~= nil then
            local slot = assert(perm[operand - 1], 'Missing VM operand slot')
            encoded[slot] = value
            if slot > length then length = slot end
        end
    end
    return encoded, length
end

return Layout
