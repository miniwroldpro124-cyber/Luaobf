-- Lower scoped AST nodes into function prototypes containing semantic instructions,
-- then apply basic-block peephole optimization and jump-safe super-instruction fusion.
local analyze = require('prometheus.vm.analysis')
local opcodes = require('prometheus.vm.opcodes')
local optimize = require('prometheus.vm.optimize')
local Layout = require('prometheus.vm.layout')

local SUPER = Layout.SUPER_OPCODES

local OP_LOAD = opcodes.LOAD
local OP_MOVE = opcodes.MOVE
local OP_CLEAR = opcodes.CLEAR
local OP_GETUP = opcodes.GETUP
local OP_GLOBAL = opcodes.GLOBAL
local OP_GETTABLE = opcodes.GETTABLE
local OP_SETTABLE = opcodes.SETTABLE
local OP_JMP = opcodes.JMP
local OP_JFALSE = opcodes.JFALSE
local OP_JTRUE = opcodes.JTRUE

local OP_LOAD_GETTABLE = SUPER.LOAD_GETTABLE
local OP_LOAD_SETTABLE = SUPER.LOAD_SETTABLE
local OP_LOAD_LOAD = SUPER.LOAD_LOAD
local OP_MOVE_MOVE = SUPER.MOVE_MOVE
local OP_MOVE_CLEAR = SUPER.MOVE_CLEAR
local OP_GETUP_LOAD = SUPER.GETUP_LOAD
local OP_GLOBAL_MOVE = SUPER.GLOBAL_MOVE

local isControlFlow = {
    [OP_JMP] = true,
    [OP_JFALSE] = true,
    [OP_JTRUE] = true,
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

local function tryFusePair(i1, i2)
    local op1, op2 = i1[1], i2[1]
    if isControlFlow[op1] or isControlFlow[op2] then
        return nil
    end
    if op1 == OP_LOAD then
        if op2 == OP_GETTABLE and i2[4] == i1[2] then
            -- R[d] = K(c); R[a] = R[b][R[d]]
            return {OP_LOAD_GETTABLE, i2[2], i2[3], i1[3], i1[2]}
        elseif op2 == OP_SETTABLE and i2[4] == i1[2] then
            -- R[d] = K(c); R[a][R[b]] = R[d]
            return {OP_LOAD_SETTABLE, i2[2], i2[3], i1[3], i1[2]}
        elseif op2 == OP_LOAD then
            -- R[a] = K(b); R[c] = K(d)
            return {OP_LOAD_LOAD, i1[2], i1[3], i2[2], i2[3]}
        end
    elseif op1 == OP_MOVE then
        if op2 == OP_MOVE then
            -- R[a] = R[b]; R[c] = R[d]
            return {OP_MOVE_MOVE, i1[2], i1[3], i2[2], i2[3]}
        elseif op2 == OP_CLEAR then
            -- R[a] = R[b]; R[c] = nil
            return {OP_MOVE_CLEAR, i1[2], i1[3], i2[2]}
        end
    elseif op1 == OP_GETUP then
        if op2 == OP_LOAD then
            -- R[a] = U[b][1]; R[c] = K(d)
            return {OP_GETUP_LOAD, i1[2], i1[3], i2[2], i2[3]}
        end
    elseif op1 == OP_GLOBAL then
        if op2 == OP_MOVE then
            -- R[a] = Env[K(b)]; R[c] = R[d]
            return {OP_GLOBAL_MOVE, i1[2], i1[3], i2[2], i2[3]}
        end
    end
    return nil
end

local function fuseSuperInstructions(proto)
    for _, child in ipairs(proto.children or {}) do
        fuseSuperInstructions(child)
    end

    local code = proto.code
    local count = #code
    if count < 2 then
        return proto
    end

    -- Collect every branch/jump target PC and basic-block boundary before fusing.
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
        elseif isControlFlow[op] then
            isBoundary[pc + 1] = true
        end
    end

    local fusedCode = {}
    local oldToNew = {}
    local pc = 1
    while pc <= count do
        local newPc = #fusedCode + 1
        if pc < count and not isBoundary[pc + 1] then
            local fused = tryFusePair(code[pc], code[pc + 1])
            if fused then
                fusedCode[newPc] = fused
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

    -- Remap all jump and conditional branch target PCs after compaction.
    for i = 1, #fusedCode do
        local ins = fusedCode[i]
        local op = ins[1]
        if op == OP_JMP then
            ins[2] = assert(oldToNew[ins[2]], 'Unmapped JMP target PC')
        elseif op == OP_JFALSE or op == OP_JTRUE then
            ins[3] = assert(oldToNew[ins[3]], 'Unmapped branch target PC')
        end
    end

    proto.code = fusedCode
    return proto
end

local Compiler = {}
Compiler.__index = Compiler

function Compiler:new(analysis, node, parent)
    local compiler = setmetatable({
        analysis = analysis, owner = node.body.scope, parent = parent,
        proto = {code = {}, constants = {}, children = {}, captures = {},
            params = {}, vararg = node.kind == 'TopNode', maxRegister = 0},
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
    -- NaN cannot be a table key; signed zero must not collapse into positive zero.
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
        -- Lua 5.1 merges signed-zero literals in one native function's constants.
        -- Materialize the sign with a VM operation so it cannot be lost in emitted data.
        self:emit('LOAD', register, self:constant(0))
        self:emit('NEG', register, register)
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

function Compiler:functionLiteral(node)
    local child = Compiler:new(self.analysis, node, self)
    local proto = child:finish(node)
    local children = self.proto.children
    children[#children + 1] = proto
    local register = self:alloc()
    self:emit('CLOSURE', register, #children)
    return register
end

function Compiler:compile(ast)
    local compiler = Compiler:new(analyze(ast), ast)
    local optimized = optimize(compiler:finish(ast))
    return fuseSuperInstructions(optimized)
end

require('prometheus.vm.expressions')(Compiler)
require('prometheus.vm.statements')(Compiler)
return Compiler
