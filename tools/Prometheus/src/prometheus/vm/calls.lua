-- Common calls and returns pass fixed value lists directly through native Lua,
-- borrowing uncaptured local registers directly to avoid temp MOVE/CLEAR churn.
local Kind = require('prometheus.ast').AstKind
local unpackValues = unpack or table.unpack

return function(Compiler, packList, expandable)
    function Compiler:call(node, count, tail, targetReg)
        local macroMode = self:lphMacroMode(node)
        if macroMode then
            local arg1 = node.args and node.args[1]
            if tail then
                if arg1 and arg1.kind == Kind.FunctionLiteralExpression then
                    local reg = self:functionLiteral(arg1, macroMode)
                    self:emit('RETURN1', reg)
                    self:free(reg)
                    return {}
                end
                if self:fixedReturn({arg1}) then return {} end
                local vals = self:list({arg1}, nil)
                self:emit('RETURN', vals[1])
                for _, r in ipairs(vals) do self:free(r) end
                return {}
            end
            if arg1 and arg1.kind == Kind.FunctionLiteralExpression then
                if count == 0 then
                    return {}
                end
                local reg = self:functionLiteral(arg1, macroMode)
                if count == 1 then
                    if targetReg then
                        if reg ~= targetReg then
                            self:emit('MOVE', targetReg, reg)
                        end
                        self:free(reg)
                        return {targetReg}
                    end
                    return {reg}
                end
                if count == -1 then
                    local tuple = self:alloc()
                    self:emit('ARGS', tuple, {reg}, 0)
                    self:free(reg)
                    return {tuple}
                end
                local results = {reg}
                while #results < count do
                    local nilReg = self:alloc(); self:emit('NIL', nilReg)
                    results[#results + 1] = nilReg
                end
                return results
            end
            local res = self:expression(arg1, count)
            if count == 1 and targetReg then
                if res[1] ~= targetReg then
                    self:emit('MOVE', targetReg, res[1])
                end
                self:free(res[1])
                return {targetReg}
            end
            return res
        end

        local fn, fnBorrow, prefix
        if node.kind == Kind.PassSelfFunctionCallExpression then
            local object = self:expression(node.base, 1)[1]
            local key = self:load(node.passSelfFunctionName)
            fn = self:alloc(); self:emit('GETTABLE', fn, object, key)
            self:free(key)
            prefix = {object}
        else
            fnBorrow = self:tryBorrowLocal(node.base)
            fn = fnBorrow or self:expression(node.base, 1)[1]
        end

        local arity = #node.args + (prefix and 1 or 0)
        local fixed = arity <= 3 and not expandable(node.args[#node.args])
        local args, registers, borrowed
        if fixed then
            registers = prefix or {}
            borrowed = {}
            for _, argument in ipairs(node.args) do
                local bReg = self:tryBorrowLocal(argument)
                if bReg then
                    registers[#registers + 1] = bReg
                    borrowed[#registers] = true
                else
                    registers[#registers + 1] = self:expression(argument, 1)[1]
                end
            end
            args = (arity == 0) and 0 or registers
        else
            args = packList(self, node.args, prefix)
        end
        local function releaseArguments()
            if fixed then
                for idx = 1, #registers do
                    if not borrowed[idx] then self:free(registers[idx]) end
                end
            else
                self:free(args)
            end
            if not fnBorrow then self:free(fn) end
        end
        if tail then
            self:emit(fixed and ('TAILCALL' .. arity) or 'TAILCALL', fn, args)
            releaseArguments()
            return {}
        end
        local mode = count == 0 and 0 or (count == 1 and 1 or -1)
        local result = (count == 1 and targetReg) or (count ~= 0 and self:alloc() or 0)
        self:emit(fixed and ('CALL' .. arity) or 'CALL', result, fn, args, mode)
        releaseArguments()
        if count == 0 then return {} end
        if count == -1 or count == 1 then return {result} end
        local results = {}
        for i = 1, count do
            results[i] = self:alloc(); self:emit('TAKE', results[i], result, i)
        end
        self:free(result)
        return results
    end

    function Compiler:fixedReturn(expressions)
        if #expressions > 3 or expandable(expressions[#expressions]) then return false end
        if #expressions == 0 then
            self:emit('RETURN0')
            return true
        end
        local registers, borrowed = {}, {}
        for i = 1, #expressions do
            local bReg = self:tryBorrowLocal(expressions[i])
            if bReg then
                registers[i] = bReg
                borrowed[i] = true
            else
                registers[i] = self:expression(expressions[i], 1)[1]
            end
        end
        self:emit('RETURN' .. #registers, unpackValues(registers))
        for i = 1, #registers do
            if not borrowed[i] then self:free(registers[i]) end
        end
        return true
    end
end
