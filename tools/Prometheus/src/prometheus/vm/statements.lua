local Ast = require("prometheus.ast")
local K = Ast.AstKind

local function emitList(self, expressions, count)
	return self:list(expressions or {}, count)
end

local function release(self, regs)
	for _, reg in ipairs(regs or {}) do self:free(reg) end
end

local function emitWriteIndex(self, base, key, value)
	self:emit("SETTABLE", base, key, value)
end

return function(Compiler)
	function Compiler:cleanup(scope)
		if not scope or scope.isGlobal then return end
		for id = 1, #scope.variables do
			if scope.variables[id] then self:emit("CLEAR", self:localRegister(scope, id)) end
		end
	end

	function Compiler:cleanupTo(scopeDepth)
		for i = #self.scopeStack, scopeDepth + 1, -1 do
			self:cleanup(self.scopeStack[i])
		end
	end

	function Compiler:block(block, doCleanup)
		local scope = block.scope
		table.insert(self.scopeStack, scope)
		for _, statement in ipairs(block.statements) do self:statement(statement) end
		if doCleanup ~= false then self:cleanup(scope) end
		self.scopeStack[#self.scopeStack] = nil
	end

	local function loopFor(self, node)
		for i = #self.loops, 1, -1 do
			if self.loops[i].node == node then return self.loops[i] end
		end
		error("loop statement is not active")
	end

	local function loopRecord(self, node, continueDepth)
		local record = {
			node = node,
			scopeDepth = #self.scopeStack,
			continueDepth = continueDepth or #self.scopeStack,
			breaks = {},
			continues = {},
		}
		table.insert(self.loops, record)
		return record
	end

	local function finishLoop(self, record, breakTarget, continueTarget)
		for _, jump in ipairs(record.breaks) do self:patch(jump, 1, breakTarget) end
		for _, jump in ipairs(record.continues) do self:patch(jump, 1, continueTarget) end
		self.loops[#self.loops] = nil
	end

	local function compileIf(self, node)
		local done = {}
		local branches = {{condition = node.condition, body = node.body}}
		for _, branch in ipairs(node.elseifs or {}) do branches[#branches + 1] = branch end
		for _, branch in ipairs(branches) do
			local condition = self:expression(branch.condition, 1)[1]
			local skip = self:emit("JFALSE", condition, 0)
			self:free(condition)
			self:block(branch.body, true)
			done[#done + 1] = self:emit("JMP", 0)
			self:patch(skip, 2, self:position())
		end
		if node.elsebody then self:block(node.elsebody, true) end
		local endPos = self:position()
		for _, jump in ipairs(done) do self:patch(jump, 1, endPos) end
	end

	local function compileWhile(self, node)
		local record = loopRecord(self, node)
		local check = self:position()
		local condition = self:expression(node.condition, 1)[1]
		local exit = self:emit("JFALSE", condition, 0)
		self:block(node.body, true)
		local continueTarget = self:position()
		self:emit("JMP", check)
		local clearPos = self:position()
		self:patch(exit, 2, clearPos)
		finishLoop(self, record, clearPos, continueTarget)
		self:free(condition)
	end

	local function compileRepeat(self, node)
		local record = loopRecord(self, node, #self.scopeStack + 1)
		record.bodyScope = node.body.scope
		local start = self:position()
		self:block(node.body, false)
		local conditionPos = self:position()
		local condition = self:expression(node.condition, 1)[1]
		local leave = self:emit("JTRUE", condition, 0)
		self:free(condition)
		self:cleanup(node.body.scope)
		self:emit("JMP", start)
		local cleanupExit = self:position()
		self:patch(leave, 2, cleanupExit)
		self:cleanup(node.body.scope)
		local endPos = self:position()
		finishLoop(self, record, endPos, conditionPos)
	end

	local function compileNumericFor(self, node)
		local initVals = emitList(self, {node.initialValue, node.finalValue, node.incrementBy}, 3)
		local c1 = self:allocConsecutive(3)
		local c2, c3 = c1 + 1, c1 + 2
		self:emit("MOVE", c1, initVals[1])
		self:emit("MOVE", c2, initVals[2])
		self:emit("MOVE", c3, initVals[3])
		release(self, initVals)

		self:emit("FORPREP", c1, c2, c3)
		local ok = self:alloc()
		self:emit("FORCHECK", ok, c1, c2, c3)
		local exit = self:emit("JFALSE", ok, 0)
		self:free(ok)

		local isCap = self:isCaptured(node.scope, node.id)
		local loopVarReg = self:localRegister(node.scope, node.id)
		if not isCap then
			self:emit("MOVE", loopVarReg, c1)
		end

		local record = loopRecord(self, node)
		local bodyStart = self:position()
		if isCap then
			self:emit("CELL", loopVarReg, c1)
		end
		self:block(node.body, true)
		local advance = self:position()
		self:emit("FORLOOP", c1, isCap and 0 or loopVarReg, bodyStart, 0)
		local endPos = self:position()
		self:patch(exit, 2, endPos)
		finishLoop(self, record, endPos, advance)
		self:emit("CLEAR", loopVarReg)
		self:free(c3)
		self:free(c2)
		self:free(c1)
	end

	local function compileGenericFor(self, node)
		local values = emitList(self, node.expressions, 3)
		local iterator, state, control = values[1], values[2], values[3]
		local record = loopRecord(self, node)
		local check = self:position()
		local results = self:alloc()
		self:emit("CALL2", results, iterator, {state, control}, -1)
		local first = self:alloc()
		self:emit("TAKE", first, results, 1)
		local nilreg, ended = self:alloc(), self:alloc()
		local iterationTemps = {results, first, nilreg, ended}
		self:emit("NIL", nilreg)
		self:emit("EQ", ended, first, nilreg)
		local exit = self:emit("JTRUE", ended, 0)
		self:emit("MOVE", control, first)
		for i, id in ipairs(node.ids) do
			local value = self:alloc()
			self:emit("TAKE", value, results, i)
			self:initVariable(node.scope, id, value)
			iterationTemps[#iterationTemps + 1] = value
		end
		for _, reg in ipairs(iterationTemps) do self:emit("CLEAR", reg) end
		self:block(node.body, true)
		local continueTarget = self:position()
		self:emit("JMP", check)
		local endPos = self:position()
		self:patch(exit, 2, endPos)
		finishLoop(self, record, endPos, continueTarget)
		release(self, iterationTemps)
		release(self, values)
	end

	local function assignmentTarget(self, target)
		if target.kind == K.AssignmentVariable or target.kind == K.AssignmentGlobalVariable then
			return {scope = target.scope, id = target.id}
		end
		if target.kind == K.AssignmentIndexing then
			local bBorrow = self:tryBorrowLocal(target.base)
			local base = bBorrow or self:expression(target.base, 1)[1]
			local kBorrow = self:tryBorrowLocal(target.index)
			local key = kBorrow or self:expression(target.index, 1)[1]
			return {base = base, key = key, baseBorrowed = not not bBorrow, keyBorrowed = not not kBorrow}
		end
		error("invalid assignment target: " .. tostring(target.kind))
	end

	local function storeTarget(self, target, value)
		if target.scope then self:writeVariable(target.scope, target.id, value)
		else emitWriteIndex(self, target.base, target.key, value) end
	end

	local function freeTargetTemps(self, target)
		if target.base then
			if not target.keyBorrowed then self:free(target.key) end
			if not target.baseBorrowed then self:free(target.base) end
		end
	end

	local function compileAssignment(self, node)
		if #node.lhs == 1 and node.rhs and #node.rhs == 1 then
			local lhs = node.lhs[1]
			local rhs = node.rhs[1]
			if lhs.kind == K.AssignmentVariable and lhs.scope and not lhs.scope.isGlobal
				and self.analysis.owners[lhs.scope] == self.owner
				and not self:isCaptured(lhs.scope, lhs.id) then
				local dstReg = self:localRegister(lhs.scope, lhs.id)
				local binOp = self.binaryOps and self.binaryOps[rhs.kind]
				local unaOp = self.unaryOps and self.unaryOps[rhs.kind]
				local rBorrow = self:tryBorrowLocal(rhs)
				if rBorrow then
					if rBorrow ~= dstReg then self:emit("MOVE", dstReg, rBorrow) end
					return
				elseif binOp then
					local lBorrow = self:tryBorrowLocal(rhs.lhs)
					local left = lBorrow or self:expression(rhs.lhs, 1)[1]
					local rbBorrow = self:tryBorrowLocal(rhs.rhs)
					local right = rbBorrow or self:expression(rhs.rhs, 1)[1]
					self:emit(binOp, dstReg, left, right)
					if not rbBorrow then self:free(right) end
					if not lBorrow then self:free(left) end
					return
				elseif unaOp then
					local sBorrow = self:tryBorrowLocal(rhs.rhs)
					local src = sBorrow or self:expression(rhs.rhs, 1)[1]
					self:emit(unaOp, dstReg, src)
					if not sBorrow then self:free(src) end
					return
				elseif rhs.kind == K.IndexExpression then
					local bBorrow = self:tryBorrowLocal(rhs.base)
					local base = bBorrow or self:expression(rhs.base, 1)[1]
					local kBorrow = self:tryBorrowLocal(rhs.index)
					local key = kBorrow or self:expression(rhs.index, 1)[1]
					self:emit("GETTABLE", dstReg, base, key)
					if not kBorrow then self:free(key) end
					if not bBorrow then self:free(base) end
					return
				elseif rhs.kind == K.FunctionCallExpression or rhs.kind == K.PassSelfFunctionCallExpression then
					self:call(rhs, 1, false, dstReg)
					return
				end
			elseif lhs.kind == K.AssignmentIndexing then
				local target = assignmentTarget(self, lhs)
				local vBorrow = self:tryBorrowLocal(rhs)
				local val = vBorrow or self:expression(rhs, 1)[1]
				emitWriteIndex(self, target.base, target.key, val)
				if not vBorrow then self:free(val) end
				freeTargetTemps(self, target)
				return
			end
		end

		local targets = {}
		for i, target in ipairs(node.lhs) do targets[i] = assignmentTarget(self, target) end
		local values = emitList(self, node.rhs, #targets)
		-- Lua stores a parallel assignment from right to left after evaluating RHSs.
		for i = #targets, 1, -1 do storeTarget(self, targets[i], values[i]) end
		release(self, values)
		for _, target in ipairs(targets) do
			freeTargetTemps(self, target)
		end
	end

	local compoundOp = {
		[K.CompoundAddStatement] = "ADD", [K.CompoundSubStatement] = "SUB",
		[K.CompoundMulStatement] = "MUL", [K.CompoundDivStatement] = "DIV",
		[K.CompoundFloorDivStatement] = "IDIV",
		[K.CompoundModStatement] = "MOD", [K.CompoundPowStatement] = "POW",
		[K.CompoundConcatStatement] = "CONCAT",
	}

	local function compileCompound(self, node)
		if node.lhs.kind == K.AssignmentVariable and node.lhs.scope and not node.lhs.scope.isGlobal
			and self.analysis.owners[node.lhs.scope] == self.owner
			and not self:isCaptured(node.lhs.scope, node.lhs.id) then
			local dstReg = self:localRegister(node.lhs.scope, node.lhs.id)
			local rBorrow = self:tryBorrowLocal(node.rhs)
			local rhs = rBorrow or self:expression(node.rhs, 1)[1]
			self:emit(compoundOp[node.kind], dstReg, dstReg, rhs)
			if not rBorrow then self:free(rhs) end
			return
		end
		local target = assignmentTarget(self, node.lhs)
		local old = self:alloc()
		if target.scope then
			local value = self:readVariable(target.scope, target.id)
			self:emit("MOVE", old, value)
			self:free(value)
		else
			self:emit("GETTABLE", old, target.base, target.key)
		end
		local rBorrow = self:tryBorrowLocal(node.rhs)
		local rhs = rBorrow or self:expression(node.rhs, 1)[1]
		local result = self:alloc()
		self:emit(compoundOp[node.kind], result, old, rhs)
		storeTarget(self, target, result)
		if not rBorrow then self:free(rhs) end
		release(self, {old, result})
		freeTargetTemps(self, target)
	end

	local function compileLocal(self, node)
		local values = emitList(self, node.expressions, #node.ids)
		for i, id in ipairs(node.ids) do self:initVariable(node.scope, id, values[i]) end
		release(self, values)
	end

	local function compileFunctionDeclaration(self, node)
		local indexed = #node.indices > 0
		local base = indexed and self:readVariable(node.scope, node.id) or nil
		if indexed then
			for i = 1, #node.indices - 1 do
				local key, nextBase = self:load(node.indices[i]), self:alloc()
				self:emit("GETTABLE", nextBase, base, key)
				self:free(base); self:free(key)
				base = nextBase
			end
		end
		local fn = self:functionLiteral(node)
		if indexed then
			local key = self:load(node.indices[#node.indices])
			self:emit("SETTABLE", base, key, fn)
			self:free(key); self:free(base)
		else
			self:writeVariable(node.scope, node.id, fn)
		end
		self:free(fn)
	end

	function Compiler:statement(node)
		local kind = node.kind
		if kind == K.NopStatement then return
		elseif kind == K.DoStatement then self:block(node.body, true)
		elseif kind == K.IfStatement then compileIf(self, node)
		elseif kind == K.WhileStatement then compileWhile(self, node)
		elseif kind == K.RepeatStatement then compileRepeat(self, node)
		elseif kind == K.ForStatement then compileNumericFor(self, node)
		elseif kind == K.ForInStatement then compileGenericFor(self, node)
		elseif kind == K.LocalVariableDeclaration then compileLocal(self, node)
		elseif kind == K.AssignmentStatement then compileAssignment(self, node)
		elseif compoundOp[kind] then compileCompound(self, node)
		elseif kind == K.LocalFunctionDeclaration then
			local nilreg = self:load(nil)
			self:initVariable(node.scope, node.id, nilreg)
			self:free(nilreg)
			local fn = self:functionLiteral(node)
			self:writeVariable(node.scope, node.id, fn)
			self:free(fn)
		elseif kind == K.FunctionDeclaration then compileFunctionDeclaration(self, node)
		elseif kind == K.BreakStatement or kind == K.ContinueStatement then
			local record = loopFor(self, node.loop)
			local depth = kind == K.ContinueStatement and record.continueDepth or record.scopeDepth
			self:cleanupTo(depth)
			local jump = self:emit("JMP", 0)
			local list = kind == K.ContinueStatement and record.continues or record.breaks
			list[#list + 1] = jump
		elseif kind == K.ReturnStatement then
			if #node.args == 1 and not node.args[1].isParenthesizedExpression
				and (node.args[1].kind == K.FunctionCallExpression or node.args[1].kind == K.PassSelfFunctionCallExpression) then
				self:call(node.args[1], -1, true)
				return
			end
			if self:fixedReturn(node.args) then return end
			local values = emitList(self, node.args, nil)
			self:emit("RETURN", values[1])
			release(self, values)
		elseif kind == K.FunctionCallStatement or kind == K.PassSelfFunctionCallStatement then
			local call = {kind = kind == K.FunctionCallStatement and K.FunctionCallExpression or K.PassSelfFunctionCallExpression,
				base = node.base, args = node.args, passSelfFunctionName = node.passSelfFunctionName}
			self:call(call, 0, false)
		else error("unsupported statement: " .. tostring(kind)) end
	end
end
