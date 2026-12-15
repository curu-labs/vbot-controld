// Package script interprets a closed subset of Go syntax over JSON values.
// It never compiles native code or resolves imports, methods or external names.
package script

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"strconv"
	"unicode/utf8"
)

const Guide = `仅写 func run(input, data any) any，input 为参数对象，data 为已获准的 JSON 或 nil。支持单变量 :=、=、+=、++、if/else、for k,v := range 数组或对象、break/continue、算术、比较、逻辑、len、append、contains、lower、upper、trim。用 ["键"] 或 [下标] 取值，缺键为 nil。对象和数组按值更新，只能给变量或变量的单层索引赋值。禁止导入、外部调用和 IO。例：
func run(input, data any) any { rows := []any{}; total := 0; for _, v := range data["items"] { if v["qty"] >= input["min"] { rows = append(rows, v["name"]); total += v["qty"] } }; return map[string]any{"names":rows, "count":len(rows), "total":total} }`

type expression func(*frame) any
type statement func(*frame)

// Program is immutable. Each invocation has its own slots and budget.
type Program struct {
	body  statement
	slots int
}

// abort unwinds only this interpreter invocation. Diagnostics never interpolate
// untrusted source, values, host errors or stack traces.
type abort struct{ err error }

func fail(message string) { panic(abort{errors.New(message)}) }
func trap(err *error) {
	if v := recover(); v != nil {
		if a, ok := v.(abort); ok {
			*err = a.err
		} else {
			*err = errors.New("脚本无法安全处理")
		}
	}
}

type compiler struct {
	names map[string]int
	slots int
	loop  int
}

// Compile validates all branches, even unreachable ones. Parser name
// resolution is disabled: only local slots and the listed builtins exist.
func Compile(source string) (_ *Program, err error) {
	defer trap(&err)
	if len(source) > 16<<10 || !utf8.ValidString(source) {
		fail("脚本须为不超过 16 KiB 的 UTF-8 文本")
	}
	file, parseErr := parser.ParseFile(token.NewFileSet(), "", "package script\n"+source, parser.SkipObjectResolution)
	if parseErr != nil || len(file.Decls) != 1 {
		fail("脚本语法无效，只允许一个 run 函数")
	}
	nodes, depth := 0, 0
	ast.Inspect(file, func(n ast.Node) bool {
		if n == nil {
			depth--
			return true
		}
		nodes++
		depth++
		if nodes > 1500 || depth > 48 {
			fail("脚本语法过于复杂")
		}
		return true
	})
	fn, ok := file.Decls[0].(*ast.FuncDecl)
	if !ok || fn.Name.Name != "run" || fn.Recv != nil || fn.Type.TypeParams != nil || fn.Body == nil ||
		fn.Type.Results == nil || len(fn.Type.Results.List) != 1 || len(fn.Type.Results.List[0].Names) != 0 ||
		!named(fn.Type.Results.List[0].Type, "any") || fn.Type.Params.NumFields() != 2 {
		fail("签名须为 func run(input, data any) any")
	}
	var params []string
	for _, field := range fn.Type.Params.List {
		if !named(field.Type, "any") || len(field.Names) == 0 {
			fail("参数须为 input, data any")
		}
		for _, name := range field.Names {
			params = append(params, name.Name)
		}
	}
	if params[0] != "input" || params[1] != "data" {
		fail("参数名须为 input 和 data")
	}
	c := compiler{names: map[string]int{"input": 0, "data": 1}, slots: 2}
	body := c.block(fn.Body)
	if !returns(fn.Body) {
		fail("run 的每条路径都必须 return 一个结果")
	}
	return &Program{body: body, slots: c.slots}, nil
}

func named(x ast.Expr, name string) bool {
	id, ok := x.(*ast.Ident)
	return ok && id.Name == name
}

func returns(s ast.Stmt) bool {
	switch n := s.(type) {
	case *ast.ReturnStmt:
		return true
	case *ast.BlockStmt:
		return len(n.List) > 0 && returns(n.List[len(n.List)-1])
	case *ast.IfStmt:
		return returns(n.Body) && returns(n.Else)
	}
	return false
}

func (c *compiler) slot(x ast.Expr, declare bool) int {
	id, ok := x.(*ast.Ident)
	if !ok || id.Name == "_" || len(id.Name) > 64 {
		fail("变量名无效")
	}
	index, exists := c.names[id.Name]
	if !declare {
		if !exists {
			fail("使用了未定义的变量")
		}
		return index
	}
	if exists || id.Name == "true" || id.Name == "false" || id.Name == "nil" || arity[id.Name] != 0 || c.slots >= 128 {
		fail("变量重复、名称保留或超过 128 个变量")
	}
	c.names[id.Name] = c.slots
	c.slots++
	return c.slots - 1
}

func (c *compiler) block(b *ast.BlockStmt) statement {
	parent := c.names
	c.names = maps.Clone(parent)
	var steps []statement
	for _, s := range b.List {
		steps = append(steps, c.stmt(s))
	}
	c.names = parent
	return func(f *frame) {
		for _, step := range steps {
			f.spend(0)
			step(f)
			if f.flow != token.ILLEGAL {
				return
			}
		}
	}
}

func (c *compiler) stmt(s ast.Stmt) statement {
	switch n := s.(type) {
	case *ast.BlockStmt:
		return c.block(n)
	case *ast.ReturnStmt:
		if len(n.Results) != 1 {
			fail("return 只接收一个值")
		}
		e := c.expr(n.Results[0])
		return func(f *frame) { f.result = e.eval(f); f.flow = token.RETURN }
	case *ast.AssignStmt:
		if len(n.Lhs) != 1 || len(n.Rhs) != 1 {
			fail("只允许单变量赋值")
		}
		return c.assign(n.Lhs[0], n.Tok, c.expr(n.Rhs[0]))
	case *ast.IncDecStmt:
		op := token.ADD_ASSIGN
		if n.Tok == token.DEC {
			op = token.SUB_ASSIGN
		}
		return c.assign(n.X, op, func(*frame) any { return int64(1) })
	case *ast.IfStmt:
		if n.Init != nil {
			fail("请在 if 之前单独赋值")
		}
		cond, yes := c.expr(n.Cond), c.block(n.Body)
		var no statement
		if n.Else != nil {
			no = c.stmt(n.Else)
		}
		return func(f *frame) {
			if boolean(cond.eval(f)) {
				yes(f)
			} else if no != nil {
				no(f)
			}
		}
	case *ast.RangeStmt:
		if n.Tok != token.DEFINE {
			fail("循环须使用 for k, v := range")
		}
		items := c.expr(n.X)
		parent := c.names
		c.names = maps.Clone(parent)
		key, value := -1, -1
		if !named(n.Key, "_") {
			key = c.slot(n.Key, true)
		}
		if n.Value != nil && !named(n.Value, "_") {
			value = c.slot(n.Value, true)
		}
		c.loop++
		body := c.block(n.Body)
		c.loop--
		c.names = parent
		return func(f *frame) { f.each(items.eval(f), key, value, body) }
	case *ast.BranchStmt:
		if n.Label != nil || c.loop == 0 || (n.Tok != token.BREAK && n.Tok != token.CONTINUE) {
			fail("只允许在循环内使用 break 或 continue")
		}
		return func(f *frame) { f.flow = n.Tok }
	}
	fail("语句不受支持")
	return nil
}

func (c *compiler) assign(lhs ast.Expr, op token.Token, rhs expression) statement {
	var key expression
	if x, ok := lhs.(*ast.IndexExpr); ok && op != token.DEFINE {
		lhs, key = x.X, c.expr(x.Index)
	}
	index := c.slot(lhs, op == token.DEFINE)
	switch op {
	case token.DEFINE, token.ASSIGN:
	case token.ADD_ASSIGN, token.SUB_ASSIGN, token.MUL_ASSIGN, token.QUO_ASSIGN, token.REM_ASSIGN:
		op = op - token.ADD_ASSIGN + token.ADD
	default:
		fail("赋值运算不受支持")
	}
	return func(f *frame) {
		base := f.vars[index]
		v := rhs.eval(f)
		var k any
		if key != nil {
			k = key.eval(f)
		}
		if op != token.ASSIGN && op != token.DEFINE {
			old := base
			if key != nil {
				old = f.lookup(base, k)
			}
			v = f.binary(op, old, v)
		}
		if key != nil {
			v = f.updated(base, k, v)
		}
		f.vars[index] = v
	}
}

var arity = map[string]int{"len": 1, "append": 2, "contains": 2, "lower": 1, "upper": 1, "trim": 1}

func (c *compiler) expr(x ast.Expr) expression {
	switch n := x.(type) {
	case *ast.ParenExpr:
		return c.expr(n.X)
	case *ast.Ident:
		switch n.Name {
		case "nil":
			return func(*frame) any { return nil }
		case "true", "false":
			return func(*frame) any { return n.Name == "true" }
		}
		i := c.slot(n, false)
		return func(f *frame) any { return f.vars[i] }
	case *ast.BasicLit:
		var v any
		switch n.Kind {
		case token.STRING:
			s, err := strconv.Unquote(n.Value)
			if err != nil || !utf8.ValidString(s) {
				fail("字符串字面量无效")
			}
			v = s
		case token.INT, token.FLOAT:
			v = number(n.Value)
		default:
			fail("只允许字符串和十进制数字")
		}
		return func(*frame) any { return v }
	case *ast.UnaryExpr:
		if n.Op != token.NOT && n.Op != token.SUB && n.Op != token.ADD {
			fail("一元运算不受支持")
		}
		e := c.expr(n.X)
		return func(f *frame) any {
			v := e.eval(f)
			if n.Op == token.NOT {
				return !boolean(v)
			}
			if n.Op == token.SUB {
				return f.binary(token.SUB, int64(0), v)
			}
			return f.binary(token.ADD, int64(0), v)
		}
	case *ast.BinaryExpr:
		switch n.Op {
		case token.ADD, token.SUB, token.MUL, token.QUO, token.REM, token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ, token.LAND, token.LOR:
		default:
			fail("二元运算不受支持")
		}
		left, right := c.expr(n.X), c.expr(n.Y)
		return func(f *frame) any {
			v := left.eval(f)
			switch n.Op {
			case token.LAND:
				return boolean(v) && boolean(right.eval(f))
			case token.LOR:
				return boolean(v) || boolean(right.eval(f))
			}
			return f.binary(n.Op, v, right.eval(f))
		}
	case *ast.IndexExpr:
		obj, key := c.expr(n.X), c.expr(n.Index)
		return func(f *frame) any { return f.lookup(obj.eval(f), key.eval(f)) }
	case *ast.CallExpr:
		id, ok := n.Fun.(*ast.Ident)
		if !ok || n.Ellipsis != 0 || arity[id.Name] == 0 || arity[id.Name] != len(n.Args) {
			fail("函数名或参数数量不受支持")
		}
		first := c.expr(n.Args[0])
		var second expression
		if len(n.Args) == 2 {
			second = c.expr(n.Args[1])
		}
		return func(f *frame) any {
			a := first.eval(f)
			var b any
			if second != nil {
				b = second.eval(f)
			}
			return f.call(id.Name, a, b)
		}
	case *ast.CompositeLit:
		switch t := n.Type.(type) {
		case *ast.ArrayType:
			if t.Len != nil || !named(t.Elt, "any") {
				fail("列表须使用 []any")
			}
			vals := make([]expression, len(n.Elts))
			for i, item := range n.Elts {
				vals[i] = c.expr(item)
			}
			return func(f *frame) any {
				f.spend(32 + 16*len(vals))
				out := make([]any, len(vals))
				for i, v := range vals {
					out[i] = v.eval(f)
				}
				return out
			}
		case *ast.MapType:
			if !named(t.Key, "string") || !named(t.Value, "any") {
				fail("对象须使用 map[string]any")
			}
			keys, vals := make([]expression, len(n.Elts)), make([]expression, len(n.Elts))
			for i, item := range n.Elts {
				kv, ok := item.(*ast.KeyValueExpr)
				if !ok {
					fail("对象需要键值对")
				}
				keys[i], vals[i] = c.expr(kv.Key), c.expr(kv.Value)
			}
			return func(f *frame) any {
				f.spend(64 + 96*len(keys))
				out := make(map[string]any, len(keys))
				for i, k := range keys {
					name := f.key(k.eval(f))
					if _, ok := out[name]; ok {
						fail("对象包含重复键")
					}
					out[name] = vals[i].eval(f)
				}
				return out
			}
		}
	}
	fail("表达式不受支持")
	return nil
}
