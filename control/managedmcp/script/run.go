package script

import (
	"bytes"
	"context"
	"encoding/json"
	"go/token"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	maxString  = 64 << 10
	maxKey     = 1024
	maxDepth   = 32
	maxOutput  = 64 << 10
	maxSafeInt = (1 << 53) - 1
)

type frame struct {
	ctx           context.Context
	steps, budget int
	vars          []any
	result        any
	flow          token.Token
}

// Run accepts a JSON object and an optional external snapshot. No mutable
// state survives the invocation, even when the result is the input itself.
func (p *Program) Run(ctx context.Context, input, data json.RawMessage) (_ json.RawMessage, err error) {
	defer trap(&err)
	if p == nil || p.body == nil {
		fail("脚本尚未通过校验")
	}
	if len(input)+len(data) > 1<<20 {
		fail("输入和数据合计不能超过 1 MiB")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	f := &frame{ctx: ctx, steps: 300000, budget: 16 << 20, vars: make([]any, p.slots)}
	f.vars[0] = f.decode(input)
	if _, ok := f.vars[0].(map[string]any); !ok {
		fail("input 必须是 JSON 对象")
	}
	if data != nil {
		f.vars[1] = f.decode(data)
	}
	p.body(f)
	if f.flow != token.RETURN {
		fail("脚本没有返回值")
	}

	// A tiny DAG of shared immutable values can have exponentially many
	// paths. Bound the expanded result *before* passing it to json.Marshal.
	left := maxOutput
	f.measure(f.result, 0, &left)
	out, marshalErr := json.Marshal(f.result)
	if marshalErr != nil || len(out) > maxOutput {
		fail("脚本输出超过 64 KiB")
	}
	f.spend(0)
	return out, nil
}

// Charge both steps and approximate allocated/processed bytes. The latter
// prevents quadratic copying or comparison from bypassing the step limit.
func (f *frame) spend(n int) {
	if err := f.ctx.Err(); err != nil {
		panic(abort{err})
	}
	f.steps--
	f.budget -= n
	if f.steps < 0 || f.budget < 0 {
		fail("脚本超过步数或数据处理预算")
	}
}

func (e expression) eval(f *frame) any { f.spend(0); return e(f) }

func (f *frame) decode(raw []byte) any {
	f.spend(len(raw))
	if !utf8.Valid(raw) || !json.Valid(raw) {
		fail("输入不是有效的 UTF-8 JSON")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	return f.read(d, 0)
}

func (f *frame) read(d *json.Decoder, depth int) any {
	f.spend(64)
	if depth > maxDepth {
		fail("输入嵌套过深")
	}
	t, err := d.Token()
	if err != nil {
		fail("JSON 字段无效")
	}
	switch x := t.(type) {
	case json.Delim:
		if x == '[' {
			out := []any{}
			for d.More() {
				out = append(out, f.read(d, depth+1))
			}
			_, _ = d.Token() // json.Valid checked the complete document
			return out
		}
		m := map[string]any{}
		for d.More() {
			t, err := d.Token()
			if err != nil {
				fail("对象键无效")
			}
			k := f.key(t)
			if _, ok := m[k]; ok {
				fail("输入包含重复键")
			}
			f.spend(96)
			m[k] = f.read(d, depth+1)
		}
		_, _ = d.Token()
		return m
	case string:
		if len(x) > maxString {
			fail("字符串超过 64 KiB")
		}
	case json.Number:
		return number(x.String())
	}
	return t
}

func (f *frame) measure(v any, depth int, left *int) {
	f.spend(0)
	*left--
	if s, ok := v.(string); ok {
		*left -= len(s)
	}
	if *left < 0 || depth > maxDepth {
		fail("输出嵌套过深或超过 64 KiB")
	}
	switch x := v.(type) {
	case []any:
		for _, v := range x {
			f.measure(v, depth+1, left)
		}
	case map[string]any:
		for k, v := range x {
			*left -= len(k) + 3
			f.measure(v, depth+1, left)
		}
	}
}

func (f *frame) each(items any, key, value int, body statement) {
	step := func(k, v any) bool {
		f.spend(0)
		if key >= 0 {
			f.vars[key] = k
		}
		if value >= 0 {
			f.vars[value] = v
		}
		body(f)
		if f.flow == token.RETURN {
			return false
		}
		more := f.flow != token.BREAK
		f.flow = token.ILLEGAL
		return more
	}
	switch x := items.(type) {
	case []any:
		for i, v := range x {
			if !step(int64(i), v) {
				break
			}
		}
	case map[string]any:
		f.spend(16 * len(x))
		for k := range x {
			f.spend(len(k))
		}
		for _, k := range slices.Sorted(maps.Keys(x)) {
			if !step(k, x[k]) {
				break
			}
		}
	default:
		fail("range 要求数组或对象")
	}
}

func (f *frame) key(v any) string {
	s, ok := v.(string)
	if !ok || len(s) > maxKey {
		fail("对象键须为不超过 1024 字节的字符串")
	}
	f.spend(len(s))
	return s
}

func index(i any, n int) int {
	x, ok := i.(int64)
	if !ok || x < 0 || x >= int64(n) {
		fail("列表下标越界或不是整数")
	}
	return int(x)
}

func (f *frame) lookup(base, k any) any {
	switch x := base.(type) {
	case []any:
		return x[index(k, len(x))]
	case map[string]any:
		return x[f.key(k)]
	}
	fail("只能索引对象或列表")
	return nil
}

// Containers are persistent values. Assigning a parent into one of its own
// children stores the old value, never a reference to the new parent.
func (f *frame) updated(base, k, v any) any {
	switch x := base.(type) {
	case []any:
		i := index(k, len(x))
		f.spend(32 + 16*len(x))
		y := slices.Clone(x)
		y[i] = v
		return y
	case map[string]any:
		key := f.key(k)
		f.spend(96 * (len(x) + 2))
		y := make(map[string]any, len(x)+1)
		for k, old := range x {
			f.spend(len(k))
			y[k] = old
		}
		y[key] = v
		return y
	}
	fail("只能更新对象或列表")
	return nil
}

func (f *frame) call(name string, a, b any) any {
	switch name {
	case "len":
		switch x := a.(type) {
		case string:
			return int64(len(x))
		case []any:
			return int64(len(x))
		case map[string]any:
			return int64(len(x))
		}
	case "append":
		if x, ok := a.([]any); ok {
			f.spend(32 + 16*(len(x)+1))
			y := make([]any, len(x)+1)
			copy(y, x)
			y[len(x)] = b
			return y
		}
	case "contains", "lower", "upper", "trim":
		x, ok := a.(string)
		if !ok {
			break
		}
		f.spend(3 * len(x))
		switch name {
		case "contains":
			if y, ok := b.(string); ok {
				f.spend(len(y))
				return strings.Contains(x, y)
			}
		case "trim":
			return strings.TrimSpace(x)
		case "lower":
			return bounded(strings.ToLower(x))
		case "upper":
			return bounded(strings.ToUpper(x))
		}
	}
	fail("内置函数参数类型不匹配")
	return nil
}

func boolean(v any) bool {
	x, ok := v.(bool)
	if !ok {
		fail("条件要求布尔值")
	}
	return x
}

func bounded(s string) string {
	if len(s) > maxString {
		fail("字符串超过 64 KiB")
	}
	return s
}

// Preserve int64 IDs exactly. Fractional arithmetic uses binary64. Reject
// unsafe conversion instead of silently rounding a large integer operand.
func number(s string) any {
	if len(s) > 64 || !json.Valid([]byte(s)) {
		fail("只允许十进制 JSON 数字")
	}
	if !strings.ContainsAny(s, ".eE") {
		if v, err := strconv.ParseInt(s, 10, 64); err == nil {
			return v
		}
		fail("整数超过 int64 范围")
	}
	x, err := strconv.ParseFloat(s, 64)
	if err != nil {
		fail("小数超出范围")
	}
	return checked(x)
}

func checked(n float64) any {
	if math.IsNaN(n) || math.IsInf(n, 0) || math.Abs(n) > maxSafeInt {
		fail("计算结果超出安全数值范围")
	}
	if math.Trunc(n) == n {
		return int64(n)
	}
	return n
}

func decimal(x any) float64 {
	switch n := x.(type) {
	case int64:
		if n < -maxSafeInt || n > maxSafeInt {
			fail("大整数无法安全转换为小数")
		}
		return float64(n)
	case float64:
		return n
	}
	fail("算术运算要求数字")
	return 0
}

func (f *frame) binary(op token.Token, a, b any) any {
	if s, ok := a.(string); ok {
		if t, ok := b.(string); ok {
			f.spend(len(s) + len(t))
			if op == token.ADD {
				return bounded(s + t)
			}
			return compare(op, strings.Compare(s, t))
		}
	}
	if x, ok := a.(int64); ok {
		if y, ok := b.(int64); ok {
			switch op {
			case token.REM:
				if y == 0 {
					fail("除数不能为零")
				}
				return x % y
			case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
				if x < y {
					return compare(op, -1)
				}
				if x > y {
					return compare(op, 1)
				}
				return compare(op, 0)
			}
		}
	}
	if op == token.EQL || op == token.NEQ {
		// Containers can be tested for nil but never compared recursively.
		if a != nil && b != nil {
			switch a.(type) {
			case []any, map[string]any:
				fail("对象和列表只能与 nil 比较")
			}
			switch b.(type) {
			case []any, map[string]any:
				fail("对象和列表只能与 nil 比较")
			}
		}
		return (a == b) == (op == token.EQL)
	}
	x, y := decimal(a), decimal(b)
	switch op {
	case token.ADD:
		return checked(x + y)
	case token.SUB:
		return checked(x - y)
	case token.MUL:
		return checked(x * y)
	case token.QUO:
		if y == 0 {
			fail("除数不能为零")
		}
		return checked(x / y)
	case token.REM:
		fail("取余要求整数")
	}
	if x < y {
		return compare(op, -1)
	}
	if x > y {
		return compare(op, 1)
	}
	return compare(op, 0)
}

func compare(op token.Token, n int) bool {
	switch op {
	case token.EQL:
		return n == 0
	case token.NEQ:
		return n != 0
	case token.LSS:
		return n < 0
	case token.LEQ:
		return n <= 0
	case token.GTR:
		return n > 0
	case token.GEQ:
		return n >= 0
	}
	fail("运算符与数据类型不匹配")
	return false
}
