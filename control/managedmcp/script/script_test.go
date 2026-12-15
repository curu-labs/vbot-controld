package script

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
)

func build(t *testing.T, body string) *Program {
	t.Helper()
	p, err := Compile("func run(input, data any) any {" + body + "}")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func check(t *testing.T, p *Program, input, data, want string) {
	t.Helper()
	got, err := p.Run(t.Context(), json.RawMessage(input), json.RawMessage(data))
	if err != nil || string(got) != want {
		t.Fatalf("got %s err=%v want %s", got, err, want)
	}
}

func TestGuide(t *testing.T) {
	_, example, _ := strings.Cut(Guide, "例：\n")
	p, err := Compile(example)
	if err != nil {
		t.Fatal(err)
	}
	check(t, p, `{"min":3}`, `{"items":[{"name":"A","qty":4},{"name":"B","qty":1},{"name":"C","qty":3}]}`, `{"count":2,"names":["A","C"],"total":7}`)
}

func TestInventoryAggregation(t *testing.T) {
	p := build(t, `
		seen := map[string]any{}
		missing := map[string]any{}
		for _, v := range data["rows"] {
			sku := upper(trim(v["code"]))
			if seen[sku] != nil || !v["active"] { continue }
			seen[sku] = true
			n := input["minimum"] - v["stock"]
			if n > 0 && contains(lower(v["type"]), "sell") {
				group := v["warehouse"]
				if missing[group] == nil { missing[group] = 0 }
				missing[group] += n
			}
		}
		out := []any{}
		for k, v := range missing {
			out = append(out, map[string]any{"location":k,"reorder":v})
		}
		return out`)
	check(t, p, `{"minimum":12}`, `{"rows":[
		{"warehouse":"B","stock":4,"active":true,"code":" x ","type":"Sellable"},
		{"warehouse":"B","stock":4,"active":true,"code":"X","type":"sellable"},
		{"warehouse":"A","stock":7,"active":true,"code":"y","type":"SELL"},
		{"warehouse":"A","stock":10,"active":true,"code":"z","type":"sell"},
		{"warehouse":"A","stock":20,"active":true,"code":"extra"},
		{"code":"missing","active":false}
	]}`, `[{"location":"A","reorder":7},{"location":"B","reorder":8}]`)
}

func TestJSONAlgorithms(t *testing.T) {
	for _, tc := range []struct{ body, data, want string }{
		{`avg := 0; for _, v := range data { avg += v }; avg /= len(data); return avg`, `[4,5,4,5]`, `4.5`},
		{`x:=3; x++; x *= 4; x -= 1; x %= 4; x--; return -x + 3.5`, `null`, `1.5`},
		{`if data == nil || len(data) == 0 { return nil } else if data[0] == 1 {return true} else {return false}`, `null`, `null`},
		{`for i, row := range data { for j, x:=range row { if x=="yes"{return []any{i,j}} } }; return nil`, `[[],["no","yes"]]`, `[1,1]`},
		{`n := 0; for i := range data { if i == 2 { break }; n++ }; return n`, `[1,2,3,4]`, `2`},
		{`return data[0] < data[1] && data[0] != data[1]`, `[9007199254740992,9007199254740993]`, `true`},
		{`return data`, `{"large":9223372036854775807}`, `{"large":9223372036854775807}`},
		{`s := "a"; s += "b"; return s >= "ab" && s < "z"`, `null`, `true`},
		{`m := map[string]any{}; old:=m; m["x"]=m; return []any{m,old}`, `null`, `[{"x":{}},{}]`},
		{`a:=[]any{0}; b:=a; a[0]=b; b[0]=a; return []any{a,b}`, `null`, `[[[0]],[[[0]]]]`},
		{`a:=[]any{}; a=append(a,a); return a`, `null`, `[[]]`},
		{`a:=[]any{1,2}; for i,v := range a { a[i] *= v }; return a`, `null`, `[1,4]`},
	} {
		check(t, build(t, tc.body), "{}", tc.data, tc.want)
	}
}

func TestRejectUnsupportedSource(t *testing.T) {
	const signature = "func run(input, data any) any "
	for _, src := range []string{
		`import "os"; ` + signature + `{return os.Environ()}`,
		signature + `{return 1};func init(){}`, signature + `{}`, signature + `{if false{return 0}}`,
		`func run(a,b any)any{return nil}`, `func run(input any)any{return nil}`, `func run[T any](input, data any)any{return nil}`,
		signature + `{go run(input,data);return 1}`, signature + `{for { }; return 1}`,
		signature + `{x:=data["f"]; return x()}`, signature + `{return run(input, nil)}`,
		signature + `{if false { return os.Getenv("PRIVATE") }; return data}`,
		signature + `{return input.X}`, signature + `{return data.(string)}`, signature + `{return &data}`,
		signature + `{return make([]any,1000)}`, signature + `{return []byte("hello")}`,
		signature + `{return func()any{return nil}()}`, signature + `{return len(data...)}`,
		signature + `{x:=1;x:=2;return x}`, signature + `{if true{x:=1}; return x}`,
		signature + `{return unknown}`, signature + `{return 1<<20}`,
		signature + `{return ` + strings.Repeat("!", 2048) + `true}`,
		signature + `{return []any{` + strings.Repeat("1,", 1600) + `}}`,
		signature + `{return nil}` + strings.Repeat(" ", 16<<10),
	} {
		if p, err := Compile(src); err == nil || p != nil || strings.Contains(err.Error(), "PRIVATE") {
			t.Errorf("accepted unsupported source: %.120s, err=%v", src, err)
		}
	}
}

func TestBadInputAndRuntimeErrors(t *testing.T) {
	for _, tc := range []struct{ body, input, data string }{
		{"return data", "[]", "null"}, {"return data", "null", "null"}, {"return data", "{}{}", "null"},
		{"return data", "{}", `{"x":0,"x":1}`}, {"return data", "{}", `{"x":{"a":2,"a":1}}`},
		{"return data", "{}", strings.Repeat("[", 40) + strings.Repeat("]", 40)},
		{"return data", "{}", `"` + strings.Repeat("a", 65537) + `"`},
		{"return data", "{}", strings.Repeat(" ", 1<<20) + "null"},
		{"return data", "{}", "1e9999"}, {"return data", "{}", "9223372036854775808"},
		{"return len(nil)", "{}", "null"}, {"return data[1]", "{}", "[]"}, {"return data[-1]", "{}", "[0]"},
		{`return data["x"]["y"]`, "{}", "{}"}, {"return data[[]any{}]", "{}", "{}"},
		{"return data == data", "{}", "[1]"}, {"return 1 / 0", "{}", "null"}, {"return 2 % 0", "{}", "null"},
		{`return "PRIVATE" - 1`, "{}", "null"}, {`return map[string]any{"x":1,"x":2}`, "{}", "null"},
		{`return 9007199254740993 + 1`, "{}", "null"}, {`return 1e-300 / 1e-320 * 1e15`, "{}", "null"},
	} {
		got, err := build(t, tc.body).Run(t.Context(), json.RawMessage(tc.input), json.RawMessage(tc.data))
		if err == nil || got != nil || strings.Contains(err.Error(), "PRIVATE") {
			t.Errorf("accepted bad input: %s got %.80s err=%v", tc.body, got, err)
		}
	}
}

func TestBudgetsAndCancellation(t *testing.T) {
	list := "[" + strings.Repeat("0,", 999) + "0]"
	for _, body := range []string{
		`for _, x:=range data { for _, y:=range data {} }; return 1`,
		`s:="x"; for _,x:=range data {s+=s}; return s`,
		`a:=[]any{};for _,x:=range data { a=append(a,x);a=append(a,x) };return len(a)`,
		`x:=0;for i:=range data { if i>=28 {break}; x=[]any{x,x} }; return x`,
		`x:=0;for i:=range data { x=[]any{x} }; return x`,
	} {
		p := build(t, body)
		if out, err := p.Run(t.Context(), json.RawMessage("{}"), json.RawMessage(list)); err == nil || out != nil {
			t.Fatalf("exceeded budget: %s", body)
		}
	}
	p := build(t, "return data")
	escaped := json.RawMessage(`"` + strings.Repeat("<", 12000) + `"`)
	if out, err := p.Run(t.Context(), json.RawMessage("{}"), escaped); err == nil || out != nil {
		t.Fatal("encoded output exceeded limit")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := p.Run(ctx, json.RawMessage("{}"), nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: %v", err)
	}
	check(t, p, "{}", "true", "true")
}

func TestProgramIsReusableConcurrently(t *testing.T) {
	p := build(t, `x:=input["n"]; for _, v:=range data{x+=v}; return x`)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Go(func() {
			out, err := p.Run(t.Context(), json.RawMessage(fmt.Sprintf(`{"n":%d}`, i)), json.RawMessage(`[1,2]`))
			if err != nil || string(out) != fmt.Sprint(i+3) {
				t.Errorf("%d got=%s err=%v", i, out, err)
			}
		})
	}
	wg.Wait()
}
