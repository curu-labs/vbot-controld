package publicapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"time"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func fakeClient(t *testing.T, body string, inspect func(*http.Request)) Client {
	t.Helper()
	return Client{HTTP: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" || r.Body != nil || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("Accept") != "application/json" {
			t.Fatalf("unexpected outbound request: %s %v", r.Method, r.Header)
		}
		if deadline, ok := r.Context().Deadline(); !ok || time.Until(deadline) > requestTimeout {
			t.Fatal("request is not bounded")
		}
		if inspect != nil {
			inspect(r)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}, nil
	})}}
}

func TestResolveAndFetchShareApprovedTarget(t *testing.T) {
	if !json.Valid(SourceSchema()) {
		t.Fatal("source schema is not JSON")
	}
	source := Source{URL: "https://api.example.org/book/{id}/reviews?language=zh", Query: map[string]string{"q": "title", "page": "p", "is_new": "fresh", "unused": "missing"}, Select: "data.items", Fields: []string{"id", "author.name", "rating"}}
	input := json.RawMessage(`{"id":"A B","title":"甲 & A=1","p":2,"fresh":false,"unrelated":{"text":"stay-local"}}`)
	if err := source.Validate(); err != nil {
		t.Fatal(err)
	}
	approved, err := source.Resolve(input)
	if err != nil {
		t.Fatal(err)
	}
	if approved != "https://api.example.org/book/A%20B/reviews?is_new=false&language=zh&page=2&q=%E7%94%B2+%26+A%3D1" {
		t.Fatalf("target: %s", approved)
	}
	requests := 0
	client := fakeClient(t, `{"data":{"items":[{"id":9007199254740993,"author":{"name":"Lin","email":"private"},"rating":4},{"id":77}]}}`, func(r *http.Request) {
		requests++
		if r.URL.String() != approved {
			t.Fatalf("sent %s, approved %s", r.URL.String(), approved)
		}
	})
	// An injected test client must not be a source of ambient cookies.
	client.HTTP.Jar, _ = cookiejar.New(nil)
	target, _ := url.Parse(approved)
	client.HTTP.Jar.SetCookies(target, []*http.Cookie{{Name: "session", Value: "do-not-send"}})
	out, err := client.Fetch(t.Context(), source, input)
	if err != nil || requests != 1 || string(out) != `[{"author.name":"Lin","id":9007199254740993,"rating":4},{"id":77}]` {
		t.Fatalf("requests=%d output=%s err=%v", requests, out, err)
	}
}

func TestInvalidSourceNeverCallsNetwork(t *testing.T) {
	client := fakeClient(t, "{}", func(*http.Request) { t.Fatal("unexpected network request") })
	for _, raw := range []string{
		"http://public.test/x", "file:///etc/passwd", "https://localhost/", "https://127.0.0.1/", "https://127.1/",
		"https://metadata.internal/x", "https://service.local/x", "https://169.254.169.254/", "https://[::1]/", "https://[::ffff:10.1.2.3]/",
		"https://test.localhost./", "https://test.localhost/", "https://user:secret@api.test/", "https://api.test:0/", "https://api.test:65536/",
		"https://{host}/x", "https://api.test/a#{id}", "https://api.test/partial-{id}", "https://api.test/{token}",
		"https://api.test/%2e%2e/data", "https://api.test/a%2fb", "https://api.test/%252f", "https://api.test/../../x",
		"https://api.test/?api_key=private", "https://api.test/?a=1&a=2", "https://api.test/?user={name}", "https://api.test/?%74oken=foo",
		"https://api.test/?q=Bearer+anything", "https://api.test/" + strings.Repeat("b", maxURL),
	} {
		if _, err := client.Fetch(t.Context(), Source{URL: raw}, nil); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
	const fixed = "https://api.example.org/books"
	for _, source := range []Source{
		{URL: fixed, Query: map[string]string{"q": "api_key"}}, {URL: fixed, Query: map[string]string{"Authorization": "public"}},
		{URL: fixed + "?page=2", Query: map[string]string{"page": "p"}}, {URL: fixed, Fields: []string{"author.secret"}}, {URL: fixed, Select: "password"},
		{URL: fixed, Select: strings.Repeat("item.", 9) + "end"}, {URL: fixed, Fields: []string{"x", "x"}},
	} {
		if err := source.Validate(); err == nil {
			t.Errorf("invalid source accepted: %+v", source)
		}
	}
	for _, input := range []string{
		"{}", "[]", "null", "{", `{"id":"x","id":"y"}`, `{"id":".."}`, `{"id":"foo/bar"}`, `{"id":"%2F"}`, `{"id":"foo?bar"}`,
		`{"id":"."}`, `{"id":null}`, `{"id":{"nested":"no"}}`, `{"id":"x","q":[]}`, `{"id":"x","q":"Bearer do-not-send"}`,
	} {
		_, err := client.Fetch(t.Context(), Source{URL: fixed + "/{id}", Query: map[string]string{"q": "q"}}, json.RawMessage(input))
		if err == nil {
			t.Errorf("invalid input accepted: %s", input)
		}
	}
	if transport.(*http.Transport).Proxy != nil {
		t.Fatal("ambient proxy bypasses guarded DNS resolution")
	}
}

func TestFetchBoundsAndRedaction(t *testing.T) {
	base := Source{URL: "https://public.example.org/data"}
	doc := `{"secret":"not-public","items":[{"ok":12,"ACCESS_TOKEN":"not-public","body":"Bearer not-public","href":"https://data.test/?key=not-public","nested":{"apiKey":"not-public"}}]}`
	client := fakeClient(t, doc, nil)
	out, err := client.Fetch(t.Context(), base, nil)
	if err != nil || strings.Contains(string(out), "not-public") || !strings.Contains(string(out), `"ok":12`) {
		t.Fatalf("unsafe result %s %v", out, err)
	}
	selected := base
	selected.Select = "items.0"
	selected.Fields = []string{"ok", "missing"}
	out, err = client.Fetch(t.Context(), selected, nil)
	if err != nil || string(out) != `{"ok":12}` {
		t.Fatalf("select: %s %v", out, err)
	}
	selected.Select = "items.1"
	if _, err := client.Fetch(t.Context(), selected, nil); err == nil {
		t.Fatal("missing selection not reported")
	}
	selected.Select = "items.0.ok"
	if _, err := client.Fetch(t.Context(), selected, nil); err == nil {
		t.Fatal("projected scalar as row")
	}
	for _, body := range []string{
		"{}{}", "[", `{"x":1,"x":2}`, `"` + strings.Repeat("a", maxJSON) + `"`,
		strings.Repeat("[", 41) + "1" + strings.Repeat("]", 41),
		"[" + strings.Repeat("0,", 8200) + "0]",
		`"` + strings.Repeat("<", 6000) + `"`, // escaping expands output beyond the limit
	} {
		if _, err := fakeClient(t, body, nil).Fetch(t.Context(), base, nil); err == nil {
			t.Errorf("accepted invalid response of length %d", len(body))
		}
	}
}

func TestNetworkFailureNeverExposesRemoteBodyOrFollowsRedirects(t *testing.T) {
	for _, status := range []int{0, 201, 302, 307, 401, 403, 500} {
		calls := 0
		client := Client{HTTP: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			calls++
			if status == 0 {
				return nil, errors.New("secret-value")
			}
			return &http.Response{StatusCode: status, Header: http.Header{"Location": []string{"https://other.example/path"}}, Body: io.NopCloser(strings.NewReader("secret-value"))}, nil
		})}}
		out, err := client.Fetch(t.Context(), Source{URL: "https://api.test/status"}, nil)
		if err == nil || len(out) != 0 || calls != 1 || strings.Contains(err.Error(), "secret-value") {
			t.Errorf("status=%d calls=%d err=%v", status, calls, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	c := Client{HTTP: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) { return nil, r.Context().Err() })}}
	if _, err := c.Search(ctx, "library", ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation: %v", err)
	}
}

func TestRegistrySearchOnlyReadsOfficialListing(t *testing.T) {
	target, err := SearchURL("  book store ", "")
	if err != nil || target != "https://registry.modelcontextprotocol.io/v0.1/servers?limit=12&search=book+store&version=latest" {
		t.Fatalf("target %s %v", target, err)
	}
	for _, args := range [][2]string{{"", ""}, {"ab", ""}, {"a/b", ""}, {"employee@example.org", ""}, {"files", "https://api.test/doc"}, {"", "https://127.0.0.1/openapi"}, {"", "https://api.test/{version}"}} {
		if _, err := SearchURL(args[0], args[1]); err == nil {
			t.Errorf("invalid search accepted: %+v", args)
		}
	}
	calls := 0
	client := fakeClient(t, `{
        "metadata":{"nextCursor":"not-public"},"servers":[
        {"server":{"name":"io.example/books","version":"1.4.0","description":"Book store",
        "repository":{"url":"https://code.example.org/books"},
        "remotes":[{"type":"streamable-http","url":"https://books.example.org/mcp","headers":[{"name":"Authorization","value":"not-public"}]},
        {"type":"streamable-http","url":"https://169.254.169.254/internal"},
        {"type":"streamable-http","url":"https://books.example.org/mcp?token=not-public"}],
        "packages":[{"command":"not-public"}]},"_meta":{"io.modelcontextprotocol.registry/official":{"status":"active"}}},
        {"server":{"name":"removed"},"_meta":{"io.modelcontextprotocol.registry/official":{"status":"deleted"}}}
    ]}`, func(r *http.Request) {
		calls++
		if r.URL.String() != target {
			t.Fatal("unexpected registry request")
		}
	})
	out, err := client.Search(t.Context(), "book store", "")
	var result discovery
	if err != nil || json.Unmarshal(out, &result) != nil || !result.Untrusted || !result.HasMore || len(result.Candidates) != 1 || calls != 1 || strings.Contains(string(out), "not-public") {
		t.Fatalf("listing %s %v", out, err)
	}
	item := result.Candidates[0]
	if item.Name != "io.example/books" || !item.HasPackages || len(item.Remotes) != 1 || !item.Remotes[0].RequiresHeaders || item.Remotes[0].URL != "https://books.example.org/mcp" {
		t.Fatalf("candidate %+v", item)
	}
}

func TestOpenAPIDiscoveryDoesNotExecuteCandidatesOrExternalReferences(t *testing.T) {
	const specURL = "https://docs.example.org/openapi.json"
	const doc = `{
      "openapi":"3.1.0","servers":[{"url":"https://books.example.org/api"}],
      "security":[{"apiKey":[]}],
      "components":{"parameters":{"page":{"name":"page","in":"query","schema":{"type":"integer"}}}},
      "paths":{
        "/books/{id}":{
          "parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"string"}}],
          "get":{"operationId":"book","summary":"Look up one book","security":[],
             "parameters":[{"$ref":"#/components/parameters/page"},{"in":"header","name":"X-Token","example":"secret-value"}],
             "responses":{"200":{"content":{"application/json":{}}}}}},
        "/private":{"get":{"summary":"private"}},
        "/bad":{"get":{"security":[],"parameters":[{"$ref":"https://other.test/spec#/components/parameters/page"}]}},
        "/post":{"post":{"security":[]}},
        "/text":{"get":{"security":[],"responses":{"200":{"content":{"text/plain":{}}}}}},
        "/required-auth":{"get":{"security":[],"parameters":[{"in":"header","name":"Authorization","required":true}]}},
        "/local":{"get":{"security":[],"servers":[{"url":"https://localhost"}]}}
      }
    }`
	calls := 0
	client := fakeClient(t, doc, func(r *http.Request) {
		calls++
		if r.URL.String() != specURL {
			t.Fatal("followed candidate")
		}
	})
	out, err := client.Search(t.Context(), "", specURL)
	var result discovery
	if err != nil || json.Unmarshal(out, &result) != nil || calls != 1 || len(result.Candidates) != 1 || !result.Untrusted || strings.Contains(string(out), "secret-value") {
		t.Fatalf("search %s %v", out, err)
	}
	item := result.Candidates[0]
	if item.Method != "GET" || item.Name != "book" || len(item.Parameters) != 2 || item.Source == nil {
		t.Fatalf("candidate %+v", item)
	}
	resolved, err := item.Source.Resolve(json.RawMessage(`{"id":"abc","page":3}`))
	if err != nil || resolved != "https://books.example.org/api/books/abc?page=3" {
		t.Fatalf("generated source %s %v", resolved, err)
	}
}

func TestSearchMalformedAndRelativeDocs(t *testing.T) {
	const target = "https://docs.example.org/api/spec.json"
	for _, v := range []struct{ body, expected string }{
		{`{"swagger":"2.0","host":"lookup.example.org","basePath":"/api","paths":{"/air":{"get":{}}}}`, "https://lookup.example.org/api/air"},
		{`{"openapi":"3.0.2","servers":[{"url":"../v1"}],"paths":{"/forecast":{"get":{}}}}`, "https://docs.example.org/v1/forecast"},
	} {
		out, err := fakeClient(t, v.body, nil).Search(t.Context(), "", target)
		if err != nil || !strings.Contains(string(out), v.expected) {
			t.Fatalf("relative URL %s %v", out, err)
		}
	}
	for _, body := range []string{"null", "{}", `{"paths":{}}`, strings.Repeat("a", maxDocument+1)} {
		if _, err := fakeClient(t, body, nil).Search(t.Context(), "", target); err == nil {
			t.Error("invalid OpenAPI document accepted")
		}
	}
	if _, err := fakeClient(t, "{}", nil).Search(t.Context(), "books", ""); err == nil {
		t.Fatal("invalid registry document accepted")
	}
}
