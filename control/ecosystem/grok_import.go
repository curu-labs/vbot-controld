package ecosystem

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/curu-labs/vbot-controld/tenant"
	"net"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"
)

// FetchGrokBotFromLink resolves any of the 3 supported Grok Bot link formats into a card + `vcoderbot.grok/1` package JSON.
func (s *AppStore) FetchGrokBotFromLink(ctx context.Context, caller tenant.Principal, rawLink string) (GrokCard, GrokExportPkg, []byte, error) {
	if !s.hasCursorSession(ctx, caller) {
		return GrokCard{}, GrokExportPkg{}, nil, ErrCursorNotConnected
	}
	shareID, slug, err := ParseGrokLink(rawLink)
	if err != nil {
		return GrokCard{}, GrokExportPkg{}, nil, err
	}
	ep := s.resolveCursorEndpoints()
	var card GrokCard
	if shareID != "" {
		card, err = s.fetchGrokCardByID(ctx, ep, shareID)
	} else {
		card, err = s.fetchGrokCardBySlug(ctx, ep, slug)
	}
	if err != nil {
		return card, GrokExportPkg{}, nil, err
	}

	var recipe map[string]any
	err = s.withCursorToken(ctx, caller, func(access string) error {
		var ferr error
		recipe, ferr = s.fetchCursorRecipe(ctx, ep, access, card.ShareID)
		return ferr
	})
	if err != nil {
		return card, GrokExportPkg{}, nil, err
	}
	pkg, err := ExportGrokRecipe(recipe, card)
	if err != nil {
		return card, GrokExportPkg{}, nil, err
	}
	rawJSON, err := json.Marshal(pkg)
	return card, pkg, rawJSON, err
}

func xaiHostAllowed(u *url.URL, xaiBase string) bool {
	if u == nil {
		return false
	}
	if base, err := url.Parse(xaiBase); err == nil && base.Host != "" && strings.EqualFold(u.Host, base.Host) {
		return true
	}
	if u.Scheme != "https" {
		return false
	}
	h := strings.ToLower(u.Hostname())
	return h == "x.ai" || h == "www.x.ai"
}

func (s *AppStore) fetchXAIPage(ctx context.Context, ep CursorEndpoints, pageURL string) (string, error) {
	u, err := url.Parse(pageURL)
	if err != nil || !xaiHostAllowed(u, ep.XAIBase) {
		return "", ErrGrokBadLink
	}
	code, data, err := s.cursorSend(ctx, http.MethodGet, pageURL, nil, "", map[string]string{
		"Accept":     "text/html",
		"User-Agent": "vbot-grok-import/1.0",
	})
	if err != nil {
		return "", err
	}
	if code == http.StatusNotFound {
		return "", ErrGrokCardMissing
	}
	if code != http.StatusOK {
		return "", fmt.Errorf("x.ai 返回 HTTP %d", code)
	}
	return string(data), nil
}

func (s *AppStore) fetchGrokCardByID(ctx context.Context, ep CursorEndpoints, shareID string) (GrokCard, error) {
	html, err := s.fetchXAIPage(ctx, ep, ep.XAIBase+"/bot/"+shareID)
	if err != nil {
		return GrokCard{}, err
	}
	for _, c := range GrokCardsFromHTML(html, ep.XAIBase) {
		if c.ShareID == shareID {
			return c, nil
		}
	}
	return GrokCard{}, ErrGrokCardMissing
}

func (s *AppStore) fetchGrokCardBySlug(ctx context.Context, ep CursorEndpoints, slug string) (GrokCard, error) {
	html, err := s.fetchXAIPage(ctx, ep, ep.XAIBase+"/bot/marketplace/bots/"+slug)
	if err != nil {
		return GrokCard{}, err
	}
	cards := GrokCardsFromHTML(html, ep.XAIBase)
	for _, c := range cards {
		if c.Slug == slug {
			return c, nil
		}
	}
	if len(cards) == 1 {
		return cards[0], nil
	}
	return GrokCard{}, ErrGrokCardMissing
}

func safeSignedBlobURL(v any, allowInsecure bool) string {
	raw, ok := v.(string)
	if !ok || strings.TrimSpace(raw) == "" {
		return ""
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.User != nil {
		return ""
	}
	if allowInsecure && (u.Scheme == "http" || u.Scheme == "https") {
		return u.String()
	}
	if u.Scheme != "https" {
		return ""
	}
	h := u.Hostname()
	if h == "" || strings.EqualFold(h, "localhost") || net.ParseIP(h) != nil {
		return ""
	}
	return u.String()
}

func (s *AppStore) fetchCursorRecipe(ctx context.Context, ep CursorEndpoints, access, shareID string) (map[string]any, error) {
	code, data, err := s.cursorSend(
		ctx,
		http.MethodPost,
		ep.APIBase+cursorImportDetailsPath,
		map[string]string{"shareId": shareID},
		access,
		map[string]string{"connect-protocol-version": "1"},
	)
	if err != nil {
		return nil, err
	}
	var details map[string]any
	_ = json.Unmarshal(data, &details)
	text := string(data)
	dcode, _ := details["code"].(string)
	switch {
	case cursorPlanRe.MatchString(text):
		return nil, ErrCursorPlanRequired
	case code == http.StatusUnauthorized || dcode == "unauthenticated" || cursorUnauth.MatchString(text):
		return nil, ErrCursorUnauthorized
	case code == http.StatusNotFound:
		return nil, ErrGrokNotShared
	case code != http.StatusOK:
		return nil, fmt.Errorf("Cursor 暂时无法提供该模板（HTTP %d）", code)
	case details == nil:
		return nil, ErrGrokBadAnswer
	}
	if r, ok := details["recipe"].(map[string]any); ok {
		return r, nil
	}
	tmpl, _ := details["template"].(map[string]any)
	var blobURL string
	for _, v := range []any{details["blobGetUrl"], details["blob_get_url"], tmpl["blobGetUrl"]} {
		if blobURL = safeSignedBlobURL(v, ep.AllowInsecureBlob); blobURL != "" {
			break
		}
	}
	if blobURL == "" {
		return nil, ErrGrokBadAnswer
	}
	// Signed blob URL is fetched WITHOUT sending the user's Cursor token!
	bCode, bData, err := s.cursorSend(ctx, http.MethodGet, blobURL, nil, "", nil)
	if err != nil {
		return nil, err
	}
	if bCode != http.StatusOK {
		return nil, fmt.Errorf("模板内容下载失败（HTTP %d）", bCode)
	}
	var recipe map[string]any
	if json.Unmarshal(bData, &recipe) != nil {
		return nil, ErrGrokBadAnswer
	}
	return recipe, nil
}

// --- Next.js Flight HTML Card Extraction & Recipe Conversion (`bot-lite` `grok.go` exact parity) ---

const nextFlightMarker = `self.__next_f.push([1,`

func extractNextFlightText(html string) string {
	var sb strings.Builder
	at := strings.Index(html, nextFlightMarker)
	for at >= 0 {
		start := at + len(nextFlightMarker)
		if start < len(html) && html[start] == '"' {
			end := start + 1
			for end < len(html) && html[end] != '"' {
				if html[end] == '\\' {
					end += 2
				} else {
					end++
				}
			}
			if end < len(html) {
				var chunk string
				if json.Unmarshal([]byte(html[start:end+1]), &chunk) == nil {
					sb.WriteString(chunk)
				}
			}
		}
		next := strings.Index(html[at+len(nextFlightMarker):], nextFlightMarker)
		if next < 0 {
			break
		}
		at = at + len(nextFlightMarker) + next
	}
	return sb.String()
}

func findMatchingBrace(text string, start int) int {
	depth, quoted, escaped := 0, false, false
	for i := start; i < len(text); i++ {
		c := text[i]
		if quoted {
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				quoted = false
			}
			continue
		}
		switch c {
		case '"':
			quoted = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func jsonObjectAt(text string, start int) map[string]any {
	if start < 0 || start >= len(text) || text[start] != '{' {
		return nil
	}
	end := findMatchingBrace(text, start)
	if end < 0 {
		return nil
	}
	var m map[string]any
	if json.Unmarshal([]byte(text[start:end+1]), &m) != nil {
		return nil
	}
	return m
}

func walkJSONObjects(text string, yield func(map[string]any)) {
	at := 0
	for {
		i := strings.IndexByte(text[at:], '{')
		if i < 0 {
			return
		}
		start := at + i
		end := findMatchingBrace(text, start)
		if end < 0 {
			return
		}
		var m map[string]any
		if json.Unmarshal([]byte(text[start:end+1]), &m) != nil {
			walkJSONObjects(text[start+1:end], yield)
		} else {
			yield(m)
		}
		at = end + 1
	}
}

func grokCleanStr(v any, limit int) string {
	var s string
	switch t := v.(type) {
	case string:
		s = t
	case float64:
		s = fmt.Sprint(t)
	default:
		return ""
	}
	s = strings.TrimSpace(grokCtrlRe.ReplaceAllString(s, ""))
	if utf8.RuneCountInString(s) > limit {
		s = string([]rune(s)[:limit])
	}
	return s
}

func grokOneLine(v any, limit int) string {
	s := strings.Join(strings.Fields(grokCleanStr(v, 100000)), " ")
	if utf8.RuneCountInString(s) > limit {
		s = string([]rune(s)[:limit])
	}
	return s
}

func grokFirstStr(vals ...any) string {
	for _, v := range vals {
		if s := grokCleanStr(v, 100000); s != "" {
			return s
		}
	}
	return ""
}

func grokGetField(m map[string]any, keys ...string) any {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil && v != "" {
			return v
		}
	}
	return nil
}

func grokCardFromEntry(e map[string]any, xaiBase string) *GrokCard {
	href := grokCleanStr(grokGetField(e, "addHref", "add_href", "href", "installUrl", "url"), 300)
	id := ""
	if m := grokBotPathRe.FindStringSubmatch(href); m != nil {
		id = m[1]
	} else {
		for _, f := range []string{"shareId", "templateId", "botTemplateId", "publicShareId", "id"} {
			if c := grokCleanStr(e[f], 40); grokShareIDRe.MatchString(c) {
				id = c
				break
			}
		}
	}
	if id == "" {
		return nil
	}
	name := grokOneLine(grokGetField(e, "botName", "name"), 100)
	if name == "" {
		return nil
	}
	c := &GrokCard{
		ShareID:     id,
		Name:        name,
		Creator:     grokOneLine(grokGetField(e, "sharerName", "creator", "author"), 100),
		Description: grokCleanStr(grokGetField(e, "description", "summary", "tagline"), 2000),
		URL:         strings.TrimRight(xaiBase, "/") + "/bot/" + id,
	}
	if col := grokCleanStr(grokGetField(e, "color", "avatarColor"), 40); grokHexColor.MatchString(col) {
		c.Color = col
	}
	if slug := grokCleanStr(grokGetField(e, "slug", "marketplaceSlug", "id"), 80); grokSlugRe.MatchString(slug) && slug != id {
		c.Slug = slug
	}
	return c
}

func grokCardsFromTree(e map[string]any, xaiBase string, found map[string]*GrokCard, order *[]string) {
	if c := grokCardFromEntry(e, xaiBase); c != nil {
		if _, ok := found[c.ShareID]; !ok {
			found[c.ShareID] = c
			*order = append(*order, c.ShareID)
		}
	}
	for _, v := range e {
		switch t := v.(type) {
		case map[string]any:
			grokCardsFromTree(t, xaiBase, found, order)
		case []any:
			for _, it := range t {
				if m, ok := it.(map[string]any); ok {
					grokCardsFromTree(m, xaiBase, found, order)
				}
			}
		}
	}
}

func GrokCardsFromHTML(html, xaiBase string) []GrokCard {
	if xaiBase == "" {
		xaiBase = DefaultXAIBase
	}
	text := strings.ReplaceAll(extractNextFlightText(html), `\"`, `"`)
	if text == "" {
		text = strings.ReplaceAll(html, `\"`, `"`)
	}
	found := map[string]*GrokCard{}
	var order []string
	walkJSONObjects(text, func(m map[string]any) { grokCardsFromTree(m, xaiBase, found, &order) })
	for _, m := range grokAddHrefRe.FindAllStringSubmatchIndex(text, -1) {
		id := text[m[2]:m[3]]
		if _, ok := found[id]; ok {
			continue
		}
		entry := jsonObjectAt(text, strings.LastIndex(text[:m[0]], "{"))
		if entry == nil {
			entry = map[string]any{}
		}
		entry["shareId"] = id
		if c := grokCardFromEntry(entry, xaiBase); c != nil {
			found[c.ShareID] = c
			order = append(order, c.ShareID)
		}
	}
	out := make([]GrokCard, 0, len(order))
	for _, id := range order {
		out = append(out, *found[id])
	}
	return out
}

func slugifyGrokSkillName(raw string) string {
	s := strings.Trim(grokSlugSanRe.ReplaceAllString(strings.ToLower(strings.TrimSpace(raw)), "-"), "-")
	if len(s) > 64 {
		s = strings.Trim(s[:64], "-")
	}
	return s
}

func ExportGrokRecipe(recipe map[string]any, card GrokCard) (GrokExportPkg, error) {
	asMap := func(v any) map[string]any {
		if m, ok := v.(map[string]any); ok && m != nil {
			return m
		}
		return map[string]any{}
	}
	asList := func(v any) []any {
		l, _ := v.([]any)
		return l
	}
	firstNonNil := func(vs ...any) any {
		for _, v := range vs {
			if v != nil {
				return v
			}
		}
		return nil
	}

	persona := asMap(firstNonNil(recipe["persona"], recipe["profile"]))

	var jobParts, factParts []string
	rawMem := grokGetField(recipe, "memories", "memory")
	var entries []any
	if s, ok := rawMem.(string); ok {
		entries = []any{s}
	} else {
		entries = asList(rawMem)
	}
	for _, e := range entries {
		if s, ok := e.(string); ok {
			if grokCleanStr(s, 100000) != "" {
				factParts = append(factParts, strings.TrimSpace(s))
			}
			continue
		}
		m := asMap(e)
		txt := grokFirstStr(m["content"], m["text"], m["profile"], m["md"])
		if txt == "" {
			continue
		}
		if grokCleanStr(m["kind"], 40) == "profile" {
			jobParts = append(jobParts, txt)
		} else {
			factParts = append(factParts, txt)
		}
	}

	skills := []GrokExportSkill{}
	gettingStartedSlug := ""
	switch st := recipe["gettingStarted"].(type) {
	case string:
		if strings.TrimSpace(st) != "" {
			skills = append(skills, GrokExportSkill{
				Name:        "getting-started",
				Description: "Getting started with this bot.",
				Body:        st,
			})
			gettingStartedSlug = "getting-started"
		}
	case map[string]any:
		if body := grokFirstStr(st["content"], st["body"], st["text"]); body != "" {
			n := slugifyGrokSkillName(grokFirstStr(st["name"]))
			if n == "" {
				n = "getting-started"
			}
			d := grokFirstStr(st["description"])
			if d == "" {
				d = "Getting started with this bot."
			}
			skills = append(skills, GrokExportSkill{Name: n, Description: d, Body: body})
			if n == "getting-started" {
				gettingStartedSlug = n
			}
		}
	}
	for _, item := range asList(recipe["skills"]) {
		var sk GrokExportSkill
		if s, ok := item.(string); ok {
			sk = GrokExportSkill{Name: slugifyGrokSkillName(s)}
		} else {
			m := asMap(item)
			sk = GrokExportSkill{
				Name:        slugifyGrokSkillName(grokFirstStr(m["name"], m["title"], m["slug"])),
				Description: grokFirstStr(m["description"], m["summary"]),
				Body:        grokFirstStr(m["body"], m["instructions"], m["content"], m["text"]),
			}
		}
		if sk.Name == "" {
			continue
		}
		if sk.Description == "" {
			sk.Description = sk.Name
		}
		if sk.Name == "getting-started" {
			gettingStartedSlug = "getting-started"
		}
		skills = append(skills, sk)
	}

	instructions := grokFirstStr(recipe["instructions"], persona["instructions"], persona["systemPrompt"])
	if instructions == "" && len(jobParts) > 0 {
		instructions = strings.Join(jobParts, "\n\n")
	}
	if instructions == "" {
		instructions, _ = persona["description"].(string)
		instructions = strings.TrimSpace(instructions)
	}
	name := grokFirstStr(persona["name"], recipe["botName"], recipe["name"], card.Name)
	if name == "" {
		name = "Grok Bot"
	}
	rawList := func(v any) []json.RawMessage {
		out := []json.RawMessage{}
		for _, it := range asList(v) {
			if b, err := json.Marshal(it); err == nil {
				out = append(out, b)
			}
		}
		return out
	}
	if factParts == nil {
		factParts = []string{}
	}
	pkg := GrokExportPkg{
		Format:         "vcoderbot.grok/1",
		Name:           name,
		Description:    grokFirstStr(card.Description, persona["description"], recipe["description"]),
		Instructions:   instructions,
		GettingStarted: gettingStartedSlug,
		Skills:         skills,
		Routines:       rawList(recipe["routines"]),
		Plugins:        rawList(firstNonNil(recipe["plugins"], recipe["integrations"])),
		Memories:       factParts,
	}
	if pkg.Instructions == "" && len(pkg.Skills) == 0 {
		return pkg, ErrGrokBadAnswer
	}
	return pkg, nil
}
