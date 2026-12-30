package grokimport

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/curu-labs/vbot-controld/auth"
)

// FetchBotFromLink resolves any of the 3 supported Grok Bot link formats into a card + `vcoderbot.grok/1` package JSON.
func (s *Store) FetchBotFromLink(ctx context.Context, caller auth.Principal, rawLink string) (Card, ExportPkg, []byte, error) {
	if !s.hasSession(ctx, caller) {
		return Card{}, ExportPkg{}, nil, ErrCursorNotConnected
	}
	shareID, slug, err := ParseLink(rawLink)
	if err != nil {
		return Card{}, ExportPkg{}, nil, err
	}
	ep := s.resolveEndpoints()
	var card Card
	if shareID != "" {
		card, err = s.fetchCardByID(ctx, ep, shareID)
	} else {
		card, err = s.fetchCardBySlug(ctx, ep, slug)
	}
	if err != nil {
		return card, ExportPkg{}, nil, err
	}

	var recipe map[string]any
	err = s.withToken(ctx, caller, func(access string) error {
		var ferr error
		recipe, ferr = s.fetchRecipe(ctx, ep, access, card.ShareID)
		return ferr
	})
	if err != nil {
		return card, ExportPkg{}, nil, err
	}
	pkg, err := ExportRecipe(recipe, card)
	if err != nil {
		return card, ExportPkg{}, nil, err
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

func (s *Store) fetchXAIPage(ctx context.Context, ep Endpoints, pageURL string) (string, error) {
	u, err := url.Parse(pageURL)
	if err != nil || !xaiHostAllowed(u, ep.XAIBase) {
		return "", ErrBadLink
	}
	code, data, err := s.send(ctx, http.MethodGet, pageURL, nil, "", map[string]string{
		"Accept":     "text/html",
		"User-Agent": "vbot-grok-import/1.0",
	})
	if err != nil {
		return "", err
	}
	if code == http.StatusNotFound {
		return "", ErrCardMissing
	}
	if code != http.StatusOK {
		return "", fmt.Errorf("x.ai 返回 HTTP %d", code)
	}
	return string(data), nil
}

func (s *Store) fetchCardByID(ctx context.Context, ep Endpoints, shareID string) (Card, error) {
	html, err := s.fetchXAIPage(ctx, ep, ep.XAIBase+"/bot/"+shareID)
	if err != nil {
		return Card{}, err
	}
	for _, c := range CardsFromHTML(html, ep.XAIBase) {
		if c.ShareID == shareID {
			return c, nil
		}
	}
	return Card{}, ErrCardMissing
}

func (s *Store) fetchCardBySlug(ctx context.Context, ep Endpoints, slug string) (Card, error) {
	html, err := s.fetchXAIPage(ctx, ep, ep.XAIBase+"/bot/marketplace/bots/"+slug)
	if err != nil {
		return Card{}, err
	}
	cards := CardsFromHTML(html, ep.XAIBase)
	for _, c := range cards {
		if c.Slug == slug {
			return c, nil
		}
	}
	if len(cards) == 1 {
		return cards[0], nil
	}
	return Card{}, ErrCardMissing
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

func (s *Store) fetchRecipe(ctx context.Context, ep Endpoints, access, shareID string) (map[string]any, error) {
	code, data, err := s.send(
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
		return nil, ErrNotShared
	case code != http.StatusOK:
		return nil, fmt.Errorf("Cursor 暂时无法提供该模板（HTTP %d）", code)
	case details == nil:
		return nil, ErrBadAnswer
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
		return nil, ErrBadAnswer
	}
	// Signed blob URL is fetched WITHOUT sending the user's Cursor token.
	bCode, bData, err := s.send(ctx, http.MethodGet, blobURL, nil, "", nil)
	if err != nil {
		return nil, err
	}
	if bCode != http.StatusOK {
		return nil, fmt.Errorf("模板内容下载失败（HTTP %d）", bCode)
	}
	var recipe map[string]any
	if json.Unmarshal(bData, &recipe) != nil {
		return nil, ErrBadAnswer
	}
	return recipe, nil
}

// --- Next.js Flight HTML Card Extraction & Recipe Conversion ---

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

func cleanStr(v any, limit int) string {
	var s string
	switch t := v.(type) {
	case string:
		s = t
	case float64:
		s = fmt.Sprint(t)
	default:
		return ""
	}
	s = strings.TrimSpace(ctrlCharRe.ReplaceAllString(s, ""))
	if utf8.RuneCountInString(s) > limit {
		s = string([]rune(s)[:limit])
	}
	return s
}

func oneLine(v any, limit int) string {
	s := strings.Join(strings.Fields(cleanStr(v, 100000)), " ")
	if utf8.RuneCountInString(s) > limit {
		s = string([]rune(s)[:limit])
	}
	return s
}

func firstStr(vals ...any) string {
	for _, v := range vals {
		if s := cleanStr(v, 100000); s != "" {
			return s
		}
	}
	return ""
}

func getField(m map[string]any, keys ...string) any {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil && v != "" {
			return v
		}
	}
	return nil
}

func cardFromEntry(e map[string]any, xaiBase string) *Card {
	href := cleanStr(getField(e, "addHref", "add_href", "href", "installUrl", "url"), 300)
	id := ""
	if m := botPathRe.FindStringSubmatch(href); m != nil {
		id = m[1]
	} else {
		for _, f := range []string{"shareId", "templateId", "botTemplateId", "publicShareId", "id"} {
			if c := cleanStr(e[f], 40); shareIDRe.MatchString(c) {
				id = c
				break
			}
		}
	}
	if id == "" {
		return nil
	}
	name := oneLine(getField(e, "botName", "name"), 100)
	if name == "" {
		return nil
	}
	c := &Card{
		ShareID:     id,
		Name:        name,
		Creator:     oneLine(getField(e, "sharerName", "creator", "author"), 100),
		Description: cleanStr(getField(e, "description", "summary", "tagline"), 2000),
		URL:         strings.TrimRight(xaiBase, "/") + "/bot/" + id,
	}
	if col := cleanStr(getField(e, "color", "avatarColor"), 40); hexColorRe.MatchString(col) {
		c.Color = col
	}
	if slug := cleanStr(getField(e, "slug", "marketplaceSlug", "id"), 80); slugRe.MatchString(slug) && slug != id {
		c.Slug = slug
	}
	return c
}

func cardsFromTree(e map[string]any, xaiBase string, found map[string]*Card, order *[]string) {
	if c := cardFromEntry(e, xaiBase); c != nil {
		if _, ok := found[c.ShareID]; !ok {
			found[c.ShareID] = c
			*order = append(*order, c.ShareID)
		}
	}
	for _, v := range e {
		switch t := v.(type) {
		case map[string]any:
			cardsFromTree(t, xaiBase, found, order)
		case []any:
			for _, it := range t {
				if m, ok := it.(map[string]any); ok {
					cardsFromTree(m, xaiBase, found, order)
				}
			}
		}
	}
}

func CardsFromHTML(html, xaiBase string) []Card {
	if xaiBase == "" {
		xaiBase = DefaultXAIBase
	}
	text := strings.ReplaceAll(extractNextFlightText(html), `\"`, `"`)
	if text == "" {
		text = strings.ReplaceAll(html, `\"`, `"`)
	}
	found := map[string]*Card{}
	var order []string
	walkJSONObjects(text, func(m map[string]any) { cardsFromTree(m, xaiBase, found, &order) })
	for _, m := range addHrefRe.FindAllStringSubmatchIndex(text, -1) {
		id := text[m[2]:m[3]]
		if _, ok := found[id]; ok {
			continue
		}
		entry := jsonObjectAt(text, strings.LastIndex(text[:m[0]], "{"))
		if entry == nil {
			entry = map[string]any{}
		}
		entry["shareId"] = id
		if c := cardFromEntry(entry, xaiBase); c != nil {
			found[c.ShareID] = c
			order = append(order, c.ShareID)
		}
	}
	out := make([]Card, 0, len(order))
	for _, id := range order {
		out = append(out, *found[id])
	}
	return out
}

func slugifySkillName(raw string) string {
	s := strings.Trim(slugSanRe.ReplaceAllString(strings.ToLower(strings.TrimSpace(raw)), "-"), "-")
	if len(s) > 64 {
		s = strings.Trim(s[:64], "-")
	}
	return s
}

func ExportRecipe(recipe map[string]any, card Card) (ExportPkg, error) {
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
	jobParts, factParts := extractRecipeMemories(recipe, asMap, asList)
	skills, gettingStartedSlug := extractRecipeSkills(recipe, asMap, asList)

	instructions := firstStr(recipe["instructions"], persona["instructions"], persona["systemPrompt"])
	if instructions == "" && len(jobParts) > 0 {
		instructions = strings.Join(jobParts, "\n\n")
	}
	if instructions == "" {
		instructions, _ = persona["description"].(string)
		instructions = strings.TrimSpace(instructions)
	}
	name := firstStr(persona["name"], recipe["botName"], recipe["name"], card.Name)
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
	pkg := ExportPkg{
		Format:         "vcoderbot.grok/1",
		Name:           name,
		Description:    firstStr(card.Description, persona["description"], recipe["description"]),
		Instructions:   instructions,
		GettingStarted: gettingStartedSlug,
		Skills:         skills,
		Routines:       rawList(recipe["routines"]),
		Plugins:        rawList(firstNonNil(recipe["plugins"], recipe["integrations"])),
		Memories:       factParts,
	}
	if pkg.Instructions == "" && len(pkg.Skills) == 0 {
		return pkg, ErrBadAnswer
	}
	return pkg, nil
}

func extractRecipeMemories(recipe map[string]any, asMap func(any) map[string]any, asList func(any) []any) (jobParts, factParts []string) {
	factParts = []string{}
	rawMem := getField(recipe, "memories", "memory")
	var entries []any
	if s, ok := rawMem.(string); ok {
		entries = []any{s}
	} else {
		entries = asList(rawMem)
	}
	for _, e := range entries {
		if s, ok := e.(string); ok {
			if cleanStr(s, 100000) != "" {
				factParts = append(factParts, strings.TrimSpace(s))
			}
			continue
		}
		m := asMap(e)
		txt := firstStr(m["content"], m["text"], m["profile"], m["md"])
		if txt == "" {
			continue
		}
		if cleanStr(m["kind"], 40) == "profile" {
			jobParts = append(jobParts, txt)
		} else {
			factParts = append(factParts, txt)
		}
	}
	return jobParts, factParts
}

func extractRecipeSkills(recipe map[string]any, asMap func(any) map[string]any, asList func(any) []any) ([]ExportSkill, string) {
	skills := []ExportSkill{}
	gettingStartedSlug := ""
	switch st := recipe["gettingStarted"].(type) {
	case string:
		if strings.TrimSpace(st) != "" {
			skills = append(skills, ExportSkill{
				Name:        "getting-started",
				Description: "Getting started with this bot.",
				Body:        st,
			})
			gettingStartedSlug = "getting-started"
		}
	case map[string]any:
		if body := firstStr(st["content"], st["body"], st["text"]); body != "" {
			n := slugifySkillName(firstStr(st["name"]))
			if n == "" {
				n = "getting-started"
			}
			d := firstStr(st["description"])
			if d == "" {
				d = "Getting started with this bot."
			}
			skills = append(skills, ExportSkill{Name: n, Description: d, Body: body})
			if n == "getting-started" {
				gettingStartedSlug = n
			}
		}
	}
	for _, item := range asList(recipe["skills"]) {
		var sk ExportSkill
		if s, ok := item.(string); ok {
			sk = ExportSkill{Name: slugifySkillName(s)}
		} else {
			m := asMap(item)
			sk = ExportSkill{
				Name:        slugifySkillName(firstStr(m["name"], m["title"], m["slug"])),
				Description: firstStr(m["description"], m["summary"]),
				Body:        firstStr(m["body"], m["instructions"], m["content"], m["text"]),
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
	return skills, gettingStartedSlug
}
