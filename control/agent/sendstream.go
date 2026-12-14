package agent

import (
	"bytes"
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/curu-labs/vbot-controld/control/llm"
)

// Streaming send: while the model streams a send(recipient="user", text=…) call, the
// text is decoded from the partial JSON arguments and shown to the user as
// message_delta events. The message id is chosen when streaming starts and is
// the id of the final message, so the client can close its draft (C2 §4).

// sendStreamer follows the tool calls of one model call.
type sendStreamer struct {
	emit   func(messageID, delta string)
	drafts map[int]*sendDraft
}

type sendDraft struct {
	raw       strings.Builder
	messageID string
	sent      int  // bytes of the decoded text already emitted
	skip      bool // a send to someone other than the user
}

func newSendStreamer(emit func(messageID, delta string)) *sendStreamer {
	return &sendStreamer{emit: emit, drafts: map[int]*sendDraft{}}
}

func (s *sendStreamer) onDelta(d llm.ToolInputDelta) {
	dr := s.drafts[d.Index]
	if dr == nil {
		dr = &sendDraft{}
		s.drafts[d.Index] = dr
	}
	dr.raw.WriteString(d.Delta)
	// The name may still be arriving (OpenAI streams it in pieces).
	if d.Name != ToolSend || dr.skip {
		return
	}
	fields := partialStrings(dr.raw.String())
	to, ok := fields["recipient"]
	if !ok {
		to, ok = fields["to"] // older calls
	}
	if !ok || !to.complete {
		return // the recipient decides whether the text is for the user
	}
	if !toUser(to.value) {
		dr.skip = true
		return
	}
	text, ok := fields["text"]
	if !ok || len(text.value) <= dr.sent {
		return
	}
	if dr.messageID == "" {
		dr.messageID = newID("msg_")
	}
	s.emit(dr.messageID, text.value[dr.sent:])
	dr.sent = len(text.value)
}

// messageID is the id streamed for the call at index, or "".
func (s *sendStreamer) messageID(index int) string {
	if dr := s.drafts[index]; dr != nil {
		return dr.messageID
	}
	return ""
}

// recipientFirst rewrites past send arguments as {"recipient": …, …}: it
// renames the older "to" and puts the recipient first. The model copies its
// earlier calls, and a send streams only once its recipient is known. The
// name "recipient" also sorts before "text", so gateways that re-serialize
// arguments with sorted keys keep that order.
func recipientFirst(input json.RawMessage) json.RawMessage {
	var fields map[string]json.RawMessage
	if json.Unmarshal(input, &fields) != nil {
		return input
	}
	recipient := fields["recipient"]
	if recipient == nil {
		recipient = fields["to"]
	}
	if recipient == nil {
		return input
	}
	keys := make([]string, 0, len(fields))
	for k := range fields {
		if k != "to" && k != "recipient" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var b bytes.Buffer
	b.WriteString(`{"recipient":`)
	b.Write(recipient)
	for _, k := range keys {
		kj, _ := json.Marshal(k)
		b.WriteByte(',')
		b.Write(kj)
		b.WriteByte(':')
		b.Write(fields[k])
	}
	b.WriteByte('}')
	return b.Bytes()
}

// toUser reports whether a send recipient means the user.
func toUser(to string) bool {
	to = strings.TrimSpace(to)
	return to == "" || to == recipientUser || to == defaultUserDisplay
}

type partialString struct {
	value    string
	complete bool
}

// partialStrings reads the top-level string fields of a JSON object that may
// be cut off anywhere. A value cut off mid-way is decoded as far as it safely
// goes (never splitting an escape or a UTF-8 character) and marked incomplete;
// scanning stops there. Later input only ever extends a decoded value.
func partialStrings(raw string) map[string]partialString {
	out := map[string]partialString{}
	i := skipSpace(raw, 0)
	if i >= len(raw) || raw[i] != '{' {
		return out
	}
	i++
	for {
		i = skipSpace(raw, i)
		if i >= len(raw) || raw[i] == '}' {
			return out
		}
		if raw[i] == ',' {
			i++
			continue
		}
		if raw[i] != '"' {
			return out
		}
		key, done, next := decodeString(raw, i+1)
		if !done {
			return out
		}
		i = skipSpace(raw, next)
		if i >= len(raw) || raw[i] != ':' {
			return out
		}
		i = skipSpace(raw, i+1)
		if i >= len(raw) {
			return out
		}
		if raw[i] == '"' {
			val, done, next := decodeString(raw, i+1)
			out[key] = partialString{value: val, complete: done}
			if !done {
				return out
			}
			i = next
			continue
		}
		next, ok := skipValue(raw, i)
		if !ok {
			return out
		}
		i = next
	}
}

func skipSpace(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r') {
		i++
	}
	return i
}

// decodeString decodes a JSON string body starting after its opening quote.
// It returns the decoded text, whether the closing quote was reached, and the
// index after it.
func decodeString(s string, i int) (string, bool, int) {
	var b strings.Builder
	for i < len(s) {
		c := s[i]
		switch {
		case c == '"':
			return b.String(), true, i + 1
		case c == '\\':
			if i+1 >= len(s) {
				return b.String(), false, i
			}
			switch e := s[i+1]; e {
			case '"', '\\', '/':
				b.WriteByte(e)
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case 'u':
				r, n, ok := decodeUnicode(s, i)
				if !ok {
					return b.String(), false, i
				}
				b.WriteRune(r)
				i += n
				continue
			default:
				b.WriteRune(utf8.RuneError)
			}
			i += 2
		default:
			if !utf8.FullRuneInString(s[i:]) {
				return b.String(), false, i
			}
			r, n := utf8.DecodeRuneInString(s[i:])
			b.WriteRune(r)
			i += n
		}
	}
	return b.String(), false, i
}

// decodeUnicode decodes \uXXXX at s[i:], joining a surrogate pair. ok is false
// when the escape (or the pair's second half) is not complete yet.
func decodeUnicode(s string, i int) (rune, int, bool) {
	hex4 := func(at int) (rune, bool) {
		if at+6 > len(s) || s[at] != '\\' || s[at+1] != 'u' {
			return 0, false
		}
		v, err := strconv.ParseUint(s[at+2:at+6], 16, 16)
		if err != nil {
			return utf8.RuneError, true
		}
		return rune(v), true
	}
	r, ok := hex4(i)
	if !ok {
		return 0, 0, false
	}
	if !utf16.IsSurrogate(r) {
		return r, 6, true
	}
	if r >= 0xDC00 { // a lone low surrogate
		return utf8.RuneError, 6, true
	}
	if i+6 >= len(s) || i+12 > len(s) && s[i+6] == '\\' {
		return 0, 0, false // the second half may still be coming
	}
	lo, ok := hex4(i + 6)
	if !ok {
		return utf8.RuneError, 6, true
	}
	if p := utf16.DecodeRune(r, lo); p != utf8.RuneError {
		return p, 12, true
	}
	return utf8.RuneError, 6, true
}

// skipValue skips a complete non-string JSON value at s[i:]; ok is false when
// it is cut off.
func skipValue(s string, i int) (int, bool) {
	depth := 0
	for i < len(s) {
		switch c := s[i]; c {
		case '"':
			_, done, next := decodeString(s, i+1)
			if !done {
				return i, false
			}
			i = next
			if depth == 0 {
				return i, true
			}
			continue
		case '{', '[':
			depth++
		case '}', ']':
			depth--
			if depth == 0 {
				return i + 1, true
			}
			if depth < 0 {
				return i, true // the enclosing object ends
			}
		case ',', ' ', '\t', '\n', '\r':
			if depth == 0 {
				return i, true // end of a number or literal
			}
		}
		i++
	}
	return i, false
}
