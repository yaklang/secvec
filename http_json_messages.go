package secvec

// The JSON framer binds a speaker before any field can be evicted.
// Offsets are local to a single document. Nested objects never inherit
// an envelope by spelling a key "role" or "content".
type jsonMessages struct {
	active bool
	seen   byte
	first  int
}

const (
	messageList uint8 = iota + 1
	messageItem
	messageParts
	messagePart
)

const (
	userInput uint8 = iota + 1
	assistantText
	textType
	partsRole
	pendingText
	pendingInput
	pendingOutput
	typeAfterText uint8 = 1 << 7
)

func (p *jsonMessages) enter(s, parent *jsonScope, depth int, key []byte, first int) {
	switch {
	case depth == 1 && parent.delimiter == '{' && s.delimiter == '[' && string(key) == "messages":
		s.message = messageList
	case parent.message == messageList && s.delimiter == '{':
		s.message, p.first = messageItem, first
	case parent.message == messageItem && s.delimiter == '[' && string(key) == "content":
		s.message = messageParts
	case parent.message == messageParts && s.delimiter == '{':
		s.message = messagePart
	}
}

func (p *jsonMessages) key(s *jsonScope, depth int, name []byte, r *httpRegionBudget) {
	if depth != 1 {
		if s.message != 0 && s.keys < 3 {
			s.keys++ // include skipped, null and compound values
		}
		return
	}
	var bit byte
	switch string(name) {
	case "messages":
		bit = 1
	case "prompt", "user_message", "user_prompt":
		bit = 2
	default:
		return
	}
	r.ambiguousPrompt = r.ambiguousPrompt || p.seen&bit != 0
	p.seen |= bit
}

func (p *jsonMessages) finish(s *jsonScope, b *httpParamBatch) {
	// An exact pair of keys. Resolve direct members in either order.
	// In a parts array each text leaf is visited at most once again,
	// even when its enclosing role appears last.
	if s.keys != 2 {
		return
	}
	low, high := p.first, len(b.slots)
	if s.message == messagePart {
		low = high - 2
	}
	if low < 0 || high-low < 2 {
		return
	}
	member := func(i int, name string) bool {
		f, m := &b.slots[i], &b.views.fields[i]
		return m.scope == s.offset+1 && m.component == httpValueOnly && !m.identifier && !m.truncated &&
			!m.overflow && !m.broken && !m.conflict && f.name == name
	}
	switch s.message {
	case messagePart:
		i, j := low, high-1
		if !member(i, "type") {
			i, j = j, i
		}
		if !member(i, "type") || !member(j, "text") {
			return
		}
		var pending uint8
		switch b.slots[i].value {
		case "text":
			pending = pendingText
		case "input_text":
			pending = pendingInput
		case "output_text":
			pending = pendingOutput
		default:
			return
		}
		if i > j {
			pending |= typeAfterText
		}
		b.views.fields[j].inputRole = pending
	case messageItem:
		i := low
		if member(i, "role") {
			low++
		} else {
			high--
			i = high
		}
		if !member(i, "role") {
			return
		}
		actor, allowed := userInput, pendingInput
		if b.slots[i].value != "user" {
			if b.regions.business == nil || b.slots[i].value != "assistant" {
				return
			}
			actor, allowed = assistantText, pendingOutput
		}
		if high-low == 1 && member(low, "content") {
			b.views.fields[low].inputRole = actor
			return
		}
		for j := low; j < high; j++ {
			m := &b.views.fields[j]
			kind := m.inputRole &^ typeAfterText
			if kind != pendingText && kind != allowed {
				continue
			}
			// A proven two-member part has adjacent type and text
			// fields. Only the optional business view needs both ends.
			if b.regions.business != nil && b.slots[j].value != "" && m.businessScalar == 0 {
				k := j - 1
				if m.inputRole&typeAfterText != 0 {
					k = j + 1
				}
				b.views.fields[k].inputRole = textType
				b.views.fields[i].inputRole = partsRole
			}
			m.inputRole = actor
		}
	}
}
