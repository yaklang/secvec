package secvec

import (
	"strconv"

	"github.com/yaklang/minirehs/morpheme"
)

// messageDescriptor observes typed JSON events. The object describes
// proposed headers independently of the enclosing wire framing. A proof
// is contextual and may only own the conflicting scalar in this record.
type messageDescriptor struct {
	levels                [4]descriptorRole // root, optional request, headers, optional pair
	key                   descriptorRole
	owner, body           uint8
	request, invalid      bool
	pairSize              uint8
	lengthKey, haveLength bool
	size                  int64
	witness               int // one-based scalar ordinal in the caller's stream
}

type descriptorRole uint8

const (
	messageObject descriptorRole = iota + 1
	requestMember
	bodyMember
	headersMember
	headerObject
	headerRows
	headerTuple
	lengthMember
)

func (m *messageDescriptor) name(depth int, name []byte) {
	m.key = 0
	if depth < 1 || depth > len(m.levels) || m.invalid {
		return
	}
	switch m.levels[depth-1] {
	case messageObject:
		switch string(name) {
		case "request":
			if depth == 1 {
				m.key = requestMember
			}
		case "headers":
			m.key = headersMember
		case "body":
			m.key = bodyMember
		}
	case headerObject:
		if httpEqualFold(name, "content-length") {
			m.key = lengthMember
		}
	}
}

func (m *messageDescriptor) open(depth int, kind byte) {
	key := m.key
	m.key = 0
	if m.invalid {
		return
	}
	if depth == 0 {
		m.invalid = kind != '{'
		m.levels[0] = messageObject
		return
	}
	if depth > len(m.levels) {
		return
	}
	parent := m.levels[depth-1]
	if depth == len(m.levels) {
		m.invalid = parent == headerTuple
		return
	}
	m.levels[depth] = 0
	switch parent {
	case messageObject:
		switch key {
		case requestMember:
			m.invalid = m.request || kind != '{'
			m.request = true
			m.levels[depth] = messageObject
		case headersMember:
			m.invalid = m.owner != 0
			m.owner = uint8(depth)
			if kind == '{' {
				m.levels[depth] = headerObject
			} else {
				m.levels[depth] = headerRows
			}
		case bodyMember:
			m.invalid = true
		}
	case headerRows:
		m.invalid = kind != '['
		m.levels[depth] = headerTuple
		m.pairSize, m.lengthKey = 0, false
	case headerObject, headerTuple:
		m.invalid = true
	}
}

func (m *messageDescriptor) close(depth int) {
	if depth >= 1 && depth <= len(m.levels) && m.levels[depth-1] == headerTuple && m.pairSize != 2 {
		m.invalid = true
	}
}

// Retain the integer from the producing grammar. Only an actual quoted
// length needs a bounded conversion of its complete scalar spelling.
type descriptorValue struct {
	text            []byte
	n               int64
	quoted, integer bool
}

func (v descriptorValue) length() (int64, bool) {
	if !v.quoted {
		return v.n, v.integer
	}
	if len(v.text) == 0 || len(v.text) > 20 || v.text[0] == '+' {
		return 0, false
	}
	n, err := strconv.ParseInt(string(v.text), 10, 64)
	return n, err == nil
}

// The tuple name and value must be the only two items in the same row.
// A flat record key, a sibling object or a loose count has no role here.
func (m *messageDescriptor) scalar(depth int, v descriptorValue, ordinal int) {
	key := m.key
	m.key = 0
	if depth < 1 || depth > len(m.levels) || m.invalid {
		return
	}
	switch m.levels[depth-1] {
	case messageObject:
		switch key {
		case bodyMember:
			m.invalid = !v.quoted || m.body != 0
			m.body = uint8(depth)
		case headersMember, requestMember:
			m.invalid = true
		}
		return
	case headerObject:
		if !v.quoted && !v.integer {
			m.invalid = true
			return
		}
		if key != lengthMember {
			return
		}
	case headerRows:
		m.invalid = true
		return
	case headerTuple:
		m.pairSize++
		switch m.pairSize {
		case 1:
			m.invalid = !v.quoted || len(v.text) > morpheme.MaxVerifySpanBytes || !httpFieldName(v.text)
			m.lengthKey = httpEqualFold(v.text, "content-length")
			return
		case 2:
			if !v.quoted && !v.integer {
				m.invalid = true
				return
			}
			if !m.lengthKey {
				return
			}
		default:
			m.invalid = true
			return
		}
	default:
		return
	}
	n, ok := v.length()
	if !ok || ordinal < 1 {
		m.invalid = true
		return
	}
	if m.witness == 0 && (n < 0 || m.haveLength && n != m.size) {
		m.witness = ordinal
	}
	m.size, m.haveLength = n, true
}

func (m *messageDescriptor) conflict() int {
	if m.invalid || m.body != m.owner || m.request && m.owner != 2 {
		return 0
	}
	return m.witness
}
