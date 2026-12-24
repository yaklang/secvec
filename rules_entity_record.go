package secvec

import (
	"unicode"
	"unicode/utf8"

	"github.com/yaklang/minirehs/ragel"
)

// Observe the original spelling. A decoded JSON-shaped substring cannot
// establish which characters were introduced by normalization.
func (m *docContextModule) entityRecords(b *ragel.Builder) {
	f := b.Flag("entity_record")
	m.spec.flags.entityRecord = f
	id := b.RegisterTrackState("entity_record", false, func() ragel.TrackState {
		return &entityRecordState{flag: f}
	})
	b.OnPrefixTrack(ragel.PrefixSOI, ragel.TrackMaskRaw, false, func(c *ragel.ActionCtx) {
		if len(c.TrackBytes()) <= maxEntityRecord {
			c.EnterSubMachine(id)
		}
	}, "{&quot;")
}

const maxEntityRecord = 2048

// A small subset of JSON. Keys are ASCII identifiers. Leaves are
// unsigned integers or labels, with no escapes, URLs or expressions.
// Bound the stack and reject duplicate keys within their own object.
// A fingerprint collision can only reject the shape.
type entityRecordState struct {
	flag  ragel.FlagID
	g     jsonGrammar
	stack [6]struct {
		close byte
		start int
	}
	seen                      [32]uint64
	depth, count              int
	quoted, key, number, zero bool
	want                      string
	run                       [utf8.UTFMax]byte
	width, size               int
	prev                      byte
	dot                       bool
	hash                      uint64
}

func (s *entityRecordState) Reset() {
	*s = entityRecordState{flag: s.flag, depth: 1, quoted: true, key: true}
	s.stack[0].close = '}'
	s.g.state = '{'
}

func (s *entityRecordState) Step(_ *ragel.ActionCtx, b byte) bool {
	if !s.consume(b) {
		s.g.bad = true
		return false
	}
	return true
}

func (s *entityRecordState) consume(b byte) bool {
	if s.depth == 0 {
		return false
	}
	if len(s.want) > 0 {
		if b != s.want[0] {
			return false
		}
		s.want = s.want[1:]
		return true
	}
	if b == '&' && s.width == 0 {
		s.want = "quot;"
		return s.quote()
	}
	if s.quoted {
		if s.key {
			if s.size >= 40 || !isASCIIAlphaByte(b) && (s.size == 0 || b != '_' && !jsonDigit(b)) {
				return false
			}
			s.hash = s.hash*131 + uint64(asciiLowerLUT[b])
			s.size++
			return true
		}
		return s.label(b)
	}
	if jsonDigit(b) {
		if !s.number {
			s.g.value('v')
			s.number, s.zero = true, b == '0'
			return !s.g.bad
		}
		return !s.zero
	}
	s.number = false
	switch b {
	case ':':
		s.g.colon()
	case ',':
		s.g.comma(s.depth, s.stack[s.depth-1].close == ']')
	case '{', '[':
		if s.depth == len(s.stack) {
			return false
		}
		s.g.value(b)
		s.stack[s.depth].start = s.count
		s.stack[s.depth].close = b + 2 // '[' to ']', '{' to '}'
		s.depth++
	case '}', ']':
		s.depth--
		if b != s.stack[s.depth].close {
			return false
		}
		s.count = s.stack[s.depth].start
		s.g.close(b)
	default:
		return false
	}
	return !s.g.bad
}

func (s *entityRecordState) quote() bool {
	if !s.quoted {
		s.quoted, s.key = true, s.g.state == '{' || s.g.state == 'o'
		s.size, s.prev, s.hash, s.dot = 0, 0, 0, false
		return !s.number
	}
	s.quoted = false
	if s.key {
		if s.size == 0 || s.count == len(s.seen) {
			return false
		}
		for _, h := range s.seen[s.stack[s.depth-1].start:s.count] {
			if h == s.hash {
				return false
			}
		}
		s.seen[s.count] = s.hash
		s.count++
		s.g.key()
	} else {
		if s.prev == '.' {
			return false
		}
		s.g.value('v')
	}
	return !s.g.bad
}

func (s *entityRecordState) label(b byte) bool {
	// Allow one decimal point between digits but no dotted host or
	// path components. Check both sides before accepting the label.
	if s.prev == '.' && !jsonDigit(b) {
		return false
	}
	if b == '.' {
		if s.dot || !jsonDigit(s.prev) {
			return false
		}
		s.dot = true
	}
	if s.width > 0 || b >= utf8.RuneSelf {
		s.run[s.width] = b
		s.width++
		if !utf8.FullRune(s.run[:s.width]) {
			return true
		}
		r, n := utf8.DecodeRune(s.run[:s.width])
		if n != s.width || !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			return false
		}
		s.width = 0
	} else if !isASCIIAlphaByte(b) && !jsonDigit(b) && b != ' ' && b != '_' && b != '-' && b != '.' ||
		b == '-' && (b == s.prev || s.size == 0) {
		return false
	}
	s.prev = b
	s.size++
	return s.size <= 128
}

func (s *entityRecordState) OnEOF(c *ragel.ActionCtx) {
	if s.depth == 0 && !s.g.bad && s.g.state == 'v' {
		c.SetFlag(s.flag)
	}
}
