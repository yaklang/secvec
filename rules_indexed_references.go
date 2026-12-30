package secvec

import "github.com/yaklang/minirehs/ragel"

// A JSON-LD list member and a polymorphic object can share the exact
// same discriminator. Recognize only a complete indexed reference with
// a simple type, a decimal ordinal and a link without query or userinfo.
// In a sequence only the last caption may omit its link.
func (m *docContextModule) indexedReferences(b *ragel.Builder) {
	const (
		open    = `{"@type":"`
		index   = `","position":`
		atom    = `[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*`
		host    = `[A-Za-z][a-zA-Z0-9-]*(?:\.[a-zA-Z0-9-]+)*\.[a-zA-Z]+`
		link    = `"https?://` + host + `(?:/` + atom + `)+/?"`
		ord     = `[A-Z][a-z]+(?:[A-Z][a-z]+)+` + index + `[1-9][0-9]{0,3}`
		caption = `,"name":"[A-Za-z]+(?: [A-Za-z]+)*"`
		ref     = `(?:,"url":` + link + `|` + caption + `,"item":` + link + `)`
		member  = ord + ref + `}`
	)
	f := &m.spec.flags
	f.indexedRef = literalSuffix(b, "indexed_ref", open, member)
	f.indexedList = literalSuffix(b, "indexed_list", "["+open,
		member+`(?:,`+open+member+`)*,`+open+ord+`(?:`+ref+`|`+caption+`)}\]`)

	// The two machines above check syntax. Separately bind each
	// discriminator to the first one, and each ordinal to its predecessor.
	// No captured text outlives this callback. A negative count is sticky.
	count := b.Slot("linked_ordinal")
	m.spec.slots.linkedOrdinal = count
	refID := b.RegisterTrackState("indexed_ref_label", false, func() ragel.TrackState {
		return &indexedRefState{}
	})
	b.OnPrefixTrack(ragel.PrefixSOI, ragel.TrackMaskRaw, false, func(c *ragel.ActionCtx) {
		c.EnterSubMachine(refID)
		s := c.TrackState(refID).(*indexedRefState)
		if c.MatchEnd() == len(open)+1 {
			s.kind = 2 // list
		} else {
			s.kind = 1 // object
		}
	}, open, "["+open)
	b.OnMatch(b.Lit(index), func(c *ragel.ActionCtx) {
		if c.Track() != ragel.TrackRaw || c.MatchStart() < len(open)+4 {
			return
		}
		s := c.TrackState(refID).(*indexedRefState)
		if s.kind == 0 {
			return
		}
		list := s.kind == 2
		next := c.Slot(count) + 1
		if next <= 0 || next > maxLinkedItems {
			return
		}
		prev := c.Lookbehind(49)
		i := len(prev) - 1
		for i >= 0 && prev[i] != '"' {
			i--
		}
		label := prev[i+1:]
		if i < 0 || len(label) < 4 || !s.closed || len(label) != int(s.labelLen) || string(s.label[:s.labelLen]) != string(label) {
			c.SetSlot(count, -1)
			return
		}
		if list {
			var ordinal int32
			for _, digit := range c.Lookahead(5) {
				if !jsonDigit(digit) {
					break
				}
				ordinal = ordinal*10 + int32(digit-'0')
			}
			if ordinal != next {
				next = -1
			}
		}
		c.SetSlot(count, next)
	})
}

type indexedRefState struct {
	kind     uint8
	labelLen uint8
	closed   bool
	label    [49]byte
}

func (s *indexedRefState) Reset()                 { *s = indexedRefState{} }
func (s *indexedRefState) OnEOF(*ragel.ActionCtx) {}
func (s *indexedRefState) Step(_ *ragel.ActionCtx, b byte) bool {
	if s.closed {
		return false
	}
	if b == '"' {
		s.closed = true
		return false
	}
	if int(s.labelLen) >= len(s.label) {
		return false
	}
	s.label[s.labelLen] = b
	s.labelLen++
	return true
}

const maxLinkedItems = 64
