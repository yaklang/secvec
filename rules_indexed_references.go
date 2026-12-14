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
	b.OnMatch(b.Lit(index), func(c *ragel.ActionCtx) {
		if c.Track() != ragel.TrackRaw || c.MatchStart() < len(open)+4 {
			return
		}
		data := c.RawInput()
		first := len(open)
		list := data[0] == '['
		if list {
			first++
		} else if data[0] != '{' {
			return
		}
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
		end := first + len(label)
		if i < 0 || len(label) < 4 || end >= len(data) || data[end] != '"' || string(data[first:end]) != string(label) {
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

const maxLinkedItems = 64

// The number of complete, disjoint hits must match the number of
// independently placed discriminators. An extra class token, partial
// chain or other evidence anywhere in the region invalidates the proof.
func indexedReferences(sc *ragel.Scratch, e *payloadRulesEngine) bool {
	const tr = ragel.TrackRaw
	f, id := &e.flags, e.ids.deserJavaJSON
	one, many := sc.TrackHasFlag(tr, f.indexedRef), sc.TrackHasFlag(tr, f.indexedList)
	if !one && !many {
		return false
	}
	st := &sc.Stats
	if st.HasDecoded || st.B64Len != 0 || st.Ctrls != 0 || st.NullBytes != 0 || st.HighBytes != 0 ||
		st.HasFences || st.RawBracketImb != 0 || st.LexUnclosedQuote || st.CommentHits != 0 ||
		sc.TrackActiveChainMask(tr) != uint64(1)<<id || sc.HasFlag(f.hardFastjsonPkg) || sc.HasFlag(f.hardJavaSorted) ||
		sc.HasFlag(f.javaSerMagic) || sc.HasFlag(f.oastCanaryHost) || sc.HasFlag(f.highRiskSSRF) || sc.HasFlag(f.internalSSRFHost) ||
		sc.HasFlag(f.highRiskFile) || sc.HasFlag(f.commandAction) || sc.HasFlag(f.tmplDelims) || sc.HasFlag(f.hardXSS) {
		return false
	}
	n := sc.TrackSlot(tr, e.slots.linkedOrdinal)
	if n < 1 || n > maxLinkedItems || (n == 1) != one ||
		int32(sc.TrackChainHits(tr, id)) != n || int32(sc.TrackUnfencedHits(tr, id)) != n {
		return false
	}
	pos, ok := sc.TrackChainPositions(tr)
	const lenTypeToken = int32(len(`"@type"`))
	return ok && !pos.Incomplete && pos.Count == uint32(n) && pos.Disjoint == pos.Count &&
		pos.FirstTo-pos.FirstFrom == lenTypeToken && pos.LastTo-pos.LastFrom == lenTypeToken
}
