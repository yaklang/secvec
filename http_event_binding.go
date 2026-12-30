//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// The compact grammar permits no gaps or escapes. Keep the offset of
// each key and the byte lengths of that key and its scalar. The four
// 16-bit slots in each register fit the private 1 KiB field budget.
// A list has no scalar length. A binding records its RHS length.
// A fifth key reuses the offset register in the plain label grammar.
// Only records with at most four keys may use the binding proof.
const (
	eventOffsets = eventSeen + 4
	eventWidths  = eventOffsets + 1
)

func reduceBoundEvent(r *ragel.TokenRegisters, t ragel.SyntaxToken) {
	phase := r[labelPhase]
	if phase == labelInvalid {
		return
	}
	count, n := r[labelCount], uint64(t.End()-t.Start())
	switch phase {
	case eventKeyName:
		if count < 4 && t.Start() <= fieldplan.MaxArgumentBytes && n <= 10 {
			r[eventOffsets] |= uint64(t.Start()) << (16 * count)
			r[eventWidths] |= n << (16 * count)
		}
	case eventLabel, eventAssignment:
		if count > 0 && count <= 4 && r[eventList]&eventInList == 0 && n <= 10 {
			shift := 16*(count-1) + 8
			r[eventWidths] = r[eventWidths]&^(0xff<<shift) | n<<shift
		}
	}
	reduceLabels(r, t)
	if phase == eventLabel && r[labelPhase] == eventAfterLabel && r[eventList] == 0 &&
		(t.EqualFold("http") || t.EqualFold("https")) {
		r[labelPhase] = eventScheme
	}
}

// A twice-encoded record needs the normalized track's reducer. The public
// field view uses a single percent decoding. Require both full spans and
// the exact activation of a single event in the normalized grammar.
func boundEventLabel(sc *ragel.Scratch, f httpParamRef, p payloadSpan, first *ragel.SyntaxSummary) bool {
	st := &sc.Stats
	count := int(st.Freq['%'])
	if first == nil || count == 0 || int(first.Processed)+2*count != len(f.value) || st.NormLen+4*count != len(f.value) ||
		st.Ctrls != 0 || st.NullBytes != 0 || st.HighBytes != 0 || st.B64Len != 0 || st.QueryPlusDecoded ||
		st.CommentHits != 0 || st.EvasionUnicodeHits != 0 || st.HTMLEntCount != 0 || st.HexUniEsc != 0 ||
		!st.NormValidUTF8 || st.NormByteMask[0]&0xffffffff != 0 || st.NormByteMask[1]>>63 != 0 {
		return false
	}
	s, r := sc.TrackSyntax(ragel.TrackDecoded), sc.TrackReduction(ragel.TrackDecoded)
	if s == nil || r == nil || r[labelPhase] != eventDone || r[eventMatch] != uint64(p.from)<<32|uint64(p.to) ||
		r[labelCount] < 2 || r[labelCount] > 4 || r[labelEnd] != s.Bytes || int(s.Processed) != st.NormLen ||
		s.Bytes != uint64(s.Processed) || s.Status.Incomplete() || s.Tabs != 0 || s.Newlines != 0 {
		return false
	}
	q := &s.JSON
	if q.Status != ragel.SyntaxComplete || q.Recoveries != 0 || q.Escapes != 0 || q.Objects != 1 || uint64(q.Pairs) != r[labelCount] {
		return false
	}

	return matchingEvent(sc, f, r, p)
}

// Bind the label and the echoed scalar on the same accepted track.
// A companion reference must have a third, independent owner. Never
// interpret a credential or destination parameter as inert metadata.
func matchingEvent(sc *ragel.Scratch, f httpParamRef, r *ragel.TokenRegisters, p payloadSpan) bool {
	if r[labelCount] > 4 {
		return false
	}
	st := &sc.Stats
	// Matching folded token IDs alone would conflate distinct keys.
	// Both the name and its value must be literal wire bytes.
	rawSpan := func(a, b int) string {
		if a < 0 || b <= a || b > st.NormLen || b-a > 10 {
			return ""
		}
		lo, hi := sc.NormRawRange(a, b)
		if hi-lo != b-a || lo < 0 || hi > len(f.value) {
			return ""
		}
		return f.value[lo:hi]
	}
	key := rawSpan(p.from, p.to-1)
	if len(key) < 3 {
		return false
	}
	var value, repeated string
	for i := uint64(0); i < r[labelCount]; i++ {
		start := int(uint16(r[eventOffsets] >> (16 * i)))
		widths := r[eventWidths] >> (16 * i)
		end, n := start+int(uint8(widths)), int(uint8(widths>>8))
		a := end + 3 // closing quote, colon, opening quote
		field := rawSpan(start, end)
		if link := r[eventList] >> 1; link != 0 {
			keyFacts := independentKey(field)
			role := keyFacts.role
			if field == "" || keyFacts.uses&useNavigation != 0 || role == HTTPRoleCredential || role == HTTPRoleToken || r[labelCount] < 3 {
				return false
			}
			if i+1 == link {
				continue
			}
		}
		if a == p.from {
			repeated = rawSpan(p.to, p.to+n)
		} else if field == key {
			value = rawSpan(a, a+n)
		}
	}
	return value != "" && value == repeated
}

func boundEventLabelOutput(out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, f httpParamRef, p payloadSpan, first *ragel.SyntaxSummary) bool {
	count := int(st.Freq['%'])
	if first == nil || count == 0 || int(first.Processed)+2*count != len(f.value) || st.NormLen+4*count != len(f.value) ||
		st.Ctrls != 0 || st.NullBytes != 0 || st.HighBytes != 0 || st.B64Len != 0 || st.QueryPlusDecoded ||
		st.CommentHits != 0 || st.EvasionUnicodeHits != 0 || st.HTMLEntCount != 0 || st.HexUniEsc != 0 ||
		!st.NormValidUTF8 || st.NormByteMask[0]&0xffffffff != 0 || st.NormByteMask[1]>>63 != 0 {
		return false
	}
	obs := acts.Reduction(ragel.TrackDecoded)
	var s ragel.SyntaxSummary
	var r ragel.TokenRegisters
	if obs.Summary.Read(&s) == nil || obs.Registers.Read(&r) == nil {
		return false
	}
	if r[labelPhase] != eventDone || r[eventMatch] != uint64(p.from)<<32|uint64(p.to) ||
		r[labelCount] < 2 || r[labelCount] > 4 || r[labelEnd] != s.Bytes || int(s.Processed) != st.NormLen ||
		s.Bytes != uint64(s.Processed) || s.Status.Incomplete() || s.Tabs != 0 || s.Newlines != 0 {
		return false
	}
	q := &s.JSON
	if q.Status != ragel.SyntaxComplete || q.Recoveries != 0 || q.Escapes != 0 || q.Objects != 1 || uint64(q.Pairs) != r[labelCount] {
		return false
	}
	return matchingEventOutput(out, st, f, &r, p)
}

func matchingEventOutput(out ragel.RegionOutput, st *ragel.StreamStats, f httpParamRef, r *ragel.TokenRegisters, p payloadSpan) bool {
	if r[labelCount] > 4 {
		return false
	}
	rawSpan := func(a, b int) string {
		if a < 0 || b <= a || b > st.NormLen || b-a > 10 {
			return ""
		}
		lo, hi, ok := out.Facts().NormRawRange(a, b)
		if !ok || hi-lo != b-a || lo < 0 || hi > len(f.value) {
			return ""
		}
		return f.value[lo:hi]
	}
	key := rawSpan(p.from, p.to-1)
	if len(key) < 3 {
		return false
	}
	var value, repeated string
	for i := uint64(0); i < r[labelCount]; i++ {
		start := int(uint16(r[eventOffsets] >> (16 * i)))
		widths := r[eventWidths] >> (16 * i)
		end, n := start+int(uint8(widths)), int(uint8(widths>>8))
		a := end + 3
		field := rawSpan(start, end)
		if link := r[eventList] >> 1; link != 0 {
			keyFacts := independentKey(field)
			role := keyFacts.role
			if field == "" || keyFacts.uses&useNavigation != 0 || role == HTTPRoleCredential || role == HTTPRoleToken || r[labelCount] < 3 {
				return false
			}
			if i+1 == link {
				continue
			}
		}
		if a == p.from {
			repeated = rawSpan(p.to, p.to+n)
		} else if field == key {
			value = rawSpan(a, a+n)
		}
	}
	return value != "" && value == repeated
}
