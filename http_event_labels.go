//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// A single event spelling can occur as an entire label inside a data
// record. Keep the exact interval of the apparent attribute in the
// declared field grammar so the decoded chain must explain that interval.
const (
	eventList = labelCount + 1 + iota
	eventStart
	eventMatch
	eventSeen
)

const (
	eventKeyQuote = labelInvalid + 1 + iota
	eventKeyName
	eventCloseKey
	eventColon
	eventValue
	eventLabel
	eventAfterLabel
	eventAssignment
	eventCloseValue
	eventMore
	eventNextItem
	eventDone
)

// Accept one compact object containing strings and flat string lists.
// A page reference requires the additional binding in matchingEvent.
// No escapes, expressions, calls, empty items or duplicate keys.
// The independent JSON parser must also reach EOF.
func reduceEventLabel(r *ragel.TokenRegisters, t ragel.SyntaxToken, phase uint64, c byte) {
	if phase == eventScheme {
		if c == ':' {
			if r[eventList] == 0 && r[labelCount] <= 4 {
				r[eventList] = r[labelCount] << 1
				r[labelPhase] = eventSlash
			}
			return
		}
		phase = eventAfterLabel
	} else if phase > eventScheme {
		r[labelPhase] = referenceStep(t, phase, c)
		return
	}
	switch phase {
	case eventKeyQuote:
		if c != '"' {
			return
		}
	case eventKeyName:
		if !acceptLabelKey(r, t, eventSeen) {
			return
		}
	case eventCloseKey:
		if c != '"' {
			return
		}
	case eventColon:
		if c != ':' {
			return
		}
	case eventValue, eventNextItem:
		if c == '[' && phase == eventValue {
			r[eventList] |= eventInList
			r[labelPhase] = eventNextItem
			return
		}
		if c == '"' {
			r[labelPhase] = eventLabel
		}
		return
	case eventLabel:
		if (!t.Name() && !t.Number()) || t.End()-t.Start() > 128 {
			return
		}
		r[eventStart] = 0
		if t.ASCIIName() {
			r[eventStart] = uint64(t.Start())
		}
	case eventAfterLabel:
		if c == '"' {
			r[labelPhase] = eventMore
			return
		}
		if c != '=' || r[eventStart] == 0 || r[eventMatch] != 0 || r[eventList]&eventInList != 0 {
			return
		}
		r[eventMatch] = r[eventStart]<<32 | uint64(t.End())
	case eventAssignment:
		if (!t.ASCIIWord() && !t.Number()) || t.End()-t.Start() > 10 {
			return
		}
	case eventCloseValue:
		if c != '"' {
			return
		}
	case eventMore:
		if r[eventList]&eventInList != 0 {
			switch c {
			case ']':
				r[eventList] &^= eventInList
				r[labelPhase] = eventMore
			case ',':
				r[labelPhase] = eventNextItem
			}
		} else if c == ',' {
			r[labelPhase] = eventKeyQuote
		} else if c == '}' {
			r[labelPhase] = eventDone
		}
		return
	default:
		return
	}
	r[labelPhase] = phase + 1
}

func (w *HTTPRegionWorkspace) eventLabelOutput(index int, out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, f httpParamRef, m *httpFieldMeta, v *PVec2x) bool {
	id := w.engine.ids.xssEventAttr
	if m.argument != ragel.SyntaxJSON || m.broken || m.conflict || m.truncated || m.residual || m.invalidEscapes != 0 ||
		m.component != httpValueOnly || m.identifier || m.filename || m.literal || m.noTrack || m.overflow || m.keyFacts.has(useNavigation) ||
		!st.HasDecoded || st.HasFences || st.BidiMarkHits != 0 || st.BytesTotal != len(f.value) || st.Freq['+'] != 0 ||
		!singleFamily(v[:], 1<<(DimPrimXSSEventProto-24)) {
		return false
	}
	const tr = ragel.TrackDecoded
	var only [ragel.DirtyChainWords]uint64
	only[id>>6] = 1 << (id & 63)
	if acts.ChainWords(ragel.TrackRaw) != [ragel.DirtyChainWords]uint64{} ||
		acts.ChainWords(tr) != only || acts.Chain(tr, id).Hits != 1 {
		return false
	}
	p, ok := (trackRelations{acts, tr, st.NormLen}).span(id)
	if !ok {
		return false
	}
	var s ragel.SyntaxSummary
	var argReg argumentState
	obs, ok := argumentTrackOutput(out, f.loc, m, st, false, acts, &s, &argReg)
	if !ok {
		return false
	}
	if m.boundEvent {
		return boundEventLabelOutput(out, st, acts, f, p, &s) && w.uniqueReportKey(index)
	}
	if !simpleHTTPText(st) || st.URLEncBytes != int(st.Freq['%'])*3 {
		return false
	}
	r := (*ragel.TokenRegisters)(&argReg)
	changes, ok := obs.EditChanges()
	if !ok || r[labelPhase] != eventDone || r[eventMatch] != uint64(p.from)<<32|uint64(p.to) ||
		r[labelCount] < 2 || r[labelEnd] != s.Bytes || int(s.Processed) != st.NormLen || s.Bytes != uint64(s.Processed) ||
		s.Status.Incomplete() || s.Tabs != 0 || s.Newlines != 0 || int(changes) != int(st.Freq['%']) {
		return false
	}
	a, b, okRange := obs.RawRange(uint32(p.from), uint32(p.to))
	lo, hi, okNorm := out.Facts().NormRawRange(p.from, p.to)
	if !okRange || !okNorm || lo < 0 || lo >= hi || int(a) != lo || int(b) != hi {
		return false
	}
	if r[eventList]>>1 != 0 && !matchingEventOutput(out, st, f, r, p) {
		return false
	}
	q := &s.JSON
	return q.Status == ragel.SyntaxComplete && q.Recoveries == 0 && q.Escapes == 0 && q.Objects == 1 && uint64(q.Pairs) == r[labelCount] && w.uniqueReportKey(index)
}

// Confirm only a low-confidence request with no independent local vote.
// The value vector and the model cuts remain unchanged.
func (f *HTTPFilter) checkEventLabel(s *httpValueSlot, field *HTTPRegion, out *HTTPFilterResult) bool {
	role := field.Vector.Role()
	if (role != HTTPRoleDocument && role != HTTPRoleMetadata) || field.Vector[DimHTTPParamRepeated] != 0 || field.Vector[DimHTTPParamComplete] == 0 {
		return false
	}
	hit, _, n := f.decision.test(s.vector[:], &f.decision)
	out.ScoredValues++
	out.ValueTrees += n
	return !hit
}
