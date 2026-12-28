//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// A page reference may accompany a recorded event. It is never a proof
// by itself. Require a separate member that repeats the exact key and
// value of the event. These states only run inside a compact JSON string
// after an HTTP scheme. Gaps, escapes and further objects are forbidden.
const (
	eventScheme = eventDone + 1 + iota
	eventSlash
	eventAuthority
	eventHost
	eventHostEnd
	eventSuffix
	eventDomainEnd
	eventSegment
	eventSegmentPart
	eventPathEnd
	eventQueryName
	eventQueryAssign
	eventQueryValue
	eventQueryEnd
	eventFragment
	eventFragmentEnd
)

// One register holds the one-based ordinal of the reference and the
// low bit continues to mark list items. Neither can supply an event.
const eventInList = 1

func referenceStep(t ragel.SyntaxToken, phase uint64, c byte) uint64 {
	next := uint64(labelInvalid)
	switch phase {
	case eventSlash, eventAuthority:
		if c == '/' {
			next = phase + 1
		}
	case eventHost, eventSuffix:
		if t.ASCIIIdentifier() && t.End()-t.Start() <= 63 {
			next = eventHostEnd
			if phase == eventSuffix && t.ASCIIWord() && t.End()-t.Start() >= 2 &&
				!t.EqualFold("internal") && !t.EqualFold("local") && !t.EqualFold("localhost") &&
				!t.EqualFold("home") && !t.EqualFold("lan") && !t.EqualFold("onion") {
				next = eventDomainEnd
			}
		}
	case eventHostEnd, eventDomainEnd:
		switch c {
		case '-':
			next = eventHost
		case '.':
			next = eventSuffix
		case '/':
			if phase == eventDomainEnd {
				next = eventSegment
			}
		}
	case eventSegment, eventSegmentPart, eventPathEnd:
		switch {
		case phase != eventPathEnd && t.ASCIIIdentifier():
			next = eventPathEnd
		case phase == eventPathEnd && (c == '-' || c == '.'):
			next = eventSegmentPart
		case phase == eventPathEnd && c == '/':
			next = eventSegment
		case phase != eventSegmentPart && c == '?':
			next = eventQueryName
		case phase != eventSegmentPart && c == '#':
			next = eventFragment
		case phase != eventSegmentPart && c == '"':
			next = eventMore
		}
	case eventQueryName:
		if t.ASCIIName() && t.End()-t.Start() <= 32 {
			next = eventQueryAssign
		}
	case eventQueryAssign:
		if c == '=' {
			next = eventQueryValue
		}
	case eventQueryValue, eventFragment:
		if t.ASCIIIdentifier() {
			next = phase + 1
		}
	case eventQueryEnd, eventFragmentEnd:
		switch {
		case c == '"':
			next = eventMore
		case c == '-' || c == '.':
			next = phase - 1
		case phase == eventQueryEnd && c == '&':
			next = eventQueryName
		case phase == eventQueryEnd && c == '#':
			next = eventFragment
		}
	}
	return next
}

// The ordinary path reducer retains every token. Use one otherwise
// unused byte of its facts register for the scheme-relative reference.
// A complete JSON value ends in place of the closing quote.
const historyShift = 56
const historyQuerySlash = eventFragmentEnd + 1

func reduceHistoryURL(r *ragel.TokenRegisters, t ragel.SyntaxToken) {
	phase := r[argFacts] >> historyShift
	if phase != labelInvalid {
		if phase == labelStart {
			phase = eventSlash
		}
		c, _ := t.Symbol()
		if uint64(t.Start()) != r[argEnd] {
			phase = labelInvalid
		} else {
			// Historical request targets also include lists of labels
			// and relative segments. Reject a second slash, empty items
			// and dot segments. A slash may terminate a relative path.
			switch {
			case phase == eventQueryEnd && c == ',':
				phase = eventQueryValue
			case phase == eventQueryEnd && c == '/':
				phase = historyQuerySlash
			case phase == historyQuerySlash:
				if t.ASCIIIdentifier() {
					phase = eventQueryEnd
				} else {
					phase = labelInvalid
				}
			default:
				phase = referenceStep(t, phase, c)
			}
		}
		r[argFacts] = r[argFacts]&((1<<historyShift)-1) | phase<<historyShift
	}
	reduceArgument(r, t)
}

func recordedURL(sc *ragel.Scratch, f httpParamRef, m *httpFieldMeta, v *PVec2x) bool {
	st := &sc.Stats
	if f.loc != LocBody || m.container != httpJSON || m.broken || m.truncated || m.overflow || m.conflict || m.invalidEscapes != 0 || m.identifier || m.residual || m.noTrack ||
		st.BytesTotal != len(f.value) || st.HasDecoded || st.HasFences || !simpleHTTPText(st) || st.HighBytes != 0 ||
		!singleFamily(v[:], 1<<(DimPrimSSRFNetScheme-24)|1<<(Dim2xSubOpenRedirect-24)) {
		return false
	}
	s, r := argumentTrack(sc, f, m)
	if s == nil || r == nil || s.Status.Incomplete() || s.Bytes != uint64(len(f.value)) || uint64(s.Processed) != s.Bytes || r[argEnd] != s.Bytes || r[argCount] != uint64(s.Tokens) {
		return false
	}
	switch r[argFacts] >> historyShift {
	case eventSegment, eventPathEnd, eventQueryEnd, eventFragmentEnd, historyQuerySlash:
		return true
	}
	return false
}

func recordedURLOutput(out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, f httpParamRef, m *httpFieldMeta, v *PVec2x) bool {
	if f.loc != LocBody || m.container != httpJSON || m.broken || m.truncated || m.overflow || m.conflict || m.invalidEscapes != 0 || m.identifier || m.residual || m.noTrack ||
		out.Width() != len(f.value) || st.BytesTotal != len(f.value) || st.HasDecoded || st.HasFences || !simpleHTTPText(st) || st.HighBytes != 0 ||
		!singleFamily(v[:], 1<<(DimPrimSSRFNetScheme-24)|1<<(Dim2xSubOpenRedirect-24)) {
		return false
	}
	enc := argumentEncoding(f.loc, m)
	var obs ragel.ReductionFacts
	if enc == ragel.FieldIdentity {
		obs = acts.Reduction(ragel.TrackRaw)
	} else {
		obs = acts.FieldReduction()
		cov := obs.Coverage()
		if !cov.Mapped || cov.Encoding != enc || cov.Limited || cov.Runs > ragel.MaxSyntaxEdits ||
			cov.ErrorAt != -1 || cov.From != 0 || int(cov.To) != len(f.value) {
			return false
		}
	}
	var s ragel.SyntaxSummary
	var r ragel.TokenRegisters
	if obs.Summary.Read(&s) == nil || obs.Registers.Read(&r) == nil ||
		s.Status.Incomplete() || s.Bytes != uint64(len(f.value)) || uint64(s.Processed) != s.Bytes || r[argEnd] != s.Bytes || r[argCount] != uint64(s.Tokens) {
		return false
	}
	switch r[argFacts] >> historyShift {
	case eventSegment, eventPathEnd, eventQueryEnd, eventFragmentEnd, historyQuerySlash:
		return true
	}
	return false
}
