package secvec

import (
	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
)

// Admission only. Require a percent escape and the punctuation of a
// structured reference. The record itself must be proven on one view.
func linePairShape(st *ragel.StreamStats) bool {
	const parts = 1<<':' | 1<<'/' | 1<<'.' | 1<<'<' | 1<<'>' | 1<<';' | 1<<'='
	return st.URLEncBytes >= 6 && st.BytesTotal <= 3*morpheme.MaxTransferToken &&
		!st.HasFences && st.HighBytes == 0 && (st.RawByteMask[0]&parts == parts || st.HasDecoded && st.NormByteMask[0]&parts == parts)
}

// A link value must bind a complete, qualified web reference inside
// matching brackets to its own relation parameter. Punctuation and
// names are verified on typed terms, never searched for in the value.
func relatedResource(v *morpheme.LiteralForm) bool {
	if !v.WordIs(0, "link") || !v.Joined(1) || v.Punct(1) != ':' || v.Punct(2) != '<' ||
		!(v.WordIs(3, "http") || v.WordIs(3, "https")) || v.Punct(4) != ':' || v.Punct(5) != '/' || v.Punct(6) != '/' || !v.Word(7) {
		return false
	}
	i, dotted := 8, false
	for (v.Punct(i) == '.' || v.Punct(i) == '-') && v.Word(i+1) {
		dotted = dotted || v.Punct(i) == '.'
		i += 2
	}
	if !dotted {
		return false
	}
	if v.Punct(i) == '/' {
		i++
		for v.Word(i) || v.Punct(i) == '/' || v.Punct(i) == '-' || v.Punct(i) == '.' {
			i++
		}
	}
	if v.Punct(i) != '>' || v.Punct(i+1) != ';' || !v.WordIs(i+2, "rel") || v.Punct(i+3) != '=' {
		return false
	}
	for j := 3; j <= i; j++ {
		if !v.Joined(j) {
			return false
		}
	}
	i += 4
	quoted := v.Punct(i) == '"'
	if quoted {
		i++
	}
	if !v.Word(i) {
		return false
	}
	i++
	for v.Punct(i) == '-' && v.Joined(i) && v.Word(i+1) && v.Joined(i+1) {
		i += 2
	}
	if quoted {
		if v.Punct(i) != '"' || !v.Joined(i) {
			return false
		}
		i++
	}
	return i == v.Len()
}

// This is a contextual observation of an encoded field boundary. Its
// enclosing value must be a scalar, not another header, log or document.
func splitReference(w *morpheme.Workspace) islandDecision {
	p := w.CompleteEscapedLinePair()
	if p == nil {
		return islandDecision{}
	}
	if p.InterruptedEnd != 0 {
		if !interruptedBinding(p) {
			return islandDecision{}
		}
	} else if !p.Terminated || p.First.Len() != 1 || !p.First.Word(0) || !relatedResource(&p.Second) {
		return islandDecision{}
	}
	return islandDecision{family: ClassCRLF, start: p.BreakStart, end: p.RawEnd, decoded: true, structural: true, recover: true, contextual: true}
}

// A real line boundary in an intact container is necessary. A control
// by itself cannot manufacture one. Require a compact scalar followed by
// an interrupted compound name, its own colon and a complete value.
func interruptedBinding(p *morpheme.EscapedLinePair) bool {
	a, b := &p.First, &p.Second
	if !p.Outer || p.BreakTransform != morpheme.TransformJSONEscape || !a.Word(0) || !b.Word(0) ||
		p.InterruptedStart < p.BreakEnd || p.InterruptedEnd <= p.InterruptedStart {
		return false
	}
	for j := 1; j < a.Len(); j += 2 {
		if !(a.Punct(j) == '.' || a.Punct(j) == '-') || !a.Joined(j) || !a.Word(j+1) || !a.Joined(j+1) {
			return false
		}
	}
	i := 1
	for b.Punct(i) == '-' && b.Joined(i) && b.Word(i+1) && b.Joined(i+1) {
		i += 2
	}
	return i >= 3 && int(p.BeforeTerm) <= i && b.Joined(i) && b.Punct(i) == ':' && b.Word(i+1) && i+2 == b.Len()
}
