package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/morpheme"
)

// Delimiter admission can be lossy. Only CompleteInterpolation can
// supply the enclosed expression and the active spelling of each term.
func interpolationShape(st *ragel.StreamStats) bool {
	if st.HasFences || st.BytesTotal > maxProofBytes || st.NullBytes != 0 {
		return false
	}
	test := func(m [4]uint64, t ragel.TrackTrimStats) bool {
		const braces = 1<<('{'-64) | 1<<('}'-64)
		const angles = 1<<'<' | 1<<'>'
		switch t.FirstByte {
		case '{', '$', '#', '%':
			return m[1]&braces == braces && t.LastByte == '}' && m[0]&(1<<':') == 0
		case '<':
			return t.LastByte == '>' && m[0]&angles == angles && (m[0]&(1<<'#'|1<<'%') != 0 || st.HighBytes+st.NormHighBytes >= 3)
		}
		return false
	}
	return test(st.RawByteMask, st.RawTrim) || st.HasDecoded && test(st.NormByteMask, st.NormTrim) ||
		(st.RawTrim.FirstByte == 0xef || st.NormTrim.FirstByte == 0xef) && st.HighBytes+st.NormHighBytes >= 6
}

// The interpolation head pools only the semantics of a single bound
// expression. It does not learn delimiter spellings, service words,
// carrier type, absolute offsets or hashes of identifiers.
func expressionFeatures(p morpheme.Interpolation) (x [islandDims]float32) {
	apply := p.Calls > 0 || p.Indexes > 0 || p.Filters > 0
	compute := p.Infix > 0 && p.Numbers > 1
	for i, on := range [...]bool{
		apply || compute, apply, compute,
		p.Calls > 1, p.Members > 1, p.Names > 1, p.Indexes > 0,
		p.Literals > 0, p.Numbers > 0, p.Members > 0,
		p.Members > 0 && apply, p.Literals > 0 && apply,
		len(p.Body) == 1, p.Members == 1 && !apply,
	} {
		if on {
			x[i] = 1
		}
	}
	return x
}

// The learned head only distinguishes expression shapes. A normal
// template helper, field projection or formatting filter requires
// independent context. Width changes in the argument alone do not count.
func activeInterpolation(w *morpheme.Workspace, p morpheme.Interpolation) bool {
	if p.Filters > 0 {
		last := p.Body[len(p.Body)-1]
		return p.Literals == 1 && p.Filters == 1 && (w.IdentifierIs(last, "eval") || w.IdentifierIs(last, "interpret"))
	}
	if p.FoldedFrame || p.FoldedName && (p.Members != 0 || p.Indexes != 0 || p.Calls > 1) {
		return p.Calls > 0 || p.Indexes > 0 && p.Literals > 0 || p.Infix > 0 && p.Numbers > 1
	}
	// A plain script statement has its own language and no output
	// binding. Do not let chained method calls alone label it here.
	return !p.Statement && p.Calls > 1 && p.Members > 0 && p.Literals > 0
}

func (trace *familyTrace) interpolationDecision(w *morpheme.Workspace) islandDecision {
	p, ok := w.CompleteInterpolation()
	if !ok || !activeInterpolation(w, p) {
		return islandDecision{}
	}
	x := expressionFeatures(p)
	label, score := trace.inferProjected(&x, interpolationWeights[:])
	if label != ClassSSTI || score <= .5 {
		return islandDecision{}
	}
	return islandDecision{start: p.RawStart, end: p.RawEnd, decoded: p.View != morpheme.ViewRaw, contextual: true, structural: true, recover: true, family: label, strength: score}
}
