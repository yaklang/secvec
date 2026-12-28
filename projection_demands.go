package secvec

import "github.com/yaklang/minirehs/ragel"

// A track owns its own negative facts. An unregistered program, uncommitted
// view or independent subspan cannot prove the absence of a required token.
type witnessTerms struct {
	source ragel.LiteralProjection
	bits   uint64
	bound  bool
}

func observedTerms(src ragel.LiteralProjection) witnessTerms {
	terms, ok := src.Mask(projectionDocumentTerms.LiteralMask)
	return witnessTerms{src, terms[0], ok}
}
func (t witnessTerms) possible(groups uint64) bool { return !t.bound || t.bits&groups != 0 }

func (t witnessTerms) narrowing(st *ragel.StreamStats) bool {
	return needsNarrowing(st) && (st.RawByteMask[3]&^uint64(0xf) != 0 || t.possible(projectionEscapeLead))
}

// Classical markup can propagate a non-threatening token observation.
// Require the corresponding lexical witness to be absent for such cases too.
func (t witnessTerms) markup(n int, m *[4]uint64) bool {
	if t.possible(projectionClassAuth) {
		return true
	}
	if n <= 1024 && maskHas(m, '.') && maskHas(m, 'c') && maskHas(m, 'l') && maskHas(m, 's') {
		if bits, known := t.source.Bits(); !known || bits&(1<<factClassLoader) != 0 {
			return true
		}
	}
	if !maskHas(m, '<') {
		return false
	}
	const anyTag = 1<<markupXinclude | 1<<markupEsi | 1<<markupXslStyle | 1<<markupXslTransform | 1<<markupSsiExec | 1<<markupSsiInclude | 1<<markupDoctype | 1<<markupEntity
	tags, known := t.source.Mask(markupTerms.LiteralMask)
	return !known || tags[0]&anyTag != 0
}

// A candidate only means more evidence is required. The grammar interprets
// the exact header bytes and positions if any alternative remains.
func (t witnessTerms) classical(n int, trim *ragel.TrackTrimStats, m *[4]uint64, absent classicalPlan) bool {
	if n < 6 {
		return false
	}
	const binCtrl0 = uint64(0xffffffff) &^ (1<<'\t' | 1<<'\n' | 1<<'\r')
	if m[0]&binCtrl0 != 0 || m[1]>>63 != 0 {
		return true
	}
	if maskHas(m, '\n') && (trim.FirstByte == 'c' || trim.FirstByte == '(' || trim.FirstByte == 'i') {
		return true
	}
	if m[2]|m[3] != 0 {
		fb := trim.FirstByte
		if fb == 0 || fb == 0xac || fb == 0x80 || fb == 0xff || (fb&0x0f == 8 && fb >= 0x08 && fb <= 0x78) {
			return true
		}
	}
	if n >= 28 {
		if trim.TrailWS == 0 && trim.LastByte == 'B' && maskHas(m, 'G') && maskHas(m, 'M') && t.possible(projectionFooter) {
			return true
		}
		folded := m[1] | ((m[1] & (uint64(0x3ffffff) << 1)) << 32)
		if maskHas(m, '_') && (n > 32768 || maskHas(m, ':') && maskHas(m, '"') && m[0]&(0x3ff<<'0') != 0) && folded&haltCompilerLettersMask == haltCompilerLettersMask {
			return true
		}
	}
	hex := streamMarkerPossible(*m) && (!simpleMarkerWindow(*m) || n >= 8 && t.possible(projectionHexVersion))
	plan, _ := classicalFacts(*m, n, true, absent, hex)
	return plan&^checkMarkupAuth != 0 || plan&checkMarkupAuth != 0 && t.markup(n, m) ||
		mayHaveRuntimeFactory(*m, n) && t.possible(projectionRuntime)
}

func printableFieldTrack(mask *[4]uint64) bool {
	return mask[2]|mask[3]|(mask[0]&0xffffffff)|(mask[1]>>63) == 0
}
