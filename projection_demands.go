package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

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

// A projection requests only value-changing witnesses. The authority,
// structural and header prefilters are deliberately broader in the HTTP
// classifier, where mere presence also contributes to an explanation.
func (t witnessTerms) vectorWitness(n int, trim *ragel.TrackTrimStats, m *[4]uint64, act ragel.ActionFacts, tr ragel.TrackKind, flags *payloadFlagIDs, a ragel.FlowActions, w *segmentWitness) bool {
	absent := classicalExclusions(act, tr, flags)
	if !t.classical(n, trim, m, absent) {
		return false
	}
	c, ok := vecplan.Containers(a, tr)
	if !ok {
		return true
	}
	if c.Binary() {
		x, bound := vecplan.DirectRecord(a, tr, false)
		if !bound {
			return true
		}
		if x != vecplan.NoRecord {
			return w.record(tr, x)
		}
	}
	if n >= 28 && (c.Compiler() || trim.TrailWS == 0 && trim.LastByte == 'B' && t.possible(projectionFooter)) {
		record, ready := c.Archive(a, tr, t.source, archiveLiterals)
		if !ready {
			return true
		}
		if record {
			return w.record(tr, vecplan.ArchiveRecord)
		}
	}
	hex := streamMarkerPossible(*m) && (!simpleMarkerWindow(*m) || n >= 8 && t.possible(projectionHexVersion))
	plan, _ := classicalFacts(*m, n, true, absent, hex)
	if plan&checkStructure != 0 {
		if x, ready := c.OctetRecord(a, tr, trim); ready {
			if x != vecplan.NoRecord {
				return w.record(tr, x)
			}
			plan &^= checkStructure
		}
	}
	if plan&checkStructure != 0 {
		if c.Text(a, tr, m, absent&checkStructure == 0, mayHaveQuoteEscapedStructure(*m)) {
			kind, ready := c.TextRecord(a, tr, absent&checkStructure == 0)
			if !ready {
				return true
			}
			if kind != vecplan.NoRecord {
				return w.record(tr, kind)
			}
		}
		plan &^= checkStructure
	}
	if plan&checkPercentEncoded != 0 && !c.PercentEncoded(a, tr) {
		plan &^= checkPercentEncoded
	}
	if !c.EncodedForm() {
		plan &^= checkBase64Encoded
	}
	if plan&checkEncoded != 0 {
		record, known := vecplan.EncodedRecord(a, tr, plan&checkPercentEncoded != 0)
		if known {
			plan &^= checkEncoded
			if record != vecplan.NoRecord {
				return w.record(tr, record)
			}
		}
	}
	if plan&checkExpression != 0 {
		if c.Expression(a, tr) {
			positive, known := c.ExpressionRecord(a, tr)
			if !known {
				return true
			}
			if positive {
				return w.commitClass(tr, classicalInspectMatch{family: ClassSSTI, isThreat: true})
			}
		}
		plan &^= checkExpression
	}
	if plan&checkMarkupAuth != 0 {
		if t.activeMarkup(n, m, c.SubsetDeclaration(), c.MarkupIdentity()) {
			match, observed := t.markupEvidence(n, m, c, a, tr)
			if !observed {
				return true
			}
			if match.isThreat {
				return w.commitClass(tr, match)
			}
		}
		plan &^= checkMarkupAuth
	}
	if plan&checkAuthority != 0 {
		match, ready := t.address(c, a, tr)
		if ready {
			plan &^= checkAuthority
			if match {
				return w.commitClass(tr, classicalInspectMatch{family: ClassSSRF, isThreat: true})
			}
		}
	}
	if c.RuntimeTail() && mayHaveRuntimeFactory(*m, n) && t.possible(projectionRuntime) {
		classes, ok := t.source.Classes(vecplan.RuntimeReference())
		if !ok {
			return true
		}
		if classes != 0 {
			return w.commitClass(tr, classicalInspectMatch{family: ClassDeserialization, serialState: serialStateConfirmedThreat, isThreat: true})
		}
	}
	return plan != 0
}

// activeMarkup requires the conjunction of syntax elements used by each
// consumer. Header-only observations never establish an active declaration.
func (t witnessTerms) activeMarkup(n int, m *[4]uint64, subset, identity bool) bool {
	if identity && t.possible(projectionClassAuth) {
		return true
	}
	if n <= 1024 && maskHas(m, '.') && maskHas(m, 'c') && maskHas(m, 'l') && maskHas(m, 's') {
		if bits, ok := t.source.Bits(); !ok || bits&(1<<factClassLoader) != 0 {
			return true
		}
	}
	if !maskHas(m, '<') {
		return false
	}
	z, ok := t.source.Mask(markupTerms.LiteralMask)
	if !ok {
		return true
	}
	a := z[0]
	both := func(x, y int) bool { return a&(1<<x) != 0 && a&(1<<y) != 0 }
	return both(markupXinclude, markupHref) && a&(1<<markupRefScheme) != 0 ||
		both(markupEsi, markupSrc) || a&(1<<markupXslStyle|1<<markupXslTransform) != 0 && a&(1<<markupXslDocument|1<<markupXslExtension) != 0 ||
		both(markupSsiExec, markupSsiCommand) || both(markupSsiInclude, markupSsiLocation) && a&(1<<markupSsiResource) != 0 ||
		subset && a&(1<<markupDoctype|1<<markupEntity) != 0
}

// Select a family only from a completed, same-track observation. The
// coordinate consumer needs no field spelling or mutable scanner state.
func (t witnessTerms) markupEvidence(n int, m *[4]uint64, c vecplan.ContainerFacts, a ragel.FlowActions, tr ragel.TrackKind) (classicalInspectMatch, bool) {
	evidence, ok := c.Markup(a, tr)
	if !ok {
		return classicalInspectMatch{}, false
	}
	if maskHas(m, '<') && (maskHas(m, ':') || maskHas(m, '!')) {
		tags, found := t.source.Mask(markupTerms.LiteralMask)
		if !found {
			return classicalInspectMatch{}, false
		}
		have := func(id int) bool { return tags[0]&(1<<id) != 0 }
		if maskHas(m, ':') {
			switch {
			case maskHas(m, '=') && have(markupXinclude) && have(markupHref) && have(markupRefScheme):
				return classicalInspectMatch{family: ClassXXE, isThreat: true}, true
			case maskHas(m, '=') && have(markupEsi) && have(markupSrc):
				return classicalInspectMatch{family: ClassSSRF, isThreat: true}, true
			case have(markupXslStyle) || have(markupXslTransform):
				if have(markupXslExtension) {
					return classicalInspectMatch{family: ClassSSTI, isThreat: true}, true
				}
				if have(markupXslDocument) {
					return classicalInspectMatch{family: ClassXXE, isThreat: true}, true
				}
			}
		}
		if maskHas(m, '!') {
			if maskHas(m, '-') && maskHas(m, '#') && maskHas(m, '=') && (have(markupSsiExec) && have(markupSsiCommand) || have(markupSsiInclude) && have(markupSsiLocation) && have(markupSsiResource)) {
				return classicalInspectMatch{family: ClassCMDi, isThreat: true}, true
			}
			if have(markupDoctype) || have(markupEntity) {
				if evidence.Remote {
					return classicalInspectMatch{family: ClassXXE, isThreat: true}, true
				}
				if evidence.NeedsEntity {
					return classicalInspectMatch{}, false
				}
			}
		}
	}
	if maskHas(m, 'e') && maskHas(m, 'y') && maskHas(m, 'J') && maskHas(m, '.') {
		if evidence.Unsigned {
			return classicalInspectMatch{family: ClassAuthTamper, isThreat: true}, true
		}
		if evidence.NeedsHeader {
			return classicalInspectMatch{}, false
		}
	}
	if evidence.Directory && maskHas(m, '=') {
		return classicalInspectMatch{family: ClassNoSQLiLDAPi, isThreat: true}, true
	}
	if n <= 1024 && maskHas(m, 'c') && maskHas(m, 'l') && maskHas(m, 's') && maskHas(m, '.') {
		bits, known := t.source.Bits()
		if !known {
			return classicalInspectMatch{}, false
		}
		if bits&(1<<factClassLoader) != 0 && (bits&(1<<factClassBinding) != 0 || evidence.ClassPath) {
			return classicalInspectMatch{family: ClassDeserialization, isThreat: true}, true
		}
	}
	return classicalInspectMatch{}, true
}
