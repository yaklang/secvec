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

func hasBinaryLead(trim *ragel.TrackTrimStats) bool {
	fb := trim.FirstByte
	switch fb {
	case 0xac, 0x80, 0x04, 0x00, 0xff, 0x1f:
		return true
	}
	return fb&0x0f == 8 && fb >= 0x28 && fb <= 0x78
}

func (t witnessTerms) refinePlan(plan classicalPlan, m *[4]uint64, hex bool, urlEncBytes int, act ragel.ActionFacts, tr ragel.TrackKind, flags *payloadFlagIDs) classicalPlan {
	if plan&checkAuthority != 0 && !act.Flag(tr, flags.authRiskLead) && !t.possible(projectionAuthHost) {
		plan &^= checkAuthority
	}
	if plan&checkExpression != 0 && !t.possible(projectionExprOpen) {
		plan &^= checkExpression
	}
	// A full envelope needs a ten-symbol run on an eligible edge.
	// The unguarded lead remains necessary after a percent triplet.
	if plan&checkBase64Encoded != 0 && (!act.Flag(tr, flags.encodedLead) || !maskHas(m, '%') && !act.Flag(tr, flags.encodedEdge)) {
		plan &^= checkBase64Encoded
	}
	if plan&checkPercentEncoded != 0 {
		if (tr == ragel.TrackRaw && urlEncBytes == 0) || (!t.possible(projectionPctMagic) && !act.Flag(tr, flags.encodedLead)) {
			plan &^= checkPercentEncoded
		}
	}
	// The spelling of an escaped structure may have none of the source
	// track's literal leads. Preserve the subscription already requested
	// by classicalFacts so the committed escape views can supply evidence.
	if plan&checkStructure != 0 && !hex && !maskHas(m, '\\') && !t.possible(projectionStructLead) && !act.Flag(tr, flags.tupleLead) && !act.Flag(tr, flags.xmlFQCN) {
		xmlClass := maskHas(m, '<') && maskHas(m, '=') && t.possible(projectionXMLClass)
		if !xmlClass {
			plan &^= checkStructure
		}
	}
	return plan
}

// A candidate only means more evidence is required. The grammar interprets
// the exact header bytes and positions if any alternative remains.
func (t witnessTerms) classical(n int, trim *ragel.TrackTrimStats, m *[4]uint64, absent classicalPlan, urlEncBytes int, act ragel.ActionFacts, tr ragel.TrackKind, flags *payloadFlagIDs) bool {
	if n < 6 {
		return false
	}
	if trim.LeadWS == 0 {
		fb := trim.FirstByte
		const binCtrl0 = uint64(0xffffffff) &^ (1<<'\t' | 1<<'\n' | 1<<'\r')
		if hasBinaryLead(trim) && (m[0]&binCtrl0 != 0 || m[1]>>63 != 0 || m[2]|m[3] != 0) {
			return true
		}
		if (fb == 'c' || fb == 'H' || fb == 'M') && (m[0]&binCtrl0 != 0 || m[1]>>63 != 0) {
			return true
		}
		if (fb == 'c' || fb == '(' || fb == 'i') && maskHas(m, '\n') {
			return true
		}
	}
	if maskHas(m, 0x8c) && maskHas(m, 0x93) {
		return true
	}
	if n >= 28 {
		if trim.TrailWS == 0 && trim.LastByte == 'B' && maskHas(m, 'G') && maskHas(m, 'M') && t.possible(projectionFooter) {
			return true
		}
		folded := m[1] | ((m[1] & (uint64(0x3ffffff) << 1)) << 32)
		if maskHas(m, '_') && (n > 32768 || maskHas(m, ':') && maskHas(m, '"') && m[0]&(0x3ff<<'0') != 0) && folded&haltCompilerLettersMask == haltCompilerLettersMask && t.possible(projectionFooter) {
			return true
		}
	}
	hex := streamMarkerPossible(*m) && act.Flag(tr, flags.hexMagicLead)
	plan, _ := classicalFacts(*m, n, true, absent, hex)
	plan = t.refinePlan(plan, m, hex, urlEncBytes, act, tr, flags)
	return plan&^checkMarkupAuth != 0 || plan&checkMarkupAuth != 0 && t.markup(n, m) ||
		mayHaveRuntimeFactory(*m, n) && t.possible(projectionRuntime)
}

// A projection requests only value-changing witnesses. The authority,
// structural and header prefilters are deliberately broader in the HTTP
// classifier, where mere presence also contributes to an explanation.
func (t witnessTerms) vectorWitness(n int, trim *ragel.TrackTrimStats, m *[4]uint64, urlEncBytes int, act ragel.ActionFacts, tr ragel.TrackKind, flags *payloadFlagIDs, a ragel.FlowActions, w *segmentWitness) bool {
	absent := classicalExclusions(act, tr, flags)
	if !t.classical(n, trim, m, absent, urlEncBytes, act, tr, flags) {
		return false
	}
	c, ok := vecplan.Containers(a, tr)
	if !ok {
		return true
	}
	if c.Binary() {
		x, ready := vecplan.DirectEvidence(a, tr, false)
		if !ready {
			return true
		}
		if w.record(tr, x) {
			return false
		}
	}
	if n >= 28 && (c.Compiler() || trim.TrailWS == 0 && trim.LastByte == 'B' && t.possible(projectionFooter)) {
		record, ready := c.Archive(a, tr, t.source, archiveLiterals)
		if !ready {
			return true
		}
		if record {
			w.record(tr, vecplan.RecordEvidence{Formats: vecplan.ArchiveObject | vecplan.CountedObject, Rule: "php_phar_polyglot", Condition: vecplan.ActiveRecord})
			return false
		}
	}
	hex := streamMarkerPossible(*m) && act.Flag(tr, flags.hexMagicLead)
	plan, _ := classicalFacts(*m, n, true, absent, hex)
	plan = t.refinePlan(plan, m, hex, urlEncBytes, act, tr, flags)
	if plan&checkPercentEncoded != 0 && !c.PercentEncoded(a, tr) {
		plan &^= checkPercentEncoded
	}
	if !c.EncodedForm() {
		plan &^= checkBase64Encoded
	}
	if plan&checkEncoded != 0 {
		x, ready := vecplan.EncodedEvidence(a, tr, plan&checkPercentEncoded != 0)
		if ready {
			plan &^= checkEncoded
			if w.record(tr, x) {
				return false
			}
		}
	}
	if plan&checkStructure != 0 {
		if x, ready := c.OctetEvidence(a, tr, trim); ready {
			if w.record(tr, x) {
				return false
			}
		}
		x, ready := c.TextEvidence(a, tr, absent&checkStructure == 0)
		if !ready {
			return true
		}
		if w.record(tr, x) {
			return false
		}
		plan &^= checkStructure
	}
	if plan&checkExpression != 0 {
		positive, known := c.ExpressionRecord(a, tr)
		if !known {
			return true
		}
		if positive {
			return w.commitClass(tr, classicalInspectMatch{family: ClassSSTI, chain: "escaped_expression_gadget", isThreat: true})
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
			if match != "" {
				return w.commitClass(tr, classicalInspectMatch{family: ClassSSRF, chain: match, isThreat: true})
			}
		}
	}
	if c.RuntimeTail() && mayHaveRuntimeFactory(*m, n) && t.possible(projectionRuntime) {
		classes, ok := t.source.Classes(vecplan.RuntimeReference())
		if !ok {
			return true
		}
		if classes != 0 {
			return w.commitClass(tr, classicalInspectMatch{family: ClassDeserialization, chain: "runtime_factory_reference", serialState: serialStateConfirmedThreat, isThreat: true})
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
				return classicalInspectMatch{family: ClassXXE, chain: "xxe_xinclude_href", isThreat: true}, true
			case maskHas(m, '=') && have(markupEsi) && have(markupSrc):
				return classicalInspectMatch{family: ClassSSRF, chain: "esi_include_ssrf", isThreat: true}, true
			case have(markupXslStyle) || have(markupXslTransform):
				if have(markupXslExtension) {
					return classicalInspectMatch{family: ClassSSTI, chain: "xslt_extension_exec", isThreat: true}, true
				}
				if have(markupXslDocument) {
					return classicalInspectMatch{family: ClassXXE, chain: "xxe_xslt_document", isThreat: true}, true
				}
			}
		}
		if maskHas(m, '!') {
			if maskHas(m, '-') && maskHas(m, '#') && maskHas(m, '=') && (have(markupSsiExec) && have(markupSsiCommand) || have(markupSsiInclude) && have(markupSsiLocation) && have(markupSsiResource)) {
				return classicalInspectMatch{family: ClassCMDi, chain: "ssi_directive_injection", isThreat: true}, true
			}
			if have(markupDoctype) || have(markupEntity) {
				if evidence.Remote {
					return declarationWitness(evidence.Reference), true
				}
				if evidence.NeedsEntity {
					return classicalInspectMatch{}, false
				}
			}
		}
	}
	if maskHas(m, 'e') && maskHas(m, 'y') && maskHas(m, 'J') && maskHas(m, '.') {
		if evidence.KeyDirective {
			return classicalInspectMatch{family: ClassAuthTamper, chain: "jwt_kid_header_injection", isThreat: true}, true
		}
		if evidence.RemoteKey {
			return classicalInspectMatch{family: ClassAuthTamper, chain: "jwt_remote_key_url_injection", isThreat: true}, true
		}
		if evidence.Unsigned {
			return classicalInspectMatch{family: ClassAuthTamper, chain: "jwt_alg_none_bypass", isThreat: true}, true
		}
		if evidence.NeedsHeader {
			return classicalInspectMatch{}, false
		}
	}
	if evidence.Directory && maskHas(m, '=') {
		return classicalInspectMatch{family: ClassNoSQLiLDAPi, chain: "ldap_filter_breakout", isThreat: true}, true
	}
	if n <= 1024 && maskHas(m, 'c') && maskHas(m, 'l') && maskHas(m, 's') && maskHas(m, '.') {
		bits, known := t.source.Bits()
		if !known {
			return classicalInspectMatch{}, false
		}
		if bits&(1<<factClassLoader) != 0 && (bits&(1<<factClassBinding) != 0 || evidence.ClassPath) {
			return classicalInspectMatch{family: ClassDeserialization, chain: "spring4shell_classloader_binding", isThreat: true}, true
		}
	}
	return classicalInspectMatch{}, true
}

func declarationWitness(ref vecplan.DeclarationReference) classicalInspectMatch {
	m := classicalInspectMatch{family: ClassXXE, isThreat: true}
	switch ref {
	case vecplan.ExternalEntity:
		m.chain = "xxe_external_entity"
	case vecplan.ExternalParameter:
		m.chain = "xxe_parameter_entity_dtd"
	case vecplan.IndirectParameter:
		m.chain = "xxe_parameter_entity_expansion"
	case vecplan.RepeatedEntity:
		m.chain = "xxe_entity_expansion"
	case vecplan.ExternalSubset:
		m.chain = "xxe_remote_dtd"
	default:
		return classicalInspectMatch{}
	}
	return m
}
