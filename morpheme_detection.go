package secvec

import (
	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
)

// Admission uses only facts from the existing scan. Segment flags OR
// together, never operation or field evidence. This permits predicates
// that straddle a physical document cut.
type islandGate struct {
	mapping, binding, linePair, memberWrite, tagged, markup, relative, interpolation bool
	edge, comparison, numeric, wide, deep, fenced, structured, clause                bool
	interruption, projection, invocation, qualified, filter, indexed                 bool
	sourceDocument, sequence, method, transfer, dispatch, members, message, escaped  bool
}

func canStartEmbeddedHTTPRequest(st *ragel.StreamStats) bool {
	okByte := func(b byte) bool {
		if b == 0 {
			return false
		}
		if b < ' ' || b >= 0x80 || b == '%' || b == '\\' || b == '&' {
			return true
		}
		lb := b | 0x20
		return lb == 'g' || lb == 'p' || lb == 'd'
	}
	return okByte(st.RawTrim.FirstByte) || (st.HasDecoded && okByte(st.NormTrim.FirstByte))
}

func (g *islandGate) observe(st *ragel.StreamStats) {
	g.transfer = g.transfer || transferShape(st)
	g.mapping = g.mapping || mappingShape(st)
	g.binding = g.binding || bindingShape(st)
	g.linePair = g.linePair || linePairShape(st)
	const edges = 1<<'\'' | 1<<'"' | 1<<')'
	const cmp = 1<<'=' | 1<<'>' | 1<<'<'
	mask := st.RawByteMask[0] | st.NormByteMask[0]
	g.edge = g.edge || mask&edges != 0
	g.comparison = g.comparison || mask&cmp != 0
	// Grouped arguments need an interpreter switch, a control
	// separator or a redirected operand. Bracketed source is ineligible.
	const sepNoAmp = 1<<';' | 1<<'>'
	hi := st.RawByteMask[1] | st.NormByteMask[1]
	ampEligible := mask&(1<<'&') != 0 && (mask&(1<<'=') != 0 || st.Freq['&'] >= 2 ||
		st.URLEncBytes != 0 || st.Backslashes != 0 || st.HighBytes != 0 || st.NormHighBytes != 0 || st.HTMLEntCount != 0)
	g.dispatch = g.dispatch || st.RawMaxBracketNest == 0 && mask&(1<<'('|1<<')'|1<<'<'|1<<'\n'|1<<'\r') == 0 &&
		(mask&sepNoAmp != 0 || ampEligible || hi&(1<<('|'-64)) != 0 || cmdSlashShape(st))
	// Existing stream masks admit a possible paired expansion. A
	// delimiter count never establishes a binding or a classification.
	g.dispatch = g.dispatch || attachedShape(st.RawTrim, st.RawByteMask) ||
		st.HasDecoded && attachedShape(st.NormTrim, st.NormByteMask)
	// The survey only admits a possible terminal annotation. Both
	// word ownership and a horizontal separator must be verified later.
	g.dispatch = g.dispatch || mask&(1<<'#') != 0 && st.Spaces+st.NormSpaces >= 2 &&
		mask&(1<<'\r'|1<<'\n') == 0 && st.RawMaxBracketNest == 0
	g.markup = g.markup || qualifiedMarkupShape(st)
	g.relative = g.relative || relativeShape(st)
	g.interpolation = g.interpolation || interpolationShape(st)
	// A typed callable must own both its tag and body on one field.
	g.tagged = g.tagged || taggedShape(st.RawByteMask) || st.HasDecoded && taggedShape(st.NormByteMask)
	g.method = g.method || memberCallShape(st.RawTrim, st.RawByteMask) ||
		st.HasDecoded && memberCallShape(st.NormTrim, st.NormByteMask)
	// A whole-field conditional call contains exactly one quote edge
	// and one parenthesis pair. Extra raw occurrences exclude this
	// production before admitting a document to the operand stack.
	const application = 1<<'-' | 1<<'(' | 1<<')'
	g.invocation = g.invocation || mask&application == application && mask&(1<<'\''|1<<'"') != 0 && st.Digits+st.NormDigits > 0 &&
		st.QuotesSingle+st.QuotesDouble <= 1 && st.Freq['('] <= 1 && st.Freq[')'] <= 1
	const chain = 1<<';' | 1<<'-'
	g.sequence = g.sequence || mask&chain == chain && mask&(1<<'\''|1<<'"') != 0 && mask&cmp != 0 ||
		quotedOperandShape(st.RawTrim, st.RawByteMask) || st.HasDecoded && quotedOperandShape(st.NormTrim, st.NormByteMask)
	const statement = 1<<';' | 1<<'(' | 1<<')'
	g.invocation = g.invocation || mask&statement == statement && mask&(1<<'\''|1<<'"') != 0
	// Check the endpoints on the same track as the qualification dot.
	// Independent evidence for a local predicate never needs this gate.
	if !g.qualified && mask&(1<<'.') != 0 && (st.Spaces+st.NormSpaces > 0 || mask&(1<<'+'|1<<'\t') != 0) &&
		mask&(1<<'<'|1<<'>'|1<<'='|1<<';'|1<<'('|1<<')'|1<<'"'|1<<'\'') == 0 {
		g.qualified = st.HighBytes != 0 || st.NormHighBytes != 0 || st.HexUniEsc != 0 ||
			qualifiedTrack(st.RawTrim, st.RawByteMask[0]) ||
			st.HasDecoded && qualifiedTrack(st.NormTrim, st.NormByteMask[0])
	}
	g.numeric = g.numeric || st.Digits+st.NormDigits > 0
	// A word operator with two explicit block separators can be
	// percent-encoded before its payload track is materialized.
	const comment = 1<<'/' | 1<<'*'
	g.clause = g.clause || (mask&comment == comment || st.CommentHits >= 2 && st.URLEncBytes > 0 && st.NormSymbols == 0) &&
		st.Digits+st.NormDigits > 0 && st.Alphas+st.NormAlphas > 0
	g.wide = g.wide || st.HighBytes+st.NormHighBytes > 0
	const brackets = 1<<('['-64) | 1<<(']'-64)
	g.memberWrite = g.memberWrite || st.BytesTotal <= maxProofBytes && !st.HasFences &&
		(memberPathTrack(st.RawTrim, st.RawByteMask, st.Spaces, st.HighBytes > 0, st.EvasionUnicodeHits > 0) ||
			st.HasDecoded && memberPathTrack(st.NormTrim, st.NormByteMask, st.NormSpaces, st.NormHighBytes > 0, st.NormHighBytes > 0))
	const assignments = 1<<'&' | 1<<'='
	// Flat assignments already pass through the dispatch gate. An
	// embedded multivalue record still needs a separate role proof.
	g.indexed = g.indexed || (hi&brackets == brackets || g.dispatch) && mask&assignments == assignments
	// Only admit a possible whole object. Neither the byte masks
	// nor the presence of two members establish a duplicate.
	const record = 1<<'"' | 1<<':' | 1<<','
	g.members = g.members || mask&record == record &&
		(st.RawTrim.FirstByte == '{' && st.RawTrim.LastByte == '}' ||
			st.HasDecoded && st.NormTrim.FirstByte == '{' && st.NormTrim.LastByte == '}')
	const message = 1<<'/' | 1<<'.' | 1<<':' | 1<<'-'
	const pair = 1<<'\r' | 1<<'\n'
	canHaveHiddenLineBreak := !st.SingleLayerURL || st.HighBytes != 0 || st.NormHighBytes != 0 || st.Backslashes != 0 || st.HexUniEsc != 0 || st.HTMLEntCount != 0
	canStartReq := canStartEmbeddedHTTPRequest(st)
	g.message = g.message || canStartReq && mask&message == message && (mask&pair == pair || canHaveHiddenLineBreak && (st.URLEncBytes >= 6 || st.Backslashes >= 4))
	// A filter has two operand gaps and a suffix marker. Counts are
	// admission hints only. Wide digits and operators need not appear
	// in the ASCII buckets, and URL encoding can hide their separators.
	g.filter = g.filter || (st.Freq['-'] >= 2 || st.URLEncBytes > 0 && mask&(1<<'-') != 0) &&
		(st.Spaces+st.NormSpaces+int(st.Freq['+']) >= 2 || mask&(1<<'\t') != 0) && (st.Alphas+st.NormAlphas > 0 || g.wide)
	// A compact, escaped assignment can carry its own grammar. The
	// masks never bind the assignment to a field or establish syntax.
	const target = 1<<'?' | 1<<'=' | 1<<'/' | 1<<'.' | 1<<':'
	g.escaped = g.escaped || canStartReq && mask&target == target && st.URLEncBytes > 0 && (mask&pair != 0 || canHaveHiddenLineBreak && (st.Backslashes >= 4 || st.HasDecoded && st.RawByteMask[0]&(1<<'%') != 0))
	// A projection may have no digits, quotes or comparisons.
	const listOrStar = 1<<',' | 1<<'*'

	// The canonical view may already have consumed a format control.
	// Admit its original transport bytes for the typed boundary check.
	const ctrl = (1<<32 - 1) &^ (1<<'\n' | 1<<'\r' | 1<<'\t' | 1)
	g.interruption = g.interruption || st.EvasionUnicodeHits > 0 || st.CommentHits > 0 || mask&ctrl != 0 || st.HexUniEsc > 0
	// A declared newline escape in a JSON document is not, on its own,
	// a broken column boundary. Require an independently observed mark.
	g.projection = g.projection || mask&listOrStar != 0 && (g.wide || g.interruption)
	// Percent or JSON escapes can hide an entire nested group from
	// raw bracket counts. Admit the decoded shape using its existing mask.
	const openHigh = 1<<('['-64) | 1<<('{'-64)
	nested := st.HasDecoded &&
		(st.URLEncBytes > 0 || st.Backslashes > 0 || st.HTMLEntCount > 0 || st.HexUniEsc > 0 || st.HighBytes > 0) &&
		st.NormSymbols >= morpheme.MaxExprStackDepth &&
		(st.NormByteMask[0]&(1<<'(') != 0 || st.NormByteMask[1]&openHigh != 0)
	g.deep = g.deep || st.RawMaxBracketNest >= morpheme.MaxExprStackDepth || nested
	g.fenced = g.fenced || st.HasFences
	g.structured = g.structured || st.RawMaxBracketNest > 0 || st.QuotesSingle+st.QuotesDouble+st.QuotesTick > 0 || st.NullBytes > 0
}

// A member call starts at its receiver and ends in the closing
// parenthesis or statement delimiter. Keep all admission facts in one
// view. Punctuation scattered through a source file is insufficient.
func memberCallShape(t ragel.TrackTrimStats, mask [4]uint64) bool {
	const method = 1<<'.' | 1<<':' | 1<<'(' | 1<<')'
	x := t.FirstByte | 0x20
	return (x >= 'a' && x <= 'z' || x >= 128) && (t.LastByte == ')' || t.LastByte == ';') &&
		mask[0]&method == method && mask[0]&(1<<'\''|1<<'"') != 0 &&
		mask[0]&(1<<'\n'|1<<'\r') == 0
}

// A statement marker and the outer quote may both be fullwidth.
// The byte masks only select a stream. Require the actual typed
// delimiters, paired roles and a learned decision downstream.
func quotedOperandShape(t ragel.TrackTrimStats, mask [4]uint64) bool {
	wide := mask[3]&(1<<(0xef-192)) != 0 && mask[2]&(1<<(0xbc-128)) != 0
	return (t.FirstByte == '\'' || t.FirstByte == '"' || wide && t.FirstByte == 0xef) &&
		(t.LastByte == '-' || t.LastByte == '#' || wide && t.LastByte >= 128) &&
		(wide || mask[0]&(1<<';') != 0)
}

// Match the actual boundaries of a complete scalar expansion in one
// view. A document containing unrelated punctuation is not a candidate.
func attachedShape(t ragel.TrackTrimStats, mask [4]uint64) bool {
	if t.FirstByte < '0' || t.FirstByte > '9' {
		return false
	}
	const expansion = 1<<'$' | 1<<'(' | 1<<')'
	return t.LastByte == ')' && mask[0]&expansion == expansion || t.LastByte == '`'
}

func cmdSlashTrack(t ragel.TrackTrimStats, m [4]uint64) bool {
	const cmdLetters = (uint64(1) << ('c' - 64)) | (uint64(1) << ('m' - 64)) | (uint64(1) << ('d' - 64))
	letters := (m[1] | (m[1] >> 32)) & cmdLetters
	fb := t.FirstByte
	return t.LeadWS == 0 && t.TrailWS == 0 && m[0]&(1<<'/') != 0 &&
		((fb|0x20) == 'c' && letters == cmdLetters || fb == '%' || fb == '\\' || fb == '&')
}

func cmdSlashShape(st *ragel.StreamStats) bool {
	if st.Spaces+st.NormSpaces == 0 {
		return false
	}
	if (st.RawByteMask[0]|st.NormByteMask[0])&(1<<'/') == 0 {
		return false
	}
	if st.HighBytes != 0 || st.NormHighBytes != 0 || st.HexUniEsc != 0 {
		return true
	}
	return cmdSlashTrack(st.RawTrim, st.RawByteMask) || st.HasDecoded && cmdSlashTrack(st.NormTrim, st.NormByteMask)
}

// EffectiveWordApplication consumes one entire view from an identifier
// through the last term. A terminal dot can belong to a path, but never
// to a bare qualified name. Preserve unusual encodings for the reducer.
func qualifiedTrack(t ragel.TrackTrimStats, mask uint64) bool {
	if mask&(1<<'.') == 0 || mask&(1<<'\r'|1<<'\n') != 0 || t.LeadWS != 0 || t.TrailWS != 0 {
		return false
	}
	if !isASCIIAlphaByte(t.FirstByte) && t.FirstByte != '%' && t.FirstByte != '\\' && t.FirstByte != '&' {
		return false
	}
	return t.LastByte != '.' || mask&(1<<'/'|1<<'%') != 0
}

func (g islandGate) predicate() bool {
	return g.deep || g.sequence || (!g.fenced && (g.indexed || g.dispatch || g.method || g.qualified || g.invocation || g.clause || g.projection || (g.edge && (g.numeric || g.wide) && (g.comparison || g.wide)) ||
		(g.wide || g.interruption) && g.numeric && g.comparison || g.filter && (g.numeric && g.comparison || g.wide)))
}

type islandDecision struct {
	start, end                                          uint32
	decoded, recover, contextual, visual, structural    bool
	family                                              string
	strength                                            float32
	singleLineScalar, percentLiteral, wire, typedSource bool
}

func (trace *familyTrace) islandDecisionFor(w *morpheme.Workspace) (d islandDecision) {
	if w.Status.IsIncomplete() || w.Status&morpheme.StatusInvalidEncoding != 0 {
		return d
	}
	seen, balanced := w.DocumentFences()
	if !balanced {
		return d
	}
	for _, seq := range w.EffectiveSequences() {
		if !boundSequence(seq) {
			continue
		}
		if label, p := trace.predictRelation(w); label == ClassSQLi && p > .5 {
			return islandDecision{start: seq.RawStart, end: seq.RawEnd, decoded: seq.View != morpheme.ViewRaw, family: label, strength: p, recover: true, contextual: seen}
		}
		break
	}
	// Document examples cannot lend evidence to a separate region.
	if seen {
		return d
	}
	for _, g := range w.EffectiveIslands() {
		nested := boundProjectionComparison(g)
		if !boundNumeric(&g) && !boundClause(&g) && !nested {
			continue
		}
		var label string
		var p float32
		if nested {
			label, p = trace.predictRelation(w)
		} else {
			label, p = trace.predictIsland(w)
		}
		// A local syntax witness and an independent majority for its
		// family must agree. A bare equation is never an alert.
		if label == ClassSQLi && p > .5 {
			start := g.Head.RawStart
			if g.Binding.Edge != morpheme.AtomNone {
				start = min(start, g.Binding.EdgeStart)
			}
			return islandDecision{start: start, end: g.Head.RawEnd,
				decoded: g.View != morpheme.ViewRaw, recover: true, family: label, strength: p, contextual: g.Binding.QualifiedEdge}
		}
		break
	}
	for _, g := range w.EffectiveProjections() {
		if !boundProjection(g) {
			continue
		}
		if label, p := trace.predictRelation(w); label == ClassSQLi && p > .5 {
			return islandDecision{start: g.RawStart, end: g.RawEnd, decoded: g.View != morpheme.ViewRaw, recover: true, family: label, strength: p}
		}
		break
	}
	if c, ok := w.EffectiveProjectedChoice(); ok && constantGuard(c) && !c.Detached {
		if d := trace.guardDecision(w, c); d.recover {
			return d
		}
	}
	if f, ok := w.EffectiveScalarFilter(); ok {
		if d := trace.filterDecision(w, f); d.recover {
			return d
		}
	}
	if t := w.EffectiveStatementTail(); t != nil {
		if d := trace.statementTailDecision(w, t); d.recover {
			return d
		}
	}
	if q, ok := w.EffectiveQuotedOperand(); ok {
		if d := trace.quotedOperandDecision(w, q); d.recover {
			return d
		}
	}
	if c, ok := w.EffectiveCallPredicate(); ok {
		if d := trace.callPredicateDecision(w, c); d.recover {
			return d
		}
	}
	if t, ok := w.EffectiveCallNullTest(); ok {
		if d := trace.nullTestDecision(w, t); d.recover {
			return d
		}
	}
	if g := w.EffectiveGuardedCall(); g != nil && delayOperand(g) {
		if label, p := trace.predictRelation(w); label == ClassSQLi && p > .5 {
			return islandDecision{start: g.RawStart, end: g.RawEnd, decoded: g.View != morpheme.ViewRaw,
				recover: true, contextual: true, family: label, strength: p}
		}
	}
	if d := trace.scalarDecision(w); d.recover {
		return d
	}
	if d := trace.conditionalDecision(w); d.recover {
		return d
	}
	if m := w.EffectiveMemberCall(); m != nil && navigationRole(m) {
		if label, p := trace.predictRelation(w); label == ClassXSS && p > .5 {
			return islandDecision{start: m.RawStart, end: m.RawEnd, decoded: m.View != morpheme.ViewRaw, family: label, strength: p, recover: true, contextual: true}
		}
	}
	for _, c := range w.EffectiveStatementCalls() {
		head, arg := invocationRoles(c)
		if !head || !arg {
			continue
		}
		if label, p := trace.predictRelation(w); label == ClassCMDi && p > .5 {
			return islandDecision{start: c.RawStart, end: c.RawEnd, decoded: c.View != morpheme.ViewRaw, recover: true, family: label, strength: p}
		}
		break
	}
	if d := trace.dispatchDecision(w); d.recover {
		return d
	}
	if a, ok := w.EffectiveWordApplication(); ok {
		active, contextual := applicationEvidence(a)
		if !active {
			return d
		}
		if label, p := trace.predictRelation(w); label == ClassCMDi && p > .5 {
			return islandDecision{start: a.RawStart, end: a.RawEnd, decoded: a.View != morpheme.ViewRaw, recover: true, family: label, strength: p, contextual: contextual}
		}
	}
	return d
}

// The effect of a closed symbolic call depends on its interpreter.
// Its argument is not a truth value.
func (trace *familyTrace) conditionalDecision(w *morpheme.Workspace) (d islandDecision) {
	if c, n, ok := w.ConditionalApplication(); ok && n > 0 {
		if label, p := trace.predictRelation(w); label == ClassSQLi && p > .5 {
			return islandDecision{start: c.RawStart, end: c.RawEnd, decoded: c.View != morpheme.ViewRaw, family: label, strength: p, recover: true, contextual: true}
		}
	}
	return d
}

// Indexed writes have a concrete order and two independently verified
// values. Their consequence depends on the consumer accepting an
// assignment list. Neither a probability nor a block is implied.
func assignmentDecision(w *morpheme.Workspace) islandDecision {
	writes := w.AssignmentRewrites()
	if pair := writes.Indexed; pair.RawEnd != 0 {
		return islandDecision{start: pair.RawStart, end: pair.RawEnd, decoded: pair.View != morpheme.ViewRaw, contextual: true, recover: true, family: ClassHPP}
	}
	for i := 0; i < writes.ScalarCount(); i++ {
		key, older, newer := writes.Scalar(i)
		k, nk := w.AssignmentValue(key)
		x, nx := w.AssignmentValue(older)
		y, ny := w.AssignmentValue(newer)
		if hppAuthorityConflict(k[:nk], x[:nx], y[:ny]) {
			return islandDecision{start: key.RawStart, end: newer.RawEnd, decoded: newer.View != morpheme.ViewRaw,
				contextual: true, recover: true, family: ClassHPP}
		}
	}
	return islandDecision{}
}

// This is an explanation, not HTTPBehaviorEvidence. It cannot be used as
// the independent witness required by the shadow blocking policy. Relative
// offsets are detached before the scanner lane or its input is reused.
type fieldIsland struct {
	start, end                                     uint32
	label                                          uint8
	decoded, wire, contextual, visual, explanation bool
	percentLiteral, service                        bool
}
