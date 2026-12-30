package secvec

import (
	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

var islandProducts = vecplan.IslandFields[morpheme.FieldProducts]{
	Conditional: morpheme.ProductConditionalSyntax, Layout: morpheme.ProductLayout, Columns: morpheme.ProductColumns,
	Operand: morpheme.ProductOperand, Pair: morpheme.ProductPair,
	Compact: morpheme.ProductCompact, NumericAlternative: morpheme.ProductNumberAlternative,
}

var islandFields = func() *morpheme.FieldPlan {
	p, err := morpheme.CompileFieldPlan(islandIdentifiers, islandProducts.For(ragel.FormView)|islandProducts.For(ragel.JSONView))
	if err != nil {
		panic(err)
	}
	return p
}()

func subscribeIslandField(s *ragel.RegionScanner, mode morpheme.InputMode) error {
	view := ragel.RawView
	switch mode {
	case morpheme.ModeForm, morpheme.ModeQuery:
		view = ragel.FormView
	case morpheme.ModeJSON:
		view = ragel.JSONView
	}
	return islandFields.SubscribeNext(s, mode, islandProducts.For(view))
}

// A field projection has access to completed products only. Input and
// lexical buffers belong to the independent entry point.
type islandReceipt struct {
	work            *HTTPWork
	ws              *morpheme.Workspace
	lexemeWork      *ragel.LexemeWork
	deliveryMissing bool
}
type islandObserver struct {
	islandReceipt
	spans *ragel.LexemeBuffer
}

func (o *islandObserver) wordBuffer() *ragel.LexemeBuffer {
	if o.spans == nil {
		o.spans = new(ragel.LexemeBuffer)
	}
	return o.spans
}

func (o *islandObserver) beginWords(raw []byte, runs ragel.RunIndex) morpheme.IdentifierField {
	return islandIdentifiers.BeginField(raw, 0, runs, o.wordBuffer(), o.lexemeWork)
}

func (o *islandObserver) read(raw []byte, mode morpheme.InputMode) *morpheme.Workspace {
	return o.readField(raw, mode, false)
}
func (o *islandObserver) readField(raw []byte, mode morpheme.InputMode, transfer bool) *morpheme.Workspace {
	return o.readView(raw, mode, morpheme.FieldRequest{Transfer: transfer})
}

func (o *islandObserver) readView(raw []byte, mode morpheme.InputMode, view morpheme.FieldRequest) *morpheme.Workspace {
	if o.ws == nil {
		o.ws = morpheme.NewWorkspace()
	}
	if ragel.WorkEnabled && o.work != nil {
		o.work.add("independent-reduce", "", len(raw))
		o.work.ledger.Unknown(len(raw))
	}
	o.ws.ReduceField(raw, mode, view)
	return o.ws
}

func (o *islandReceipt) captureIslands(out ragel.RegionProducts, mode morpheme.InputMode, view morpheme.FieldSelection) *morpheme.Workspace {
	if o.ws == nil {
		o.ws = morpheme.NewWorkspace()
	}
	if !islandFields.Capture(o.ws, out, mode, view, o.lexemeWork) {
		o.deliveryMissing = true
		if ragel.WorkEnabled && o.work != nil {
			o.work.event(ragel.WorkEvent{Kind: ragel.WorkRegionMissing, Index: out.Index(), Hi: out.Width()})
		}
		return o.ws
	}
	if ragel.WorkEnabled && o.work != nil {
		o.work.event(ragel.WorkEvent{Kind: ragel.WorkFieldReduction, Index: out.Index(), Hi: out.Width()})
	}
	return o.ws
}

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
		if authorityConflict(k[:nk], x[:nx], y[:ny]) {
			return islandDecision{start: key.RawStart, end: newer.RawEnd, decoded: newer.View != morpheme.ViewRaw,
				contextual: true, recover: true, family: ClassHPP}
		}
	}
	return islandDecision{}
}

// Only an explicit change in the authority conveyed by a single-valued
// setting can disambiguate a scalar rewrite. Multi-select and user lists
// may legitimately repeat. Neither side establishes which value wins.
func authorityConflict(name, a, b []byte) bool {
	return hppAuthorityConflict(name, a, b)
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

// Recover only an independent scanner witness fully enclosed by the
// same complete value. The existing attribute automaton supplies the
// interpreter and operation. The local grammar supplies the missing
// closure and ownership, including in short documents classed as prose.
func (trace *familyTrace) activeIsland(w *morpheme.Workspace, sc *ragel.Scratch, e *payloadRulesEngine) (d islandDecision) {
	if sc == nil {
		return d
	}
	if seen, _ := w.DocumentFences(); seen {
		return d
	}
	if w.Status.IsIncomplete() || w.Status&morpheme.StatusInvalidEncoding != 0 {
		return
	}
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !sc.Stats.HasDecoded {
			break
		}
		a, z := activeAttribute(sc, e, tr)
		// The automaton ends at the opening parenthesis. Its legacy
		// call chain only covers selected argument spellings. Here the
		// typed expression must consume the complete literal instead.
		if z <= a {
			continue
		}
		for _, b := range w.EffectiveLiteralBindings() {
			if a != int(b.RawStart) || z <= int(b.ValueStart) || z >= int(b.RawEnd) || !executableAttribute(&b) {
				continue
			}
			if label, p := trace.predictRelation(w); label == ClassXSS && p > .5 {
				return islandDecision{start: b.RawStart, end: b.RawEnd, decoded: b.View != morpheme.ViewRaw || tr == ragel.TrackDecoded, recover: true, family: label, strength: p}
			}
			return
		}
	}
	return
}

func (trace *familyTrace) activeIslandOutput(w *morpheme.Workspace, out ragel.RegionOutput, st *ragel.StreamStats, e *payloadRulesEngine) (d islandDecision) {
	if seen, _ := w.DocumentFences(); seen {
		return d
	}
	if w.Status.IsIncomplete() || w.Status&morpheme.StatusInvalidEncoding != 0 {
		return
	}
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !st.HasDecoded {
			break
		}
		a, z := activeAttributeOutput(out, e, tr)
		if z <= a {
			continue
		}
		for _, b := range w.EffectiveLiteralBindings() {
			if a != int(b.RawStart) || z <= int(b.ValueStart) || z >= int(b.RawEnd) || !executableAttribute(&b) {
				continue
			}
			if label, p := trace.predictRelation(w); label == ClassXSS && p > .5 {
				return islandDecision{start: b.RawStart, end: b.RawEnd, decoded: b.View != morpheme.ViewRaw || tr == ragel.TrackDecoded, recover: true, family: label, strength: p}
			}
			return
		}
	}
	return
}

func (s *payloadStream) finishIslands(r *PayloadDetection, segments []ragel.Partition, trace *familyTrace) {
	gate := s.islandGate
	// A short, type-tagged scalar may contain compact source by
	// construction. A genuine source region or document is ineligible.
	tagged := gate.tagged && !gate.sourceDocument && s.vector[Dim2xSuppressSourceCode] == 0 &&
		!r.Alert && !r.Review && !r.Prediction.AllowlistVetoed && len(s.raw) <= morpheme.MaxLayoutBytes &&
		r.Segments == 1 && s.ws.mathFoldCount == 0
	// Single-segment source scores also cover well framed messages.
	messageOnly := gate.message && !gate.sourceDocument && !r.Alert && !r.Review &&
		r.Segments == 1 && s.ws.mathFoldCount == 0
	// A single segment returns before payloadDocument.finish. Reuse the
	// production clean-source finding there as well, without overriding
	// an alert, a review or an explicit depth-budget check.
	if r.Segments == 1 && !gate.deep && (s.vector[Dim2xSuppressSourceCode] > 0 || s.vector[Dim2xSuppressMinifiedJS] > 0) {
		gate.sourceDocument = true
	}
	// A complete counted record can own an operation even when the
	// outer carrier has a known data-only type. Never expose this
	// record to the ordinary text recovery path.
	counted := r.Segments == 1 && !r.Alert && !r.Review && !r.Prediction.AllowlistVetoed &&
		s.ws.mathFoldCount == 0 && len(s.raw) <= maxProofBytes &&
		countedShape(s.ws.sc.Stats.RawTrim, s.ws.sc.Stats.RawByteMask)
	// This observer supplies evidence for the ordinary-text view only.
	// Do not reinterpret an already resolved source document, fenced
	// example or serialized value as a raw standalone parameter.
	if r.HasSerializedContent() && !counted || r.Evidence.InCodeFence || gate.fenced ||
		gate.sourceDocument && !r.Alert && !r.Review && !messageOnly && !tagged {
		return
	}
	// A confirmed expression can localize an unbound model/context
	// result. Never displace an independent chain or unrelated evidence.
	if s.checkMargins && !r.Review && !r.Incomplete && !r.Prediction.AllowlistVetoed && !gate.sourceDocument &&
		(!r.Alert || (r.Source == PayloadFromModel || r.Source == PayloadFromContext) && (!r.Evidence.Localized || r.Family == ClassSSTI && !r.Evidence.Decoded)) {
		if d := s.marginInterpolation(trace); d.recover {
			if r.Alert && r.Evidence.Localized {
				if int(d.start) <= r.Evidence.ByteStart && int(d.end) >= r.Evidence.ByteEnd && islandSegment(segments, int(d.start)) == r.Evidence.Index {
					r.Evidence.ByteStart, r.Evidence.ByteEnd = int(d.start), int(d.end)
				}
				return
			}
			commitIsland(r, segments, trace, d)
			return
		}
	}
	// A chain that locates a sensitive path or an address alone says
	// nothing about how that literal will be consumed.
	literal := r.Evidence.DominantChain == s.engine.prog.ChainName(s.engine.ids.pathSensitiveFile) ||
		r.Evidence.DominantChain == s.engine.prog.ChainName(s.engine.ids.ssrfInternal)
	scalar := r.Alert && !gate.structured && !gate.comparison && !gate.fenced && (!r.Evidence.Localized || literal) && (r.Source == PayloadFromModel || r.Source == PayloadFromContext) &&
		(r.Family == ClassSSRF || r.Family == ClassPathTraversal || r.Family == ClassCMDi || r.Family == ClassCodeWebShell || r.Family == ClassSQLi || r.Family == ClassReconScanner && gate.numeric && s.vector[DimReconScannerSignal] == 0)
	// A localized payload chain is already its own exact explanation.
	// Requesting a second explanation could only displace that witness.
	manifest := r.manifestCandidate(s.raw)
	labels := r.Alert && r.Segments == 1 && loneRecordSignal(&s.vector, Dim2xFormatProtoAnomaly) &&
		(r.Evidence.DominantChain == "js_prototype_pollution" || r.Family == ClassSuspiciousObfusc && r.Source == PayloadFromModel)
	setting := 0
	if gate.structured && r.Alert && !r.Review && !r.Incomplete && r.Segments == 1 && (r.Source == PayloadFromModel || r.Source == PayloadFromContext) && (!r.Evidence.Localized || literal) {
		switch {
		case r.Family == ClassPathTraversal && loneRecordSignal(&s.vector, DimPrimSensitivePath):
			setting = DimPrimSensitivePath
		case r.Family == ClassSSRF && loneRecordSignal(&s.vector, DimPrimSSRFNetScheme):
			setting = DimPrimSSRFNetScheme
		}
	}
	// A split observation can be exactly the CRLF and name of one
	// required header in a single, length-delimited text record.
	header := r.Alert && r.Segments == 1 && !r.Review && !r.Incomplete && r.Source == PayloadFromModel &&
		r.Family == ClassCRLF && r.Evidence.Localized && !r.Evidence.Decoded && s.ws.mathFoldCount == 0 &&
		r.Evidence.DominantChain == s.engine.prog.ChainName(s.engine.ids.crlfSplit) &&
		s.ws.sc.Stats.BytesTotal == len(s.raw) && loneRecordSignal(&s.vector, Dim2xSubCRLFHeaderSplit)
	if r.Alert && r.Evidence.Localized && !scalar && !manifest && !labels && setting == 0 && !header {
		return
	}
	active := !r.Alert && r.Segments == 1 && s.ws.mathFoldCount == 0 && !r.Prediction.AllowlistVetoed &&
		(s.ws.sc.TrackReg(ragel.TrackRaw, s.engine.regs.attributeEnd) != 0 || s.ws.sc.Stats.HasDecoded && s.ws.sc.TrackReg(ragel.TrackDecoded, s.engine.regs.attributeEnd) != 0)
	transfer := gate.transfer && !r.Alert && r.Segments == 1 && s.ws.mathFoldCount == 0
	// A short delimited record can resemble a split response or a
	// disguised path. Only reconsider an unlocalized, single-segment
	// vote without an independent chain or a conflicting primitive.
	rows := r.Alert && !r.Review && !r.Incomplete && !r.Evidence.Localized && r.Segments == 1 &&
		(r.Source == PayloadFromModel || r.Source == PayloadFromContext) && (r.Family == ClassCRLF || r.Family == ClassPathTraversal) &&
		s.ws.sc.Stats.RawByteMask[0]&(1<<','|1<<';') != 0 && !s.sum.hardExploit && !s.hasNonDeserHardPrimitive() &&
		s.vector[Dim2xSubCRLFHeaderSplit] == 0 && s.vector[DimPrimSensitivePath] == 0
	relay := gate.method && !gate.sourceDocument && !r.Review && len(s.raw) <= morpheme.MaxLayoutBytes
	mapping := gate.mapping && !gate.sourceDocument && !r.Review
	binding := gate.binding && !gate.sourceDocument && !r.Review
	linePair := gate.linePair && !gate.sourceDocument && !r.Review
	// Member paths use the original field even when the main scanner
	// used a width-folded spelling. Never apply that exception to other productions.
	memberWrite := gate.memberWrite && !gate.sourceDocument && !r.Alert && !r.Incomplete && r.Segments == 1 &&
		(!r.Review || r.Source == PayloadFromContext && r.Prediction.IsAttack && !r.Prediction.AllowlistVetoed && !r.Evidence.Localized)
	// Every plain application admitted by activeInterpolation or a
	// binding requires a literal. Do not invoke an unrelated bounded
	// reducer for unquoted display expressions. An actual overflow
	// below still makes the result incomplete and requires review.
	st := &s.ws.sc.Stats
	hasLiteral := st.RawByteMask[0]&(1<<'\''|1<<'"') != 0 || st.RawByteMask[1]&(1<<('`'-64)) != 0
	interpolation := gate.interpolation && (gate.wide || hasLiteral) && !gate.sourceDocument &&
		!r.Alert && !r.Review && !r.Incomplete && !r.Prediction.AllowlistVetoed && r.Segments == 1
	markup := gate.markup && !gate.sourceDocument && !r.Review && !r.Prediction.AllowlistVetoed && len(s.raw) <= morpheme.MaxLayoutBytes
	relative := gate.relative && !gate.sourceDocument && !r.Review && !r.Prediction.AllowlistVetoed
	structure := (relative || markup || gate.members || gate.message || gate.escaped || mapping || binding || relay || tagged || linePair) && !r.Alert && !r.Incomplete && r.Segments == 1 && s.ws.mathFoldCount == 0
	if !counted && !interpolation && !memberWrite && !structure && !gate.predicate() && !scalar && !manifest && !active && !labels && !transfer && !rows && setting == 0 && !header {
		return
	}
	w := s.ws.islands.readView(s.raw, morpheme.ModePayload, morpheme.FieldRequest{Transfer: transfer, Operand: structure && (gate.escaped || binding), Columns: structure && mapping, Layout: structure && (markup || relay || mapping || tagged) || memberWrite && propertyShape(&s.ws.sc.Stats), Pair: structure && linePair})
	if w.Status.HasOverflow() {
		r.Incomplete, r.Review, r.Alert = true, true, false
		return
	}
	if w.Status.IsIncomplete() {
		return
	}
	if rows {
		if grid, ok := w.CompleteScalarRows(s.raw); ok && (grid.Quoted || grid.Numbered) &&
			(grid.Bracketed && r.Family == ClassPathTraversal || !grid.Bracketed && r.Family == ClassCRLF) {
			if label, p := trace.predictRelation(w); label == "benign" && p > .5 {
				r.Alert, r.Source = false, PayloadFromContext
				r.finalize(s.engine, &s.sum)
				return
			}
		}
	}
	if labels && labelRecordVote(w) || setting != 0 && settingsVote(w, setting) ||
		header && recordHeaderVote(w, &r.Evidence) {
		if setting != 0 || header {
			r.ContextRequired = true
		}
		r.Alert, r.Source = false, PayloadFromContext
		r.finalize(s.engine, &s.sum)
		return
	}
	if manifest {
		if !passiveManifest(w, s.raw) {
			return
		}
		if label, p := trace.predictIsland(w); label == "benign" && p > .5 {
			r.Alert, r.Source = false, PayloadFromContext
			r.finalize(s.engine, &s.sum)
		}
		return
	}
	if scalar {
		shape := scalarNotation(w)
		if shape != notationNone && (r.Family != ClassReconScanner || shape == notationVersioned) {
			r.ContextRequired = true
			if shape == notationNumberList || shape == notationVersioned && !r.Evidence.Localized && (r.Family == ClassReconScanner || r.Family == ClassSQLi) || (shape == notationMember && !r.Evidence.Localized && r.Family == ClassCMDi) {
				label, p := trace.predictIsland(w)
				if label == "benign" && p > .5 {
					r.Alert, r.Risk, r.Source, r.Family = false, 0, PayloadFromContext, ""
				}
			}
			return
		}
	}
	var d islandDecision
	if counted {
		d = countedDecision(w, len(s.raw))
		if !d.recover && r.HasSerializedContent() {
			return
		}
	}
	if !d.recover && (messageOnly || tagged) && gate.sourceDocument {
		if messageOnly {
			d = messageConflict(w)
		}
		if tagged && !d.recover {
			d = taggedCallableDecision(w)
		}
		if !d.recover {
			return
		}
	} else if !d.recover && (gate.predicate() || active || transfer) {
		d = trace.islandDecisionFor(w)
	}
	if !d.recover && !r.Alert && gate.indexed {
		d = assignmentDecision(w)
	}
	if !d.recover && active {
		d = trace.activeIsland(w, s.ws.sc, s.engine)
	}
	if !d.recover && transfer {
		d = trace.transferDecision(w, uint32(len(s.raw)))
		if w.Status.HasOverflow() {
			r.Incomplete, r.Review, r.Alert = true, true, false
			return
		}
	}
	if !d.recover && structure {
		if gate.members {
			d = recordConflict(w)
		}
		if relay && !d.recover {
			d = scriptRelay(w)
		}
		if tagged && !d.recover {
			d = taggedCallableDecision(w)
		}
		if relative && !d.recover {
			d = relativeDecision(w, 0)
		}
		if markup && !d.recover {
			d = stylesheetReference(w)
		}
		if mapping && !d.recover {
			d = mappedExtension(w)
		}
		if binding && !d.recover {
			d = routeReference(w, nil)
		}
		if linePair && !d.recover {
			d = splitReference(w)
		}
		if gate.message && !r.Review && !d.recover {
			d = messageConflict(w)
		}
		if gate.escaped && !r.Review && !d.recover {
			d = trace.requestRelation(w)
			if w.Status.HasOverflow() {
				r.Incomplete, r.Review = true, true
				return
			}
		}
	}
	if interpolation && !d.recover {
		d = trace.interpolationDecision(w)
	}
	if memberWrite && !d.recover {
		d = memberWriteDecision(w)
	}
	// A complete scalar expression with no line break can correct
	// an unlocalized line-break heuristic. Never replace a real chain.
	relabel := d.singleLineScalar && r.Source == PayloadFromContext && r.Family == ClassCRLF && !r.Evidence.Localized && s.vector[Dim2xSubCRLFHeaderSplit] == 0
	if d.contextual && r.Alert && !relabel {
		return
	}
	if !d.recover || d.start >= d.end || int(d.end) > len(s.raw) || r.Alert && r.Source == PayloadFromBehavior && r.Family != "" && r.Family != d.family {
		return
	}
	commitIsland(r, segments, trace, d)
}

func islandSegment(segments []ragel.Partition, start int) int {
	// Never borrow a score, a chain name or a segment index from another
	// part of the document. A verified local predicate has its own span.
	idx, at := 0, 0
	for _, seg := range segments {
		if start < seg.End {
			if seg.Enclosed || seg.Kind == ragel.PartBlock || seg.Kind == ragel.PartRun {
				return -1
			}
			idx += (start - at) / summaryDecodeBytes
			break
		}
		idx += (seg.End - at + summaryDecodeBytes - 1) / summaryDecodeBytes
		at = seg.End
	}
	return idx
}
func commitIsland(r *PayloadDetection, segments []ragel.Partition, trace *familyTrace, d islandDecision) {
	idx := islandSegment(segments, int(d.start))
	if idx < 0 || idx >= r.Segments {
		return
	}
	r.Alert, r.Review, r.Family = true, false, d.family
	trace.accept(-1, "", d)
	r.ContextRequired = d.contextual
	r.ConfusableName = d.visual
	r.Source = PayloadFromBehavior
	if d.structural || d.family == ClassHPP || d.family == ClassJSONParser || d.family == ClassHTTPSmuggling || d.family == ClassFileUpload || d.family == ClassOpenRedirect {
		r.Source = PayloadFromStructure
	}
	r.Risk = d.strength
	r.Evidence = PayloadMatch{Index: idx, ByteStart: int(d.start), ByteEnd: int(d.end), Localized: true, Decoded: d.decoded}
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
