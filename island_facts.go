package secvec

import "github.com/yaklang/minirehs/morpheme"

// IslandObservation captures the relation head's evidence and semantic
// statistics for a finished field. It owns no input, decoder or workspace.
// Capture again to replace the observation. Copies are independent.
type IslandObservation struct {
	semantic  morpheme.SemanticFacts
	relations islandRelations
}

// Capture never implicitly terminates a chunk or a field. A failed
// capture invalidates the previous observation.
func (o *IslandObservation) Capture(w *morpheme.Workspace) bool {
	if !o.semantic.Capture(w) {
		o.relations = islandRelations{}
		return false
	}
	o.relations = measureIslandRelations(w, containedCall(w))
	return true
}

// Semantic returns the same committed field's wire and content measurements.
func (o *IslandObservation) Semantic() morpheme.SemanticFacts { return o.semantic }

// Features uses the wire core, including transport evidence.
func (o *IslandObservation) Features() (IslandFeatures, bool) {
	core, ok := o.semantic.CoreVector()
	if !ok {
		return IslandFeatures{}, false
	}
	return IslandFeatures{values: o.relations.project(&core)}, true
}

// ContentFeatures normalizes the transport as in ProjectIslandFeatures(w,nil).
func (o *IslandObservation) ContentFeatures() (IslandFeatures, bool) {
	core, ok := o.semantic.ContentCoreVector()
	if !ok {
		return IslandFeatures{}, false
	}
	return IslandFeatures{values: o.relations.project(&core)}, true
}

// A conjunction is counted within one committed statement or predicate
// before pooling. For instance, different calls contributing a head and
// an argument do not contribute an invocation with both properties.
type islandRelations struct {
	terminators, clauses, boundClauses             uint16
	predicates, numeric, edges, comparisons        uint16
	bound, truth, leftNumber, isolated, terminated uint16
	projection                                     struct {
		connector, source, list, predicate, marked, bound, text, controlled uint16
		constants, calls                                                    int
	}
	invocations                                     [4]uint16
	application                                     struct{ present, qualified, octets, prefix, scheme, bound bool }
	attributes, executable, sequences               uint16
	depth                                           int
	scalar                                          notation
	contained, labels, document, member, navigation bool
}

func measureIslandRelations(w *morpheme.Workspace, call morpheme.CompositeAtom) (a islandRelations) {
	a.contained = call.Kind != morpheme.CompNone
	for _, g := range w.EffectiveIslands() {
		h, b := g.Head, g.Binding
		if h.Flags&morpheme.CompFlagInsideDocFence != 0 {
			continue
		}
		if b.Terminated {
			a.terminators++
		}
		if h.Kind == morpheme.CompClause {
			a.clauses++
			if boundClause(&g) {
				a.boundClauses++
			}
		}
		if h.Kind != morpheme.CompPredicateFragment {
			continue
		}
		a.predicates++
		if boundProjectionComparison(g) {
			a.comparisons++
		}
		if b.Numeric {
			a.numeric++
		}
		if b.Edge != morpheme.AtomNone {
			a.edges++
		}
		if !boundNumeric(&g) {
			continue
		}
		a.bound++
		if b.OperandTruth == morpheme.TruthConstantTrue {
			a.truth++
		}
		if b.LeftNumeric {
			a.leftNumber++
		}
		if h.Frag == morpheme.FragIsolatedPredicate {
			a.isolated++
		}
		if b.Terminated {
			a.terminated++
		}
	}
	p := &a.projection
	for _, g := range w.EffectiveProjections() {
		if g.Connector {
			p.connector++
		}
		if g.Source {
			p.source++
			if g.Transform&morpheme.TransformControl != 0 {
				p.controlled++
			}
		}
		if g.List {
			p.list++
		}
		if g.Predicate {
			p.predicate++
		}
		if markedProjection(g) {
			p.marked++
		}
		if boundProjection(g) {
			p.bound++
		}
		if projectedText(g) {
			p.text++
		}
		p.constants = max(p.constants, int(g.Constants))
		p.calls = max(p.calls, int(g.Calls))
	}
	for _, c := range w.EffectiveStatementCalls() {
		head, arg := invocationRoles(c)
		var i uint8
		if head {
			i |= 1
		}
		if arg {
			i |= 2
		}
		a.invocations[i]++
	}
	if app, ok := w.EffectiveWordApplication(); ok {
		u := &a.application
		u.present, u.qualified, u.octets = true, app.Qualified, app.Octets
		u.prefix, u.scheme, u.bound = app.HasPrefix(), app.HasScheme(), boundWordApplication(app)
	}
	for _, b := range w.EffectiveLiteralBindings() {
		if b.ElementEnd == 0 {
			continue
		}
		a.attributes++
		if depth := b.Value.AssignedCall(); depth > 0 {
			a.depth = max(a.depth, depth)
			if executableAttribute(&b) {
				a.executable++
			}
		}
	}
	a.labels = memberLabels(w)
	for _, seq := range w.EffectiveSequences() {
		if boundSequence(seq) {
			a.sequences++
		}
	}
	if a.sequences != 0 {
		seen, balanced := w.DocumentFences()
		a.document = seen && balanced
	}
	if m := w.EffectiveMemberCall(); m != nil {
		a.member, a.navigation = true, navigationRole(m)
	}
	a.scalar = scalarNotation(w)
	return
}

func (a *islandRelations) project(mv *morpheme.Semantic128) (x [islandDims]float32) {
	projectCore(x[:], mv)
	v := x[coreSemanticDims:]
	v[0] = contentBit(a.terminators != 0)
	v[1] = contentBit(a.clauses != 0)
	v[2] = contentBit(a.predicates != 0)
	v[3] = contentBit(a.numeric != 0)
	v[4] = contentBit(a.edges != 0)
	v[5] = contentBit(a.bound != 0)
	v[6] = contentBit(a.truth != 0)
	v[7] = contentBit(a.bound > a.truth)
	v[8] = contentBit(a.terminated != 0)
	v[9] = contentBit(a.scalar != notationNone)
	v[10] = contentBit(a.boundClauses != 0)
	v[11] = contentBit(a.leftNumber != 0)
	v[12] = contentBit(a.isolated != 0)
	v[13] = contentBit(a.contained)
	p := &a.projection
	v[14] = contentBit(p.connector != 0)
	v[15] = contentBit(p.source != 0)
	v[16] = contentBit(p.list != 0)
	v[17] = contentBit(p.predicate != 0)
	v[18] = contentBit(p.marked != 0)
	v[19] = contentBit(p.bound != 0)
	v[20] = contentBit(p.constants > 1)
	v[21] = contentBit(p.calls > 1)
	v[22] = contentBit(p.text != 0)
	v[23] = contentBit(a.comparisons != 0)
	v[24] = contentBit(p.controlled != 0)
	c := a.invocations
	v[25] = contentBit(c != [4]uint16{})
	v[26] = contentBit(c[1]|c[3] != 0)
	v[27] = contentBit(c[2]|c[3] != 0)
	v[28] = contentBit(c[3] != 0)
	u := &a.application
	v[29] = contentBit(u.present)
	v[30] = contentBit(u.qualified)
	v[31] = contentBit(u.octets)
	v[32] = contentBit(u.prefix)
	v[33] = contentBit(u.scheme)
	v[34] = contentBit(u.bound)
	v[35] = contentBit(a.attributes != 0)
	v[36] = contentBit(a.depth > 0)
	v[37] = contentBit(a.depth > 1)
	v[38] = contentBit(a.executable != 0)
	v[39] = contentBit(a.labels)
	v[40] = contentBit(a.sequences != 0)
	v[41] = contentBit(a.document)
	v[42] = contentBit(a.member)
	v[43] = contentBit(a.navigation)
	return
}
