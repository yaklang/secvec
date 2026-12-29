package secvec

import (
	"math"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
)

//go:generate go test -mod=readonly -tags secvec_morpheme_gen -run ^TestGenerateMorphemeModel$ -count=1 .

// Keep the public vector contracts separate from the small inference head.
// Only the trainer and inference use these local coordinates. Each
// conjunction is computed inside a single island, before any pooling.
// The original decision head and the call attribution head are frozen.
// Go zero-pads their coefficient arrays as the projection grows. The
// relation classifier is generated independently: a term learned from a
// column expression must not remove a previously established call span.
const (
	baseIslandDims  = coreSemanticDims + 13
	callIslandDims  = baseIslandDims + 1
	attributionDims = callIslandDims + 6
	relationDims    = attributionDims + 5
	invocationDims  = relationDims + 4
	applicationDims = invocationDims + 6
	attributeDims   = applicationDims + 4
	memberDims      = attributeDims + 1
	sequenceDims    = memberDims + 2
	islandDims      = sequenceDims + 2
)

// IslandFeatures is a detached readout of the local relation head.
// Coordinates belong to this model version, independently of PVec.
// The model owns the weight tables. No scanner or field view is retained.
type IslandFeatures struct{ values [islandDims]float32 }

func (x IslandFeatures) Len() int         { return len(x.values) }
func (x IslandFeatures) At(i int) float32 { return x.values[i] }

// ProjectIslandFeatures consumes a finished Minirehs workspace. A nil
// semantic vector selects the content core used by the relation head.
// A supplied vector must describe the same field.
func ProjectIslandFeatures(w *morpheme.Workspace, semantic *morpheme.Semantic128) IslandFeatures {
	if semantic == nil {
		v := w.ProjectContentCoreVector()
		semantic = &v
	}
	return IslandFeatures{values: islandFeatures(w, semantic)}
}

// RelationScore returns the strongest label and its model score. It is
// neither a calibrated probability nor an independent detection.
func (x IslandFeatures) RelationScore() (string, float32) {
	return (*familyTrace)(nil).inferIsland(&x.values, &relationIslandWeights)
}

// HasLabelRecord reads the coordinate set by the closed symbolic
// record proof. In particular, it does not infer labels from spelling.
func (x IslandFeatures) HasLabelRecord() bool { return x.values[coreSemanticDims+39] != 0 }

// IslandRoles describes ownership within a completed reduction. These
// are independent projection inputs, not verdicts or score boosts.
type IslandRoles struct {
	Available, Controlled, Delay, Versioned bool
	CallPredicate, Metadata, Measured       bool
}

// ProjectIslandRoles consumes the retained call, argument and scalar
// facts. No source spelling or mutable workspace escapes.
func ProjectIslandRoles(w *morpheme.Workspace) (r IslandRoles) {
	if _, done := w.InputExtent(); !done || w.Status.IsIncomplete() || w.Status&morpheme.StatusInvalidEncoding != 0 {
		return r
	}
	r.Available = true
	if a := w.EffectiveArguments(); a != nil {
		r.Controlled = controlledScalar(a.Words())
	}
	if g := w.EffectiveGuardedCall(); g != nil {
		r.Delay = delayOperand(g)
	}
	r.Versioned = scalarNotation(w) == notationVersioned
	if c, ok := w.EffectiveCallPredicate(); ok {
		r.CallPredicate = true
		r.Metadata = metadataRoutine(w, c.Leaf)
		r.Measured = measuredValue(w, c.Outer)
	}
	return r
}

// IslandDemand accumulates grammar subscriptions from field statistics.
// Use one zero value per field. Two views can contribute independently,
// but their masks must never be merged to complete a token shape.
type IslandDemand struct{ gates islandGate }

// Observe merges only facts from the current statistical observation.
func (d *IslandDemand) Observe(st *ragel.StreamStats) {
	if st != nil {
		d.gates.observe(st)
	}
}

// IslandSubscriptions is a detached subset of the production admissions.
type IslandSubscriptions struct{ Predicate, Method, Qualified, MemberWrite, Transfer bool }

func (d IslandDemand) Subscriptions() IslandSubscriptions {
	g := d.gates
	return IslandSubscriptions{Predicate: g.predicate(), Method: g.method, Qualified: g.qualified, MemberWrite: g.memberWrite, Transfer: g.transfer}
}

// IslandTrackShapes reports eligibility for one spelling. Keep leading
// and trailing bytes together with the mask from that same track.
type IslandTrackShapes struct{ Attached, MemberCall bool }

func ProjectIslandTrack(t ragel.TrackTrimStats, mask [4]uint64) IslandTrackShapes {
	return IslandTrackShapes{Attached: attachedShape(t, mask), MemberCall: memberCallShape(t, mask)}
}

// IslandHead selects one local contributor for diagnostics. Its output
// never replaces the enclosing field decision or changes the winning span.
// Select the corresponding field grammar in the Minirehs request before
// reduction. No outer transform is assumed by IslandRelativePath.
type IslandHead uint8

const (
	IslandCombined IslandHead = iota
	IslandDispatch
	IslandScalar
	IslandInterpolation
	IslandRecordConflict
	IslandMessageConflict
	IslandApplication
	IslandLinePair
	IslandMapping
	IslandMemberWrite
	IslandRequest
	IslandRelativePath
	IslandRelay
	IslandStylesheet
	IslandTaggedCall
	IslandCounted
	IslandTransfer
)

// IslandBindings reports which operands belong to this one grammar island.
// These structural features alone do not establish a family or verdict.
type IslandBindings struct {
	Numeric, Clause, ProjectionComparison bool
}

// ProjectIslandBindings reads only the typed operator and operand facts.
func ProjectIslandBindings(g morpheme.GrammarIsland) IslandBindings {
	return IslandBindings{Numeric: boundNumeric(&g), Clause: boundClause(&g), ProjectionComparison: boundProjectionComparison(g)}
}

// IslandAssessment describes local evidence before the enclosing field
// policy. Available distinguishes a completed check with no match from
// incomplete input or an unknown head. Scores are model outputs. Ranges
// refer to the original spelling.
type IslandAssessment struct {
	RawStart, RawEnd                                uint32
	Family                                          string
	Score                                           float32
	Available, Recovered, Decoded, Contextual       bool
	Structural, PercentLiteral, TypedSource, Visual bool
	Status                                          morpheme.AnalysisStatus
}

// AssessIslands returns the selected evidence in the detector's usual order.
func AssessIslands(w *morpheme.Workspace) IslandAssessment {
	return IslandCombined.Assess(w)
}

// Assess evaluates only the requested contributor on a completed Minirehs
// workspace. It never parses the input or stores the workspace.
func (head IslandHead) Assess(w *morpheme.Workspace) IslandAssessment {
	if w == nil {
		return IslandAssessment{}
	}
	r := IslandAssessment{Status: w.Status}
	size, sealed := w.InputExtent()
	if !sealed || w.Status.IsIncomplete() || w.Status&morpheme.StatusInvalidEncoding != 0 {
		return r
	}
	var trace *familyTrace
	var d islandDecision
	switch head {
	case IslandCombined:
		d = trace.islandDecisionFor(w)
	case IslandDispatch:
		d = trace.dispatchDecision(w)
	case IslandScalar:
		d = trace.scalarDecision(w)
	case IslandInterpolation:
		d = trace.interpolationDecision(w)
	case IslandRecordConflict:
		d = recordConflict(w)
	case IslandMessageConflict:
		d = messageConflict(w)
	case IslandApplication:
		d = trace.applicationDecision(w)
	case IslandLinePair:
		d = splitReference(w)
	case IslandMapping:
		d = mappedExtension(w)
	case IslandMemberWrite:
		d = memberWriteDecision(w)
	case IslandRequest:
		d = trace.requestRelation(w)
	case IslandRelativePath:
		d = relativeDecision(w, 0)
	case IslandRelay:
		d = scriptRelay(w)
	case IslandStylesheet:
		d = stylesheetReference(w)
	case IslandTaggedCall:
		d = taggedCallableDecision(w)
	case IslandCounted:
		d = countedDecision(w, int(size))
	case IslandTransfer:
		d = trace.transferDecision(w, size)
	default:
		return r
	}
	return islandReadout(r.Status, d)
}

func islandReadout(status morpheme.AnalysisStatus, d islandDecision) IslandAssessment {
	r := IslandAssessment{Status: status, Available: true, Visual: d.visual}
	r.Structural, r.PercentLiteral, r.TypedSource = d.structural, d.percentLiteral, d.typedSource
	r.RawStart, r.RawEnd, r.Family, r.Score = d.start, d.end, d.family, d.strength
	r.Recovered, r.Decoded, r.Contextual = d.recover, d.decoded, d.contextual
	return r
}

func islandFeatures(w *morpheme.Workspace, mv *morpheme.Semantic128) [islandDims]float32 {
	return projectIslands(w, mv, containedCall(w))
}

func projectIslands(w *morpheme.Workspace, mv *morpheme.Semantic128, call morpheme.CompositeAtom) (x [islandDims]float32) {
	projectCore(x[:], mv)
	v := x[coreSemanticDims:]
	for _, g := range w.EffectiveIslands() {
		h, b := g.Head, g.Binding
		if h.Flags&morpheme.CompFlagInsideDocFence != 0 {
			continue
		}
		if b.Terminated {
			v[0] = 1
		}
		if h.Kind == morpheme.CompClause {
			v[1] = 1
			if boundClause(&g) {
				v[10] = 1
			}
		}
		if h.Kind != morpheme.CompPredicateFragment {
			continue
		}
		v[2] = 1
		if boundProjectionComparison(g) {
			v[23] = 1
		}
		if b.Numeric {
			v[3] = 1
		}
		if b.Edge != morpheme.AtomNone {
			v[4] = 1
		}
		if !boundNumeric(&g) {
			continue
		}
		projectBoundComparison(v, b.OperandTruth, b.LeftNumeric, h.Frag == morpheme.FragIsolatedPredicate, b.Terminated)
	}
	if call.Kind != morpheme.CompNone {
		v[13] = 1
	}
	for _, g := range w.EffectiveProjections() {
		// Never pool separate partial expressions into a satisfied edge.
		if g.Connector {
			v[14] = 1
		}
		if g.Source {
			v[15] = 1
		}
		if g.List {
			v[16] = 1
		}
		if g.Predicate {
			v[17] = 1
		}
		if markedProjection(g) {
			v[18] = 1
		}
		if boundProjection(g) {
			v[19] = 1
		}
		if g.Constants > 1 {
			v[20] = 1
		}
		if g.Calls > 1 {
			v[21] = 1
		}
		if projectedText(g) {
			v[22] = 1
		}
		if g.Source && g.Transform&morpheme.TransformControl != 0 {
			v[24] = 1
		}
	}
	for _, c := range w.EffectiveStatementCalls() {
		v[25] = 1
		head, arg := invocationRoles(c)
		if head {
			v[26] = 1
		}
		if arg {
			v[27] = 1
		}
		if head && arg {
			v[28] = 1
		}
	}
	if a, ok := w.EffectiveWordApplication(); ok {
		v[29] = 1
		if a.Qualified {
			v[30] = 1
		}
		if a.Octets {
			v[31] = 1
		}
		if a.HasPrefix() {
			v[32] = 1
		}
		if a.HasScheme() {
			v[33] = 1
		}
		if boundWordApplication(a) {
			v[34] = 1
		}
	}
	for _, b := range w.EffectiveLiteralBindings() {
		if b.ElementEnd == 0 {
			continue
		}
		v[35] = 1
		if depth := b.Value.AssignedCall(); depth > 0 {
			v[36] = 1
			if depth > 1 {
				v[37] = 1
			}
			if executableAttribute(&b) {
				v[38] = 1
			}
		}
	}
	if memberLabels(w) {
		v[39] = 1
	}
	for _, seq := range w.EffectiveSequences() {
		if boundSequence(seq) {
			v[40] = 1
			if seen, balanced := w.DocumentFences(); seen && balanced {
				v[41] = 1
			}
		}
	}
	if m := w.EffectiveMemberCall(); m != nil {
		v[42] = 1
		if navigationRole(m) {
			v[43] = 1
		}
	}
	if scalarNotation(w) != notationNone {
		v[9] = 1
	}
	return
}

func projectBoundComparison(v []float32, truth morpheme.EvalTruth, numeric, isolated, terminated bool) {
	v[5] = 1
	if numeric {
		v[11] = 1
	}
	if isolated {
		v[12] = 1
	}
	if truth == morpheme.TruthConstantTrue {
		v[6] = 1
	} else {
		v[7] = 1
	}
	if terminated {
		v[8] = 1
	}
}

// The same numeric relation can be the filter of an explicit scalar
// or the RHS of a logical operator. Keep the quote edge coordinate
// unset for a filter. It does not prove an escaped quote.
func (trace *familyTrace) filterDecision(w *morpheme.Workspace, f morpheme.ScalarFilter) islandDecision {
	if f.Truth != morpheme.TruthConstantTrue && f.Truth != morpheme.TruthConstantFalse {
		return islandDecision{}
	}
	var x [islandDims]float32
	mv := w.ProjectContentCoreVector()
	projectCore(x[:], &mv)
	v := x[coreSemanticDims:]
	v[0], v[2], v[3] = 1, 1, 1
	projectBoundComparison(v, f.Truth, true, !f.Named, true)
	if label, p := trace.inferIsland(&x, &islandWeights); label == ClassSQLi && p > .5 {
		return islandDecision{start: f.RawStart, end: f.RawEnd, decoded: f.View != morpheme.ViewRaw, contextual: true, recover: true, family: label, strength: p, singleLineScalar: !f.Named}
	}
	return islandDecision{}
}

// A browser navigation and a desktop launch have different argument
// interpreters. Resolve both receiver and method, then ask whether a
// complete operand changes from a destination to a second grammar.
// Without host policy these observations require context.
func navigationRole(m *morpheme.MemberCall) bool {
	if m.Appended {
		return false
	}
	switch {
	case m.Named("window", "open"), m.Named("location", "assign"), m.Named("location", "replace"):
		return m.Argument.WordIs(0, "javascript") && m.Argument.AssignedCall() > 0
	case m.Named("shell", "openExternal"):
		return m.Argument.SchemeOptions()
	}
	return false
}

// A role inherited from the outer element cannot migrate into a
// neighbouring title, text attribute or incomplete value.
func executableAttribute(b *morpheme.LiteralBinding) bool {
	if b.ElementEnd == 0 {
		return false
	}
	if b.KeyIs("style") {
		return b.Value.AssignedCall() > 1
	}
	return b.Value.AssignedCall() > 0 && (b.KeyIs("src") || b.KeyIs("href") || b.KeyIs("action") || b.KeyIs("formaction"))
}

// Only a command-taking callee and a complete zero-argument operation
// owned by that same statement form an invocation. Passing a literal to
// an unrelated function, or naming an operation alone, has no such role.
func invocationRoles(c morpheme.StatementCall) (head, arg bool) {
	head = c.Named("system") || c.Named("exec") || c.Named("passthru") || c.Named("shell_exec")
	arg = c.ArgumentIs("id") || c.ArgumentIs("whoami") || c.ArgumentIs("pwd") ||
		c.ArgumentIs("hostname") || c.ArgumentIs("groups") || c.ArgumentIs("uname") || c.ArgumentIs("env")
	return
}

// Bind each program to its own argument grammar. A prose mention,
// address, URL, arbitrary option, or assignment cannot supply that role.
func boundWordApplication(a morpheme.WordApplication) bool {
	if !a.Octets && !a.Qualified {
		return false
	}
	switch {
	case a.HeadIs("nslookup"), a.HeadIs("dig"), a.HeadIs("host"):
		return !a.HasScheme() && !a.HasPrefix()
	case a.HeadIs("ping"), a.HeadIs("ping6"):
		return !a.HasScheme() && (!a.HasPrefix() || a.Count && (a.PrefixIs("n") || a.PrefixIs("c")))
	case a.HeadIs("curl"), a.HeadIs("wget"):
		return (!a.HasScheme() || a.SchemeIs("http") || a.SchemeIs("https") || a.SchemeIs("gopher")) &&
			(!a.HasPrefix() || a.HeadIs("wget") && a.PrefixIs("qO") && a.Dash)
	}
	return false
}

// A static connectivity check or file transfer is legitimate in
// operations text. Recover only cross-protocol or interpolated arguments.
// Complete, explicit name queries are advisory and still require context
// before any blocking decision. The ambiguous noun "host" is insufficient.
func applicationEvidence(a morpheme.WordApplication) (active, contextual bool) {
	if !boundWordApplication(a) {
		return false, false
	}
	if a.HeadIs("nslookup") || a.HeadIs("dig") {
		return true, true
	}
	return a.Interpolated || a.SchemeIs("gopher") && a.Octets && a.Port != 0 && a.Path, false
}

func containedCall(w *morpheme.Workspace) morpheme.CompositeAtom {
	// Marginal call and element counts cannot tell an attribute call
	// from an unrelated example in the same field. Reductions arrive
	// inside-out. Use their verified spans to encode containment.
	var call morpheme.CompositeAtom
	for _, node := range w.EffectiveComposites() {
		if node.Flags&(morpheme.CompFlagComplete|morpheme.CompFlagInsideDocFence) != morpheme.CompFlagComplete {
			continue
		}
		switch node.Kind {
		case morpheme.CompFunctionCall:
			call = node
		case morpheme.CompElementStart:
			if call.Kind != morpheme.CompNone && call.FieldID == node.FieldID && call.View == node.View &&
				node.RawStart < call.RawStart && call.RawEnd < node.RawEnd {
				return call
			}
		}
	}
	return morpheme.CompositeAtom{}
}

// Require two statement transitions and a comparison in the final clause.
func boundSequence(s morpheme.StatementSequence) bool {
	return s.Separators >= 2 && s.Comparison == morpheme.TruthConstantTrue &&
		s.HeadRoles&morpheme.RoleKeyword != 0 &&
		(s.HeadRoles&morpheme.RoleProjection != 0 || s.SourceFilter)
}

// Require the typed comparison on this operator's RHS. A broken
// delimiter is local evidence. Without one, only an isolated numeric
// predicate with interrupted token boundaries on BOTH sides of the
// operator is eligible. Ordinary math, prose and spacing do not qualify.
func boundNumeric(g *morpheme.GrammarIsland) bool {
	h, b := g.Head, g.Binding
	escape := !b.EdgeAfterPhrase && h.Flags&morpheme.CompFlagLeftExternalOpen != 0 && g.FragMask.Has(morpheme.FragLeftOpenFragment) &&
		(b.Edge == morpheme.AtomQuote || b.Edge == morpheme.AtomBracketClose)
	const interrupted = morpheme.BoundControlChar | morpheme.BoundCommentCandidate
	standalone := b.LeftNumeric && h.Frag == morpheme.FragIsolatedPredicate && b.Edge == morpheme.AtomNone &&
		b.OperatorGap&interrupted != 0 && b.OperandGap&interrupted != 0 && b.OperatorStart > h.RawStart &&
		b.OperatorEnd > b.OperatorStart && b.OperandStart >= b.OperatorEnd
	if b.QualifiedEdge && (!b.Terminated || !g.FragMask.Has(morpheme.FragRightOpenFragment) || b.EdgeStart >= h.RawStart) {
		return false
	}
	return (escape || standalone) && h.Kind == morpheme.CompPredicateFragment && h.Flags&morpheme.CompFlagInsideDocFence == 0 &&
		(h.Op == morpheme.OpOr || h.Op == morpheme.OpAnd || h.Op == morpheme.OpXor || h.Op == morpheme.OpFilter && escape && b.Terminated) &&
		b.Numeric && b.EdgeStart < b.OperandStart && b.OperandStart < b.OperandEnd && b.OperandEnd == h.RawEnd &&
		(b.OperandTruth == morpheme.TruthConstantTrue || b.OperandTruth == morpheme.TruthConstantFalse)
}

// A numeric suffix is ambiguous until a distinct connector, projection
// and operand have been reduced in one island. A clause is also subject
// to the same learned family check as a predicate.
func boundClause(g *morpheme.GrammarIsland) bool {
	h, b := g.Head, g.Binding
	const roles = morpheme.RoleSetConnector | morpheme.RoleProjection
	return h.Kind == morpheme.CompClause && h.Flags&morpheme.CompFlagInsideDocFence == 0 &&
		h.Flags&morpheme.CompFlagComplete != 0 && h.LeftRole&roles == roles &&
		g.FragMask.Has(morpheme.FragLeftOpenFragment) && b.LeftNumeric && b.OperatorGap&morpheme.BoundNumIdent != 0 &&
		b.OperatorStart > h.RawStart && b.OperatorEnd > b.OperatorStart && b.OperandStart > b.OperatorEnd &&
		b.OperandEnd == h.RawEnd && h.RightRole&(morpheme.RoleNumericValue|morpheme.RoleIdentifier|morpheme.RoleStringLiteral) != 0
}

// A detached column list or a complete, unmarked query is not an
// escape. Require a left break on a set operation, or a disrupted
// structural word combined with a closed source/filter or comment edge.
// Declared transport escapes alone never count as disruptions.
func markedProjection(g morpheme.Projection) bool {
	return g.Transform&(morpheme.TransformUnicodeCompat|morpheme.TransformControl) != 0 ||
		g.Gap&morpheme.BoundControlChar != 0 ||
		g.Gap&morpheme.BoundCommentCandidate != 0 && (g.InlineComment || g.Edge != morpheme.AtomNone || g.Terminated)
}

// A scalar-to-text operation is interpretable only inside its own
// projection. An identifier, a bare call and a number list cannot bind.
// The language-specific interpretation stays out of the shared lexer.
func projectedText(g morpheme.Projection) bool {
	return g.Constants > 1 && (g.Octets && g.TargetNamed("x") || g.Calls > 0 && (g.TargetNamed("char") || g.TargetNamed("chr")))
}

func boundProjectionComparison(g morpheme.GrammarIsland) bool {
	h, b := g.Head, g.Binding
	return b.ProjectionComparison && !b.QualifiedEdge && h.Kind == morpheme.CompPredicateFragment && h.Flags&morpheme.CompFlagInsideDocFence == 0 &&
		(h.Op == morpheme.OpAnd || h.Op == morpheme.OpOr || h.Op == morpheme.OpXor) && b.OperandEnd == h.RawEnd && b.OperandStart >= b.OperatorEnd &&
		!b.EdgeAfterPhrase && (b.Edge != morpheme.AtomNone || b.LeftNumeric && h.RawStart == 0)
}

func boundProjection(g morpheme.Projection) bool {
	if projectedText(g) {
		return true
	}
	escape := g.Edge == morpheme.AtomQuote || g.Edge == morpheme.AtomBracketClose
	if g.Connector && escape && (g.List || g.Source || g.Terminated) {
		return true
	}
	if !markedProjection(g) {
		return false
	}
	return g.Connector && g.Edge != morpheme.AtomNone || g.Source && g.Transform&morpheme.TransformControl != 0 ||
		g.Terminated && (g.List || g.Source) || g.Source && g.Predicate
}

type notation uint8

const (
	notationNone notation = iota
	notationName
	notationSequence
	notationPath
	notationMember
	notationNumberList
	notationVersioned
)

// Classify only a completely observed scalar. A prefix, a transformation
// hypothesis, traversal, quotes, calls and field concatenation cannot use
// the context-only disposition.
func scalarNotation(w *morpheme.Workspace) notation {
	if w.Status.IsIncomplete() || w.DerivedChanged() {
		return notationNone
	}
	a := w.PrimaryAtoms()
	if len(a) == 0 || uint32(len(a)) != w.Ledger.AtomsEmitted || a[0].RawStart != 0 ||
		a[len(a)-1].RawEnd != w.Ledger.BytesScanned {
		return notationNone
	}
	if len(a) == 1 {
		if a[0].IsIdentifierLike() {
			return notationName
		}
		if a[0].Kind == morpheme.AtomNumberSequence {
			return notationSequence
		}
		return notationNone
	}
	if len(a) == 3 && a[0].IsIdentifierLike() && a[1].Op == morpheme.OpDot && a[2].IsIdentifierLike() &&
		a[0].RawEnd == a[1].RawStart && a[1].RawEnd == a[2].RawStart {
		return notationMember
	}
	if tail := w.VersionedTail(); len(tail) > 0 {
		if len(tail) == 1 {
			for _, ext := range [...]string{"txt", "csv", "json", "pdf", "png", "jpg", "zip", "tgz"} {
				if w.IdentifierIs(tail[0], ext) {
					return notationVersioned
				}
			}
		} else if len(tail) == 3 && w.IdentifierIs(tail[0], "tar") && (w.IdentifierIs(tail[2], "gz") || w.IdentifierIs(tail[2], "xz") || w.IdentifierIs(tail[2], "bz2")) {
			return notationVersioned
		}
	}
	if a[0].Op == morpheme.OpDiv && len(a)%2 == 0 {
		for i := 1; i < len(a); i++ {
			if a[i-1].RawEnd != a[i].RawStart {
				return notationNone
			}
			if i%2 == 0 {
				if a[i].Op != morpheme.OpDiv && a[i].Op != morpheme.OpDot {
					return notationNone
				}
			} else if !a[i].IsIdentifierLike() && a[i].Kind != morpheme.AtomInteger {
				return notationNone
			}
		}
		return notationPath
	}
	if len(a) >= 4 && len(a)%2 == 0 && a[0].IsIdentifierLike() && a[0].RawEnd < a[1].RawStart {
		for i := 1; i < len(a); i++ {
			if i > 1 && a[i-1].RawEnd != a[i].RawStart {
				return notationNone
			}
			if i%2 == 0 {
				if a[i].Op != morpheme.OpSub {
					return notationNone
				}
			} else if a[i].Kind != morpheme.AtomInteger && a[i].Kind != morpheme.AtomNonCanonicalNumber {
				return notationNone
			}
		}
		return notationNumberList
	}
	return notationNone
}

// A value-dependent report formula and a constant guard can share
// virtually all token counts. Keep the dependency relation local.
func guardFeatures(w *morpheme.Workspace, mv *morpheme.Semantic128) (x [islandDims]float32) {
	if c, ok := w.EffectiveProjectedChoice(); ok {
		return projectGuard(c, mv)
	}
	if c, ok := w.EffectiveCallPredicate(); ok {
		return projectCallPredicate(w, c, mv)
	}
	if t := w.EffectiveStatementTail(); t != nil {
		return projectStatementTail(t, mv)
	}
	if q, ok := w.EffectiveQuotedOperand(); ok {
		return projectQuotedOperand(q, mv)
	}
	s, _ := w.EffectiveScalarExpression()
	return projectScalarExpression(s, mv)
}
func projectStatementTail(t *morpheme.StatementTail, mv *morpheme.Semantic128) (x [islandDims]float32) {
	projectCore(x[:], mv)
	v := x[coreSemanticDims:]
	v[26] = 1
	if t.Named {
		v[27] = 1
	}
	if t.Escaped {
		v[28] = 1
	}
	if t.Filtered {
		v[29] = 1
		if t.HeadIs("update") {
			v[30] = 1
		}
		if t.ModifierIs("set") && t.FilterIs("where") {
			v[31] = 1
		}
	} else {
		if t.HeadIs("drop") || t.HeadIs("truncate") {
			v[30] = 1
		}
		if t.ModifierIs("table") || t.HeadIs("drop") && (t.ModifierIs("view") || t.ModifierIs("database") || t.ModifierIs("schema")) {
			v[31] = 1
		}
	}
	v[32] = v[30] * v[31]
	return
}

func (trace *familyTrace) statementTailDecision(w *morpheme.Workspace, t *morpheme.StatementTail) islandDecision {
	mv := w.ProjectContentCoreVector()
	x := projectStatementTail(t, &mv)
	if x[coreSemanticDims+32] == 0 {
		return islandDecision{}
	}
	if label, p := trace.inferProjected(&x, guardWeights[:]); label == ClassSQLi && p > .5 {
		return islandDecision{start: t.RawStart, end: t.RawEnd, decoded: t.View != morpheme.ViewRaw, family: label, strength: p, recover: true, contextual: true}
	}
	return islandDecision{}
}

func projectQuotedOperand(q morpheme.QuotedOperand, mv *morpheme.Semantic128) (x [islandDims]float32) {
	projectCore(x[:], mv)
	v := x[coreSemanticDims:]
	v[19] = 1
	if q.HeadIs("waitfor") {
		v[20] = 1
	}
	if q.ModifierIs("delay") || q.ModifierIs("time") {
		v[21] = 1
	}
	if v[20] > 0 && v[21] > 0 {
		v[22] = 1
	}
	if q.Scalars > 1 {
		v[23] = 1
	}
	return
}

func (trace *familyTrace) quotedOperandDecision(w *morpheme.Workspace, q morpheme.QuotedOperand) islandDecision {
	mv := w.ProjectContentCoreVector()
	x := projectQuotedOperand(q, &mv)
	if x[coreSemanticDims+22] != 0 {
		if label, p := trace.inferProjected(&x, guardWeights[:]); label == ClassSQLi && p > .5 {
			return islandDecision{start: q.RawStart, end: q.RawEnd, family: label, strength: p, decoded: q.View != morpheme.ViewRaw, contextual: true, recover: true}
		}
	}
	return islandDecision{}
}

func projectGuard(c morpheme.ProjectedChoice, mv *morpheme.Semantic128) (x [islandDims]float32) {
	projectCore(x[:], mv)
	v := x[coreSemanticDims:]
	v[0] = 1
	if c.Nested {
		v[1] = 1
	}
	if c.ScalarInput {
		v[2] = 1
	}
	if constantGuard(c) {
		v[3] = 1
	}
	return
}

func splitFault(s morpheme.ScalarExpression) bool {
	return s.WordOperator && (s.Operator == morpheme.OpDiv || s.Operator == morpheme.OpMod) && s.Truth == morpheme.TruthInvalid &&
		s.LeftGap&s.RightGap&morpheme.BoundCommentCandidate != 0
}

func projectScalarExpression(s morpheme.ScalarExpression, mv *morpheme.Semantic128) (x [islandDims]float32) {
	projectCore(x[:], mv)
	v := x[coreSemanticDims:]
	if s.Projection {
		v[4] = 1
	}
	if s.Projection && s.Groups > 1 {
		v[5] = 1
	}
	if s.WordOperator {
		v[6] = 1
	}
	if s.Truth == morpheme.TruthInvalid {
		v[7] = 1
	}
	if s.LeftGap&s.RightGap&morpheme.BoundCommentCandidate != 0 {
		v[8] = 1
	}
	if splitFault(s) {
		v[9] = 1
	}
	return
}

// These roles belong to the SQL domain. Only the symbols bound to the
// innermost query and its enclosing measurement can supply them.
func metadataRoutine(w *morpheme.Workspace, a morpheme.Atom) bool {
	for _, name := range [...]string{"database", "schema", "version", "user", "current_user", "session_user", "system_user", "current_database", "current_schema", "db_name", "suser_sname", "user_name"} {
		if w.IdentifierIsFold(a, name) {
			return true
		}
	}
	return false
}
func measuredValue(w *morpheme.Workspace, a morpheme.Atom) bool {
	for _, name := range [...]string{"length", "char_length", "character_length", "octet_length", "bit_length", "len", "datalength", "ascii", "ord", "unicode", "substring", "substr", "mid", "left", "right", "hex"} {
		if w.IdentifierIsFold(a, name) {
			return true
		}
	}
	return false
}

func projectCallPredicate(w *morpheme.Workspace, c morpheme.CallPredicate, mv *morpheme.Semantic128) (x [islandDims]float32) {
	projectCore(x[:], mv)
	v := x[coreSemanticDims:]
	v[10] = 1
	if c.NamedInput {
		v[11] = 1
	}
	if c.Escaped || c.Terminated {
		v[12] = 1
	}
	if c.Projection {
		v[13] = 1
	}
	if c.Depth > 2 {
		v[14] = 1
	}
	if c.Parameters != 0 {
		v[15] = 1
	}
	if c.Row {
		v[24] = 1
		if c.Modifier.Kind == morpheme.AtomNone || w.IdentifierIsFold(c.Modifier, "limit") {
			v[25] = 1
		}
	} else if metadataRoutine(w, c.Leaf) {
		v[16] = 1
	}
	if measuredValue(w, c.Outer) {
		v[17] = 1
	}
	if (v[16] != 0 || v[25] != 0) && v[17] != 0 && (c.Escaped || c.Projection || c.NamedInput) {
		v[18] = 1
	}
	return
}

func (trace *familyTrace) callPredicateDecision(w *morpheme.Workspace, c morpheme.CallPredicate) islandDecision {
	mv := w.ProjectContentCoreVector()
	x := projectCallPredicate(w, c, &mv)
	if x[coreSemanticDims+18] == 0 {
		return islandDecision{}
	}
	if label, p := trace.inferProjected(&x, guardWeights[:]); label == ClassSQLi && p > .5 {
		return islandDecision{start: c.RawStart, end: c.RawEnd, decoded: c.View != morpheme.ViewRaw, family: label, strength: p, recover: true, contextual: true}
	}
	return islandDecision{}
}

func (trace *familyTrace) scalarDecision(w *morpheme.Workspace) islandDecision {
	s, ok := w.EffectiveScalarExpression()
	if !ok || !(s.Projection && s.Groups > 1 || splitFault(s)) {
		return islandDecision{}
	}
	mv := w.ProjectContentCoreVector()
	x := projectScalarExpression(s, &mv)
	if label, p := trace.inferProjected(&x, guardWeights[:]); label == ClassSQLi && p > .5 {
		return islandDecision{start: s.RawStart, end: s.RawEnd, decoded: s.View != morpheme.ViewRaw, family: label, strength: p, recover: true, contextual: true, singleLineScalar: splitFault(s)}
	}
	return islandDecision{}
}

func constantGuard(c morpheme.ProjectedChoice) bool {
	return (c.ScalarInput || c.Nested) && (c.Truth == morpheme.TruthConstantTrue || c.Truth == morpheme.TruthConstantFalse)
}

func (trace *familyTrace) guardDecision(w *morpheme.Workspace, c morpheme.ProjectedChoice) islandDecision {
	mv := w.ProjectContentCoreVector()
	x := projectGuard(c, &mv)
	if label, p := trace.inferProjected(&x, guardWeights[:]); label == ClassSQLi && p > .5 {
		start, end := c.RawStart, c.RawEnd
		if c.Detached {
			start, end = c.GuardStart, c.GuardEnd
		}
		return islandDecision{start: start, end: end, decoded: c.View != morpheme.ViewRaw, family: label, strength: p, recover: !c.Detached, contextual: true}
	}
	return islandDecision{}
}

// The decoder, grammar and inference head share one set of observations.
// No input text, aliases or class names enter the linear classifier.
func (trace *familyTrace) predictRelation(w *morpheme.Workspace) (string, float32) {
	v := w.ProjectContentCoreVector()
	x := islandFeatures(w, &v)
	return trace.inferIsland(&x, &relationIslandWeights)
}

func (trace *familyTrace) predictIsland(w *morpheme.Workspace) (string, float32) {
	v := w.ProjectCoreVector()
	x := islandFeatures(w, &v)
	return trace.inferIsland(&x, &islandWeights)
}

func (trace *familyTrace) inferIsland(x *[islandDims]float32, matrix *[len(islandWeights)]islandWeightRow) (string, float32) {
	return trace.inferProjected(x, matrix[:])
}

func (trace *familyTrace) inferProjected(x *[islandDims]float32, matrix []islandWeightRow) (string, float32) {
	var scores [len(islandWeights)]float64
	best := 0
	for i := range matrix {
		row := &matrix[i]
		s := float64(row.Bias)
		for j, t := range x {
			s += float64(t) * float64(row.Coef[j])
		}
		scores[i] = s / islandScale
		if scores[i] > scores[best] {
			best = i
		}
	}
	var den float64
	for _, s := range scores[:len(matrix)] {
		den += math.Exp(s - scores[best])
	}
	if trace != nil {
		trace.observe(headSource(matrix), matrix, scores[:len(matrix)], best, den)
	}
	return matrix[best].Label, float32(1 / den)
}

// IslandModelLayout describes the active input prefix of one label
// on each immutable head. Width is one past the last nonzero weight.
// Diagnostic callers can verify schema compatibility without acquiring
// mutable model weights.
type IslandModelLayout struct {
	BaseLabel, AttributionLabel, RelationLabel                              string
	BaseWidth, BaseLimit, AttributionWidth, AttributionLimit, RelationWidth int
}

// IslandModelRows exports a detached layout in classifier order.
func IslandModelRows() []IslandModelLayout {
	width := func(row *islandWeightRow) int {
		for i := len(row.Coef); i > 0; i-- {
			if row.Coef[i-1] != 0 {
				return i
			}
		}
		return 0
	}
	rows := make([]IslandModelLayout, len(islandWeights))
	for i := range rows {
		a, b, c := &islandWeights[i], &jointIslandWeights[i], &relationIslandWeights[i]
		rows[i] = IslandModelLayout{BaseLabel: a.Label, AttributionLabel: b.Label, RelationLabel: c.Label,
			BaseWidth: width(a), BaseLimit: baseIslandDims, AttributionWidth: width(b), AttributionLimit: attributionDims, RelationWidth: width(c)}
	}
	return rows
}

// IslandOperand records the extent and transforms of a bound argument,
// without leaking the borrowed decoded bytes of the grammar.
type IslandOperand struct {
	RawStart, RawEnd              uint32
	Transform, SeparatorTransform morpheme.TransformMask
	Nested                        bool
}

// RequestOperand returns only an operand owned by one complete target.
func RequestOperand(w *morpheme.Workspace) (IslandOperand, bool) {
	if _, done := w.InputExtent(); !done || w.Status.IsIncomplete() || w.Status&morpheme.StatusInvalidEncoding != 0 {
		return IslandOperand{}, false
	}
	a, ok := requestOperand(w)
	if !ok {
		return IslandOperand{}, false
	}
	return IslandOperand{RawStart: a.RawStart, RawEnd: a.RawEnd, Transform: a.Transform, SeparatorTransform: a.SeparatorTransform, Nested: a.Nested}, true
}

type islandWeightRow struct {
	Label string
	Bias  int16
	Coef  [islandDims]int16
}

const islandScale = 4096

// A complete postfix test can bind a comparison even when the call's
// value is unknown. Keep its result separate from constant truth.
func (trace *familyTrace) nullTestDecision(w *morpheme.Workspace, t morpheme.CallNullTest) islandDecision {
	if label, p := trace.predictRelation(w); label == ClassSQLi && p > .5 {
		return islandDecision{start: t.RawStart, end: t.RawEnd, decoded: t.View != morpheme.ViewRaw,
			recover: true, contextual: true, family: label, strength: p}
	}
	return islandDecision{}
}

// A delay routine with a positive argument can support a guarded
// expression. Keep dialect-dependent syntax contextual. No execution
// semantics are inferred from the truth of the comparison.
func delayOperand(g *morpheme.GuardedCall) bool {
	if g.Argument <= 0 || !g.CalleeIs("sleep") && !g.CalleeIs("pg_sleep") {
		return false
	}
	switch g.Modifier {
	case morpheme.OpAnd:
		return g.Truth == morpheme.TruthConstantTrue
	case morpheme.OpOr:
		return g.Truth == morpheme.TruthConstantFalse
	case morpheme.OpNone:
		return g.ModifierIs("waitfor") && g.Truth == morpheme.TruthConstantTrue
	}
	return false
}
