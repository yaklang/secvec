//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
)

// Keep structural labels separate from the learned classifier rows.
var structuralLabels = [...]string{ClassHPP, ClassJSONParser, ClassHTTPSmuggling, ClassFileUpload, ClassOpenRedirect, ClassCRLF, ClassProtoPollution, ClassDeserialization}

func (a fieldIsland) family() string {
	if int(a.label) > len(islandWeights) {
		return structuralLabels[int(a.label)-len(islandWeights)-1]
	}
	if a.label == 0 {
		return ""
	}
	return islandWeights[a.label-1].Label
}

func (m *httpFieldMeta) keepIsland(d islandDecision) {
	for i, family := range structuralLabels {
		if d.family == family {
			m.island = fieldIsland{start: d.start, end: d.end, label: uint8(len(islandWeights) + 1 + i), decoded: d.decoded, wire: d.wire, contextual: true, visual: d.visual, percentLiteral: d.percentLiteral}
			m.coldDirty = true
			return
		}
	}
	for i := range islandWeights {
		if islandWeights[i].Label == d.family {
			m.island = fieldIsland{start: d.start, end: d.end, label: uint8(i + 1), decoded: d.decoded, wire: d.wire, contextual: d.contextual, percentLiteral: d.percentLiteral}
			m.coldDirty = true
			return
		}
	}
}

// ExplainIslands locates evidence in support of existing coordinates.
// It cannot create a field-independent detection.
func (v *PVec2x) ExplainIslands(w *morpheme.Workspace) IslandAssessment {
	if w == nil {
		return IslandAssessment{}
	}
	if _, done := w.InputExtent(); v == nil || !done || w.Status.IsIncomplete() || w.Status&morpheme.StatusInvalidEncoding != 0 {
		return IslandAssessment{Status: w.Status}
	}
	return islandReadout(w.Status, (*familyTrace)(nil).explainField(w, v))
}

// OwnsMarkupSpan checks a selected range on the original field. An
// attribute marker without an owned expression is not enough.
func (v *PVec2x) OwnsMarkupSpan(w *morpheme.Workspace, start, end uint32) bool {
	n, done := w.InputExtent()
	if v == nil || !done || w.Status.IsIncomplete() || w.Status&morpheme.StatusInvalidEncoding != 0 || start >= end || end > n {
		return false
	}
	return activeMarkupSpan(w, v, islandDecision{start: start, end: end})
}

// EntityDeclaration locates a complete declaration, without changing
// its interpretation into an independent alert.
func EntityDeclaration(w *morpheme.Workspace) (IslandAssessment, bool) {
	if w == nil {
		return IslandAssessment{}, false
	}
	if _, done := w.InputExtent(); !done || w.Status.IsIncomplete() || w.Status&morpheme.StatusInvalidEncoding != 0 {
		return IslandAssessment{Status: w.Status}, false
	}
	var d islandDecision
	ok := bindEntityDeclaration(w, &d)
	return islandReadout(w.Status, d), ok
}

// An XML prologue, document type or closing element can be the most
// salient tag without being the evidence. Keep only an actual declaration.
func bindEntityDeclaration(w *morpheme.Workspace, d *islandDecision) bool {
	for i, a := range w.EffectiveAtomsForCheck() {
		if a.Op != morpheme.OpLt {
			continue
		}
		t, ok := w.DeclarationAt(i)
		if !ok || !w.IdentifierIsFold(t.Head, "entity") {
			continue
		}
		if !(t.Literals == 1 && w.IdentifierIsFold(t.Modifier, "system") || t.Literals == 2 && w.IdentifierIsFold(t.Modifier, "public")) {
			continue
		}
		d.start, d.end, d.decoded = t.RawStart, t.RawEnd, t.Head.View != morpheme.ViewRaw
		return true
	}
	return false
}

// A changed wire type and a tag name do not identify an active
// attribute. Require a bound expression or a complete reduced call.
// This check only constrains the new, transport-proven explanations.
func activeMarkupSpan(w *morpheme.Workspace, v *PVec2x, d islandDecision) bool {
	for _, b := range w.EffectiveLiteralBindings() {
		if b.ElementStart == d.start && b.ElementEnd == d.end && executableAttribute(&b) {
			return true
		}
	}
	if v[DimPrimXSSTagDOM] == 0 {
		return false
	}
	for _, c := range w.EffectiveComposites() {
		if c.Kind == morpheme.CompFunctionCall && c.RawStart == d.start && c.RawEnd == d.end &&
			c.Flags&(morpheme.CompFlagInsideDocFence|morpheme.CompFlagComplete) == morpheme.CompFlagComplete {
			return true
		}
	}
	return false
}

// Only pre-existing domain activations admit additional attribution work.
// These coordinates retain their original values and decision thresholds.
func hasIslandDomain(v *PVec2x) bool {
	return v[DimPrimSQLDML] > 0 || v[DimPrimSQLFunc] > 0 || v[DimPrimTautology] > 0 ||
		v[DimPrimXSSTagDOM] > 0 || v[DimPrimXSSEventProto] > 0 || v[DimPrimCmdShellMeta] > 0 ||
		v[DimPrimCmdBinOS] > 0 || v[DimPrimPathTraversal] > 0 || v[DimPrimTemplateExpr] > 0 ||
		v[DimPrimWebShellCode] > 0 || v[DimPrimXXEEntity] > 0 || v[DimPrimNoSQLLDAP] > 0 ||
		v[Dim2xSubSQLiUnionStack] > 0 || v[Dim2xSubSQLiTimeError] > 0
}

// Require compatible local syntax and a same-field domain observation.
// No family can be inferred from a sibling's vector or a request maximum.
func supportsIsland(g *morpheme.GrammarIsland, label string, v *PVec2x) bool {
	h := g.Head
	if h.Flags&morpheme.CompFlagInsideDocFence != 0 || h.Flags&morpheme.CompFlagComplete == 0 {
		return false
	}
	k := h.Kind
	switch label {
	case ClassSQLi:
		return (v[DimPrimSQLDML] > 0 || v[DimPrimSQLFunc] > 0 || v[DimPrimTautology] > 0 || v[Dim2xSubSQLiUnionStack] > 0 || v[Dim2xSubSQLiTimeError] > 0) &&
			(k == morpheme.CompClause || k == morpheme.CompPredicateFragment || k == morpheme.CompFunctionCall || k == morpheme.CompNumericComparison)
	case ClassXSS:
		return (v[DimPrimXSSTagDOM] > 0 || v[DimPrimXSSEventProto] > 0) &&
			(k == morpheme.CompElementStart || k == morpheme.CompClosedElement || k == morpheme.CompFunctionCall || g.FragMask.Has(morpheme.FragDetachedAttribute))
	case ClassCMDi:
		return (v[DimPrimCmdShellMeta] > 0 || v[DimPrimCmdBinOS] > 0) && (k == morpheme.CompPipelineChain || k == morpheme.CompSubshellOrTemplate)
	case ClassPathTraversal:
		return v[DimPrimPathTraversal] > 0 && k == morpheme.CompPathSequence
	case ClassSSTI:
		return v[DimPrimTemplateExpr] > 0 && k == morpheme.CompSubshellOrTemplate
	case ClassNoSQLiLDAPi:
		return v[DimPrimNoSQLLDAP] > 0 && (k == morpheme.CompKeyValuePair || k == morpheme.CompBinaryComparison)
	case ClassXXE:
		return v[DimPrimXXEEntity] > 0 && (k == morpheme.CompElementStart || k == morpheme.CompClosedElement)
	case ClassCodeWebShell:
		return v[DimPrimWebShellCode] > 0 && k == morpheme.CompFunctionCall
	}
	return false
}

func (trace *familyTrace) explainField(x *morpheme.Workspace, v *PVec2x) (out islandDecision) {
	if len(x.EffectiveIslands()) == 0 || !hasIslandDomain(v) {
		return
	}
	// A detached choice may explain an existing same-field alert, but
	// cannot create one. Its comparison owns the exact evidence span.
	if v[DimPrimSQLDML] > 0 || v[DimPrimSQLFunc] > 0 {
		if c, ok := x.EffectiveProjectedChoice(); ok && c.Detached && constantGuard(c) {
			if d := trace.guardDecision(x, c); d.family != "" {
				return d
			}
		}
	}
	mv := x.ProjectCoreVector()
	call := containedCall(x)
	features := projectIslands(x, &mv, call)
	label, p := trace.inferIsland(&features, &islandWeights)
	out = explainLabel(x, v, label, p)
	// Changes to the new classifier must not erase an existing witness.
	// Only attempt attribution with additional local evidence, and only
	// when the primary model did not find a compatible island.
	if out.family != "" || features[baseIslandDims] == 0 {
		return out
	}
	label, p = trace.inferIsland(&features, &jointIslandWeights)
	// The extra feature describes this call inside a complete tag.
	// A more salient sibling in the field is not its witness.
	if label == ClassXSS && p > .5 && supportsIsland(&morpheme.GrammarIsland{Head: call}, label, v) {
		return islandDecision{family: label, strength: p, start: call.RawStart, end: call.RawEnd, decoded: call.View != morpheme.ViewRaw}
	}
	return out
}

// ExplainLabel locates evidence for an already chosen label. The score
// comes from the matching head. A partial parent may retain a complete
// child, but this explanation never creates a new alert.
func (v *PVec2x) ExplainLabel(w *morpheme.Workspace, label string, score float32) IslandAssessment {
	if w == nil {
		return IslandAssessment{}
	}
	if _, done := w.InputExtent(); v == nil || !done || w.Status.IsIncomplete() || w.Status&morpheme.StatusInvalidEncoding != 0 || !(score >= 0 && score <= 1) {
		return IslandAssessment{Status: w.Status}
	}
	return islandReadout(w.Status, explainLabel(w, v, label, score))
}

func explainLabel(x *morpheme.Workspace, v *PVec2x, label string, p float32) (out islandDecision) {
	if p <= .5 {
		return
	}
	var best float32
	for _, g := range x.EffectiveIslands() {
		if g.Salience <= best || !supportsIsland(&g, label, v) {
			continue
		}
		best = g.Salience
		out = islandDecision{family: label, strength: p, start: g.Head.RawStart, end: g.Head.RawEnd, decoded: g.View != morpheme.ViewRaw}
	}
	if best == 0 && label == ClassSQLi {
		return explainNumericOperand(x, v, p)
	}
	return
}

// A missing outer operand makes the predicate partial. Its exact RHS
// may still be a complete, independently reduced comparison. Report
// just that child on an existing alert. It grants no recovery authority.
func explainNumericOperand(x *morpheme.Workspace, v *PVec2x, p float32) islandDecision {
	for _, g := range x.EffectiveIslands() {
		h, b := g.Head, g.Binding
		if h.Kind != morpheme.CompPredicateFragment || h.Flags&morpheme.CompFlagInsideDocFence != 0 ||
			!b.Numeric || b.OperandStart >= b.OperandEnd || b.OperandEnd != h.RawEnd ||
			(b.OperandTruth != morpheme.TruthConstantTrue && b.OperandTruth != morpheme.TruthConstantFalse) {
			continue
		}
		for _, child := range x.EffectiveComposites() {
			if child.Kind != morpheme.CompNumericComparison || child.View != h.View || child.FieldID != h.FieldID ||
				child.RawStart != b.OperandStart || child.RawEnd != b.OperandEnd || child.Truth != b.OperandTruth {
				continue
			}
			g.Head = child
			if supportsIsland(&g, ClassSQLi, v) {
				return islandDecision{family: ClassSQLi, strength: p, start: child.RawStart, end: child.RawEnd, decoded: child.View != morpheme.ViewRaw}
			}
		}
	}
	return islandDecision{}
}

func (w *HTTPRegionWorkspace) keepRelation(index int, loc ParamLocation, d islandDecision) {
	c := &w.context
	if c.relationAlert.Source == "" || c.relationDecision.family != ClassHTTPSmuggling && d.family == ClassHTTPSmuggling {
		c.relationAlert = HTTPAttribution{Source: HTTPAlertMorpheme, Index: index, Location: loc}
		c.relationDecision = d
	}
}

func contentSlot(name string) bool {
	switch name {
	case "content", "fileContent", "file_content", "data", "body":
		return true
	}
	return false
}

func (w *HTTPRegionWorkspace) uploadPair(index int, f httpParamRef, m *httpFieldMeta) bool {
	b := &w.frame.batch
	if b.stats.Incomplete || m.inputRole != 0 || m.literal {
		return false
	}
	found := false
	for j, other := range b.slots {
		if j == index || other.loc != f.loc {
			continue
		}
		a := &w.views.fields[j]
		if a.identifier || a.container != m.container || a.scope != m.scope || a.depth != m.depth {
			continue
		}
		if contentSlot(other.name) {
			return false
		}
		a.admitKey(other.name)
		if a.keyFacts.role == HTTPRoleFile {
			if found || len(other.value) == 0 || a.literal {
				return false
			}
			found = true
		}
	}
	return found
}

func (c *httpContextState) finishIslands(r *HTTPFilterResult, fields []httpFieldMeta) {
	if c.islandOverflow {
		if (r.Alert && r.Attribution.Source == HTTPAlertBehavior && r.Evidence.Kind == HTTPBehaviorJSONParser) ||
			(c.fieldHint.Kind == HTTPBehaviorJSONParser && r.Resolution == 0 && r.PolicyViolation == 0) {
			return
		}
		r.Incomplete, r.Review, r.Alert = true, true, false
		return
	}
	confirmed := r.Attribution.Source == HTTPAlertConfirmation && (c.relationDecision.family == ClassHTTPSmuggling || c.relationDecision.family == ClassOpenRedirect || c.relationDecision.family == ClassXXE)
	value := r.Attribution.Source == HTTPAlertValue && (c.relationDecision.family == ClassProtoPollution || c.relationDecision.family == ClassSSTI)
	if r.Alert && (confirmed || value) && !r.Incomplete && !r.Review && r.PolicyViolation == 0 && r.Resolution == 0 &&
		c.relationAlert.Source != "" && r.Attribution.Location == c.relationAlert.Location &&
		r.Attribution.Index == c.relationAlert.Index && uint(r.Attribution.Index) < uint(len(fields)) {
		// Fill only the confirmed field. Neither the shadow classifier
		// nor the score policy may consume an explanation as evidence.
		f := &fields[r.Attribution.Index]
		if f.island.label == 0 && f.island.end == 0 {
			f.keepIsland(c.relationDecision)
			f.island.explanation = true
		}
	}
	if r.Alert || r.Incomplete || r.PolicyViolation != 0 || r.Resolution != 0 {
		return
	}
	// Keep a complete structural observation private until the normal
	// review path has had the chance to resolve this exact field.
	if r.Review && r.BaseAlert && c.relationAlert.Source != "" &&
		uint(c.relationAlert.Index) < uint(len(fields)) {
		f := &fields[c.relationAlert.Index]
		d := c.relationDecision
		counted := d.family == ClassDeserialization && f.benignSerialized && d.structural && d.contextual &&
			d.recover && d.start == 0 && d.end != 0 && !c.conflict && !c.structuralConflict && c.islandAlert.Source == ""
		if (d.family == ClassProtoPollution || counted) && f.island.label == 0 && f.island.end == 0 {
			f.keepIsland(c.relationDecision)
			f.island.explanation = true
		}
	}
	if c.islandAlert.Source != "" {
		r.Attribution = c.islandAlert
	} else if c.relationAlert.Source != "" && !r.Review && uint(c.relationAlert.Index) < uint(len(fields)) {
		fields[c.relationAlert.Index].keepIsland(c.relationDecision)
		r.Attribution = c.relationAlert
	} else {
		return
	}
	r.Alert, r.Review = true, false
}

func (w *HTTPRegionWorkspace) attributedIsland(r *HTTPDetection) fieldIsland {
	a := r.Attribution
	if !r.Alert || r.Incomplete || (a.Location != LocBody && a.Location != LocQuery) || uint(a.Index) >= uint(len(w.views.fields)) {
		return fieldIsland{}
	}
	return w.views.fields[a.Index].island
}

// AttributedIsland returns a detached attribution for the current
// detection before this workspace is reused. A span alone has no family.
// The availability bit reports a family, not the presence of coordinates.
func (w *HTTPRegionWorkspace) AttributedIsland(r *HTTPDetection) (IslandAssessment, bool) {
	if w == nil || r == nil {
		return IslandAssessment{}, false
	}
	a := w.attributedIsland(r)
	return IslandAssessment{Available: a.label != 0, Family: a.family(), RawStart: a.start, RawEnd: a.end, Decoded: a.decoded, Contextual: a.contextual, Visual: a.visual, PercentLiteral: a.percentLiteral}, a.label != 0
}

func (w *HTTPRegionWorkspace) refineIsland(out *DetectionResult, r *HTTPDetection, span HTTPFieldSpan) {
	a := w.attributedIsland(r)
	label := a.family()
	if a.wire {
		span = HTTPFieldSpan{0, out.Coverage.InputBytes}
	}
	precise := out.Coverage.Complete && !out.Evidence.Localized && span.Start >= 0 && span.End > span.Start &&
		span.End <= out.Coverage.InputBytes && a.end > a.start && uint64(a.end) <= uint64(span.End-span.Start)
	if a.explanation {
		source := r.Attribution.Source == HTTPAlertConfirmation
		if a.service {
			source = r.Attribution.Source == HTTPAlertValue || r.Attribution.Source == HTTPAlertReview
		} else if label == ClassProtoPollution || label == ClassSSTI {
			source = r.Attribution.Source == HTTPAlertValue
		}
		if !source || out.Family != "" || !precise {
			return
		}
	} else if int(a.label) > len(islandWeights) && r.Attribution.Source != HTTPAlertMorpheme {
		return
	}
	if label == "" {
		// Coordinates alone can refine only the same behavior that
		// supplied them, even if the winning field changed later.
		if a.end <= a.start || r.Attribution.Source != HTTPAlertBehavior || out.Family != ClassXSS ||
			r.Evidence.Kind != HTTPBehaviorActiveMarkup || r.Evidence.Index != r.Attribution.Index ||
			r.Evidence.Location != r.Attribution.Location || (r.Evidence.Track == ragel.TrackDecoded) != a.decoded {
			return
		}
	} else if out.Family == "" || out.Family == label {
		out.Family = label
	} else {
		return
	}
	if a.contextual && r.Attribution.Source == HTTPAlertMorpheme {
		out.Uncertainty |= RequiresFieldContext
		if a.visual {
			out.Uncertainty |= ConfusableFieldName
		}
	}
	// Keep the existing location for chunked or transcoded values.
	if !precise {
		return
	}
	out.Evidence.Start, out.Evidence.End = span.Start+int(a.start), span.Start+int(a.end)
	out.Evidence.Localized = true
	out.Evidence.Decoded = out.Evidence.Decoded || a.decoded
}
