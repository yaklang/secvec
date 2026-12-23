//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/morpheme"
)

func (a fieldIsland) family() string {
	if a.label == 0 {
		return ""
	}
	return islandWeights[a.label-1].Label
}

func (m *httpFieldMeta) keepIsland(d islandDecision) {
	for i := range islandWeights {
		if islandWeights[i].Label == d.family {
			m.island = fieldIsland{start: d.start, end: d.end, label: uint8(i + 1), decoded: d.decoded}
			return
		}
	}
}

func (w *HTTPRegionWorkspace) observeIsland(index int, f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats, v *PVec2x) {
	c := &w.context
	if (f.loc != LocQuery && f.loc != LocBody) || c.securityReport.active || c.telemetry.active ||
		m.literal || m.residual || m.benignSerialized || st.NullBytes != 0 || !st.ValidUTF8 {
		return
	}
	raw := w.frame.batch.rawSlices[index]
	if !wholeHTTPArgument(raw, f, m, st) {
		return
	}
	var gate islandGate
	gate.observe(st)
	domain := hasIslandDomain(v)
	if !gate.predicate() && !domain {
		return
	}
	// In HTTP DeclaredOnly mode, morpheme never decodes HTML entities; only raw
	// stack-growing tokens, %XX, backslash escapes, or multi-byte compatibility
	// glyphs can push shift-reduce frames onto the expression stack.
	const stackGrowLow = 1<<'(' | 1<<'<' | 1<<'+' | 1<<'-' | 1<<'!'
	const stackGrowHigh = 1<<('['-64) | 1<<('{'-64)
	union0 := st.RawByteMask[0] | st.NormByteMask[0]
	union1 := st.RawByteMask[1] | st.NormByteMask[1]
	hasStackGrower := union0&stackGrowLow != 0 || union1&stackGrowHigh != 0 || st.HighBytes+st.NormHighBytes >= morpheme.MaxExprStackDepth*2
	maxFrames := int(st.Freq['(']) + int(st.Freq['[']) + int(st.Freq['{']) + int(st.Freq['<']) +
		int(st.Freq['+']) + int(st.Freq['-']) + int(st.Freq['!']) +
		st.URLEncBytes/3 + st.Backslashes + st.HighBytes/2
	canOverflow := gate.deep || len(raw) > 16384 || (hasStackGrower && maxFrames >= morpheme.MaxExprStackDepth-2)
	hasNumeric := gate.numeric || gate.wide || st.Backslashes > 0 || st.URLEncBytes > 0
	canRecover := c.islandAlert.Source == "" && !gate.fenced && hasNumeric &&
		(gate.predicate() || gate.comparison || gate.wide || st.Backslashes > 0 || st.URLEncBytes > 0 ||
			v[DimPrimSQLDML] > 0 || v[Dim2xSubSQLiUnionStack] > 0)
	var needExplain bool
	if domain && !m.unstable && !gate.fenced && hasExplainableDomainSyntax(v, union0, union1, st) {
		switch {
		case w.wireTrace != nil || w.trace != nil:
			needExplain = c.evidence.Kind == 0 || c.evidence.Index == index
		case w.values.shadowing:
			needExplain = c.evidence.Kind == 0 || (c.evidence.Index == index && c.evidence.Kind.family() == "")
		}
	}
	if !canOverflow && !canRecover && !needExplain {
		return
	}
	x := w.embed.islands.read(raw, fieldMode(f.loc, m.container))
	if x.Status.HasOverflow() {
		c.islandOverflow = true
		return
	}
	if x.Status.IsIncomplete() || x.Status&morpheme.StatusInvalidEncoding != 0 || gate.fenced {
		return
	}
	d := islandDecisionFor(x)
	if !d.recover && !m.unstable {
		d = explainField(x, v)
	}
	if d.family == "" || d.end <= d.start || int(d.end) > len(raw) {
		return
	}
	m.keepIsland(d)
	if d.recover && c.islandAlert.Source == "" {
		c.islandAlert = HTTPAttribution{Source: HTTPAlertMorpheme, Index: index, Location: f.loc}
	}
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

// hasExplainableDomainSyntax checks in O(1) from the single-pass byte masks
// whether the field contains the necessary structural punctuation to form at
// least one CompositeKind compatible with an active domain primitive in v.
func hasExplainableDomainSyntax(v *PVec2x, union0, union1 uint64, st *ragel.StreamStats) bool {
	if st.HighBytes+st.NormHighBytes > 0 || st.HexUniEsc > 0 || st.HTMLEntCount > 0 {
		return true
	}
	if (v[DimPrimSQLDML] > 0 || v[DimPrimSQLFunc] > 0 || v[DimPrimTautology] > 0 ||
		v[Dim2xSubSQLiUnionStack] > 0 || v[Dim2xSubSQLiTimeError] > 0) &&
		(st.Digits+st.NormDigits > 0 ||
			union0&(1<<' '|1<<'\t'|1<<'\n'|1<<'\r'|1<<'('|1<<'='|1<<'<'|1<<'>'|1<<'!'|1<<'\''|1<<'"'|1<<'/') != 0) {
		return true
	}
	if (v[DimPrimXSSTagDOM] > 0 || v[DimPrimXSSEventProto] > 0) && union0&(1<<'<'|1<<'(') != 0 {
		return true
	}
	if (v[DimPrimCmdShellMeta] > 0 || v[DimPrimCmdBinOS] > 0) &&
		(union0&(1<<'$'|1<<'<'|1<<'>') != 0 || union1&(1<<('|'&63)|1<<('{'&63)) != 0) {
		return true
	}
	if v[DimPrimPathTraversal] > 0 && (union0&(1<<'/') != 0 || union1&(1<<('\\'&63)) != 0) {
		return true
	}
	if v[DimPrimTemplateExpr] > 0 && (union0&(1<<'$') != 0 || union1&(1<<('{'&63)) != 0) {
		return true
	}
	if v[DimPrimNoSQLLDAP] > 0 && union0&(1<<':'|1<<'='|1<<'<'|1<<'>'|1<<'!'|1<<' '|1<<'\t') != 0 {
		return true
	}
	if v[DimPrimXXEEntity] > 0 && union0&(1<<'<') != 0 {
		return true
	}
	if v[DimPrimWebShellCode] > 0 && union0&(1<<'(') != 0 {
		return true
	}
	return false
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

func supportsAnyIslandDomain(g *morpheme.GrammarIsland, v *PVec2x) bool {
	h := g.Head
	if h.Flags&morpheme.CompFlagInsideDocFence != 0 || h.Flags&morpheme.CompFlagComplete == 0 {
		return false
	}
	switch h.Kind {
	case morpheme.CompClause, morpheme.CompPredicateFragment, morpheme.CompNumericComparison:
		if v[DimPrimSQLDML] > 0 || v[DimPrimSQLFunc] > 0 || v[DimPrimTautology] > 0 ||
			v[Dim2xSubSQLiUnionStack] > 0 || v[Dim2xSubSQLiTimeError] > 0 {
			return true
		}
	case morpheme.CompFunctionCall:
		if v[DimPrimSQLDML] > 0 || v[DimPrimSQLFunc] > 0 || v[DimPrimTautology] > 0 ||
			v[Dim2xSubSQLiUnionStack] > 0 || v[Dim2xSubSQLiTimeError] > 0 ||
			v[DimPrimXSSTagDOM] > 0 || v[DimPrimXSSEventProto] > 0 || v[DimPrimWebShellCode] > 0 {
			return true
		}
	case morpheme.CompElementStart, morpheme.CompClosedElement:
		if v[DimPrimXSSTagDOM] > 0 || v[DimPrimXSSEventProto] > 0 || v[DimPrimXXEEntity] > 0 {
			return true
		}
	case morpheme.CompPipelineChain:
		if v[DimPrimCmdShellMeta] > 0 || v[DimPrimCmdBinOS] > 0 {
			return true
		}
	case morpheme.CompSubshellOrTemplate:
		if v[DimPrimCmdShellMeta] > 0 || v[DimPrimCmdBinOS] > 0 || v[DimPrimTemplateExpr] > 0 {
			return true
		}
	case morpheme.CompPathSequence:
		if v[DimPrimPathTraversal] > 0 {
			return true
		}
	case morpheme.CompKeyValuePair, morpheme.CompBinaryComparison:
		if v[DimPrimNoSQLLDAP] > 0 {
			return true
		}
	}
	return (v[DimPrimXSSTagDOM] > 0 || v[DimPrimXSSEventProto] > 0) && g.FragMask.Has(morpheme.FragDetachedAttribute)
}

func explainField(x *morpheme.Workspace, v *PVec2x) (out islandDecision) {
	islands := x.EffectiveIslands()
	if len(islands) == 0 || !hasIslandDomain(v) {
		return
	}
	hasCandidate := false
	for i := range islands {
		if supportsAnyIslandDomain(&islands[i], v) {
			hasCandidate = true
			break
		}
	}
	if !hasCandidate {
		return
	}
	label, p := predictIsland(x)
	if p <= .5 {
		return
	}
	var best float32
	for _, g := range islands {
		if g.Salience <= best || !supportsIsland(&g, label, v) {
			continue
		}
		best = g.Salience
		out = islandDecision{family: label, strength: p, start: g.Head.RawStart, end: g.Head.RawEnd, decoded: g.View != morpheme.ViewRaw}
	}
	return
}

func (c *httpContextState) finishIslands(r *HTTPFilterResult) {
	if c.islandOverflow {
		r.Incomplete, r.Review, r.Alert = true, true, false
		return
	}
	if r.Alert || r.Incomplete || r.PolicyViolation != 0 || r.Resolution != 0 || c.islandAlert.Source == "" {
		return
	}
	r.Attribution = c.islandAlert
	r.Alert, r.Review = true, false
}

func (w *HTTPRegionWorkspace) attributedIsland(r *HTTPDetection) fieldIsland {
	a := r.Attribution
	if !r.Alert || r.Incomplete || (a.Location != LocBody && a.Location != LocQuery) || uint(a.Index) >= uint(len(w.views.fields)) {
		return fieldIsland{}
	}
	return w.views.fields[a.Index].island
}

func (w *HTTPRegionWorkspace) refineIsland(out *DetectionResult, r *HTTPDetection, span HTTPFieldSpan) {
	a := w.attributedIsland(r)
	label := a.family()
	if label == "" || (out.Family != "" && out.Family != label) {
		return
	}
	out.Family = label
	if a.wire {
		span = HTTPFieldSpan{0, out.Coverage.InputBytes}
	}
	// Original wire coordinates are available only for a complete contiguous
	// field. Keep the existing location for chunked/transcoded values.
	if !out.Coverage.Complete || out.Evidence.Localized || span.Start < 0 || span.End <= span.Start ||
		span.End > out.Coverage.InputBytes || int(a.end) > span.End-span.Start {
		return
	}
	out.Evidence.Start, out.Evidence.End = span.Start+int(a.start), span.Start+int(a.end)
	out.Evidence.Localized = true
	out.Evidence.Decoded = out.Evidence.Decoded || a.decoded
}
