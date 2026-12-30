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
			return
		}
	}
	for i := range islandWeights {
		if islandWeights[i].Label == d.family {
			m.island = fieldIsland{start: d.start, end: d.end, label: uint8(i + 1), decoded: d.decoded, wire: d.wire, contextual: d.contextual, percentLiteral: d.percentLiteral}
			return
		}
	}
}

// Identify a sole primitive explained by a closed record. Never change
// address signals in requests, where the route may dereference them.
// Return the workspace even on a negative proof so that attribution never needs a second read.
func (w *HTTPRegionWorkspace) recordEvidence(index int, f httpParamRef, m *httpFieldMeta, out ragel.RegionOutput, st *ragel.StreamStats, v *PVec2x) (*morpheme.Workspace, int) {
	c := &w.context
	// A single declared URL decoding can restore all line breaks,
	// spaces and slashes of a document. No speculative view can explain it.
	declared := declaredRecord(f, m, st)
	log := declared && loneRecordSignal(v, DimPrimSensitivePath)
	text := declared && loneRecordSignal(v, Dim2xSubCRLFHeaderSplit)
	if !text && !log && (m.unstable || !loneRecordSignal(v, Dim2xFormatProtoAnomaly)) || (f.loc != LocQuery && f.loc != LocBody) || c.securityReport.active || c.telemetry.active ||
		m.literal || m.residual || m.benignSerialized || st.NullBytes != 0 || !st.ValidUTF8 || st.HasFences ||
		f.loc == LocBody && w.budget.fold.original != nil {
		return nil, 0
	}
	width := out.Width()
	if !wholeHTTPArgumentMeta(width, f, m, st) {
		return nil, 0
	}
	x := w.embed.islands.captureIslands(ragel.ProductsOf(out), fieldMode(f.loc, m.container), morpheme.FieldSelection{Columns: mappingInput(f, m, st), Operand: bindingShape(st), Layout: c.settings.observe(index) || mappingInput(f, m, st)})
	if x.Status.HasOverflow() {
		c.islandOverflow = true
		return x, 0
	}
	if text {
		if settingsVote(x, Dim2xSubCRLFHeaderSplit) {
			return x, Dim2xSubCRLFHeaderSplit
		}
	} else if log {
		if settingsVote(x, DimPrimSensitivePath) {
			return x, DimPrimSensitivePath
		}
	} else if labelRecordVote(x) && !countedDecision(x, width).recover {
		return x, Dim2xFormatProtoAnomaly
	}
	return x, 0
}

// A percent sign may be data inside a quoted pattern. Let only a
// declared single-layer parameter attempt that production. Raw invalid
// percent escapes in a form or query are never admitted by this path.
func literalPercentCandidate(f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats) bool {
	// EffectiveCallNullTest accepts one flat call with scalar arguments.
	// Literal nested brackets cannot disappear in a declared form or JSON
	// decoding. Reject that shape before starting this optional observer.
	if m.layers > 1 || m.conflict || m.markdown || m.plainText || st.HasFences || st.RawMaxBracketNest > 1 {
		return false
	}
	if f.loc == LocQuery || m.container == httpForm {
		if !m.residual || m.invalidEscapes != 0 {
			return false
		}
	} else if f.loc != LocBody || m.container != httpJSON || st.URLEncBytes != 0 {
		return false
	}
	return literalPercentShape(st.RawTrim, st.RawByteMask[0]) ||
		st.HasDecoded && literalPercentShape(st.NormTrim, st.NormByteMask[0])
}

// Both endpoints and all punctuation must occur on one track. An
// arbitrary document containing a percentage cannot start this test.
func literalPercentShape(t ragel.TrackTrimStats, mask uint64) bool {
	const shape = 1<<'%' | 1<<'(' | 1<<')' | 1<<','
	return t.FirstByte >= '0' && t.FirstByte <= '9' && (t.LastByte == '-' || t.LastByte == '#') &&
		mask&shape == shape && mask&(1<<'\''|1<<'"') != 0 && mask&(1<<'\n'|1<<'\r') == 0
}

func completeFieldStats(st *ragel.StreamStats, wireBase int) *ragel.StreamStats {
	if wireBase != 0 {
		return nil
	}
	return st
}

func fieldLimitProven(facts ragel.RegionFacts, mode morpheme.InputMode, wireBase int) bool {
	// A selected subspan has no proof for the complete physical field.
	if wireBase != 0 {
		return false
	}
	var view ragel.ViewKind
	switch mode {
	case morpheme.ModeQuery, morpheme.ModeForm:
		view = ragel.ViewPercent
	case morpheme.ModeJSON:
		view = ragel.ViewJSON
	case morpheme.ModeHTTPField:
		view = ragel.ViewRaw
	default:
		return false
	}
	proven, ok := islandLimits.Read(facts, view)
	return ok && proven == 1
}

func fieldCannotOverflowStats(n int, loc ParamLocation, m *httpFieldMeta, st *ragel.StreamStats, wireBase int) bool {
	return morpheme.StatsProveLimits(n, fieldMode(loc, m.container), completeFieldStats(st, wireBase))
}

func (w *HTTPRegionWorkspace) observeIsland(index int, f httpParamRef, m *httpFieldMeta, out ragel.RegionOutput, st *ragel.StreamStats, v *PVec2x, x *morpheme.Workspace) {
	c := &w.context
	if (f.loc != LocQuery && f.loc != LocBody) || c.securityReport.active || c.telemetry.active ||
		m.literal || !st.ValidUTF8 {
		return
	}
	if w.islandDiag != nil {
		w.observeIslandWithDiag(index, f, m, out, st, v, x)
		return
	}
	w.observeIslandCore(index, f, m, out, st, v, x, nil)
}

func (w *HTTPRegionWorkspace) observeIslandCore(index int, f httpParamRef, m *httpFieldMeta, out ragel.RegionOutput, st *ragel.StreamStats, v *PVec2x, x *morpheme.Workspace, diagEntry *islandDiagFieldEntry) *morpheme.Workspace {
	c := &w.context
	width := out.Width()
	acts := out.Actions()
	diag := w.islandDiag
	observedWS := x
	needExplain := !w.values.lazyRatios || w.families != nil || w.trace != nil || w.wireTrace != nil ||
		w.budget.indexReplacement != 0 || w.budget.memberReplacement != 0 || w.budget.descriptorWitness != 0

	// Fast O(1) exit when an inline blocking alert is already confirmed and this
	// field cannot trigger any transfer, escaped-request relation, or morpheme overflow.
	if c.evidence.Kind != 0 && x == nil && !needExplain && !w.forceAllLamps && diag == nil &&
		w.budget.fold.original == nil && !c.settings.observe(index) &&
		!m.textPair && !m.fileContent && !m.residual && m.invalidEscapes == 0 && !transferShape(st) {
		const escTarget0 = 1<<'?' | 1<<'=' | 1<<'/' | 1<<'.' | 1<<':'
		mayEscaped := st.URLEncBytes > 0 && ((st.RawByteMask[0]|st.NormByteMask[0])&escTarget0) == escTarget0
		if !mayEscaped {
			if st.NullBytes != 0 || c.islandOverflow {
				return nil
			}
			mayHyp := m.container == httpJSON && f.loc == LocBody && m.layers == 1 &&
				st.HighBytes == 0 && st.Backslashes == 0 && st.URLEncBytes >= 6 &&
				st.RawTrim.FirstByte >= '0' && st.RawTrim.FirstByte <= '9' && st.HasDecoded
			if !mayHyp && (width < 16 || fieldCannotOverflowStats(width, f.loc, m, st, 0)) {
				return nil
			}
		}
	}

	// L0 Physical Silence Layer: O(1) byte-mask guard before any structural shape evaluation.
	if !w.forceAllLamps && x == nil && !m.textPair && !m.fileContent && !m.residual && m.invalidEscapes == 0 &&
		(isL0PhysicallySilent(st, v, c.settings.observe(index), needExplain) ||
			isL0CleanUTF8NaturalLanguageOutput(out, width, f, m, acts, &w.engine.regs, st, v, w.budget.fold.original == nil && !c.settings.observe(index), needExplain)) {
		if diagEntry != nil {
			diagEntry.level = IslandLevelL0Silent
		}
		return observedWS
	}
	if !w.forceAllLamps && x == nil && c.evidence.Kind == 0 && !needExplain && !c.settings.observe(index) &&
		w.budget.fold.original == nil && !m.residual && m.invalidEscapes == 0 &&
		maxParamSlotAttack(v) == 0 && v[DimPrimSSRFNetScheme] == 0 &&
		maskHas(&st.RawByteMask, '{') &&
		acts.ChainWords(ragel.TrackRaw) == [ragel.DirtyChainWords]uint64{} &&
		(!st.HasDecoded || acts.ChainWords(ragel.TrackDecoded) == [ragel.DirtyChainWords]uint64{}) &&
		!acts.Intersects(ragel.TrackRaw, &w.engine.primitiveFlags) &&
		(!st.HasDecoded || !acts.Intersects(ragel.TrackDecoded, &w.engine.primitiveFlags)) &&
		isCleanZeroEscapeGraphQLSelectionFieldOutput(w, f, m, out, st, acts) {
		if diagEntry != nil {
			diagEntry.level = IslandLevelL0Silent
		}
		return observedWS
	}
	counted := width <= 3*maxProofBytes && (countedShape(st.RawTrim, st.RawByteMask) || st.HasDecoded && countedShape(st.NormTrim, st.NormByteMask)) &&
		c.evidence.Kind == 0 && w.budget.fold.original == nil && !m.markdown && !m.plainText && !m.residual && !m.textPair && m.copies == 0 &&
		st.NullBytes == 0 && !st.HasFences && declaredRecord(f, m, st) && (f.loc == LocQuery || m.container == httpJSON || m.container == httpForm) &&
		wholeHTTPArgumentMeta(width, f, m, st)
	if m.benignSerialized && !counted {
		if diagEntry != nil {
			diagEntry.level = IslandLevelL0Silent
		}
		return observedWS
	}
	const pairPunctuation = 1<<':' | 1<<'-'
	jsonRecord := f.loc == LocBody && m.container == httpJSON && m.layoutEscapes >= 2 && st.RawByteMask[0]&pairPunctuation == pairPunctuation && width <= 3*morpheme.MaxTransferToken
	if st.NullBytes != 0 {
		// L4 Cold Production: LampEscapedLinePair (single-NUL JSON escaped line pair)
		if !jsonRecord || x != nil || st.NullBytes != 1 || st.RawByteMask[0]&1 != 0 || m.residual || m.layers > 2 ||
			c.evidence.Kind != 0 || w.budget.fold.original != nil || !wholeHTTPArgumentMeta(width, f, m, st) {
			if diagEntry != nil {
				diagEntry.level = IslandLevelL1Filtered
			}
			return observedWS
		}
		if diagEntry != nil {
			diagEntry.level = IslandLevelL4ColdPath
			diagEntry.litMask = LampBit(LampEscapedLinePair)
			if diag != nil && diag.compareLegacy {
				diagEntry.legacyLitMask = LampBit(LampEscapedLinePair)
			}
		}
		value := w.embed.islands.captureIslands(ragel.ProductsOf(out), morpheme.ModeJSON, morpheme.FieldSelection{Pair: true, ActiveGrammars: LampsToActiveGrammars(LampBit(LampEscapedLinePair), false)})
		observedWS = value
		if value.Status.HasOverflow() {
			c.islandOverflow = true
			return observedWS
		}
		if p := value.CompleteEscapedLinePair(); p != nil && p.InterruptedEnd > p.InterruptedStart {
			if d := splitReference(value); d.recover {
				w.keepRelation(index, f.loc, d)
			}
		}
		return observedWS
	}
	// Short-circuit non-UTF-16 binary wire/media bodies (e.g. Protobuf varint frames with raw control + high bytes)
	// and clean zero-escape GraphQL selection sets before running full morpheme.Workspace reduction.
	if !w.forceAllLamps && x == nil && !counted && !c.settings.observe(index) && !m.textPair && !m.fileContent &&
		!m.residual && m.invalidEscapes == 0 && v[Dim2xMultiPrimConfirm] == 0 && !hasIslandDomain(v) {
		const binaryCtrlMask0 = (uint64(1)<<32 - 1) &^ (1<<0 | 1<<'\t' | 1<<'\n' | 1<<'\r')
		if f.loc == LocBody && m.container == httpOpaque && !c.xml && !m.plainText && !m.markdown &&
			st.Ctrls >= 2 && st.HighBytes >= 4 && st.RawMaxBracketNest <= 8 &&
			(st.RawByteMask[0]&binaryCtrlMask0) != 0 {
			if diagEntry != nil {
				diagEntry.level = IslandLevelL1Filtered
			}
			return observedWS
		}
		if isCleanZeroEscapeGraphQLSelectionFieldOutput(w, f, m, out, st, acts) {
			if diagEntry != nil {
				diagEntry.level = IslandLevelL1Filtered
			}
			return observedWS
		}
	}
	if m.textPair {
		if diagEntry != nil {
			diagEntry.level = IslandLevelL3Workspace
			diagEntry.litMask = LampBit(LampServiceURL)
		}
		w.observeTextReference(index, f, m, out, st)
		return observedWS
	}
	if m.fileContent {
		if diagEntry != nil {
			diagEntry.level = IslandLevelL3Workspace
			diagEntry.litMask = LampBit(LampCountedMap)
		}
		w.observeFileMapping(index, f, m, out, st)
		return observedWS
	}
	// The opaque XML document has no parameter grammar. Do not admit
	// this container to any other parameter-only production.
	if c.xml && f.loc == LocBody && m.container == httpOpaque && f.name == "_body" && !m.plainText && !m.markdown {
		if x == nil && c.evidence.Kind == 0 && w.budget.fold.original == nil && m.semanticValue() &&
			!m.unstable && !m.residual && m.invalidEscapes == 0 && !st.HasDecoded && width <= morpheme.MaxLayoutBytes &&
			isFullFieldScanMeta(width, f, m, st) && qualifiedMarkupShape(st) {
			if diagEntry != nil {
				diagEntry.level = IslandLevelL4ColdPath
				diagEntry.litMask = LampBit(LampStylesheetXML)
				if diag != nil && diag.compareLegacy {
					diagEntry.legacyLitMask = LampBit(LampStylesheetXML)
				}
			}
			value := w.embed.islands.captureIslands(ragel.ProductsOf(out), morpheme.ModeHTTPField, morpheme.FieldSelection{Layout: true, ActiveGrammars: LampsToActiveGrammars(LampBit(LampStylesheetXML), false)})
			observedWS = value
			if value.Status.HasOverflow() {
				c.islandOverflow = true
			} else if d := stylesheetReference(value); d.recover {
				w.keepRelation(index, f.loc, d)
			}
		} else if diagEntry != nil {
			diagEntry.level = IslandLevelL1Filtered
		}
		return observedWS
	}
	pattern := m.residual || m.invalidEscapes != 0
	if pattern {
		if diagEntry != nil {
			diagEntry.level = IslandLevelL4ColdPath
			diagEntry.litMask = LampBit(LampLiteralPctCall)
			if diag != nil && diag.compareLegacy {
				diagEntry.legacyLitMask = LampBit(LampLiteralPctCall)
			}
		}
		if w.observeMappingLiteral(index, f, m, st, out, x) ||
			w.observeLiteralInterpolation(index, f, m, st, out, x) {
			return observedWS
		}
		// The placeholder itself must account for the percent character.
		// Never let this alternative relax the general decoding policy.
		if x == nil && c.evidence.Kind == 0 && w.budget.fold.original == nil && !m.markdown && !m.plainText &&
			!st.HasFences && wholeScalarFieldMeta(width, f, m, st) && declaredRecord(f, m, st) &&
			(m.container == httpJSON || (m.container == httpForm || f.loc == LocQuery) && m.invalidEscapes == 0) &&
			propertyShape(st) && !literalPercentCandidate(f, m, st) {
			value := w.embed.islands.captureIslands(ragel.ProductsOf(out), fieldMode(f.loc, m.container), morpheme.FieldSelection{Layout: true, ActiveGrammars: LampsToActiveGrammars(LampBit(LampLiteralPctCall)|LampBit(LampMemberWrite), false)})
			observedWS = value
			if value.Status.HasOverflow() {
				c.islandOverflow = true
				return observedWS
			}
			if d := propertyDecision(value); d.recover && d.percentLiteral {
				w.keepRelation(index, f.loc, d)
			}
			return observedWS
		}
		if c.evidence.Kind != 0 || w.budget.fold.original != nil || !literalPercentCandidate(f, m, st) || !wholeScalarFieldMeta(width, f, m, st) {
			if diagEntry != nil {
				diagEntry.level = IslandLevelL1Filtered
				diagEntry.litMask = 0
			}
			return observedWS
		}
	} else if !wholeHTTPArgumentMeta(width, f, m, st) &&
		!((m.markdown || m.plainText) && f.loc == LocBody && f.name == "_body" && morphemeParameter(f.loc, m) &&
			!m.unstable && isFullFieldScanMeta(width, f, m, st)) {
		if diagEntry != nil {
			diagEntry.level = IslandLevelL0Silent
		}
		return observedWS
	}
	var gate islandGate
	gate.observe(st)
	// The normalized stream may fold both literal and escaped uppercase
	// bytes. A transfer token needs the original spelling of the declared
	// transport layer. A changed character class alone is not a second layer.
	exactTransfer := false
	urlValue := f.loc == LocQuery || m.container == httpForm
	if gate.transfer && st.BytesTotal == width && st.HighBytes == 0 && st.Backslashes == 0 {
		if st.URLEncBytes == 0 && !st.HasDecoded && st.RawByteMask[0]&(1<<'+'|1<<'/'|1<<'='|1<<'%') == 0 {
			candidate, ok := ragel.ReadPrintable(out.Facts(), ragel.RawView)
			gate.transfer = ok && candidate.Candidate
		} else if urlValue && st.SingleLayerURL && st.HasDecoded &&
			st.NormHighBytes == 0 && width <= 3*morpheme.MaxTransferToken {
			if candidate, ok := ragel.ReadPrintable(out.Facts(), ragel.FormView); ok && candidate.Bytes == st.NormLen &&
				candidate.Mask[0]&percentControls[0] == 0 && candidate.Mask[1]&percentControls[1] == 0 {
				gate.transfer = candidate.Candidate
				exactTransfer = gate.transfer && m.layers == 1 && !m.conflict && !m.residual && !m.broken &&
					!m.truncated && m.invalidEscapes == 0 && st.URLEncBytes >= 3 && !st.QueryPlusDecoded
			}
		}
	}
	if (gate.qualified || gate.dispatch) && st.BytesTotal == width && st.HighBytes == 0 && st.NormHighBytes == 0 &&
		st.HexUniEsc == 0 && st.Backslashes == 0 && st.HTMLEntCount == 0 {
		w.refineIslandHead(index, out, f, m, st, &gate)
	}
	serviceFirst := st.RawTrim.FirstByte | 0x20
	normServiceFirst := st.NormTrim.FirstByte | 0x20
	service := v[DimPrimSSRFNetScheme] > 0 && !pattern && !m.markdown && c.evidence.Kind == 0 && !c.readHit &&
		(serviceFirst == 'd' || serviceFirst == 'g' || (st.HasDecoded && (normServiceFirst == 'd' || normServiceFirst == 'g'))) &&
		!m.fileContent && !m.filename && m.copies == 0 && width <= maxProofBytes &&
		w.budget.fold.original == nil && declaredRecord(f, m, st) && !st.HasFences && st.HighBytes == 0
	memberWrite := gate.memberWrite && !m.markdown && !m.plainText && !m.conflict && !pattern && m.layers <= 2 && c.evidence.Kind == 0 &&
		(f.loc == LocQuery || m.container == httpForm || m.container == httpJSON)
	linePair := (gate.linePair || jsonRecord) && !m.markdown && !m.conflict && !pattern && m.layers <= 2 && c.evidence.Kind == 0 && w.budget.fold.original == nil
	if m.markdown && !gate.sequence && !gate.deep || m.plainText && (gate.fenced || !gate.predicate() && !gate.message && !gate.binding && !service && !linePair) {
		if diagEntry != nil {
			diagEntry.level = IslandLevelL1Filtered
		}
		return observedWS
	}
	// Short JSON escapes and format escapes may not activate the
	// normalized track. Only a declared JSON value can use this hint.
	if m.container == httpJSON && st.RawByteMask[1]&(1<<('\\'-64)) != 0 {
		gate.interruption = true
		gate.mapping = gate.mapping || m.layoutEscapes > 0 && mappingTrack(st.RawTrim, st.RawByteMask, true)
		// The JSON reader has already accounted for layout-only
		// escapes. A remaining escape can change a structural word.
		nonLayout := m.layoutEscapes == 0 || st.Backslashes > int(m.layoutEscapes)
		gate.projection = gate.projection || nonLayout && st.RawByteMask[0]&(1<<'*'|1<<',') != 0 || st.QuotesSingle > 0 && st.Freq[','] != 0
	}
	// Width folding happens before field selection. Bind its inverse to
	// the pre-computed preFolded span (no rawSlices read post-Push*).
	wireBase := 0
	var foldedRaw []byte
	if fold := &w.budget.fold; f.loc == LocBody && fold.original != nil && m.preFoldedEnd > m.preFoldedStart {
		wireBase = int(m.preFoldedStart)
		foldedRaw = fold.original[wireBase-fold.base : int(m.preFoldedEnd)-fold.base]
	}
	effLen := width
	if foldedRaw != nil {
		effLen = len(foldedRaw)
	}
	transfer := gate.transfer && !m.plainText && wireBase == 0 && (!m.unstable || exactTransfer) && !m.markdown
	members := gate.members && !m.markdown && !m.plainText && !m.conflict && m.layers <= 2 && wireBase == 0
	message := gate.message && !m.markdown && !m.conflict && m.layers <= 1 && wireBase == 0
	hasDomain := needExplain && hasIslandDomain(v)
	onlyStructure := !gate.predicate() && (m.plainText || wireBase == 0 && !hasDomain && !transfer)
	escaped := gate.escaped && !m.markdown && !m.plainText && !m.conflict && wireBase == 0
	compact := x == nil && !pattern && !escaped && !transfer && wireBase == 0 && !m.conflict &&
		c.evidence.Kind == 0 && m.layers == 2 && (f.loc == LocQuery || m.container == httpForm) &&
		st.RawTrim.FirstByte == '%' && st.RawTrim.LastByte == '-' && effLen <= 3*morpheme.MaxTransferToken
	mapping := gate.mapping && !pattern && wireBase == 0 && c.evidence.Kind == 0 && mappingInput(f, m, st)
	binding := gate.binding && !pattern && !compact && !m.markdown && !m.conflict && m.layers <= 2 && wireBase == 0 && c.evidence.Kind == 0
	// A single form decoding and width normalization may register
	// as two layers. CompleteInterpolation accepts only the selected
	// transport plus compatibility folds. No nested decode is tried.
	interpolation := gate.interpolation && !pattern && c.evidence.Kind == 0 && !m.markdown && !m.plainText && !m.conflict &&
		((f.loc == LocQuery || m.container == httpForm) && m.layers <= 2 || m.container == httpJSON && m.layers <= 1)
	application := !pattern && c.evidence.Kind == 0 && w.budget.fold.original == nil && applicationInput(f, m, st)
	networkFile := !pattern && wireBase == 0 && c.evidence.Kind == 0 && fileReferenceInput(f, m, st)
	relative := gate.relative && !pattern && c.evidence.Kind == 0 && !m.markdown && !m.plainText && !m.conflict && m.layers <= 1 &&
		(f.loc == LocQuery || m.container == httpForm || m.container == httpJSON)
	markup := gate.markup && !pattern && wireBase == 0 && c.evidence.Kind == 0 && !m.markdown && !m.plainText && declaredRecord(f, m, st) &&
		(f.loc == LocQuery || m.container == httpForm || m.container == httpJSON)
	tagged := gate.tagged && !pattern && wireBase == 0 && c.evidence.Kind == 0 && !m.markdown && !m.plainText && declaredRecord(f, m, st) && effLen <= 3*morpheme.MaxLayoutBytes
	relay := gate.method && !pattern && wireBase == 0 && !m.markdown && !m.plainText && declaredRecord(f, m, st) && effLen <= 3*morpheme.MaxLayoutBytes
	layout := c.settings.observe(index) && !pattern && wireBase == 0 && !m.markdown && !m.plainText && declaredRecord(f, m, st)
	// The outer JSON decoder did not touch this value. Select a
	// single percent hypothesis only for an already-observed scalar
	// with repeated escapes. JSON '+' remains literal. No second pass
	// or transfer of evidence from the original spelling is permitted.
	hypothesis := x == nil && wireBase == 0 && m.container == httpJSON && f.loc == LocBody &&
		m.layers == 1 && st.HighBytes == 0 && (st.NormHighBytes > 0 || st.EvasionUnicodeHits > 0 || st.NormLen+2*(st.URLEncBytes/3) < st.BytesTotal) &&
		st.Backslashes == 0 && st.URLEncBytes >= 6 && st.RawTrim.FirstByte >= '0' && st.RawTrim.FirstByte <= '9' &&
		st.HasDecoded && (gate.comparison || v[DimPrimSQLDML] > 0)

	// Only the overflow channel remains live for a confirmed inline
	// alert. Filter inactive markdown/plainText/layoutOnly fields in O(1) first
	// (matching v0.4.1 lines 301 & 350) so non-deep sibling fields on attack
	// requests never pointlessly run DeclaredFieldOverflowsSingle.
	if c.evidence.Kind != 0 && !escaped && !compact && !transfer && !layout && !interpolation && !hypothesis && x == nil &&
		!needExplain && !w.forceAllLamps && !(diag != nil && diag.collectHits) {
		if c.islandOverflow && diagEntry == nil {
			return observedWS
		}
		preLayoutOnly := onlyStructure && !members && !message && !pattern && !mapping && !binding &&
			!service && !linePair && !memberWrite && !tagged && !markup && !relative && !networkFile && !application
		if (m.markdown && !gate.sequence && !gate.deep) ||
			(m.plainText && (gate.fenced || !gate.predicate() && !gate.message && !gate.binding && !service && !linePair)) ||
			(preLayoutOnly && !counted) ||
			effLen < 16 || fieldCannotOverflowStats(effLen, f.loc, m, st, wireBase) {
			if diagEntry != nil {
				diagEntry.level = IslandLevelL0Silent
			}
			return observedWS
		}
		mode := fieldMode(f.loc, m.container)
		// Only the limit result survives this branch. Keep the original
		// diagnostic activation mask when it has an external consumer.
		limitOK := fieldLimitProven(out.Facts(), mode, wireBase)
		if limitOK {
			if diagEntry != nil {
				diagEntry.level = IslandLevelL2MicroScan
			}
			return observedWS
		}
		if diagEntry != nil {
			diagEntry.level = IslandLevelL2MicroScan
			diagEntry.litMask = LampBit(LampBracketOverflow)
			if diag != nil && diag.compareLegacy && gate.deep {
				diagEntry.legacyLitMask = LampBit(LampBracketOverflow)
			}
		}
		if wireBase == 0 {
			w.checkIslandLimit(ragel.ProductsOf(out), mode)
		} else {
			o := &w.embed.islands
			if o.ws == nil {
				o.ws = morpheme.NewWorkspace()
			}
			single, _ := morpheme.SelectFieldViews(mode, effLen, nil, false, false)
			if o.ws.DeclaredFieldOverflowsWithForm(foldedRaw, mode, single, nil, ragel.FormSpelling{}) {
				c.islandOverflow = true
			}
		}
		return observedWS
	}

	// L1 Dynamic 1..X Logical-Byte Micro-DFA Ignition + Protocol Admission Intersection (`&`).
	var hitsPtr *[]IslandLampHit
	if diagEntry != nil && diag != nil {
		if diag.compareLegacy {
			diagEntry.legacyLitMask = computeLegacyGateLampMask(
				&gate, counted, layout, service, memberWrite, linePair, transfer, members, message,
				escaped, compact, mapping, binding, interpolation, application,
				networkFile, relative, markup, tagged, relay, pattern, hypothesis,
			)
		}
		if diag.collectHits {
			hitsPtr = &diagEntry.hits
		}
	}
	// Only an unobserved field can have a second lexical consumer.
	var projection morpheme.IdentifierField
	var words *morpheme.IdentifierField
	if x == nil {
		words = &projection
	}
	litMask, deferredLimit := w.igniteFieldLampsL1(
		out, foldedRaw, f, m, st, v, &gate, wireBase, needExplain,
		counted, layout, service, memberWrite, linePair, transfer, members, message,
		escaped, compact, mapping, binding, interpolation, application,
		networkFile, relative, markup, tagged, relay, pattern, hypothesis,
		hitsPtr, words,
	)
	if diagEntry != nil {
		diagEntry.litMask = litMask
	}
	memberWrite = memberWrite && litMask.Has(LampMemberWrite)
	interpolation = interpolation && litMask.HasAny(LampBit(LampTemplateTag)|LampBit(LampTemplateExpr))
	binding = binding && litMask.Has(LampServiceURL)
	hasPred := (gate.predicate() && litMask.HasAny(PredicateLampsMask|LampBit(LampBracketOverflow))) ||
		(m.plainText && !gate.fenced && litMask.HasAny(LampBit(LampSQLPredicate)|LampBit(LampShellDispatch)))
	onlyStructure = !hasPred && (m.plainText || wireBase == 0 && !hasDomain && !transfer)
	if m.markdown && !litMask.Has(LampQuotedSeq) && !litMask.Has(LampBracketOverflow) ||
		m.plainText && (gate.fenced || !hasPred && !message && !binding && !service && !linePair) {
		if diagEntry != nil {
			diagEntry.level = IslandLevelL1Filtered
		}
		return observedWS
	}
	layoutOnly := onlyStructure && !members && !message && !escaped && !pattern && !compact && !mapping && !binding && !service && !linePair && !memberWrite && !tagged && !markup && !relative && !networkFile && !interpolation && !application
	if litMask == 0 || (layoutOnly && !layout && !counted) {
		if diagEntry != nil {
			diagEntry.level = IslandLevelL1Filtered
		}
		return observedWS
	}

	// L2 may finish with a scoped key proof or the limits-only reducer.
	if !w.forceAllLamps && x == nil && !counted && !layout && wireBase == 0 && !hasDomain {
		if litMask == LampBit(LampBracketOverflow) && !members && !message && !escaped && !pattern && !compact &&
			!mapping && !binding && !service && !linePair && !memberWrite && !tagged && !markup && !relative &&
			!networkFile && !interpolation && !application && !transfer {
			if diagEntry != nil {
				diagEntry.level = IslandLevelL2MicroScan
			}
			mode := fieldMode(f.loc, m.container)
			w.checkIslandLimit(ragel.ProductsOf(out), mode)
			return observedWS
		}
		const jsonClosedStringSafeLamps LampMask = (1 << LampJSONMembers) | (1 << LampBracketOverflow) |
			(1 << LampSQLPredicate) | (1 << LampSQLProjection) | (1 << LampQuotedSeq) | (1 << LampShellDispatch) |
			(1 << LampHypothesis2x)
		cleanJSONUTF8 := (st.HighBytes == 0 && st.NormHighBytes == 0) ||
			(st.ValidUTF8 && (!st.HasDecoded || st.NormValidUTF8) &&
				st.EvasionUnicodeHits == 0 && st.LatinFoldHits == 0 &&
				!maskHas(&st.RawByteMask, 0xc2) && !maskHas(&st.RawByteMask, 0xe2) && !maskHas(&st.RawByteMask, 0xef) &&
				!maskHas(&st.NormByteMask, 0xc2) && !maskHas(&st.NormByteMask, 0xe2) && !maskHas(&st.NormByteMask, 0xef))
		allowEscJSON := !escaped || (m.layers <= 3 && st.HasDecoded && st.HexUniEsc == 0 && st.HTMLEntCount == 0)
		canL2JSON := (onlyStructure && (litMask&^LampBit(LampBracketOverflow)) == LampBit(LampJSONMembers) && members && !message) ||
			(c.evidence.Kind == 0 && (litMask&^jsonClosedStringSafeLamps) == 0 &&
				!message && allowEscJSON && !pattern && !compact && !mapping && !binding && !service && !linePair &&
				!memberWrite && !tagged && !markup && !relative && !networkFile && !interpolation && !application && !transfer &&
				(out.Meta().ZeroDecisionEffects || w.allowURLFieldEffectsOutput(index, out)))
		if canL2JSON && effLen <= 262144 {
			var canCheck, useNorm, jsonLayoutEsc bool
			if st.BytesTotal == effLen && cleanJSONUTF8 && st.HexUniEsc == 0 && st.HTMLEntCount == 0 {
				if (st.URLEncBytes == 0 && !st.QueryPlusDecoded || (f.loc == LocBody && m.container == httpJSON && !hypothesis)) && st.Backslashes == 0 {
					canCheck = true
				} else if (f.loc == LocQuery || m.container == httpForm) && m.layers <= 3 && st.HasDecoded && out.Meta().Length(ragel.TrackDecoded) == st.NormLen && st.NormLen > 0 {
					canCheck, useNorm = true, true
				} else if f.loc == LocBody && m.container == httpJSON && !hypothesis && st.URLEncBytes == 0 && st.Backslashes > 0 {
					canCheck = true
					jsonLayoutEsc = effLen >= 4 && !(st.RawTrim.LeadWS == 0 && (st.RawTrim.FirstByte == '{' || st.RawTrim.FirstByte == '['))
				}
			}
			if canCheck {
				noDup, shallowOK := checkJSONDuplicateKeysAndDepthRegionL2(out.Facts(), useNorm, jsonLayoutEsc)
				if noDup && (shallowOK || !deferredLimit && !litMask.Has(LampBracketOverflow) ||
					effLen < 16 || fieldCannotOverflowStats(effLen, f.loc, m, st, wireBase) ||
					fieldLimitProven(out.Facts(), fieldMode(f.loc, m.container), wireBase)) {
					if diagEntry != nil {
						diagEntry.level = IslandLevelL2MicroScan
					}
					return observedWS
				}
			}
		}
	}

	needLangObs := !onlyStructure || counted || service || hasDomain
	activeG := LampsToActiveGrammars(litMask, needLangObs)
	if diagEntry != nil {
		diagEntry.activeGrammars = activeG
		if litMask.HasAny(ColdLampsMask) {
			diagEntry.level = IslandLevelL4ColdPath
		} else {
			diagEntry.level = IslandLevelL3Workspace
		}
	}

	if x == nil {
		mode := fieldMode(f.loc, m.container)
		single, preFork := morpheme.SelectFieldViews(mode, effLen, completeFieldStats(st, wireBase), hypothesis, needLangObs)
		membersOnly := onlyStructure && members && !message && !escaped && !pattern && !compact && !mapping && !binding &&
			!service && !linePair && !memberWrite && !tagged && !markup && !relative && !networkFile && !interpolation &&
			!application && !layout && !counted && !needExplain && !w.forceAllLamps
		var effective *ragel.StreamStats
		if diag == nil && !needExplain && !w.forceAllLamps && w.structure == nil && w.semantic == nil {
			effective = completeFieldStats(st, wireBase)
		}
		req := morpheme.FieldRequest{
			EffectiveTrack: effective,
			Transfer:       transfer, Hypothesis: hypothesis, Operand: escaped || binding, Compact: compact,
			Columns: mapping, Layout: layout || networkFile || markup || relay || mapping || tagged || memberWrite && propertyShape(st),
			Pair: linePair, SingleView: single, PreForkDerived: preFork, StopAfterRetained: membersOnly,
			ActiveGrammars: activeG, Words: words,
		}
		if wireBase == 0 {
			x = w.embed.islands.captureIslands(ragel.ProductsOf(out), mode, req.Selection())
		} else {
			x = w.embed.islands.readView(foldedRaw, mode, req)
		}
		observedWS = x
		if membersOnly && !x.Status.HasOverflow() && x.EffectiveTotalAtoms() > morpheme.MaxRetainedAtoms {
			return observedWS
		}
	} else {
		observedWS = x
	}
	if x.Status.HasOverflow() {
		c.islandOverflow = true
		return observedWS
	}
	if x.Status.IsIncomplete() {
		return observedWS
	}
	if counted {
		if proof := countedDecision(x, effLen); proof.recover {
			w.keepRelation(index, f.loc, proof)
			return observedWS
		}
		if m.benignSerialized {
			return observedWS
		}
	}
	if layout && !hypothesis {
		w.captureSetting(index, st, acts, x.CompleteLayout(), v)
	}
	if layoutOnly {
		return observedWS
	}
	// A confirmed behavior owns the inline decision. Its attribution
	// cannot be replaced by a relation or an island. Keep the actual
	// reduction and overflow checks above, including any requested layout.
	// A later operand/transfer decoder can still exhaust a budget.
	if c.evidence.Kind != 0 && !escaped && !compact && !transfer && !interpolation &&
		!needExplain {
		return observedWS
	}
	// A quoted Unicode unit inside a percent-framed object may
	// increment the layer estimate. Require proof that only the outer
	// transport was decoded. The inner unit belongs to its string.
	if members && m.layers > 1 {
		members = (m.container == httpForm || f.loc == LocQuery) && x.DeclaredTransportOnly()
	}
	seen, balanced := x.DocumentFences()
	if !balanced || (gate.fenced || m.markdown) && !seen {
		return observedWS
	}
	// Plain text has no parameter grammar. Only a closed whole-field
	// expression owns it. A substring in prose cannot supply the role.
	var d islandDecision
	if pattern {
		// Never use this exception to admit another decision or another
		// decoding hypothesis. Require proof of the exact literal mark.
		t, ok := x.EffectiveCallNullTest()
		if seen || hypothesis || !ok || t.Terminal != '%' || t.Arguments < 2 {
			return observedWS
		}
		d = w.families.nullTestDecision(x, t)
		if !d.recover {
			return observedWS
		}
	} else if onlyStructure {
		if seen || hypothesis {
			return observedWS
		}
	} else if x.Status&morpheme.StatusInvalidEncoding != 0 {
		// A legacy control interpretation is never a transport proof.
		// Even a complete, model-confirmed predicate requires context.
		if seen || wireBase != 0 || m.layers != 1 || f.loc != LocQuery && m.container != httpForm && !hypothesis {
			return observedWS
		}
		g, ok := x.ControlDelimitedPredicate()
		if !ok || !boundNumeric(&g) {
			return observedWS
		}
		label, p := w.families.predictIsland(x)
		if label != ClassSQLi || p <= .5 {
			return observedWS
		}
		d = islandDecision{family: label, strength: p, start: g.Head.RawStart, end: g.Head.RawEnd, decoded: true, recover: true, contextual: true}
	} else if hypothesis {
		if seen {
			return observedWS
		}
		for _, g := range x.EffectiveIslands() {
			if g.Head.RawStart != 0 || int(g.Head.RawEnd) != effLen || g.View == morpheme.ViewRaw ||
				!boundClause(&g) && !boundNumeric(&g) {
				continue
			}
			if label, p := w.families.predictIsland(x); label == ClassSQLi && p > .5 {
				d = islandDecision{family: label, strength: p, end: g.Head.RawEnd, decoded: true, recover: true, contextual: true}
			}
			break
		}
		if !d.recover {
			return observedWS
		}
	} else if m.plainText {
		if seen {
			return observedWS
		}
		if operand, ok := x.EffectiveCallPredicate(); ok {
			d = w.families.callPredicateDecision(x, operand)
		} else if args := x.EffectiveArguments(); args != nil && args.Words()[0].Kind == morpheme.WordOctets {
			d = w.families.dispatchDecision(x)
		}
	} else {
		d = w.families.islandDecisionFor(x)
	}
	if !d.recover && relay && !seen && !hypothesis {
		if a := scriptRelay(x); a.recover {
			w.keepRelation(index, f.loc, a)
			return observedWS
		}
	}
	if networkFile && !d.recover && !seen && !hypothesis {
		if a := networkLibrary(x); a.recover {
			w.keepRelation(index, f.loc, a)
			return observedWS
		}
	}
	if markup && !d.recover && !seen && !hypothesis {
		if a := stylesheetReference(x); a.recover {
			w.keepRelation(index, f.loc, a)
			return observedWS
		}
	}
	if tagged && !d.recover && !seen && !hypothesis {
		if a := taggedCallableDecision(x); a.recover {
			w.keepRelation(index, f.loc, a)
			return observedWS
		}
	}
	if !d.recover && mapping && !seen && !hypothesis {
		if a := mappedExtension(x); a.recover && w.uploadPair(index, f, m) {
			w.keepRelation(index, f.loc, a)
			return observedWS
		}
	}
	if !d.recover && binding && !seen && !hypothesis {
		if a := routeReference(x, w.frame.batch.wireIntegrity.firstHost); a.recover {
			w.keepRelation(index, f.loc, a)
			return observedWS
		}
	}
	if !d.recover && gate.indexed && !seen && !m.conflict && m.layers <= 1 && wireBase == 0 && !hypothesis {
		d = assignmentDecision(x)
	}
	if (memberWrite || relative) && !d.recover && !seen && !hypothesis && (w.budget.fold.original == nil || wireBase != 0) {
		var a islandDecision
		if memberWrite {
			a = memberWriteDecision(x)
		}
		if relative && !a.recover {
			a = relativeDecision(x, 0)
		}
		if a.recover && int(a.end) <= effLen {
			if wireBase != 0 {
				a.start, a.end = a.start+uint32(wireBase), a.end+uint32(wireBase)
				a.wire, a.decoded = true, true
			}
			w.keepRelation(index, f.loc, a)
			return observedWS
		}
	}
	if linePair && !d.recover && !seen && !hypothesis {
		if a := splitReference(x); a.recover {
			w.keepRelation(index, f.loc, a)
			return observedWS
		}
	}
	if service && !d.recover && !hypothesis && !seen && d.family == "" {
		if proof := w.families.serviceReference(x); proof.family != "" {
			w.families.accept(index, f.loc, proof)
			m.keepIsland(proof)
			m.island.service, m.island.explanation = true, true
			return observedWS
		}
	}
	if m.plainText && !message && !d.recover {
		return observedWS
	}
	if seen && !d.recover {
		return observedWS
	}
	if !onlyStructure && !m.plainText && !d.recover && wireBase == 0 {
		d = w.families.activeIslandOutput(x, out, st, w.engine)
	}
	if !d.recover && members && !seen && !hypothesis {
		d = recordConflict(x)
	}
	if !d.recover && message && !seen && !hypothesis {
		d = messageConflict(x)
	}
	// An interpolation is a fallback for the final decision. Keep
	// processing existing same-field explanations for independent alerts.
	if (interpolation || application) && !d.recover && !seen && !hypothesis && (w.budget.fold.original == nil || wireBase != 0) {
		var a islandDecision
		if interpolation {
			a = w.families.interpolationDecision(x)
		} else {
			a = w.families.applicationDecision(x)
		}
		if a.recover && int(a.end) <= effLen {
			if wireBase != 0 {
				a.start, a.end = a.start+uint32(wireBase), a.end+uint32(wireBase)
				a.wire, a.decoded = true, true
			}
			w.families.accept(index, f.loc, a)
			w.keepRelation(index, f.loc, a)
		}
	}
	if (onlyStructure && !escaped && !compact || m.plainText) && !d.recover {
		return observedWS
	}
	if !d.recover && c.evidence.Index == index && c.evidence.Location == f.loc && c.evidence.Kind.Family() == ClassSQLi {
		// A mixed field can have a different winning class than its
		// observed behavior. Only explain the existing same-field
		// decision here. Do not create a new alert or shadow witness.
		for _, g := range x.EffectiveProjections() {
			if boundProjection(g) {
				d = islandDecision{family: ClassSQLi, start: g.RawStart, end: g.RawEnd, decoded: g.View != morpheme.ViewRaw}
				break
			}
		}
	}
	// A decision made by the independent behavior path can borrow the
	// coordinates of its own root. Keep the label empty so that this
	// proof can never create an alert, family candidate or shadow signal.
	// A more precise scored witness below still takes precedence.
	if !d.recover && wireBase == 0 && m.layers <= 1 && c.evidence.Kind == HTTPBehaviorActiveMarkup &&
		c.evidence.Index == index && c.evidence.Location == f.loc &&
		(c.evidence.Track == ragel.TrackDecoded) == x.DerivedChanged() {
		if root, ok := x.CompleteRoot(); ok {
			m.island = fieldIsland{start: root.RawStart, end: root.RawEnd, decoded: x.DerivedChanged()}
		}
	}
	// The wire and value character classes may differ after an ordinary
	// declared escape. Require a complete, single-layer transport proof
	// before explaining that case. This path cannot recover an alert.
	if (needExplain || diag != nil || escaped || compact || transfer ||
		(c.relationAlert.Source != "" && c.relationAlert.Index == index)) &&
		!onlyStructure && d.family == "" && (!m.unstable || wireBase == 0 && m.layers == 1 && x.DeclaredTransportOnly()) {
		d = w.families.explainField(x, v)
		d.recover = false
		if m.unstable {
			switch d.family {
			case ClassXSS:
				if !activeMarkupSpan(x, v, d) {
					return observedWS
				}
			case ClassXXE:
				if !bindEntityDeclaration(x, &d) {
					return observedWS
				}
			case ClassNoSQLiLDAPi:
				if x.QuotedNameSigil(d.start) != '$' {
					return observedWS
				}
			case ClassSSTI:
				if closingDirective(x, d) {
					return observedWS
				}
			}
		}
	}
	if d.family == "" && (escaped || compact) && !seen && !hypothesis {
		d = w.families.requestRelation(x)
		if x.Status.HasOverflow() {
			c.islandOverflow = true
			return observedWS
		}
	}
	if onlyStructure && !d.recover {
		return observedWS
	}
	if d.family == "" && transfer && (!m.unstable || x.DeclaredTransportOnly()) {
		d = w.families.transferDecision(x, uint32(effLen))
		if x.Status.HasOverflow() {
			c.islandOverflow = true
			return observedWS
		}
	}
	if d.family == "" || d.end <= d.start || int(d.end) > effLen {
		return observedWS
	}
	if wireBase > 0 {
		d.start, d.end = d.start+uint32(wireBase), d.end+uint32(wireBase)
		d.decoded = true
	}
	if d.family == ClassHTTPSmuggling {
		w.keepRelation(index, f.loc, d)
		return observedWS
	}
	w.families.accept(index, f.loc, d)
	m.keepIsland(d)
	m.island.percentLiteral = pattern
	m.island.wire = wireBase > 0
	if d.recover && c.islandAlert.Source == "" {
		c.islandAlert = HTTPAttribution{Source: HTTPAlertMorpheme, Index: index, Location: f.loc}
	}
	return observedWS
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

func closingDirective(w *morpheme.Workspace, d islandDecision) bool {
	a := w.EffectiveAtomsForCheck()
	for i, t := range a {
		if t.RawStart == d.start && t.Roles&morpheme.RoleBraceOpen != 0 && i+1 < len(a) && a[i+1].Op == morpheme.OpDiv {
			return true
		}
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

// These observations are secondary to existing alerts, reviews, policy
// and frame findings. Preserve the priority of a nested message.
func (w *HTTPRegionWorkspace) keepRelation(index int, loc ParamLocation, d islandDecision) {
	c := &w.context
	if c.relationAlert.Source == "" || c.relationDecision.family != ClassHTTPSmuggling && d.family == ClassHTTPSmuggling {
		c.relationAlert = HTTPAttribution{Source: HTTPAlertMorpheme, Index: index, Location: loc}
		c.relationDecision = d
	}
}

func (c *httpContextState) finishIslands(r *HTTPFilterResult, fields []httpFieldMeta) {
	if c.islandOverflow {
		if r.Alert && r.Attribution.Source == HTTPAlertBehavior && r.Evidence.Kind == HTTPBehaviorJSONParser {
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

// The scalar projection can bypass StreamStats. Reuse its existing
// complete-token admission. This path is restricted to intact arguments
// with no independent native behavior and never accepts protocol fields.
func (w *HTTPRegionWorkspace) observeScalarTransfer(index int, m *httpFieldMeta, raw []byte) {
	f := w.frame.batch.slots[index]
	if !morphemeParameter(f.loc, m) || m.markdown || m.plainText || m.literal || m.unstable || m.benignSerialized ||
		len(raw) != len(f.value) || len(raw) > morpheme.MaxTransferToken || len(raw)%4 != 0 ||
		w.context.islandAlert.Source != "" {
		return
	}
	ws := w.embed.islands.readField(raw, fieldMode(f.loc, m.container), true)
	d := w.families.transferDecision(ws, uint32(len(raw)))
	if ws.Status.HasOverflow() {
		w.context.islandOverflow = true
		return
	}
	if d.recover {
		w.families.accept(index, f.loc, d)
		m.keepIsland(d)
		w.context.islandAlert = HTTPAttribution{Source: HTTPAlertMorpheme, Index: index, Location: f.loc}
	}
}

// Commit a structural conflict only after the complete collection has
// passed admission. Existing parameter and member evidence has priority.
// Each explanation belongs to one scalar, never a range across fields.
func (w *HTTPRegionWorkspace) observeBindingConflict(b *httpParamBatch) {
	c := &w.context
	i := w.budget.indexReplacement - 1
	family, decoded := ClassHPP, false
	if i < 0 {
		i = w.budget.memberReplacement - 1
		family, decoded = ClassJSONParser, w.budget.memberDecoded
	}
	if i < 0 {
		i = w.budget.descriptorWitness - 1
		family, decoded = ClassHTTPSmuggling, false
	}
	if uint(i) >= uint(len(w.views.fields)) || !c.screen || c.evidence.Kind != 0 || c.islandAlert.Source != "" || c.securityReport.active || c.telemetry.active || b.stats.Incomplete || w.budget.fold.original != nil {
		return
	}
	f, m := b.slots[i], &w.views.fields[i]
	if !m.semanticValue() || m.island.label != 0 ||
		family == ClassHPP && f.loc != LocQuery && (f.loc != LocBody || m.container != httpForm) ||
		family != ClassHPP && (f.loc != LocBody || m.container != httpJSON) {
		return
	}
	m.keepIsland(islandDecision{family: family, end: uint32(len(f.value)), contextual: true, decoded: decoded, visual: family == ClassJSONParser && w.budget.memberVisual})
	c.islandAlert = HTTPAttribution{Source: HTTPAlertMorpheme, Index: i, Location: f.loc}
}

// The form inference retained the whole original text record as a
// joint pair. Inspect that one record in its declared plain spelling.
// No key, partial value or unrelated sibling can establish a route.
func (w *HTTPRegionWorkspace) observeTextReference(index int, f httpParamRef, m *httpFieldMeta, out ragel.RegionOutput, st *ragel.StreamStats) {
	c := &w.context
	if f.loc != LocBody || m.container != httpForm || m.component != httpPair || m.broken || m.overflow || m.truncated ||
		m.conflict || m.noTrack || m.invalidEscapes != 0 || m.formPlus || m.layers > 1 || c.evidence.Kind != 0 ||
		w.budget.fold.original != nil || w.frame.batch.stats.Incomplete || st.BytesTotal != out.Width() || !bindingShape(st) {
		return
	}
	x := w.embed.islands.captureIslands(ragel.ProductsOf(out), morpheme.ModeHTTPField, morpheme.FieldSelection{Operand: true})
	if x.Status.HasOverflow() {
		c.islandOverflow = true
		return
	}
	if d := routeReference(x, w.frame.batch.wireIntegrity.firstHost); d.recover {
		w.keepRelation(index, f.loc, d)
	}
}

// Limit-only consumers read the same sealed reduction as the island
// projection. A missing product is a contract error, never a limit proof.
func (w *HTTPRegionWorkspace) checkIslandLimit(out ragel.RegionProducts, mode morpheme.InputMode) {
	overflow, ok := islandFields.Overflow(out, mode)
	if !ok {
		w.embed.islands.deliveryMissing = true
		if ragel.WorkEnabled && w.work != nil {
			w.work.event(ragel.WorkEvent{Kind: ragel.WorkRegionMissing, Index: out.Index(), Hi: out.Width()})
		}
		return
	}
	if overflow {
		w.context.islandOverflow = true
	}
}
