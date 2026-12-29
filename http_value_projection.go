//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"math/bits"
)

// Only a retained candidate can request a value-model vector. Identifiers
// and numerical actions are borrowed for that candidate. The retained
// result is entirely owned by the HTTP workspace.
type valueProjection struct {
	acts               ragel.ActionFacts
	plan               rankPlan
	completed, checked uint16
}

func (p *valueProjection) complete(tr ragel.TrackKind) bool {
	bit := uint16(1) << tr
	if p.checked&bit != 0 {
		return p.completed&bit != 0
	}
	p.checked |= bit
	limit := int(p.plan.ids.numAttackChains)
	words := p.acts.ChainWords(tr)
	for wi := 0; wi < len(words) && wi*64 < limit; wi++ {
		for m := words[wi]; m != 0; m &= m - 1 {
			cid := wi*64 + bits.TrailingZeros64(m)
			if cid >= limit {
				break
			}
			if p.acts.Chain(tr, ragel.ChainID(cid)).Hits > 0 {
				p.completed |= bit
				return true
			}
		}
	}
	return false
}

func (vp *valueProjection) review(s *httpValueSlot) {
	a, e := &vp.acts, &vp.plan
	v, t := &s.vector, &s.tracks
	if v.decoded() {
		if v[DimPrimCmdShellMeta] > 0 || v[DimPrimCmdBinOS] > 0 {
			t.command = a.Chain(ragel.TrackDecoded, e.ids.cmdShellExec).Hits > 0
			t.subshell = a.Chain(ragel.TrackDecoded, e.ids.cmdSubshell).Hits > 0
			t.binary = a.Chain(ragel.TrackDecoded, e.ids.cmdUnixDirect).Hits > 0
		}
		if v[DimPrimTemplateExpr] > 0 || v[Dim2xSubSSTIEngine] > 0 {
			t.expression = a.Chain(ragel.TrackDecoded, e.ids.sstiExprGadget).Hits > 0
		}
	}
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !v.decoded() {
			break
		}
		if (v[DimPrimXSSEventProto] > 0 || v[DimPrimXSSTagDOM] > 0) &&
			(a.Chain(tr, e.ids.xssPseudoProto).Hits > 0 || a.Chain(tr, e.ids.xssDirectCall).Hits > 0) ||
			v[Dim2xEvasionPackerObfusc] > 0 && a.Chain(tr, e.ids.packerObfusc).Hits > 0 {
			t.blockPass = true
		}
	}
}

func (vp *valueProjection) tier(dst *httpValueSlot, st *ragel.StreamStats, v *PVec2x) int {
	a, e := &vp.acts, &vp.plan
	if dst == nil || !a.Available(ragel.TrackRaw) || st == nil || st.HasFences ||
		dst.verifiedTemplate || dst.verifiedORM || dst.verifiedStructuredDoc || dst.proseOrSearchSuppressed ||
		(dst.codeOrDocSuppressed && dst.verifiedCodeDoc) {
		return 0
	}
	if dst.launch {
		return 4
	}
	id, fl := e.ids, e.flags
	var tier int
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !dst.vector.decoded() {
			break
		}
		if a.Slot(tr, e.slots.arithProbeScore) >= 90 ||
			a.Flag(tr, fl.sstiDoubleBraceGadget) ||
			a.Flag(tr, fl.hardSSTIStandalone) ||
			a.Flag(tr, fl.hardSQLUnionNull) ||
			a.Flag(tr, fl.sqlSleepCall) ||
			a.Flag(tr, fl.quotedMutation) ||
			(a.Flag(tr, fl.hardSQLCore) && (!a.Flag(tr, fl.standaloneSQL) || a.Flag(tr, fl.doubleDash))) ||
			a.Flag(tr, fl.hardXSS) ||
			a.Flag(tr, fl.inlineTagOnEvent) ||
			a.Flag(tr, fl.xmlNsScriptSink) ||
			a.Flag(tr, fl.hardCmdUnix) ||
			a.Flag(tr, fl.hardCmdWin) ||
			a.Flag(tr, fl.xxeActive) ||
			a.Flag(tr, fl.hardXXE) ||
			a.Flag(tr, fl.oastCanaryHost) ||
			a.Flag(tr, fl.highRiskSSRF) ||
			a.Flag(tr, fl.hardDeserPHPPy) ||
			a.Flag(tr, fl.hardJavaSorted) ||
			(a.Flag(tr, fl.hardFastjsonType) && a.Flag(tr, fl.hardFastjsonPkg)) {
			return 4
		}
		if a.ChainWords(tr) != [ragel.DirtyChainWords]uint64{} {
			if a.Chain(tr, id.sstiReflect).Unfenced > 0 ||
				(a.Chain(tr, id.sstiExprGadget).Unfenced > 0 && !a.Flag(tr, fl.templateOperand)) ||
				a.Chain(tr, id.sqlTimeBlind).Unfenced > 0 ||
				a.Chain(tr, id.sqlTimeDirect).Unfenced > 0 ||
				a.Chain(tr, id.sqlErrorSys).Unfenced > 0 ||
				a.Chain(tr, id.sqlQuoteTaut).Unfenced > 0 ||
				a.Chain(tr, id.sqlBareTaut).Unfenced > 0 ||
				(a.Chain(tr, id.sqlUnionCore).Unfenced > 0 && (!a.Flag(tr, fl.standaloneSQL) || a.Flag(tr, fl.doubleDash))) ||
				a.Chain(tr, id.xssScriptOpen).Unfenced > 0 ||
				a.Chain(tr, id.xssPseudoProto).Unfenced > 0 ||
				(a.Chain(tr, id.xssEventAttr).Unfenced > 0 && (a.Chain(tr, id.xssDangerTagSink).Unfenced > 0 || a.Chain(tr, id.xssDirectCall).Unfenced > 0)) ||
				a.Chain(tr, id.cmdShellExec).Unfenced > 0 ||
				a.Chain(tr, id.cmdSubshell).Unfenced > 0 ||
				a.Chain(tr, id.cmdWinPS).Unfenced > 0 ||
				a.Chain(tr, id.webshellExecIn).Unfenced > 0 ||
				a.Chain(tr, id.webshellPHP).Unfenced > 0 ||
				a.Chain(tr, id.xxePHPFilter).Unfenced > 0 ||
				a.Chain(tr, id.jndiLookup).Unfenced > 0 ||
				(a.Chain(tr, id.pathSensitiveFile).Unfenced > 0 && (a.Chain(tr, id.pathDotDotMulti).Unfenced > 0 || a.Flag(tr, fl.highRiskFile))) {
				return 4
			}
			if vp.complete(tr) &&
				v[Dim2xSuppressSourceCode] < .5 && v[Dim2xSuppressProse] < .5 && v[Dim2xSuppressArticleHTML] < .5 {
				tier = 3
			}
		}
	}
	return tier
}

func (vp *valueProjection) vector(dst *httpValueSlot, v *PVec2x, st *ragel.StreamStats, loc ParamLocation, meta *httpFieldMeta, width int, mixed, lazy bool) {
	*dst = httpValueSlot{}
	x := &dst.vector
	copy(x[:88], v[:88])
	x[DimValuePath+locationIndex(loc)] = 1
	x[DimValueForm] = httpBit(meta.container == httpForm)
	x[DimValueJSON] = httpBit(meta.container == httpJSON)
	// In the exceptional mixed-key case the prefix is evidence about the
	// pair. Never describe that evidence as a clean cookie value.
	if mixed {
		x[DimValueMixed] = 1
	} else if st == nil {
		// Fast paths recognize only empty, numeric, identifier or UUID/hex scalars.
		x[DimValueDigits] = httpBit(v[DimNumericPurity] == 1)
		x[DimValueLetters] = httpBit(v[DimAlphaIdentPurity] == 1)
		x[DimValueURLSafe] = httpBit(width > 0)
	} else if st.BytesTotal > 0 {
		var counts *httpValueCounts
		if lazy {
			counts = &dst.counts
		}
		x.structure(st, counts)
		if st.HasDecoded && st.NormLen > 0 && !meta.truncated {
			x.delta(st, vp.acts)
		}
	}
}

func (vp *valueProjection) related(dst *httpValueSlot, v *PVec2x, st *ragel.StreamStats, hasIframe bool) {
	x := &dst.vector
	// Retain the origin of ambiguous lexical signals while the lane
	// is live. The original embedding pools several sources together.
	a, e := &vp.acts, &vp.plan
	if v[Dim2xSubOpenRedirect] > 0 {
		for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
			if tr == ragel.TrackDecoded && !x.decoded() {
				break
			}
			dst.bare = dst.bare || a.Register(tr, e.regs.bareOpenRedirScore) > 0
			dst.obfuscated = dst.obfuscated || a.Register(tr, e.regs.obfRedirRisk) > 0
			dst.redirect = dst.redirect || a.Chain(tr, e.ids.openRedirect).Hits > 0
			dst.canary = dst.canary || a.Flag(tr, e.flags.oastCanaryHost)
		}

	}
	if v[DimPrimXSSEventProto] > 0 || v[DimPrimXSSTagDOM] > 0 {
		dst.eventAttr = a.Chain(ragel.TrackRaw, e.ids.xssEventAttr).Hits > 0 ||
			x.decoded() && a.Chain(ragel.TrackDecoded, e.ids.xssEventAttr).Hits > 0
		if !st.HasFences {
			for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
				if tr == ragel.TrackDecoded && !x.decoded() {
					break
				}
				if a.Flag(tr, e.flags.hardXSS) ||
					a.Chain(tr, e.ids.xssScriptOpen).Unfenced > 0 ||
					(v[DimPrimXSSTagDOM] > 0 && a.Chain(tr, e.ids.xssPseudoProto).Unfenced > 0) ||
					(hasIframe && a.Chain(tr, e.ids.xssEventAttr).Unfenced > 0) {
					dst.activeTagSink = true
				}
			}
		}
	}
	if v[DimPrimTemplateExpr] > 0 || v[Dim2xSubSSTIEngine] > 0 {
		dst.template = a.Chain(ragel.TrackRaw, e.ids.sstiExprGadget).Hits > 0 ||
			a.Chain(ragel.TrackRaw, e.ids.sstiReflect).Hits > 0 ||
			x.decoded() && (a.Chain(ragel.TrackDecoded, e.ids.sstiExprGadget).Hits > 0 ||
				a.Chain(ragel.TrackDecoded, e.ids.sstiReflect).Hits > 0)
		if !st.HasFences && (a.Slot(ragel.TrackRaw, e.slots.arithProbeScore) >= 90 ||
			(x.decoded() && a.Slot(ragel.TrackDecoded, e.slots.arithProbeScore) >= 90)) {
			dst.arithProbe = true
		}
	}
	if !st.HasFences && (v[DimPrimCmdShellMeta] > 0 || v[DimPrimCmdBinOS] > 0 || v[Dim2xSubCMDiUnix] > 0) {
		for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
			if tr == ragel.TrackDecoded && !x.decoded() {
				break
			}
			if a.Chain(tr, e.ids.cmdSubshell).Unfenced > 0 ||
				a.Flag(tr, e.flags.hardCmdUnix) {
				dst.hardSubshell = true
				dst.subshellCmd = true
			} else if a.Flag(tr, e.flags.shellDelay) {
				dst.subshellCmd = true
			}
		}
	}
}

// A frame term can only corroborate a separate event chain. A missing
// projection is never evidence of a tag.
func frameTerm(f ragel.LiteralProjection) bool {
	t, ok := f.Mask(projectionDocumentTerms.LiteralMask)
	return ok && t[0]&projectionFrame != 0
}

func (x *HTTPValueVector) delta(s *ragel.StreamStats, acts ragel.ActionFacts) {
	a, b := 1/float32(s.BytesTotal), 1/float32(s.NormLen)
	x[DimValueDecoded] = 1
	x[DimValueCompression] = 1 - float32(s.NormLen)*a
	x[DimValueDigitDelta] = float32(s.NormDigits)*b - float32(s.Digits)*a
	x[DimValueLetterDelta] = float32(s.NormAlphas)*b - float32(s.Alphas)*a
	x[DimValueSpaceDelta] = float32(s.NormSpaces)*b - float32(s.Spaces)*a
	x[DimValueSlashDelta] = float32(s.NormSlashes)*b - float32(s.Slashes)*a
	x[DimValueHighDelta] = float32(s.NormHighBytes)*b - float32(s.HighBytes)*a
	x[DimValueSymbolDelta] = float32(s.NormSymbols)*b - float32(s.Symbols)*a
	var added, lost [4]uint64
	m := s.NormByteMask
	for i, raw := range s.RawByteMask {
		added[i] = m[i] &^ raw
		lost[i] = raw &^ m[i]
	}
	x[DimValueAddedBytes] = float32(httpValueByteCount(added)) / 256
	x[DimValueLostBytes] = float32(httpValueByteCount(lost)) / 256
	for i, g := range httpValueCharGroups {
		x[DimValueNewSeparators+i] = httpBit(httpValueIntersects(added, g))
	}
	x[DimValueResidual] = httpBit(m[0]&(1<<'%') != 0)
	x[DimValueInvalidUTF8] = httpBit(!s.NormValidUTF8)
	x[DimValueUTF8Changed] = httpBit(s.NormValidUTF8 != s.ValidUTF8)
	x[DimValueNUL] = httpBit(s.NullBytes > 0 || m[0]&1 != 0)
	x[DimValueUnicode] = float32(min(8, s.EvasionUnicodeHits)) / 8
	x[DimValueHTMLEntities] = float32(min(8, s.HTMLEntCount)) / 8
	x[DimValueHexEscapes] = float32(min(8, s.HexUniEsc)) / 8
	x[DimValueLayers] = float32(min(4, s.NestedLayers)) / 4
	x[DimValueBase64Decoded] = httpBit(s.B64Len > 0)
	x[DimValueDecodedGroups] = httpBit(httpValueIntersects(m, httpValueCharGroups[0]))
	x[DimValueDecodedPairs] = httpBit(m[0]&(1<<'=') != 0 && m[0]&(1<<'&') != 0)
	x[DimValueDecodedURL] = httpBit(m[0]&(1<<':') != 0 && s.NormSlashes >= 2)
	x[DimValueDecodedEnvelope] = httpValueEnvelope(s.NormTrim)
	common, lostCategories, gained, _ := acts.CategoryDelta(ragel.TrackRaw, ragel.TrackDecoded)
	x[DimValueCommonCategories] = float32(common)
	x[DimValueLostCategories] = float32(lostCategories)
	x[DimValueNewCategories] = float32(gained)
}

// scalarRelations projects local evidence before any wider context.
// Event attributes exclude all remaining resource and passive roles.
func (vp *valueProjection) scalarRelations(s *httpValueSlot, st *ragel.StreamStats, base *PVec2x, loc ParamLocation, width int, meta *httpFieldMeta, coords ragel.DecodedCoordinates) bool {
	v := &s.vector
	if meta.truncated || meta.broken || meta.conflict || v[DimValueMixed] != 0 || st.Ctrls != 0 || st.NullBytes != 0 ||
		!st.ValidUTF8 || st.HasDecoded && (!st.NormValidUTF8 || st.NormByteMask[0]&0xffffffff != 0 || st.NormByteMask[1]>>63 != 0) {
		return false
	}
	mask := st.RawByteMask
	if st.HasDecoded {
		mask = st.NormByteMask
	}
	has := func(d int) bool { return v[d] >= minHTTPValueRisk }
	// Require a newly exposed quote and evidence within this exact
	// scalar. A mutation must start at a quote boundary. A comparison
	// needs the tautology and function chains plus a literal equality.
	if (loc == LocQuery || meta.container == httpForm) && st.BytesTotal <= 64 &&
		has(DimValueNewQuotes) && !has(DimValueDecodedURL) && !has(DimValueDecodedEnvelope) && !has(DimValueDecodedPairs) {
		if st.BytesTotal <= 48 && st.NormLen <= 32 && has(DimPrimSQLFunc) && has(DimPrimTautology) &&
			has(Dim2xSubSQLiTimeError) && mask[0]&(1<<'=') != 0 {
			s.sqlEvidence = true
		} else if has(DimPrimSQLDML) && vp.acts.Flag(ragel.TrackDecoded, vp.plan.flags.quotedMutation) {
			s.sqlEvidence = true
		}
	}
	if has(Dim2xSubXSSBreakout) && has(DimPrimXSSTagDOM) && has(DimPrimXSSEventProto) &&
		has(DimValueNewQuotes) && has(DimValueNewOperators) && v.decoded() && s.verified == 0 && behaviorScalar(base) {
		s.markupPair = vp.markupPair(st, coords, loc, width, meta)
	}

	return !s.eventAttr
}

// A single fragment may activate several dimensions, or complete several
// chains at one offset. Require a second markup cue and spatial separation
// in both coordinate systems while the field still owns the decode map.
func (vp *valueProjection) markupPair(st *ragel.StreamStats, coords ragel.DecodedCoordinates, loc ParamLocation, width int, m *httpFieldMeta) bool {
	if (loc != LocQuery && !(loc == LocBody && (m.container == httpJSON || m.container == httpForm))) ||
		m.component != httpValueOnly || m.identifier || m.filename || m.noTrack || m.overflow ||
		m.residual || m.invalidEscapes != 0 {
		return false
	}
	const tr = ragel.TrackDecoded
	if st.BytesTotal != width || st.NormLen <= 0 || st.NormLen > 2048 || st.HasFences ||
		st.B64Len != 0 || vp.acts.FenceTransitions(tr) != 0 {
		return false
	}
	n := vp.acts.Chain(tr, vp.plan.ids.xssBreakoutTag).Unfenced
	if n == 0 || n == 1 && vp.acts.Chain(tr, vp.plan.ids.xssEventAttr).Unfenced == 0 && vp.acts.Chain(tr, vp.plan.ids.xssPseudoProto).Unfenced == 0 {
		return false
	}
	before, ok := vp.acts.ChainPositions(ragel.TrackRaw)
	after, valid := vp.acts.ChainPositions(tr)
	if !ok || before.Incomplete || before.Count != 0 || !valid || after.Incomplete ||
		after.Disjoint < 2 || after.FirstTo > after.LastFrom || int(after.LastTo) > st.NormLen {
		return false
	}
	// A decoder can emit several bytes for one wire interval.
	lo, hi := coords.Original(int(after.FirstFrom), int(after.FirstTo))
	a, z := coords.Original(int(after.LastFrom), int(after.LastTo))
	return lo >= 0 && lo < hi && hi <= a && a < z && z <= st.BytesTotal
}
