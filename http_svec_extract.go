// Copyright (c) 2026 yaklang.io
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Yaklang-Commercial

//go:build minirehs_regions

package secvec

import (
	"context"
	"errors"
	"math"
)

func svecPeak(g *HTTPGlobalVector, d int) float32 {
	if d < 0 || d >= len(g) {
		return 0
	}
	return svecClamp01f(g[d])
}

func svecBlockPeak(b *[40]float32, d int) float32 {
	if b == nil || d < Dim2xHasHTTPCtx || d >= Dim2xHasHTTPCtx+len(b) {
		return 0
	}
	return svecClamp01f(b[d-Dim2xHasHTTPCtx])
}

func svecBrowserNegotiationCompleteness(c *svecCollector) float32 {
	var score float32
	if c.hasUA && c.uaBrowser {
		score += .35
	} else if c.hasUA {
		score += .05
	}
	if c.hasAcceptLang {
		score += .15
	}
	if c.hasSecFetch {
		score += .20
	}
	if c.hasSecCH {
		score += .15
	}
	if c.hasAccept {
		score += .15
	}
	return svecClamp01f(score)
}

func svecProxyAnomaly(c *svecCollector, stats *HTTPScanStats) float32 {
	score := float32(0)
	if c.proxyHeaders > 0 {
		hops := c.xffHops
		if hops < c.proxyHeaders {
			hops = c.proxyHeaders
		}
		score = svecClamp01(float64(hops) / 8.0 * .55)
		if c.proxyHeaders > 1 {
			score = max(score, float32(.45))
		}
		if hops >= 4 {
			score = max(score, float32(.62))
		}
		if c.proxyHeaders == 1 && hops <= 1 {
			if score < .12 {
				score = .12
			}
		}
	}
	if stats != nil {
		if stats.TrustHeaders != 0 {
			score = max(score, float32(.85))
		}
		if stats.Smuggling != 0 {
			score = max(score, float32(.90))
		}
	}
	return svecClamp01(float64(score))
}

func svecHasStaticAssetExt(ep []byte, lex *StateExtractLexicon) bool {
	if len(ep) == 0 {
		return false
	}
	last := len(ep)
	for i := len(ep) - 1; i >= 0; i-- {
		if ep[i] == '/' {
			last = i
			break
		}
	}
	return lex.HasStaticAssetExt(ep[last:])
}

func svecActionMutability(c *svecCollector, ep []byte, stats *HTTPScanStats) float32 {
	var entry *svecRouteCacheEntry
	if c != nil {
		entry = c.routeCacheFor(ep)
	}
	return svecActionMutabilityEntry(c, ep, stats, entry)
}

func svecActionMutabilityEntry(c *svecCollector, ep []byte, stats *HTTPScanStats, entry *svecRouteCacheEntry) float32 {
	class := c.methodClass
	if c.overLen > 0 {
		class = c.overCls
	}
	switch class {
	case 0: // HEAD / OPTIONS
		return .05
	case 1: // GET
		return .15
	case 3: // PUT / PATCH
		return .85
	case 4: // DELETE
		return .95
	case 5: // custom
		return 1.0
	case 2: // POST
		postRead := false
		if entry != nil {
			postRead = entry.flags&svecRouteFlagPostRead != 0
		} else {
			postRead = c.lex.IsPostReadEndpoint(ep)
		}
		if c.hasRPC || (stats != nil && stats.GraphQLFlags != 0) || postRead {
			return .45
		}
		if c.hasBody || c.containerMax >= .40 {
			return .70
		}
		if len(c.fields) > 0 {
			onlyQuery := true
			for i := range c.fields {
				if c.fields[i].locIndex != uint8(svecLocIndex(LocQuery)) {
					onlyQuery = false
					break
				}
			}
			if onlyQuery {
				return .45
			}
		}
		return .45
	default:
		return 1.0
	}
}

func svecResourceGranularity(c *svecCollector, ep []byte, block *[40]float32) float32 {
	var entry *svecRouteCacheEntry
	if c != nil {
		entry = c.routeCacheFor(ep)
	}
	return svecResourceGranularityEntry(c, ep, block, entry)
}

func svecResourceGranularityEntry(c *svecCollector, ep []byte, block *[40]float32, entry *svecRouteCacheEntry) float32 {
	staticExt := false
	if entry != nil {
		staticExt = entry.flags&svecRouteFlagStaticExt != 0
	} else {
		staticExt = svecHasStaticAssetExt(ep, c.lex)
	}
	if staticExt || svecBlockPeak(block, Dim2xHTTPIsStaticExt) >= .5 {
		return 0
	}
	bulkExport := false
	if entry != nil {
		bulkExport = entry.flags&svecRouteFlagBulkExport != 0
	} else {
		bulkExport = c.lex.IsBulkExportEndpoint(ep)
	}
	if bulkExport {
		return 1.0
	}
	if c.pathLeafKind == svecPathInt || c.pathLeafKind == svecPathUUID || c.pathLeafKind == svecPathHex || c.pathLeafKind == svecPathSuspect {
		return .85
	}
	if c.primaryParamInt && c.hasPrimaryIntID {
		return .85
	}
	if c.pathDynUUID || c.pathDynHex {
		return .85
	}
	collectionList := false
	if entry != nil {
		collectionList = entry.flags&svecRouteFlagCollectionList != 0
	} else {
		collectionList = c.lex.IsCollectionListEndpoint(ep)
	}
	if collectionList || len(c.fields) > 0 {
		return .35
	}
	if len(ep) == 0 {
		return 0
	}
	pathStart := 0
	for pathStart < len(ep) && ep[pathStart] != ' ' {
		pathStart++
	}
	pathStart++
	if pathStart >= len(ep) || len(ep)-pathStart == 1 && ep[pathStart] == '/' {
		return 0
	}
	return .35
}

func svecFramingAnomaly(stats *HTTPScanStats) float32 {
	if stats == nil {
		return 0
	}
	score := float32(0)
	if stats.HPPMergedGroups > 0 {
		score = max(score, svecClamp01(.55+.12*float64(stats.HPPMergedGroups)))
	}
	if stats.DeclaredCodingMismatches > 0 {
		score = max(score, svecClamp01(.65+.10*float64(stats.DeclaredCodingMismatches)))
	}
	if stats.Smuggling != 0 {
		score = max(score, float32(.95))
	}
	if stats.TrustHeaders != 0 {
		score = max(score, float32(.75))
	}
	if stats.UnfoldedHeaders > 0 {
		score = max(score, float32(.85))
	}
	if stats.JSONRecordBreaks > 0 {
		score = max(score, float32(.65))
	}
	const framing = HTTPFramingConflict | HTTPChunkFraming | HTTPBodyLengthMismatch | HTTPMalformedHeader | HTTPAmbiguousTarget | HTTPTransferCoding
	if stats.Issues&framing != 0 {
		score = max(score, float32(.90))
	}
	return svecClamp01(float64(score))
}

func svecContainerComplexityFromStats(c *svecCollector, stats *HTTPScanStats, declaredCT string) float32 {
	score := c.containerMax
	if stats != nil {
		if stats.GraphQLFlags != 0 || stats.XMLFlags != 0 {
			score = max(score, float32(.85))
		}
		if stats.SerializedContent != 0 || stats.ProtobufPart || stats.MediaBytes > 0 {
			score = max(score, float32(1.0))
		}
		if stats.Base64JSONBytes > 0 {
			score = max(score, float32(.85))
		}
	}
	if declaredCT != "" {
		if svecContainsFoldString(declaredCT, containerContentTypeMultipart) || svecContainsFoldString(declaredCT, containerContentTypeProtobuf) || svecContainsFoldString(declaredCT, containerContentTypeGRPC) {
			score = max(score, float32(1.0))
		} else if svecContainsFoldString(declaredCT, containerContentTypeGraphQL) || svecContainsFoldString(declaredCT, containerContentTypeXML) {
			score = max(score, float32(.85))
		} else if svecContainsFoldString(declaredCT, containerContentTypeJSON) {
			score = max(score, float32(.60))
		} else if svecContainsFoldString(declaredCT, containerContentTypeForm) {
			score = max(score, float32(.40))
		}
	}
	return svecClamp01(float64(score))
}

func svecFieldEncodingComplex(fv *PVec2x) float32 {
	if fv == nil {
		return 0
	}
	x := fv[DimURLEncodeDensity]
	if fv[DimNestedEncodeDepth] > x {
		x = fv[DimNestedEncodeDepth]
	}
	if fv[DimEscapeDensity] > x {
		x = fv[DimEscapeDensity]
	}
	if fv[DimEvasionUnicodeSplit] > x {
		x = fv[DimEvasionUnicodeSplit]
	}
	if fv[Dim2xEvasionPackerObfusc] > x {
		x = fv[Dim2xEvasionPackerObfusc]
	}
	return svecClamp01f(x)
}

func svecFocusTieWins(c *svecCollector, cand, best int) bool {
	if best < 0 {
		return true
	}
	if cand < 0 || cand >= len(c.fields) || best >= len(c.fields) {
		return cand < best
	}
	if c.fields[cand].locIndex == uint8(svecLocIndex(LocPath)) &&
		c.fields[best].locIndex == uint8(svecLocIndex(LocPath)) {
		return cand > best
	}
	return cand < best
}

func svecAmbientFieldEligible(s *svecFieldSummary, hasPrimary bool, rank, risk, attack float32) bool {
	if !s.eligible {
		return false
	}
	if !s.ambient {
		return true
	}
	if rank >= .12 || risk >= .12 || attack >= .18 {
		return true
	}
	return !hasPrimary && !s.credential && s.locIndex == uint8(svecLocIndex(LocCookie))
}

func svecElectFocus(w *HTTPRegionWorkspace, c *svecCollector) (int, *svecFieldSummary, bool) {
	if w == nil || c == nil || len(c.fields) == 0 {
		return -1, nil, false
	}
	hasPrimary := false
	for i := range c.fields {
		if !c.fields[i].ambient {
			hasPrimary = true
			break
		}
	}
	bestIdx := -1
	bestScore := float32(-1)
	locWeight := func(li uint8) float32 {
		switch li {
		case uint8(svecLocIndex(LocPath)), uint8(svecLocIndex(LocQuery)), uint8(svecLocIndex(LocBody)):
			return 1.0
		case uint8(svecLocIndex(LocCookie)):
			return .40
		default:
			return .10
		}
	}
	for j := range w.out {
		f := &w.out[j]
		if f.Identifier {
			continue
		}
		idx := f.Index
		if idx < 0 || idx >= len(c.fields) {
			continue
		}
		s := &c.fields[idx]
		if !s.eligible {
			continue
		}
		rank := f.Rank
		if rank < 0 || math.IsNaN(float64(rank)) {
			rank = 0
		}
		if rank > 1 {
			rank = 1
		}
		var risk float32
		if idx < len(w.views.fields) {
			risk = w.views.fields[idx].risk
			if risk < 0 || math.IsNaN(float64(risk)) {
				risk = 0
			}
			if risk > 1 {
				risk = 1
			}
		}
		purity := svecClamp01f(max(f.Vector[DimNumericPurity], max(f.Vector[DimAlphaIdentPurity], f.Vector[DimHashLike])))
		attack := float32(0)
		if s.ambient {
			pv := PVec2x(f.Vector)
			attack = svecClamp01f(maxParamSlotAttack(&pv))
		}
		if !svecAmbientFieldEligible(s, hasPrimary, rank, risk, attack) {
			continue
		}
		s.purityHint = purity
		score := rank + .40*(1-purity) + .25*locWeight(s.locIndex)
		if score > bestScore || score == bestScore && svecFocusTieWins(c, idx, bestIdx) {
			bestScore, bestIdx = score, idx
		}
	}
	if bestIdx >= 0 {
		return bestIdx, &c.fields[bestIdx], true
	}
	for i := range c.fields {
		s := &c.fields[i]
		if !s.eligible {
			continue
		}
		var risk float32
		if i < len(w.views.fields) {
			risk = w.views.fields[i].risk
			if risk < 0 || math.IsNaN(float64(risk)) {
				risk = 0
			}
			if risk > 1 {
				risk = 1
			}
		}
		if !svecAmbientFieldEligible(s, hasPrimary, 0, risk, 0) {
			continue
		}
		purity := svecClamp01f(s.purityHint)
		score := risk + .40*(1-purity) + .25*locWeight(s.locIndex)
		if score > bestScore || score == bestScore && svecFocusTieWins(c, i, bestIdx) {
			bestScore, bestIdx = score, i
		}
	}
	if bestIdx >= 0 {
		return bestIdx, &c.fields[bestIdx], true
	}
	return -1, nil, false
}

func svecCtxResolvedConf(w *HTTPRegionWorkspace, alert, review, complete bool) float32 {
	if alert || review || !complete {
		return 0
	}
	if w != nil {
		for i := range w.values.slots {
			s := &w.values.slots[i]
			if s.resolution != 0 || s.verified != 0 || s.verifiedTemplate || s.verifiedORM || s.verifiedStructuredDoc ||
				s.proseOrSearchSuppressed || (s.codeOrDocSuppressed && s.verifiedCodeDoc) {
				return 1.0
			}
		}
	}
	return .5
}

type svecHTTPOutcome struct {
	alert           bool
	review          bool
	complete        bool
	protocolAnomaly bool
	serialized      SerializedContentFlags
	issues          HTTPScanIssue
	risk            float64
	hardBlock       bool
}

func svecSourceNetKeyFromMeta(meta ObserveMeta) uint64 {
	return svecSourceNetKey(meta.TenantSalt, meta.ClientAddr)
}

// svecValueSlotsEncMask folds value-slot encodings into the envelope mask while
// isolating all ambient header and cookie encodings from clean traffic unless
// that ambient slot itself was elected as the suspicious focus.
func svecValueSlotsEncMask(w *HTTPRegionWorkspace, c *svecCollector, focusSlotIdx int) StateEncodingMask {
	if w == nil || len(w.values.slots) == 0 {
		return 0
	}
	var enc StateEncodingMask
	focusSuspicious := c != nil && c.focusSuspicious
	ranks := w.top.Finish()
	for i := range w.values.slots {
		fieldIdx := -1
		for j := range ranks {
			if ranks[j].Slot == i {
				fieldIdx = ranks[j].Index
				break
			}
		}
		if fieldIdx >= 0 && c != nil && fieldIdx < len(c.fields) {
			f := &c.fields[fieldIdx]
			slot := f.slotIdx
			if slot == 0 && f.index != 0 {
				slot = f.index
			}
			if f.ambient && !(focusSuspicious && slot == focusSlotIdx) {
				continue
			}
		}
		x := &w.values.slots[i].vector
		if x[DimValueDecoded] != 0 || x[DimValueResidual] != 0 {
			enc |= StateEncodingURL
		}
		if x[DimValueLayers] >= .5 {
			enc |= StateEncodingNestedURL
		}
		if x[DimValueHTMLEntities] > 0 {
			enc |= StateEncodingHTMLEntity
		}
		if x[DimValueUnicode] > 0 {
			enc |= StateEncodingBackslashUnicode
		}
		if x[DimValueBase64Decoded] != 0 || x[DimValuePadded] != 0 {
			enc |= StateEncodingBase64Param
		}
	}
	return enc
}

func finalizeHTTPState(w *HTTPRegionWorkspace, out svecHTTPOutcome, meta ObserveMeta) StateObservation {
	var v SVec
	var c *svecCollector
	var stats *HTTPScanStats
	var ep []byte
	if w != nil {
		c = &w.svec
		stats = &w.frame.batch.stats
		ep = w.frame.endpoint
	} else {
		c = &svecCollector{}
	}
	if c.lex == nil {
		c.lex = DefaultStateExtractLexicon()
	}
	if c.omittedParams > 0 {
		out.complete = false
	}
	var flags StateFlags
	var enc StateEncodingMask
	var routeKey uint64
	var focusFieldID uint32
	var focusValHash uint32
	var primaryInt int64

	if !c.hasUA && c.uaAutomation < .55 {
		c.uaAutomation = .55
	}
	// S1
	v[DimSVecAuthPresence] = svecClamp01f(c.authPresence)
	v[DimSVecBrowserNegotiation] = svecBrowserNegotiationCompleteness(c)
	v[DimSVecAutomationTool] = svecClamp01f(c.uaAutomation)
	v[DimSVecProxyHopAnomaly] = svecProxyAnomaly(c, stats)
	v[DimSVecHeaderCountLog] = svecClamp01(math.Log1p(float64(c.hdrCount)) / math.Log1p(32))
	v[DimSVecCookieDensity] = svecClamp01(math.Log1p(float64(c.cookieCount)) / math.Log1p(16))
	v[DimSVecTLSStackCoherence] = svecTLSStackCoherence(meta.TLS, c.uaBrowser, c.uaAutomation, c.hasUA)
	if c.hasSession {
		v[DimSVecSessionEntropy] = svecClamp01f(c.sessionQuality)
	}
	if w != nil {
		if x := svecBlockPeak(&w.budget.block, Dim2xHTTPScannerUA); x > v[DimSVecAutomationTool] {
			v[DimSVecAutomationTool] = x
		}
	}
	var s1 [8]float32 = c.s1
	if meta.TLS != nil && meta.TLS.Present {
		svecProjectTLS(s1[:], meta.TLS, 1.5)
	}
	copy(v[DimSVecClientStackSketch0:DimSVecClientStackSketch0+8], s1[:])

	// S2
	var blockPtr *[40]float32
	if w != nil {
		blockPtr = &w.budget.block
	}
	routeEntry := c.routeCacheFor(ep)
	v[DimSVecActionMutability] = svecActionMutabilityEntry(c, ep, stats, routeEntry)
	v[DimSVecResourceGranularity] = svecResourceGranularityEntry(c, ep, blockPtr, routeEntry)
	if c.pathDynInt || c.primaryParamInt {
		v[DimSVecDynSlotNumeric] = 1.0
	}
	if c.pathDynUUID || c.pathDynHex {
		v[DimSVecDynSlotOpaque] = 1.0
	} else if c.paramOpaque {
		v[DimSVecDynSlotOpaque] = .75
	}
	declaredCT := ""
	if w != nil {
		declaredCT = w.budget.declaredCT
	}
	v[DimSVecContainerComplexity] = svecContainerComplexityFromStats(c, stats, declaredCT)
	paramCount := c.endpointParamCount
	v[DimSVecParamCountLog] = svecClamp01(math.Log1p(float64(paramCount)) / math.Log1p(64))
	v[DimSVecBizAuthSensitive] = svecBizAuthSensitiveEntry(c.lex, ep, routeEntry, c.bizAuthField, c.authPresence)
	v[DimSVecBizContentIO] = svecBizContentIOEntry(c.lex, ep, routeEntry, c.containerMax, c.bizContentField, stats)
	if w != nil {
		b := &w.budget.block
		if svecBlockPeak(b, Dim2xHTTPIsStaticExt) >= .5 {
			v[DimSVecResourceGranularity] = 0
		}
		if x := svecBlockPeak(b, Dim2xHTTPIsAuthLogin); x > v[DimSVecBizAuthSensitive] {
			v[DimSVecBizAuthSensitive] = x
		}
		if x := svecBlockPeak(b, Dim2xHTTPIsAdmin); x > v[DimSVecBizAuthSensitive] {
			v[DimSVecBizAuthSensitive] = x
		}
		if x := svecBlockPeak(b, Dim2xHTTPIsUpload); x > v[DimSVecBizContentIO] {
			v[DimSVecBizContentIO] = x
		}
		if x := svecBlockPeak(b, Dim2xHTTPIsWebhookRPC); x > v[DimSVecBizContentIO] {
			v[DimSVecBizContentIO] = x
		}
	}
	copy(v[DimSVecEndpointSchemaSketch0:DimSVecEndpointSchemaSketch0+8], c.s2[:])

	// S3: elect one deterministic focus field.
	focusIdx := -1
	var focusSummary *svecFieldSummary
	var retainedFocus *HTTPRegion
	var focusMorph svecMorph
	hasFocusMorph := false
	index, focus, ok := svecElectFocus(w, c)
	framing := svecFramingAnomaly(stats)
	ghost := stats != nil && stats.GhostBits != 0
	if ok && focus != nil {
		focusIdx = index
		focusSummary = focus
		if w != nil {
			for j := range w.out {
				f := &w.out[j]
				if f.Identifier || f.Index != index {
					continue
				}
				retainedFocus = f
				break
			}
		}
		focusIsJSON := focus.container == httpJSON
		if retainedFocus != nil {
			fv := PVec2x(retainedFocus.Vector)
			hasPct, hasEscOrAmp := svecScanEscapeHints(focus.raw)
			var focusEnc StateEncodingMask
			var layers int
			if len(focus.raw) >= 16 || hasPct || hasEscOrAmp {
				focusEnc, layers = svecEncodingScanContainer(focus.raw, focusIsJSON)
			}
			if w != nil && index >= 0 && index < len(w.views.fields) && int(w.views.fields[index].layers) > layers {
				layers = int(w.views.fields[index].layers)
			}
			svecProjectFocusFromPVec2xContainerKnownPct(&v, &fv, focus.raw, focusEnc, layers, ghost, focusIsJSON, hasPct)
			enc |= focusEnc
		} else {
			m := svecComputeMorphContainer(focus.raw, focusIsJSON)
			focusMorph, hasFocusMorph = m, true
			v[DimSVecFocusScalarPurity] = svecClamp01f(m.purity)
			v[DimSVecFocusProseNat] = svecClamp01f(m.prose)
			v[DimSVecFocusLenLog] = svecClamp01f(m.lenLog)
			v[DimSVecFocusEntropy] = svecClamp01f(m.entropy)
			v[DimSVecFocusEntropyJump] = svecClamp01f(m.entropyJump)
			v[DimSVecFocusSymbolDensity] = svecClamp01f(m.symbolDensity)
			v[DimSVecFocusQuoteImbalance] = svecClamp01f(m.quoteImbalance)
			v[DimSVecFocusBracketDepth] = svecClamp01f(m.bracketDepth)
			layers := m.layers
			if w != nil && index >= 0 && index < len(w.views.fields) && w.views.fields[index].layers > layers {
				layers = w.views.fields[index].layers
			}
			v[DimSVecDecodeDepth] = svecClamp01(float64(layers) / 3.0)
			ev := m.evasion
			if ghost && ev < .85 {
				ev = .85
			}
			v[DimSVecEvasionEncoding] = svecClamp01f(ev)
			copy(v[DimSVecFocusRhythmSketch0:DimSVecFocusRhythmSketch0+4], m.sketch[:])
			enc |= m.encoding
		}
		v[DimSVecFramingHPPAnom] = framing
		v[DimSVecFocusLocRole] = svecClamp01f(svecLocRoleByIndex(focus.locIndex))
		focusFieldID = focus.fieldID
		focusValHash = c.focusValHashFor(focus.raw)
	} else {
		v[DimSVecFocusScalarPurity] = 1.0
		if ghost {
			v[DimSVecEvasionEncoding] = .85
		}
		v[DimSVecFramingHPPAnom] = framing
	}
	if c.hasPrimaryIntID {
		primaryInt = c.primaryIntID
		flags |= StateFlagHasPrimaryIntID
	}

	// S4: sub-threshold cues and focus-bound anti-shielding genres.
	focusSuspicious := false
	if w != nil {
		g := &w.global
		svecProjectS4CuesFrom2x(&v, func(d int) float32 { return svecPeak(g, d) })
		genresDone := false
		if focusIdx >= 0 && focusSummary != nil {
			if retainedFocus != nil {
				fv := PVec2x(retainedFocus.Vector)
				if maxParamSlotAttack(&fv) >= .10 || svecClamp01f(fv[DimQuoteImbalance]) >= .30 ||
					svecFieldEncodingComplex(&fv) >= .35 || out.alert || out.review {
					focusSuspicious = true
					svecProjectS4GenresFrom2x(&v, func(d int) float32 { return svecClamp01f(fv[d]) })
					genresDone = true
				}
			} else if hasFocusMorph {
				if focusMorph.quoteImbalance >= .30 || focusMorph.evasion >= .35 || out.alert || out.review {
					focusSuspicious = true
					v[DimSVecGenreProse] = svecClamp01f(focusMorph.prose)
					v[DimSVecGenreCodeJS] = 0
					v[DimSVecGenreMarkupHTML] = 0
					v[DimSVecGenreCleanStructCfg] = 0
					genresDone = true
				}
			}
		}
		if !genresDone {
			svecProjectS4GenresFrom2x(&v, func(d int) float32 { return svecPeak(g, d) })
		}
	}
	c.focusSuspicious = focusSuspicious
	enc |= svecValueSlotsEncMask(w, c, focusIdx)
	if stats != nil {
		if stats.GhostBits != 0 {
			enc |= StateEncodingGhostBits
		}
		if stats.HPPMergedGroups > 0 {
			enc |= StateEncodingHPPMerged
		}
		if stats.UnfoldedHeaders > 0 || stats.Smuggling != 0 ||
			stats.Issues&(HTTPChunkFraming|HTTPFramingConflict) != 0 {
			enc |= StateEncodingUnfoldedFraming
		}
	}
	routeKey = c.exactRouteKeyFor(meta, ep)
	v[DimSVecCtxResolvedConf] = svecCtxResolvedConf(w, out.alert, out.review, out.complete)
	v[DimSVecPrimaryRisk] = svecClamp01(out.risk)
	v[DimSVecRespErrorAuth] = svecResponseErrorAuth(meta.StatusCode)
	leak := svecClamp01f(meta.RespLeakScore)
	lat := 0.0
	if meta.LatencyMs > 0 && !math.IsNaN(meta.LatencyMs) {
		lat = meta.LatencyMs / 4000.0
	}
	v[DimSVecRespLeakAmpRTT] = max(leak, svecClamp01(lat))

	if out.alert {
		flags |= StateFlagAlert
	}
	if out.review {
		flags |= StateFlagReview
	}
	if !out.complete {
		flags |= StateFlagIncomplete
	}
	if out.protocolAnomaly {
		flags |= StateFlagProtocolAnomaly
	}
	if c.hasSession {
		flags |= StateFlagHasSession
	}
	if meta.StatusCode != 0 || meta.RespLeakScore > 0 {
		flags |= StateFlagHasResponse
	}
	if out.serialized != 0 || stats != nil && stats.SerializedContent != 0 {
		flags |= StateFlagSerializedContent
	}
	hard := out.hardBlock
	if stats != nil && (stats.Smuggling != 0 || stats.GhostBits != 0 || stats.DeclaredCodingMismatches != 0 || stats.UnfoldedHeaders > 0) {
		hard = true
	}
	if !out.alert && out.complete && !out.protocolAnomaly && out.issues == 0 && !hard && c.omittedParams == 0 {
		flags |= StateFlagMayResolveBenign
	}

	NormalizeSVecInto(&v, &v)
	q := v.QuantizeSQ8()

	addr := meta.ClientAddr
	if c != nil {
		addr = c.effectiveClientAddr(meta)
	}
	env := StateEnvelope{
		RecordID:      meta.RecordID,
		TimestampNs:   meta.TimestampNs,
		SessionHash:   c.sessionHash,
		SourceNetKey:  c.sourceNetKey(meta.TenantSalt, addr),
		ExactRouteKey: routeKey,
		FieldAndValID: uint64(focusFieldID)<<stateEnvFieldIDShift | uint64(focusValHash),
		PrimaryIntID:  primaryInt,
		FlagsMeta:     svecPackFlagsMeta(flags, enc, meta.StatusCode, meta.LatencyMs),
	}
	if !c.hasSession {
		env.SessionHash = 0
	}
	if flags&StateFlagHasPrimaryIntID == 0 {
		env.PrimaryIntID = 0
	}
	if w != nil {
		c.releaseRaw()
	}
	return StateObservation{Vec: q, Envelope: env}
}

// svecDeriveHTTPOutcome unifies completeness, unsupported-line, omission and
// protocol-anomaly flags across ObserveResultInto and ShadowStateInto.
func svecDeriveHTTPOutcome(w *HTTPRegionWorkspace, input HTTPInputState, alert, review bool, complete, protocolAnomaly bool, serialized SerializedContentFlags, issues HTTPScanIssue, risk float64, hardBlock bool) svecHTTPOutcome {
	if input != HTTPInputComplete {
		complete = false
	}
	if w != nil {
		if w.budget.unsupportedLine {
			complete = false
			protocolAnomaly = true
		}
		if w.svec.omittedParams > 0 {
			complete = false
		}
	}
	return svecHTTPOutcome{
		alert:           alert,
		review:          review,
		complete:        complete,
		protocolAnomaly: protocolAnomaly,
		serialized:      serialized,
		issues:          issues,
		risk:            risk,
		hardBlock:       hardBlock,
	}
}

// ObserveResultInto runs DetectResultInto once and returns the identical
// DetectionResult together with its 128-byte StateObservation.
func (d *HTTPDetector) ObserveResultInto(raw []byte, cfg HTTPMultiConfig, profile *HTTPProfile, w *HTTPRegionWorkspace, input HTTPInputState, meta ObserveMeta) (DetectionResult, StateObservation, error) {
	ownWorkspace := w == nil
	if ownWorkspace {
		localW := new(HTTPRegionWorkspace)
		defer localW.Close()
		w = localW
	}
	if ownWorkspace {
		w.svec.begin(meta)
	} else {
		w.svec.beginWithCache(meta, &w.svecCache)
	}
	w.svecOn = true
	defer func() {
		w.svec.releaseRaw()
		w.svecOn = false
		w.budget.svec = nil
	}()
	res, err := d.DetectResultInto(raw, cfg, profile, w, input)
	out := svecDeriveHTTPOutcome(w, input, res.Alert, res.Review, res.Coverage.Complete,
		res.ProtocolAnomaly, res.SerializedContent, res.Coverage.Issues, res.RiskScore, res.PolicyViolation != 0)
	obs := finalizeHTTPState(w, out, meta)
	return res, obs, err
}

// ShadowStateInto preserves ShadowInto's verdict and shadow decision while
// returning the same first-pass StateObservation.
func (d *HTTPDetector) ShadowStateInto(raw []byte, cfg HTTPMultiConfig, profile *HTTPProfile, w *HTTPRegionWorkspace, opts HTTPShadowOptions, meta ObserveMeta) (HTTPDetection, HTTPShadowDecision, StateObservation, error) {
	ownWorkspace := w == nil
	if ownWorkspace {
		localW := new(HTTPRegionWorkspace)
		defer localW.Close()
		w = localW
	}
	if ownWorkspace {
		w.svec.begin(meta)
	} else {
		w.svec.beginWithCache(meta, &w.svecCache)
	}
	w.svecOn = true
	defer func() {
		w.svec.releaseRaw()
		w.svecOn = false
		w.budget.svec = nil
	}()
	var score float64
	r, advice, err := d.shadowIntoWithScore(raw, cfg, profile, w, opts, &score)
	if ownWorkspace && len(r.Regions.Fields) > 0 {
		r.Regions.Fields = append([]HTTPRegion(nil), r.Regions.Fields...)
	}
	issues := r.Regions.CoverageIssues()
	out := svecDeriveHTTPOutcome(w, opts.Input, r.Alert, r.Review,
		opts.Input == HTTPInputComplete && !r.Incomplete && issues == 0,
		w.budget.unsupportedLine || r.wireAnomaly(issues), r.Regions.Stats.SerializedContent,
		issues, score, r.PolicyViolation != 0)
	obs := finalizeHTTPState(w, out, meta)
	return r, advice, obs, err
}

// InspectState is Inspect with a parallel 128-byte StateObservation under the
// same worker admission, cancellation and recycle rules.
func (w *HTTPWorker) InspectState(ctx context.Context, p *HTTPPlan, raw []byte, opts HTTPShadowOptions, meta ObserveMeta) (HTTPObservation, StateObservation, error) {
	var out HTTPObservation
	var state StateObservation
	if w == nil || ctx == nil || p == nil || p.config.Version == 0 || opts.Input > HTTPInputPartial {
		stopped, err := out.stop(ErrHTTPWorkerConfig, HTTPStatusConfigurationError, HTTPInvalidConfiguration)
		return stopped, state, err
	}
	c := &p.config
	out.Version = c.Version
	if err := ctx.Err(); err != nil {
		stopped, serr := out.stop(err, HTTPStatusBudgetExceeded, 0)
		return stopped, state, serr
	}
	if len(raw) > c.MaxRequestBytes {
		stopped, serr := out.stop(ErrHTTPRequestLimit, HTTPStatusBudgetExceeded, 0)
		return stopped, state, serr
	}
	if !w.state.CompareAndSwap(workerReady, workerInUse) {
		if w.state.Load() == workerClosed {
			stopped, serr := out.stop(ErrHTTPWorkerClosed, HTTPStatusConfigurationError, HTTPInvalidConfiguration)
			return stopped, state, serr
		}
		stopped, serr := out.stop(ErrHTTPWorkerBusy, HTTPStatusBudgetExceeded, 0)
		return stopped, state, serr
	}
	defer w.state.Store(workerReady)
	if err := w.bind(p); err != nil {
		stopped, serr := out.stop(err, HTTPStatusConfigurationError, HTTPInvalidConfiguration)
		return stopped, state, serr
	}
	if err := ctx.Err(); err != nil {
		stopped, serr := out.stop(err, HTTPStatusBudgetExceeded, 0)
		return stopped, state, serr
	}
	r, advice, st, err := c.Detector.ShadowStateInto(raw, c.Multi, c.Profile, &w.workspace, opts, meta)
	state = st
	out.Ran = err == nil
	out.Advice = advice
	out.Stats = r.Regions.Stats
	out.Kept = len(r.Regions.Fields)
	out.Alert, out.Review = r.Alert, r.Review
	out.ReviewReasons, out.PolicyViolation = r.ReviewReasons(), r.PolicyViolation
	for i := range r.Regions.Fields {
		r.Regions.Fields[i].Name = ""
	}
	if err != nil || c.RecycleBytes > 0 && max(len(raw), out.Stats.DecodedBytes) > c.RecycleBytes ||
		c.RecycleFields > 0 && out.Stats.InputFields > c.RecycleFields {
		out.Recycled = true
		if closeErr := w.release(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}
	if err != nil {
		stopped, serr := out.stop(err, 0, 0)
		return stopped, state, serr
	}
	if err := ctx.Err(); err != nil {
		stopped, serr := out.stop(err, HTTPStatusBudgetExceeded, 0)
		return stopped, state, serr
	}
	return out, state, nil
}
