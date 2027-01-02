// Copyright (c) 2026 yaklang.io
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Yaklang-Commercial

//go:build minirehs_regions

package secvec

import (
	"context"
	"errors"
	"math"
	"strconv"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

const (
	svecPathNonDigit uint16 = 1 << iota
	svecPathNonHex
	svecPathSpecial
	svecPathHigh
	svecPathPercent
	svecPathPlus
	svecPathNeedsFold uint16 = 1 << 8
)

var svecPathFields = func() *ragel.DelimiterPlan {
	var classes [256]uint16
	for i := range classes {
		c := byte(i)
		if c < '0' || c > '9' {
			classes[i] |= svecPathNonDigit
		}
		if unhex(c) < 0 {
			classes[i] |= svecPathNonHex
		}
		if c >= 'A' && c <= 'Z' {
			classes[i] |= svecPathNeedsFold
		}
		if c >= 0x80 {
			classes[i] |= svecPathHigh
		}
	}
	for _, c := range []byte("'\"<>()${};|%") {
		classes[c] |= svecPathSpecial
	}
	classes['%'] |= svecPathPercent
	classes['+'] |= svecPathPlus
	return ragel.CompileDelimiterPlan("/", "+", classes)
}()

var svecPathParamNames = [16]string{
	"path.0", "path.1", "path.2", "path.3", "path.4", "path.5", "path.6", "path.7",
	"path.8", "path.9", "path.10", "path.11", "path.12", "path.13", "path.14", "path.15",
}

func svecPathIndexName(i int) string {
	if i >= 0 && i < len(svecPathParamNames) {
		return svecPathParamNames[i]
	}
	return "path." + strconv.Itoa(i)
}

func svecIsEmbeddedURLSchemeSeg(seg []byte) bool {
	if len(seg) < 4 {
		return false
	}
	if seg[len(seg)-1] == ':' {
		scheme := seg[:len(seg)-1]
		for i := 0; i < len(scheme); i++ {
			c := scheme[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (i > 0 && ((c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.'))) {
				return false
			}
		}
		return httpHasPrefixFold(seg, "http:") || httpHasPrefixFold(seg, "https:") ||
			httpHasPrefixFold(seg, "gopher:") || httpHasPrefixFold(seg, "dict:") ||
			httpHasPrefixFold(seg, "file:") || httpHasPrefixFold(seg, "ftp:") ||
			httpHasPrefixFold(seg, "tftp:") || httpHasPrefixFold(seg, "ldap:") ||
			httpHasPrefixFold(seg, "ldaps:") || httpHasPrefixFold(seg, "rmi:") ||
			httpHasPrefixFold(seg, "phar:") || httpHasPrefixFold(seg, "expect:")
	}
	return httpHasPrefixFold(seg, "http%3a") || httpHasPrefixFold(seg, "https%3a") ||
		httpHasPrefixFold(seg, "gopher%3a") || httpHasPrefixFold(seg, "dict%3a") || httpHasPrefixFold(seg, "file%3a")
}

func svecIsEmbeddedHostAuthoritySeg(seg []byte) bool {
	if len(seg) < 4 {
		return false
	}
	if seg[0] == '[' && seg[len(seg)-1] == ']' && indexByteSlice(seg, ':') > 0 {
		return true
	}
	if seg[0] >= '0' && seg[0] <= '9' && (indexByteSlice(seg, '.') > 0 || httpHasPrefixFold(seg, "0x")) {
		s, r := scoreObfuscatedNumericHost(seg)
		return s > 0 || r > 0
	}
	return false
}

// Single-pass FieldSession observation hooks invoked only when w.svecOn is true.

func (w *HTTPRegionWorkspace) svecObserveMethod(method string) {
	if w == nil || !w.svecOn {
		return
	}
	w.svec.setMethod(method)
}

func (w *HTTPRegionWorkspace) svecObserveHeaderName(propID uint16, propRole ragel.Role, name string) {
	if w == nil || !w.svecOn {
		return
	}
	if propID == 0 && propRole != 0 {
		propID = plans.RequestHeaderPlan().Identify(stringBytesView(name)).ID
	}
	w.emitSt.pendingHeaderPropID = propID
	// Minirehs splits Cookie headers directly into FlowCookieName/FlowCookieValue
	// without emitting FlowHeaderValue, so record the Cookie header line here.
	if propRole == plans.HeaderCookie {
		w.svec.addHeaderKey(propID, stringBytesView(name), nil)
	}
}

func (w *HTTPRegionWorkspace) svecObserveHeaderValue(propID uint16, propRole ragel.Role, hdrName string, val []byte) {
	if w == nil || !w.svecOn || propRole == plans.HeaderCookie {
		return
	}
	w.svec.addHeaderKey(propID, stringBytesView(hdrName), val)
}

func (w *HTTPRegionWorkspace) svecObserveCookiePair(name string, val []byte, bare bool) {
	if w == nil || !w.svecOn || bare {
		return
	}
	w.svec.observeCookiePair(stringBytesView(name), val)
}

func (w *HTTPRegionWorkspace) svecObserveTarget(rawTarget []byte) {
	if w == nil || !w.svecOn {
		return
	}
	c := &w.svec
	rawPath := rawTarget
	if q := indexByteSlice(rawPath, '?'); q >= 0 {
		rawPath = rawPath[:q]
	}
	if len(rawPath) > 0 {
		c.pathMaskLo, _ = vecplan.WholePathMask().Matches(rawPath)
	} else {
		c.pathMaskLo = 0
	}
	ep := append(w.frame.endpoint[:0], w.emitSt.method...)
	ep = append(ep, ' ')
	c.hasDynPath = false
	c.lastDynPathSeg = nil
	c.lastDynPathIdx = 0
	recordDyn := func(kind svecPathKind, curIdx int, seg []byte, leaf bool) {
		c.addPathDynamic(kind, seg, leaf)
		if c.hasDynPath {
			// Prior dynamic path segment contributed to S2 param schema and count.
			prevName := svecPathIndexName(c.lastDynPathIdx)
			locIdx := svecLocIndex(LocPath)
			entry := c.paramCacheEntry(locIdx, LocPath, prevName)
			c.endpointParamCount++
			if entry != nil {
				applySVecProjSlot(&c.s2, entry.prmProj[0], .65)
			} else {
				applySVecProjSlot(&c.s2, makeSVecParamProjSlot(locIdx, 0, prevName), .65)
			}
		}
		c.hasDynPath = true
		c.lastDynPathSeg = seg
		c.lastDynPathIdx = curIdx
	}
	if len(rawPath) == 0 || (len(rawPath) == 1 && rawPath[0] == '/') {
		ep = append(ep, '/')
	} else {
		lo := 0
		for lo < len(rawPath) && rawPath[lo] == '/' {
			lo++
		}
		hi := len(rawPath)
		for hi > lo && rawPath[hi-1] == '/' {
			hi--
		}
		if lo >= hi {
			ep = append(ep, '/')
		} else {
			prefixLen := len(ep)
			segIdx := 0
			pos := lo
			for pos <= hi {
				size, mask, _ := svecPathFields.Span(rawPath[pos:hi])
				segStart, segEnd := pos, pos+size
				hasMoreSegs := segEnd < hi
				seg := rawPath[segStart:segEnd]
				curIdx := segIdx
				segIdx++
				pos = segEnd + 1
				if len(seg) == 0 {
					continue
				}
				if hasMoreSegs && (seg[len(seg)-1] == ':' || mask&svecPathPercent != 0) && svecIsEmbeddedURLSchemeSeg(seg) {
					emb := rawPath[segStart:]
					ep = append(ep, "/{suspect}"...)
					recordDyn(svecPathSuspect, curIdx, emb, true)
					break
				}
				switch {
				case mask&svecPathNonDigit == 0:
					ep = append(ep, "/{int}"...)
					recordDyn(svecPathInt, curIdx, seg, !hasMoreSegs)
				case isUUIDSegBytes(seg):
					ep = append(ep, "/{uuid}"...)
					recordDyn(svecPathUUID, curIdx, seg, !hasMoreSegs)
				case len(seg) >= 16 && mask&svecPathNonHex == 0:
					ep = append(ep, "/{hex}"...)
					recordDyn(svecPathHex, curIdx, seg, !hasMoreSegs)
				case mask&svecPathSpecial != 0 || (len(seg) == 2 && seg[0] == '.' && seg[1] == '.') || svecIsEmbeddedHostAuthoritySeg(seg):
					ep = append(ep, "/{suspect}"...)
					recordDyn(svecPathSuspect, curIdx, seg, !hasMoreSegs)
				default:
					c.addPathStatic(seg, !hasMoreSegs)
					ep = append(ep, '/')
					if mask&(svecPathHigh|svecPathNeedsFold) == 0 {
						ep = append(ep, seg...)
					} else {
						for i := 0; i < len(seg); i++ {
							ep = append(ep, asciiLowerLUT[seg[i]])
						}
					}
				}
			}
			if len(ep) == prefixLen {
				ep = append(ep, '/')
			}
		}
	}
	w.frame.endpoint = ep
	c.finishRoute(ep)
}

const svecSensitivePathMask = (uint64(1) << vecplan.PathSensitiveSuffix) |
	(uint64(1) << vecplan.PathSensitiveComposite) |
	(uint64(1) << vecplan.PathSensitiveContains) |
	(uint64(1) << vecplan.PathComment)

func (w *HTTPRegionWorkspace) svecObserveSlot(idx int, part ragel.FlowPart, loc ParamLocation, name string, raw []byte, container uint8, depth int, isIdent bool, rawMask *[4]uint64, vec *PVec2x, fullSignal bool) {
	if w == nil || !w.svecOn {
		return
	}
	if isIdent {
		w.svec.addIneligibleSlot(idx)
		return
	}
	if part == plans.FlowTarget {
		if w.svec.hasDynPath {
			seg := w.svec.lastDynPathSeg
			w.svec.addParamWithFacts(idx, LocPath, svecPathIndexName(w.svec.lastDynPathIdx), seg, 0, 0, false, nil, nil, fullSignal)
		} else if w.svec.pathMaskLo&svecSensitivePathMask != 0 {
			w.svec.addParamWithFacts(idx, LocPath, "_uri_path", raw, 0, 0, false, rawMask, vec, fullSignal)
		} else {
			w.svec.addIneligibleSlot(idx)
		}
		return
	}
	w.svec.addParamWithFacts(idx, loc, name, raw, container, depth, false, rawMask, vec, fullSignal)
}

// svecObserveGlobalGenre mirrors w.aggregate.shape genre accumulation while
// excluding non-sensitive _uri_path slots (which represent whole raw target
// strings rather than dynamic segments or parameters) and sparse-skipped fields.
func (w *HTTPRegionWorkspace) svecObserveGlobalGenre(idx int, part ragel.FlowPart, v *PVec2x) {
	if w == nil || !w.svecOn || v == nil || idx < 0 || idx >= len(w.svec.fields) || !w.svec.fields[idx].eligible {
		return
	}
	if part == plans.FlowTarget && w.svec.pathMaskLo&svecSensitivePathMask == 0 {
		return
	}
	c := &w.svec
	if x := svecClamp01f(v[Dim2xSuppressProse]); x > c.s4GenreMax[0] {
		c.s4GenreMax[0] = x
	}
	if x := svecClamp01f(max(v[Dim2xSuppressSourceCode], v[Dim2xSuppressMinifiedJS])); x > c.s4GenreMax[1] {
		c.s4GenreMax[1] = x
	}
	if x := svecClamp01f(v[Dim2xSuppressArticleHTML]); x > c.s4GenreMax[2] {
		c.s4GenreMax[2] = x
	}
	if x := svecClamp01f(max(v[Dim2xSuppressCleanStruct], max(v[Dim2xSuppressSafeURI], v[DimBenignConfigSysSignal]))); x > c.s4GenreMax[3] {
		c.s4GenreMax[3] = x
	}
}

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

func svecFramingAnomaly(stats *HTTPScanStats, hppGroups int) float32 {
	if stats == nil && hppGroups == 0 {
		return 0
	}
	score := float32(0)
	if hppGroups > 0 {
		score = max(score, svecClamp01(.55+.12*float64(hppGroups)))
	}
	if stats == nil {
		return score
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
		if c.fields[i].eligible && !c.fields[i].ambient {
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
		if !svecAmbientFieldEligible(s, hasPrimary, s.rankHint, risk, s.vecMaxAtk) {
			continue
		}
		purity := svecClamp01f(s.purityHint)
		baseRank := risk
		if s.rankHint > baseRank {
			baseRank = s.rankHint
		}
		score := baseRank + .40*(1-purity) + .25*locWeight(s.locIndex)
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
		declaredCT = w.emitSt.proto.firstCT
		if declaredCT == "" {
			declaredCT = w.budget.declaredCT
		}
	}
	v[DimSVecContainerComplexity] = svecContainerComplexityFromStats(c, stats, declaredCT)
	paramCount := c.endpointParamCount
	v[DimSVecParamCountLog] = svecClamp01(math.Log1p(float64(paramCount)) / math.Log1p(64))
	v[DimSVecBizAuthSensitive] = svecBizAuthSensitiveEntry(c.lex, ep, routeEntry, c.bizAuthField, c.authPresence)
	v[DimSVecBizContentIO] = svecBizContentIOEntry(c.lex, ep, routeEntry, c.containerMax, c.bizContentField, stats, c.payloadBytes)
	if c.pathMaskLo != 0 {
		pm := c.pathMaskLo
		if pm&(1<<vecplan.PathBulk) != 0 && v[DimSVecResourceGranularity] < 1.0 && v[DimSVecResourceGranularity] > 0 {
			v[DimSVecResourceGranularity] = 1.0
		}
		if pm&(1<<vecplan.PathAuth) != 0 {
			v[DimSVecBizAuthSensitive] = max(v[DimSVecBizAuthSensitive], float32(.95))
		}
		if pm&(1<<vecplan.PathAdmin) != 0 {
			adminW := float32(.92)
			if pm&(1<<vecplan.PathAuth|1<<vecplan.PathBulk) != 0 {
				adminW = .35
			}
			if pm&(1<<vecplan.PathDebug) != 0 && adminW > .30 {
				adminW = .25
			}
			v[DimSVecBizAuthSensitive] = max(v[DimSVecBizAuthSensitive], adminW)
		}
		if pm&(1<<vecplan.PathUpload) != 0 && (c.methodClass == 2 || c.methodClass == 3) {
			v[DimSVecBizContentIO] = max(v[DimSVecBizContentIO], float32(.85))
		}
		if pm&(1<<vecplan.PathRPC) != 0 {
			v[DimSVecBizContentIO] = max(v[DimSVecBizContentIO], float32(.95))
		}
	}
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
	queryPlusCleanProse := false
	hppGroups := 0
	if stats != nil {
		hppGroups = stats.HPPMergedGroups
	}
	if w != nil {
		hppGroups += w.queryHPP.dupGroupCount() + w.formHPP.dupGroupCount()
		if w.emitSt.proto.jsonHPP {
			hppGroups++
		}
	}
	index, focus, ok := svecElectFocus(w, c)
	framing := svecFramingAnomaly(stats, hppGroups)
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
		plusIsSpace := focus.locIndex == uint8(svecLocIndex(LocQuery)) || (focus.locIndex == uint8(svecLocIndex(LocBody)) && focus.container == httpForm)
		// Dynamic path segments represent a single segment extracted from FlowTarget,
		// whereas retainedFocus.Vector summarizes the whole raw target string; use
		// segment morphology for pure dynamic path segments (hasVec == false) so
		// purity/length match, while full _uri_path slots use their projected vector.
		if retainedFocus != nil && (focus.locIndex != uint8(svecLocIndex(LocPath)) || focus.hasVec) ||
			focus.hasVec && focus.locIndex != uint8(svecLocIndex(LocPath)) {
			var hasPct, hasEscOrAmp, hasPlus, hasSpace bool
			if focus.hasRawMask {
				hasPct = focus.rawMask[0]&(uint64(1)<<'%') != 0
				hasEscOrAmp = (focus.rawMask[1]&(uint64(1)<<('\\'-64)) | focus.rawMask[0]&(uint64(1)<<'&')) != 0
				hasPlus = focus.rawMask[0]&(uint64(1)<<'+') != 0
				hasSpace = focus.rawMask[0]&(uint64(1)<<' ') != 0
			} else {
				hasPct, hasEscOrAmp = svecScanEscapeHints(focus.raw)
				if plusIsSpace {
					hasPlus = indexByteSlice(focus.raw, '+') >= 0
					hasSpace = indexByteSlice(focus.raw, ' ') >= 0
				}
			}
			var focusEnc StateEncodingMask
			var layers int
			if len(focus.raw) >= 16 || hasPct || hasEscOrAmp {
				focusEnc, layers = svecEncodingScanOpts(focus.raw, focusIsJSON, plusIsSpace && hasPlus && !hasSpace)
			}
			if w != nil && index >= 0 && index < len(w.views.fields) && int(w.views.fields[index].layers) > layers {
				layers = int(w.views.fields[index].layers)
			}
			if retainedFocus != nil {
				fv := PVec2x(retainedFocus.Vector)
				svecProjectFocusFromPVec2xContainerKnownPct(&v, &fv, focus.raw, focusEnc, layers, ghost, focusIsJSON, hasPct)
			} else {
				svecProjectFocusFromCapturedFacts(&v, focus, focusEnc, layers, ghost, focusIsJSON, hasPct)
			}
			if plusIsSpace && hasPlus && !hasSpace {
				queryPlusCleanProse = svecApplyQueryPlusProse(&v, focus.raw)
			}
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
			} else if focusSummary.hasVec && focusSummary.locIndex != uint8(svecLocIndex(LocPath)) {
				encComplex := max(focusSummary.vecURLEnc, max(focusSummary.vecNestEnc, max(focusSummary.vecUniEsc, focusSummary.vecPacker)))
				if focusSummary.vecMaxAtk >= .10 || focusSummary.vecQuote >= .30 ||
					encComplex >= .35 || v[DimSVecEvasionEncoding] >= .35 || out.alert || out.review {
					focusSuspicious = true
					v[DimSVecGenreProse] = focusSummary.vecGenre[0]
					v[DimSVecGenreCodeJS] = focusSummary.vecGenre[1]
					v[DimSVecGenreMarkupHTML] = focusSummary.vecGenre[2]
					v[DimSVecGenreCleanStructCfg] = focusSummary.vecGenre[3]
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
			v[DimSVecGenreProse] = c.s4GenreMax[0]
			v[DimSVecGenreCodeJS] = c.s4GenreMax[1]
			v[DimSVecGenreMarkupHTML] = c.s4GenreMax[2]
			v[DimSVecGenreCleanStructCfg] = c.s4GenreMax[3]
		}
		if queryPlusCleanProse && !out.alert && !out.review && v[DimSVecFocusQuoteImbalance] < .48 && v[DimSVecGenreProse] < .94 {
			v[DimSVecGenreProse] = .94
		}
	}
	c.focusSuspicious = focusSuspicious
	enc |= svecValueSlotsEncMask(w, c, focusIdx)
	if stats != nil {
		if stats.GhostBits != 0 {
			enc |= StateEncodingGhostBits
		}
		if hppGroups > 0 {
			enc |= StateEncodingHPPMerged
		}
		if stats.UnfoldedHeaders > 0 || stats.Smuggling != 0 ||
			stats.Issues&(HTTPChunkFraming|HTTPFramingConflict) != 0 {
			enc |= StateEncodingUnfoldedFraming
		}
	} else if hppGroups > 0 {
		enc |= StateEncodingHPPMerged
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
