//go:build minirehs_regions

package secvec

import (
	"bytes"
	"math"
	"math/bits"
	"strings"
	"sync"
	"unsafe"

	"github.com/yaklang/minirehs/ragel"
)

func unsafeStrBytes(s string) []byte {
	if len(s) == 0 {
		return nil
	}
	return unsafe.Slice(unsafe.StringData(s), len(s))
}

func hasNonFastScalarSyntax(raw []byte, st *ragel.StreamStats) bool {
	n := len(raw)
	if n == 0 || st == nil {
		return false
	}
	if (n == 1 && raw[0] == '*') || (n == 2 && ((raw[0] == '{' && raw[1] == '}') || (raw[0] == '[' && raw[1] == ']'))) {
		return false
	}
	if n >= 19 && n <= 35 && raw[4] == '-' && raw[7] == '-' && isStrictCleanISOTimestamp(raw) {
		return false
	}
	const fastScalarMask0 = (uint64(0x3ff) << '0') | (1 << '-') | (1 << '.')
	const fastScalarMask1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64))
	return (st.RawByteMask[0]&^fastScalarMask0) != 0 || (st.RawByteMask[1]&^fastScalarMask1) != 0 || (st.RawByteMask[2]|st.RawByteMask[3]) != 0
}

var (
	sparseStage0RejectOnce sync.Once
	sparseStage0RejectData [ragel.FlagWords]uint64
	sparsePostRejectOnce   sync.Once
	sparsePostRejectData   [ragel.FlagWords]uint64
)

func getSparsePostRejectFlags(e *payloadRulesEngine) *[ragel.FlagWords]uint64 {
	sparsePostRejectOnce.Do(func() {
		sparsePostRejectData = sparseTextRejectFlags(e)
	})
	return &sparsePostRejectData
}

func getSparseStage0RejectFlags(e *payloadRulesEngine) *[ragel.FlagWords]uint64 {
	sparseStage0RejectOnce.Do(func() {
		m := sparseTextRejectFlags(e)
		f := &e.flags
		for _, id := range [...]ragel.FlagID{
			f.javaSerMagic,
			f.templateRuntime, f.sliceProgram, f.nativeWord, f.nativeBinding,
		} {
			if id != 0 && id>>6 < ragel.FlagWords {
				m[id>>6] |= uint64(1) << (id & 63)
			}
		}
		sparseStage0RejectData = m
		if e.prog != nil {
			e.prog.SetZeroSignalRejectFlags(&sparseStage0RejectData)
		}
	})
	return &sparseStage0RejectData
}

func hasUpperASCII(raw []byte) bool {
	for _, c := range raw {
		if c >= 'A' && c <= 'Z' {
			return true
		}
	}
	return false
}

func isAlignedMixedCaseBase64Word(raw []byte) bool {
	n := len(raw)
	if n < 12 || n%4 == 1 {
		return false
	}
	hasU, hasL := false, false
	for i := 0; i < n; i++ {
		c := raw[i]
		if c >= 'A' && c <= 'Z' {
			hasU = true
		} else if c >= 'a' && c <= 'z' {
			hasL = true
		} else if !((c >= '0' && c <= '9') || c == '+' || c == '/' || c == '-' || c == '_' || c == '=') {
			return false
		}
	}
	return hasU && hasL
}

func hasNestedOrDensePercentEncoding(raw []byte) bool {
	n := len(raw)
	if n < 5 {
		return false
	}
	for i := 0; i+4 < n; i++ {
		if raw[i] != '%' {
			continue
		}
		if raw[i+1] == '2' && raw[i+2] == '5' && fastHexNibble(raw[i+3]) >= 0 && fastHexNibble(raw[i+4]) >= 0 {
			return true
		}
		if (raw[i+1] == 'u' || raw[i+1] == 'U') && i+5 < n &&
			fastHexNibble(raw[i+2]) >= 0 && fastHexNibble(raw[i+3]) >= 0 &&
			fastHexNibble(raw[i+4]) >= 0 && fastHexNibble(raw[i+5]) >= 0 {
			return true
		}
	}
	return false
}

func isProxyTrustHeaderName(name string) bool {
	switch name {
	case "x-forwarded-for", "x-real-ip", "cf-connecting-ip", "true-client-ip",
		"x-originating-ip", "x-client-ip", "forwarded", "x-forwarded-host",
		"x-original-url", "x-rewrite-url", "x-custom-ip-authorization":
		return true
	default:
		return false
	}
}

// canAttemptStage0ZeroSignal checks in strict O(1) before C99 enqueue whether
// region index is structurally eligible for trySkipPostC99ZeroSignal, preventing
// unbatched MaterializeCurrent rescans on LocPath / directive / literal regions.
func (w *HTTPRegionWorkspace) canAttemptStage0ZeroSignal(index int, raw []byte) bool {
	n := len(raw)
	if dl := w.decodeLimit(); dl > 0 && n > dl {
		return false
	}
	if n == 0 || n > 256 || w.structure != nil || w.budget.business != nil || w.budget.source != nil {
		return false
	}
	meta := &w.views.fields[index]
	f := w.frame.batch.slots[index]
	if (f.loc == LocPath && (meta.identifier || f.name == "_protocol" || f.name == "_uri_path" || !isCleanDotlessWireReqPath(w.frame.batch.wireIntegrity.reqPath))) ||
		(w.forceAllLamps && (f.loc == LocQuery || f.loc == LocBody)) ||
		meta.boundEvent || meta.eventCandidate {
		return false
	}
	if meta.broken || meta.conflict || meta.truncated || meta.overflow || meta.noTrack ||
		meta.dotQuote || meta.invalidEscapes != 0 || meta.terminalCommand || meta.copies != 0 || meta.literal ||
		meta.filename || meta.fileContent || meta.layoutEscapes != 0 {
		return false
	}
	if n >= 4 && hasMagicB64OrSerLead(raw) || (n >= 5 && bytes.IndexByte(raw, '%') >= 0 && hasNestedOrDensePercentEncoding(raw)) {
		return false
	}
	if f.loc == LocHeader && (f.name == "accept" || isProxyTrustHeaderName(f.name)) {
		return false
	}
	if meta.argument != 0 &&
		!(meta.argument == ragel.SyntaxJSON && !meta.identifier && (f.loc == LocCookie || f.loc == LocQuery || (f.loc == LocBody && (meta.container == httpJSON || meta.container == httpForm)))) &&
		!(meta.argument == ragel.SyntaxJavaScript && !meta.identifier && f.loc == LocCookie && n >= 6) &&
		!(meta.argument == ragel.SyntaxSQL && !meta.identifier && f.loc == LocCookie && n >= 6 && raw[0] >= '0' && raw[0] <= '9') {
		return false
	}
	if meta.identifier {
		return true
	}
	isCookiePair := meta.component == httpPair && f.loc == LocCookie && meta.argument == 0
	if meta.component != httpValueOnly && !isCookiePair {
		return false
	}
	if fastClassicalKeyMayChangeView(f.name) ||
		((f.loc == LocQuery || f.loc == LocBody) && (isDirectiveFieldName(f.name) || (len(f.name) >= 14 && hasBeanOrBracketPrototypePath(f.name)))) {
		return false
	}
	return true
}

func hasPrototypeBytesWitness(raw []byte, bw uint32, isNorm bool) bool {
	if len(raw) < 5 {
		return false
	}
	bit := ragel.WitnessProtoToken
	if isNorm {
		bit <<= ragel.WitnessNormShift
	}
	if (bw & bit) == 0 {
		return false
	}
	return hasPrototypeBytesFold(raw)
}

type zeroSignalAnchor struct {
	index int
	shape uint8
	fit   float32
	fast  bool
}

func (m *HTTPRegionRanker) compileZeroSignalFastTables() {
	m.zeroSignalFast = false
	m.safeBandMask = 0
	if len(m.trees) == 0 {
		m.zeroSignalFast = true
		m.emptyScore = 0
		m.maxDecimalScore = 0
		return
	}
	if len(m.bands) == 0 {
		return
	}
	for bi := 0; bi < len(m.bands) && bi < 16; bi++ {
		b := &m.bands[bi]
		if b.through < 0 || b.needsSpectrum {
			continue
		}
		badGuard := false
		for _, g := range b.guards {
			switch g.feature {
			case DimShannonEntropy, DimRepeatRunRatio, DimCaseFlipRate, DimTokenSwitchRate:
				badGuard = true
			case DimNumericPurity, DimPayloadLenLog:
				if g.upper < 1.0 {
					badGuard = true
				}
			}
			if badGuard {
				break
			}
		}
		if badGuard {
			continue
		}
		if b.grid != nil {
			exceeds := false
			for _, p := range b.grid.prob {
				if p >= minHTTPValueRank {
					exceeds = true
					break
				}
			}
			if exceeds {
				continue
			}
		} else if b.probability >= minHTTPValueRank {
			continue
		}
		m.safeBandMask |= uint16(1) << bi
	}
	if (m.safeBandMask & 1) == 0 {
		return
	}
	var zero PVec2x
	m.emptyScore = m.rank(zero[:88], 0)
	maxSc := m.emptyScore
	for n := 1; n <= maxPendingDecimal; n++ {
		var dec PVec2x
		dec[DimNumericPurity] = 1
		dec[DimPayloadLenLog] = scalarLenLog[n]
		sc := m.rank(dec[:88], 0)
		m.decimalScores[n] = sc
		if sc > maxSc {
			maxSc = sc
		}
	}
	if maxSc < minHTTPValueRank {
		m.maxDecimalScore = maxSc
		m.zeroSignalFast = true
	}
}

// ZeroSignalSkippedFields returns the number of certified zero-signal regions in the
// most recent HTTPRegionWorkspace scan that bypassed 88d PVec2x float projection and
// Top-K ranking via the v0.4.2 Sparse Active-Region fast-skip.
func (w *HTTPRegionWorkspace) ZeroSignalSkippedFields() int {
	if w == nil {
		return 0
	}
	return w.zeroSignalSkipped
}

// ZeroSignalSkippedBytes returns the raw byte volume of certified zero-signal regions
// skipped without 88d PVec2x float projection in the most recent scan.
func (w *HTTPRegionWorkspace) ZeroSignalSkippedBytes() int {
	if w == nil {
		return 0
	}
	return w.zeroSignalBytes
}

func (m *HTTPRegionRanker) mayExceedZeroSignalBand0(st *ragel.StreamStats) bool {
	if m == nil || len(m.bands) == 0 || st == nil || st.BytesTotal <= 0 {
		return false
	}
	inv := 1 / float32(st.BytesTotal)
	symDensity := float32(st.Symbols) * inv
	if st.HasDecoded && st.NormLen > 0 {
		if normSym := float32(st.NormSymbols) / float32(st.NormLen); normSym > symDensity {
			symDensity = normSym
		}
	}
	bandIdx := -1
	for i := range m.bands {
		if symDensity <= m.bands[i].through {
			bandIdx = i
			break
		}
	}
	if bandIdx < 0 || bandIdx >= 16 || (m.safeBandMask&(uint16(1)<<bandIdx)) == 0 {
		return true
	}
	for _, g := range m.bands[bandIdx].guards {
		var val float32
		switch g.feature {
		case DimSymbolDensity:
			val = symDensity
		case DimSymbolRichness:
			val = float32(st.DistinctSyms) / 16
			if st.HasDecoded {
				normRich := float32(bits.OnesCount64(st.NormByteMask[0]&0xFC00FFFFFFFF0000)+bits.OnesCount64(st.NormByteMask[1]&0x7800000178000001)) / 16
				if normRich > val {
					val = normRich
				}
			}
		case DimURLEncodeDensity:
			val = float32(st.URLEncBytes) * inv
		case DimEscapeDensity:
			val = float32(st.URLEncBytes+st.Backslashes*2) * inv
		case DimQuoteImbalance:
			if st.LexUnclosedQuote {
				val = 1
			}
		case DimBracketNesting:
			if st.RawMaxBracketNest > 0 || st.RawBracketImb > 0 {
				val = float32(st.RawMaxBracketNest+st.RawBracketImb) / 8
			}
			if st.HasDecoded && (st.NormByteMask[0]&(1<<'('|1<<')') != 0 || st.NormByteMask[1]&(1<<('['-64)|1<<(']'-64)|1<<('{'-64)|1<<('}'-64)) != 0) {
				return true
			}
		case DimCaseFlipRate:
			if st.AlphaAdj > 0 {
				val = float32(st.CaseFlips) / float32(st.AlphaAdj)
			}
		case DimTokenSwitchRate:
			if st.BytesTotal > 1 {
				val = float32(st.TokenSwitches) / float32(st.BytesTotal-1)
			}
		default:
			continue
		}
		if !(val <= g.upper) {
			return true
		}
	}
	return false
}

func zeroSignalLenAndEnt(rawLen int) (lenLog, ent float32) {
	if rawLen <= 0 {
		return 0, 0
	}
	if rawLen < len(scalarLenLog) {
		lenLog = scalarLenLog[rawLen]
	} else {
		lenLog = float32(clamp01(math.Log1p(float64(rawLen)) / math.Log1p(4096)))
	}
	if rawLen > 1 {
		ent = min(float32(0.50), 0.42*lenLog)
	}
	return lenLog, ent
}

func (w *HTTPRegionWorkspace) computeSparseActiveEligible(cfg HTTPRegionConfig, global bool) bool {
	if !global || (!w.context.screen && !cfg.SparseActive) || cfg.DisableSparseActive ||
		cfg.Selection == (ragel.RegionSelection{}) ||
		cfg.Selection.ExpandAt < minHTTPValueRank || cfg.Selection.ExpandAt > 1 ||
		cfg.Selection.MinK > 2 ||
		(cfg.Selection.MinK > 0 && cfg.Selection.MinK == cfg.Selection.MaxK) ||
		cfg.Model != nil || cfg.Ranker == nil || !cfg.Ranker.zeroSignalFast {
		return false
	}
	if w.semantic != nil || cfg.Refocus ||
		w.audit.contentMin() != 0 ||
		(w.context.telemetry.active && w.context.builder == nil) || w.context.securityReport.active ||
		(w.values.active && !w.values.filtering) ||
		reuseNeutralValues || reuseHTTPValues {
		return false
	}
	return true
}

func (w *HTTPRegionWorkspace) skipZeroSignalIdentifier(index, rawLen int) {
	if w.structure != nil {
		w.views.fields[index].fastScalar = true
	}
	w.totals.identifiers++
	w.totals.identifierBytes += rawLen
	w.views.fields[index].shape = uint8(DimAlphaIdentPurity + 1)
	w.views.fields[index].fit = 1
	w.views.fields[index].risk = 0
	if w.budget.business != nil {
		var zv PVec2x
		w.business.field(w, index, &zv, nil)
	}
	if w.trace != nil || w.wireTrace != nil {
		w.traceField(index, .01, 0)
	}
	w.zeroSignalSkipped++
	w.zeroSignalBytes += rawLen
}

func (w *HTTPRegionWorkspace) skipZeroSignalValue(index, rawLen int, loc ParamLocation, name string, shape uint8, fit float32, _ bool) {
	w.skipZeroSignalValueStats(index, rawLen, loc, name, shape, fit, nil)
}

func (w *HTTPRegionWorkspace) projectObserverZeroSignalVec(index int, shape uint8, fit float32, st *ragel.StreamStats, bv *PVec2x, pending *pendingSpectrum) (*ragel.StreamStats, ragel.SyntaxWindow, bool) {
	raw := w.frame.batch.rawSlices[index]
	rawLen := len(raw)
	if st != nil {
		if st.ZeroSignalCertified {
			_ = w.scanner.MaterializeCurrent(raw, w.embed.sc)
			st = &w.embed.sc.Stats
		}
		if !w.projectScannedToken(raw, bv, pending) {
			var summary segmentSummary
			sp := SegmentSpan{Start: 0, End: rawLen, Kind: SegKindPlain}
			summarizePreScannedSegment(w.engine, &w.embed, raw, sp, 0, &summary)
			fullProjection.projectScannedSegment(w.engine, &w.embed, raw, raw, sp, SensitivityBalanced, st.LexUnclosedQuote, st.LexBracketImb, false, false, &summary, bv, pending)
			finalizeSingleSegmentGenre(bv, &summary, SensitivityBalanced)
		}
		var win ragel.SyntaxWindow
		if w.collectWindows {
			win = st.SyntaxWindow
		}
		return st, win, false
	}
	if rawLen == 0 {
		return nil, ragel.SyntaxWindow{}, false
	}
	fm := &w.views.fields[index]
	if fm.literal {
		if (rawLen == 4 && (string(raw) == "true" || string(raw) == "null")) || (rawLen == 5 && string(raw) == "false") {
			projectScalarCandidate(raw, cleanIdent, bv, pending)
			return nil, ragel.SyntaxWindow{}, false
		}
		if rawLen <= maxPendingDecimal && isStrictCleanNumericScalar(raw) {
			if rawLen <= 4 && projectDecimal(raw, bv) {
				return nil, ragel.SyntaxWindow{}, true
			}
			projectScalarCandidate(raw, cleanNumber, bv, pending)
			return nil, ragel.SyntaxWindow{}, raw[0] >= '0' && raw[0] <= '9'
		}
	}
	switch {
	case rawLen <= 4 && projectDecimal(raw, bv):
		return nil, ragel.SyntaxWindow{}, true
	case rawLen <= maxPendingDecimal && isStrictCleanNumericScalar(raw):
		projectScalarCandidate(raw, cleanNumber, bv, pending)
		return nil, ragel.SyntaxWindow{}, raw[0] >= '0' && raw[0] <= '9'
	case rawLen <= maxPendingScalar && isStrictCleanUUIDOrHex(raw) && !hasACEDPrefix(raw):
		projectScalarCandidate(raw, cleanHex, bv, pending)
		return nil, ragel.SyntaxWindow{}, false
	case rawLen <= 23 && isStrictCleanAlphaIdent(raw, w.engine):
		projectScalarCandidate(raw, cleanIdent, bv, pending)
		return nil, ragel.SyntaxWindow{}, false
	}
	extendedFast := !disableExtendedFastScalar && w.context.screen &&
		(!w.values.active || w.values.filtering) &&
		w.semantic == nil &&
		w.audit.contentMin() == 0 &&
		!w.context.securityReport.active &&
		!w.context.telemetry.active &&
		w.context.builder == nil &&
		w.context.route == nil
	if extendedFast && (rawLen == 2 && (raw[0] == '{' && raw[1] == '}' || raw[0] == '[' && raw[1] == ']')) || (extendedFast && rawLen == 1 && raw[0] == '*') {
		if entry, ok := w.lookupHTTPConstContainer(index, raw); ok {
			*bv = entry.prefix
			var win ragel.SyntaxWindow
			if w.collectWindows {
				win = entry.window
			}
			return nil, win, false
		}
	}
	if extendedFast && w.frame.batch.slots[index].loc == LocHeader {
		if entry, ok := w.lookupHTTPConstHeader(index, raw, true); ok {
			*bv = entry.prefix
			var win ragel.SyntaxWindow
			if w.collectWindows {
				win = entry.window
			}
			return nil, win, false
		}
	}
	if extendedFast {
		if fastKind, ok := w.isStrictCleanHTTPFastScalar(index, raw, true); ok {
			projectHTTPScalarCandidate(raw, fastKind, bv, pending)
			var win ragel.SyntaxWindow
			if w.collectWindows {
				win = httpScalarSyntaxWindow(raw, bv[DimSymbolDensity] != 0)
			}
			return nil, win, false
		}
	}
	if shape > 0 {
		bv[shape-1] = fit
	}
	bv[DimPayloadLenLog], bv[DimShannonEntropy] = zeroSignalLenAndEnt(rawLen)
	return nil, ragel.SyntaxWindow{}, false
}

func (w *HTTPRegionWorkspace) sparseDropsZeroSignalTopK() bool {
	sel := w.selection
	return w.sparseActive && sel.ExpandAt >= minHTTPValueRank && sel.MinK <= 2 && !(sel.MinK > 0 && sel.MinK == sel.MaxK)
}

func (w *HTTPRegionWorkspace) skipZeroSignalValueStats(index, rawLen int, loc ParamLocation, name string, shape uint8, fit float32, st *ragel.StreamStats) {
	if st == nil && w.structure != nil {
		w.views.fields[index].fastScalar = true
	}
	w.totals.observeShape(&w.views, index, loc, name, shape, fit, 0)
	if w.collectGlobal {
		if shape > 0 && shape <= 6 {
			idx := shape - 1
			if fit > w.zeroSigPeaks[idx] {
				w.zeroSigPeaks[idx] = fit
			}
			w.zeroSigSums[idx] += fit
		}
		lenLog, ent := zeroSignalLenAndEnt(rawLen)
		if lenLog > w.zeroSigPeaks[DimPayloadLenLog] {
			w.zeroSigPeaks[DimPayloadLenLog] = lenLog
		}
		if ent > w.zeroSigPeaks[DimShannonEntropy] {
			w.zeroSigPeaks[DimShannonEntropy] = ent
		}
		w.zeroSigSums[6] += lenLog
		w.zeroSigSums[7] += ent
	}
	w.zeroSignalValues++
	w.zeroSignalSkipped++
	w.zeroSignalBytes += rawLen
	needProbe := w.probe != nil && w.collectGlobal && !w.probe.isSparse(w.sparseActive)
	var score float32
	if w.context.builder != nil || w.context.route != nil || w.budget.business != nil || index < w.sampling.active || needProbe || w.trace != nil || w.wireTrace != nil {
		var bv PVec2x
		var win ragel.SyntaxWindow
		var isDec bool
		var projection pendingSpectrum
		var pending *pendingSpectrum
		if st == nil && rawLen > 0 {
			projection.lazyRaw = w.frame.batch.rawSlices[index]
			pending = &projection
		}
		st, win, isDec = w.projectObserverZeroSignalVec(index, shape, fit, st, &bv, pending)
		if w.context.builder != nil || w.context.route != nil {
			w.context.fieldAt(index, w.frame.batch.slots[index], &w.views.fields[index], &bv, 0, st)
		}
		if w.budget.business != nil {
			w.business.field(w, index, &bv, st)
		}
		if index < w.sampling.active {
			w.sampling.retain(w, index, &bv, st, -1, false)
		}
		baseScore := httpRegionScore(&bv, 0)
		score = baseScore
		if needProbe && w.probe.useDense {
			if isDec {
				w.probe.denseGlobal.observeDecimal(&bv)
			} else {
				w.probe.denseGlobal.observeSelected(&bv, loc, 0, baseScore, win, nil)
			}
		}
		if r := w.ranker; r != nil && len(r.trees) != 0 {
			if pending == nil || pending.n == 0 {
				score = r.rank(bv[:88], score)
			} else if p, ok := r.tryBandRank(bv[:88], true); ok {
				score = regionPriority(p, score)
			} else {
				if !r.canDeferSpectrum(bv[:88]) {
					pending.finish(&bv, st)
				}
				score = regionPriority(r.fullProbability(bv[:88]), score)
			}
		}
		if needProbe {
			if pending != nil && pending.n != 0 {
				pending.finish(&bv, st)
			}
			probeMeta := w.views.fields[index]
			if st != nil {
				probeMeta.capture(w.embed.sc)
			}
			probeMeta.shape, probeMeta.fit = fieldShape(&bv)
			w.probe.offer(index, score, 0, rawLen, &probeMeta, &bv, win)
		}
	}
	if w.trace != nil || w.wireTrace != nil {
		w.traceField(index, score, 0)
		if st != nil && w.trace != nil {
			w.trace[index].InferredPlus = st.QueryPlusDecoded
			w.trace[index].NormalizedBytes = st.NormLen
		}
	}
}

// hasPrototypeBytesFold checks prototype/class-loader pollution substrings without heap allocation.
func hasPrototypeBytesFold(raw []byte) bool {
	n := len(raw)
	if n < 5 {
		return false
	}
	if bytes.IndexByte(raw, '[') >= 0 || bytes.IndexByte(raw, ']') >= 0 {
		return true
	}
	for _, kw := range [...]string{"__proto__", "prototype", "constructor", "classloader", "class."} {
		if n >= len(kw) && hasToken(raw, kw) {
			return true
		}
	}
	return false
}

func isCleanDotlessWireReqPath(reqPath []byte) bool {
	n := len(reqPath)
	if n < 1 || n > 512 || reqPath[0] != '/' {
		return false
	}
	prevSlash := false
	for i := 0; i < n; i++ {
		c := reqPath[i]
		if c == '/' {
			if prevSlash {
				return false
			}
			prevSlash = true
			continue
		}
		prevSlash = false
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func fastClassicalKeyMayChangeView(name string) bool {
	n := len(name)
	if n < 5 {
		return false
	}
	last := name[n-1] | 0x20
	if n < 9 && last != 'e' && last != 's' {
		return false
	}
	return classicalKeyMayChangeView(name)
}

func isStrictCleanFloatLiteral(raw []byte) bool {
	n := len(raw)
	if n < 3 || n > 20 {
		return false
	}
	i := 0
	if raw[0] == '-' {
		i = 1
	}
	if i >= n || raw[i] < '0' || raw[i] > '9' {
		return false
	}
	sawDot := false
	fracDigits := 0
	for ; i < n; i++ {
		c := raw[i]
		if c >= '0' && c <= '9' {
			if sawDot {
				fracDigits++
			}
			continue
		}
		if c == '.' && !sawDot {
			sawDot = true
			continue
		}
		return false
	}
	return sawDot && fracDigits >= 1 && fracDigits <= 8
}

func isFastZeroSignalIdentifier(loc ParamLocation, raw []byte) bool {
	n := len(raw)
	if n == 0 || n > 64 {
		return false
	}
	if loc == LocPath && n >= 8 {
		return false
	}
	hasDot := false
	hasUnder := false
	for i := 0; i < n; i++ {
		c := raw[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' {
			continue
		}
		if c == '_' {
			hasUnder = true
			continue
		}
		if c == '.' && loc != LocPath && i > 0 && i+1 < n && raw[i-1] != '.' {
			hasDot = true
			continue
		}
		return false
	}
	if n >= 5 && (hasDot || hasUnder || (raw[0]|32) == 'c' || (raw[0]|32) == 'p') {
		if hasPrototypeBytesFold(raw) {
			return false
		}
	}
	return true
}

// cookiePassesEncodedScalarGuardFast checks in strict O(1) that raw/view cannot trigger
// encodedScalar without executing O(N) base64/hex decoding inside Post-C99 fast skip.
func isStrictCleanEmailAddr(view []byte, vm *[4]uint64) bool {
	const emailAllowed0 = (uint64(0x3ff) << '0') | (1 << '+') | (1 << '-') | (1 << '.')
	const emailAllowed1 = (uint64(1) << ('@' - 64)) | (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64))
	if (vm[0]&^emailAllowed0) != 0 || (vm[1]&^emailAllowed1) != 0 || (vm[2]|vm[3]) != 0 {
		return false
	}
	at := bytes.IndexByte(view, '@')
	if at <= 0 || at >= len(view)-3 || bytes.IndexByte(view[at+1:], '@') >= 0 {
		return false
	}
	if view[0] == '.' || view[0] == '-' || view[0] == '+' || view[at-1] == '.' || view[at+1] == '.' || view[at+1] == '-' || view[len(view)-1] == '.' || view[len(view)-1] == '-' {
		return false
	}
	lastDot := -1
	for i := at + 1; i < len(view); i++ {
		c := view[i]
		if c == '+' || c == '_' {
			return false
		}
		if c == '.' {
			if view[i-1] == '.' {
				return false
			}
			lastDot = i
		}
	}
	if lastDot < at+2 || len(view)-1-lastDot < 2 || len(view)-1-lastDot > 12 {
		return false
	}
	tld := view[lastDot+1:]
	for _, c := range tld {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
			return false
		}
	}
	return !isExecExt(tld) && !eqFoldASCII(tld, "local") && !eqFoldASCII(tld, "localhost") && !eqFoldASCII(tld, "internal")
}

func cookiePassesEncodedScalarGuardFast(loc ParamLocation, raw, view []byte, rm, vm *[4]uint64) bool {
	if (maskHas(rm, '+') && operandStarts(raw, "+A")) ||
		(maskHas(rm, '%') && sliceHasPrefixASCII(raw, "%2b")) ||
		(len(view) != len(raw) && maskHas(vm, '+') && operandStarts(view, "+A")) {
		return false
	}
	if mayBeEncodedScalarMask(raw, rm) {
		if (loc == LocQuery || loc == LocBody) && len(raw) >= 8 &&
			(hasMixedNonHexBase64(raw) || hexTransferSize(len(raw), raw[0])) {
			return false
		}
		if encodedScalar(raw).family != "" {
			return false
		}
	}
	if len(view) != len(raw) && mayBeEncodedScalarMask(view, vm) {
		if (loc == LocQuery || loc == LocBody) && len(view) >= 8 &&
			(hasMixedNonHexBase64(view) || hexTransferSize(len(view), view[0])) {
			return false
		}
		if encodedScalar(view).family != "" {
			return false
		}
	}
	return true
}

func (w *HTTPRegionWorkspace) isCleanZeroSignalHTTPSURLFast(f httpParamRef, view []byte, vm *[4]uint64) bool {
	if len(view) < 12 || len(view) > 4096 || !bytes.HasPrefix(view, []byte("https://")) {
		return false
	}
	if routingKey(unsafeStrBytes(f.name)) || dispatchRequestPath(w.frame.batch.wireIntegrity.reqPath) {
		return false
	}
	return isStrictCleanPublicHTTPURLSafeQueryPct(view, vm)
}

func isStrictCleanETagHeader(raw []byte, rm *[4]uint64) bool {
	n := len(raw)
	if n < 3 || n > 128 || raw[n-1] != '"' {
		return false
	}
	start := 0
	if n >= 5 && raw[0] == 'W' && raw[1] == '/' && raw[2] == '"' {
		start = 3
	} else if raw[0] == '"' {
		start = 1
	} else {
		return false
	}
	const etagAllowed0 = (uint64(0x3ff) << '0') | (1 << '+') | (1 << '-') | (1 << '.') | (1 << '/') | (1 << ':') | (1 << '=') | (1 << '"')
	const etagAllowed1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64))
	if (rm[0]&^etagAllowed0) != 0 || (rm[1]&^etagAllowed1) != 0 || (rm[2]|rm[3]) != 0 {
		return false
	}
	for i := start; i < n-1; i++ {
		if raw[i] == '"' || (raw[i] == '.' && raw[i-1] == '.') {
			return false
		}
	}
	return true
}

func isStrictCleanSecCHUAAny(raw []byte, rm *[4]uint64) bool {
	if len(raw) == 2 && ((raw[0] == '"' && raw[1] == '"') || (raw[0] == '?' && (raw[1] == '0' || raw[1] == '1'))) {
		return true
	}
	return isStrictCleanSecCHUA(raw, rm)
}

func isStrictCleanStandardHeaderPreC99(name string, raw []byte) bool {
	if len(raw) == 0 || len(raw) > 256 {
		return false
	}
	switch name {
	case "accept-encoding", "cache-control", "pragma", "connection", "te",
		"content-type",
		"date", "if-modified-since", "expires", "last-modified", "etag", "if-none-match":
		rm := computeBytePresenceMask(raw)
		return isStrictCleanStandardHeader(name, raw, &rm)
	default:
		return false
	}
}

// trySkipPreC99ZeroSignal performs zero-allocation pre-C99 skips on certified clean
// literals, identifiers, headers, and fast scalars without defer closures or 128d projection.
func (w *HTTPRegionWorkspace) trySkipPreC99ZeroSignal(index int, raw []byte, allowRecurringHdr bool) bool {
	fm := &w.views.fields[index]
	f := w.frame.batch.slots[index]
	n := len(raw)
	dl := w.decodeLimit()
	withinDecode := dl <= 0 || n <= dl
	if fm.broken || fm.conflict || fm.truncated || fm.overflow || fm.noTrack ||
		fm.dotQuote || fm.invalidEscapes != 0 || fm.terminalCommand ||
		(fm.argument != 0 && !(fm.argument == ragel.SyntaxJSON && !fm.identifier && f.loc == LocBody && fm.container == httpJSON)) {
		return false
	}
	if fm.literal {
		if w.structure == nil && w.context.builder == nil && w.context.route == nil &&
			!fm.identifier && f.loc == LocBody && fm.container == httpJSON && fm.component == httpValueOnly {
			if (n == 4 && (string(raw) == "true" || string(raw) == "null")) || (n == 5 && string(raw) == "false") {
				w.skipZeroSignalValue(index, n, f.loc, f.name, uint8(DimAlphaIdentPurity+1), 1, false)
				return true
			}
			if (n > 0 && n <= maxPendingDecimal && isStrictCleanNumericScalar(raw)) || isStrictCleanFloatLiteral(raw) {
				w.skipZeroSignalValue(index, n, f.loc, f.name, uint8(DimNumericPurity+1), 1, n <= maxPendingDecimal)
				return true
			}
		}
		return false
	}
	extendedFast := !disableExtendedFastScalar && w.context.screen &&
		(!w.values.active || w.values.filtering) &&
		w.structure == nil &&
		w.semantic == nil &&
		w.audit.contentMin() == 0 &&
		!w.context.securityReport.active &&
		!w.context.telemetry.active &&
		w.context.builder == nil &&
		w.context.route == nil
	if fm.identifier {
		if n == 0 || (withinDecode && w.structure == nil && isFastZeroSignalIdentifier(f.loc, raw)) || (n <= 23 && isStrictCleanAlphaIdent(raw, w.engine)) {
			w.skipZeroSignalIdentifier(index, n)
			return true
		}
		if extendedFast && withinDecode && n <= maxHTTPFastScalarBytes {
			if _, ok := w.isStrictCleanHTTPFastScalar(index, raw, allowRecurringHdr); ok {
				w.skipZeroSignalIdentifier(index, n)
				return true
			}
		}
		return false
	}
	if fm.component != httpValueOnly || fm.filename || fm.fileContent {
		return false
	}
	if w.forceAllLamps && (f.loc == LocQuery || f.loc == LocBody) {
		return false
	}
	if n == 0 {
		w.skipZeroSignalValue(index, 0, f.loc, f.name, 0, 0, true)
		return true
	}
	if f.loc == LocPath {
		if n <= maxPendingDecimal && isStrictCleanNumericScalar(raw) && raw[0] >= '0' && raw[0] <= '9' {
			w.skipZeroSignalValue(index, n, f.loc, f.name, uint8(DimNumericPurity+1), 1, true)
			return true
		}
		if w.context.builder == nil && w.context.route == nil &&
			f.name != "_protocol" && f.name != "_uri_path" && !fastClassicalKeyMayChangeView(f.name) &&
			isCleanDotlessWireReqPath(w.frame.batch.wireIntegrity.reqPath) {
			if !disableExtendedFastScalar && n <= maxPendingScalar && isStrictCleanUUIDOrHex(raw) && !hasACEDPrefix(raw) &&
				!(n >= 8 && (mayBeCleanEncodedScalar(raw) || peelURLPathBase64(raw) != 0)) {
				w.skipZeroSignalValue(index, n, f.loc, f.name, uint8(DimHashLike+1), 1, true)
				return true
			}
			if n <= 23 && isStrictCleanAlphaIdent(raw, w.engine) &&
				!(n >= 8 && (mayBeCleanEncodedScalar(raw) || peelURLPathBase64(raw) != 0)) {
				w.skipZeroSignalValue(index, n, f.loc, f.name, uint8(DimAlphaIdentPurity+1), 1, true)
				return true
			}
		}
		return false
	}
	beanProtoName := (f.loc == LocQuery || f.loc == LocBody) && len(f.name) >= 14 && hasBeanOrBracketPrototypePath(f.name)
	if !beanProtoName && n <= maxPendingDecimal && isStrictCleanNumericScalar(raw) &&
		((w.context.builder == nil && w.context.route == nil) || raw[0] >= '0' && raw[0] <= '9') {
		w.skipZeroSignalValue(index, n, f.loc, f.name, uint8(DimNumericPurity+1), 1, true)
		return true
	}
	if !beanProtoName && w.context.builder == nil && w.context.route == nil &&
		n <= maxPendingScalar && isStrictCleanUUIDOrHex(raw) && !hasACEDPrefix(raw) &&
		!(n >= 8 && mayBeCleanEncodedScalar(raw)) &&
		!((f.loc == LocQuery || f.loc == LocBody) && hexTransferSize(n, raw[0])) {
		w.skipZeroSignalValue(index, n, f.loc, f.name, uint8(DimHashLike+1), 1, true)
		return true
	}
	keyMayChange := fastClassicalKeyMayChangeView(f.name)
	if n <= 23 && !keyMayChange && isStrictCleanAlphaIdent(raw, w.engine) &&
		((w.context.builder == nil && w.context.route == nil) || !bytes.ContainsAny(raw, "_-0123456789")) &&
		!(n >= 8 && mayBeCleanEncodedScalar(raw)) &&
		!((f.loc == LocQuery || f.loc == LocBody) && n >= 8 && (hasUpperASCII(raw) || hasMixedNonHexBase64(raw) || isAlignedMixedCaseBase64Word(raw) || hexTransferSize(n, raw[0]))) {
		w.skipZeroSignalValue(index, n, f.loc, f.name, uint8(DimAlphaIdentPurity+1), 1, true)
		return true
	}
	if extendedFast && withinDecode {
		if (n == 2 && (raw[0] == '{' && raw[1] == '}' || raw[0] == '[' && raw[1] == ']')) || (n == 1 && raw[0] == '*') {
			if _, ok := w.lookupHTTPConstContainer(index, raw); ok {
				w.skipZeroSignalValue(index, n, f.loc, f.name, uint8(DimStructuredLike+1), 0.9, false)
				return true
			}
		}
		if n >= 19 && n <= 35 && raw[4] == '-' && raw[7] == '-' && !keyMayChange && isStrictCleanISOTimestamp(raw) {
			w.skipZeroSignalValue(index, n, f.loc, f.name, uint8(DimURIPathLike+1), 0.9, false)
			return true
		}
	}
	if f.loc == LocHeader && w.structure == nil && withinDecode && !isProxyTrustHeaderName(f.name) {
		if f.name == "referer" && w.context.active && w.context.screen &&
			(bytes.HasPrefix(raw, []byte("https://")) || bytes.HasPrefix(raw, []byte("http://"))) {
			w.context.page = true
		}
		if extendedFast {
			if _, ok := w.lookupHTTPConstHeader(index, raw, allowRecurringHdr); ok {
				w.skipZeroSignalValue(index, n, f.loc, f.name, uint8(DimAlphaIdentPurity+1), 0.22, true)
				return true
			}
		}
		if extendedFast && !keyMayChange && n <= 2047 {
			if isStrictCleanStandardHeaderPreC99(f.name, raw) {
				shape, fit := uint8(DimAlphaIdentPurity+1), float32(0.22)
				if bytes.IndexByte(raw, ' ') >= 0 {
					shape, fit = uint8(DimNaturalTextLike+1), 0.80
				}
				w.skipZeroSignalValue(index, n, f.loc, f.name, shape, fit, false)
				return true
			}
		}
	}
	if extendedFast && !keyMayChange && n <= maxHTTPFastScalarBytes && n <= w.decodeLimit() &&
		!((f.loc == LocQuery || f.loc == LocBody) && n >= 8 && (hasUpperASCII(raw) || mayBeCleanEncodedScalar(raw) || hasMixedNonHexBase64(raw) || isAlignedMixedCaseBase64Word(raw) || hexTransferSize(n, raw[0]))) {
		if fastKind, ok := w.isStrictCleanHTTPFastScalar(index, raw, allowRecurringHdr); ok {
			shape, fit := uint8(DimAlphaIdentPurity+1), float32(0.24)
			switch fastKind {
			case cleanNumber:
				shape, fit = uint8(DimNumericPurity+1), 1
			case cleanHex:
				shape, fit = uint8(DimHashLike+1), 1
			case cleanIdent:
				fit = 1
				if bytes.ContainsAny(raw, "_-0123456789") {
					fit = 0.32
				}
				shape = uint8(DimAlphaIdentPurity + 1)
			case cleanTimestamp:
				shape, fit = uint8(DimURIPathLike+1), 0.9
			}
			w.skipZeroSignalValue(index, n, f.loc, f.name, shape, fit, false)
			return true
		}
	}
	return false
}

func sparseThreatSlotMask(f *payloadSlotIDs) (out [ragel.MaxSlots / 64]uint64) {
	for _, id := range [...]ragel.SlotID{
		f.arithProbeScore, f.displayBalance, f.displayAngles, f.linkedOrdinal, f.indentedAssert,
	} {
		if id < ragel.MaxSlots {
			out[id>>6] |= 1 << (id & 63)
		}
	}
	return
}

func sparseFieldEffects(eng *payloadRulesEngine, sc *ragel.Scratch, tr ragel.TrackKind) (shape, full bool) {
	if sc.ZeroTrackEffects() {
		return false, false
	}
	threatSlots := sparseThreatSlotMask(&eng.slots)
	shape, hasSlot, chains := sc.TrackEffects(tr, &eng.wordReject, &threatSlots)
	if hasSlot {
		return false, true
	}
	n := eng.prog.NumChains()
	if n <= 64 {
		return shape, chains != 0
	}
	return shape, hasAnyChainActivity(sc, n, tr == ragel.TrackDecoded, false)
}

func sparseTextRejectFlags(e *payloadRulesEngine) [ragel.FlagWords]uint64 {
	m := e.primitiveFlags
	for i := range m {
		m[i] |= e.corroboratedFlags[i]
	}
	f := &e.flags
	for _, id := range [...]ragel.FlagID{
		f.callbackEndpoint, f.unclosedDoubleBrace, f.interruptedClause,
		f.httpExecutable, f.headerTransition, f.sqlCommentDash,
		f.doubleDash, f.trimSufDoubleDash, f.openAPIBad, f.systemdBad,
		f.fuzztagBadInside, f.relPathInvalid, f.promptImperativeTok,
		f.vulnAssessProbe, f.hardSSTIStandalone, f.doubleBraceOpen,
		f.nonPropDoubleBrace, f.templateProduct, f.templateFolded,
		f.templateOperand, f.containerCLICmd, f.startsMarkupEsc,
		f.dangerSchemeWithHost, f.httpTripleSlash, f.encodedPredicate,
	} {
		if id != 0 {
			m[id>>6] |= 1 << (id & 63)
		}
	}
	if f.urlAuthCue != 0 {
		m[f.urlAuthCue>>6] &^= 1 << (f.urlAuthCue & 63)
	}
	return m
}

func (w *HTTPRegionWorkspace) isPostC99MorphCleanNoExecBool(sc *ragel.Scratch) bool {
	_, _, ok := w.isPostC99MorphCleanNoExec(sc)
	return ok
}

// isPostC99MorphCleanNoExec certifies in O(1) that the single-pass C99 scan fired zero
// attack chains, zero primitive/textReject flags, zero threat slots, zero URL authority registers,
// zero Base64 chains/serialization magic, and zero executable/template/header-transition flags.
func (w *HTTPRegionWorkspace) isPostC99MorphCleanNoExec(sc *ragel.Scratch) (rawShape, decShape, ok bool) {
	e := w.engine
	st := &sc.Stats
	if st.B64Len > 0 {
		if sc.TrackActiveChainMask(ragel.TrackBase64) != 0 || sc.TrackHasFlag(ragel.TrackBase64, e.flags.javaSerMagic) {
			return false, false, false
		}
	}
	if sc.ZeroTrackEffects() {
		return false, false, true
	}
	reject := getSparsePostRejectFlags(e)
	var full bool
	rawShape, full = sparseFieldEffects(e, sc, ragel.TrackRaw)
	if full || (rawShape && sc.TrackHasAnyFlag(ragel.TrackRaw, reject)) {
		return false, false, false
	}
	activeTr := ragel.TrackRaw
	if st.HasDecoded {
		decShape, full = sparseFieldEffects(e, sc, ragel.TrackDecoded)
		if full || (decShape && sc.TrackHasAnyFlag(ragel.TrackDecoded, reject)) {
			return false, false, false
		}
		activeTr = ragel.TrackDecoded
	}
	if rawShape || decShape {
		if e.urlRegisterActive(sc, ragel.TrackRaw) || (st.HasDecoded && e.urlRegisterActive(sc, ragel.TrackDecoded)) {
			return false, false, false
		}
	}
	if sc.TrackHasFlag(activeTr, e.flags.httpExecutable) ||
		sc.HasFlag(e.flags.headerTransition) ||
		sc.HasFlag(e.flags.templateRuntime) ||
		sc.HasFlag(e.flags.sliceProgram) ||
		sc.HasFlag(e.flags.nativeWord) ||
		sc.HasFlag(e.flags.nativeBinding) ||
		sc.TrackReg(ragel.TrackRaw, e.regs.scalarLaunch) != 0 ||
		(st.HasDecoded && sc.TrackReg(ragel.TrackDecoded, e.regs.scalarLaunch) != 0) {
		return false, false, false
	}
	if sc.TrackReg(ragel.TrackRaw, e.regs.activeMarkup) != 0 ||
		sc.TrackReg(ragel.TrackRaw, e.regs.attributeEnd) != 0 ||
		(st.HasDecoded && sc.TrackReg(ragel.TrackDecoded, e.regs.attributeEnd) != 0) {
		return false, false, false
	}
	return rawShape, decShape, true
}

func (w *HTTPRegionWorkspace) trySkipSharedPostC99ZeroSignalRun(first int, copies uint8, sc *ragel.Scratch) bool {
	m := &w.views.fields[first]
	total := int(copies) + 1 + int(m.extraCopies)
	// First check the head without mutating state unless all copies in the run also qualify,
	// or commit per-copy directly if every slot in the shared run has a clean field name.
	for j := first; j < first+total; j++ {
		fj := w.frame.batch.slots[j]
		mj := &w.views.fields[j]
		if mj.broken || mj.conflict || mj.truncated || mj.overflow || mj.noTrack ||
			mj.dotQuote || mj.invalidEscapes != 0 || mj.terminalCommand || mj.literal ||
			mj.filename || mj.fileContent || mj.component != httpValueOnly {
			return false
		}
		if fastClassicalKeyMayChangeView(fj.name) ||
			((fj.loc == LocQuery || fj.loc == LocBody) && (isDirectiveFieldName(fj.name) || (len(fj.name) >= 14 && hasBeanOrBracketPrototypePath(fj.name)))) ||
			(fj.loc == LocQuery || fj.loc == LocBody) && (routingKey(unsafeStrBytes(fj.name)) || isNavigationOrURLTarget(fj.name)) {
			return false
		}
	}
	raw := w.frame.batch.rawSlices[first]
	if _, _, ok := w.trySkipPostC99ZeroSignal(first, raw); !ok {
		return false
	}
	end := first + int(copies) + 1
	for j := first + 1; j < end; j++ {
		w.captureLane(j, len(raw), sc)
		if _, _, ok := w.trySkipPostC99ZeroSignal(j, raw); !ok {
			// Unreachable given identical raw bytes/sc and pre-validated field names/meta.
			return true
		}
	}
	for stop := end + int(m.extraCopies); end < stop; {
		next := min(stop, end+httpScanLanes)
		for j := end; j < next; j++ {
			w.captureLane(j, len(raw), sc)
			_, _, _ = w.trySkipPostC99ZeroSignal(j, raw)
		}
		w.frame.batch.stats.BatchedFields += next - end
		w.frame.batch.stats.PayloadBatches++
		end = next
	}
	m.extraCopies = 0
	return true
}

// trySkipPostC99ZeroSignal certifies in strict O(1) register bitmask checks after the
// single-pass C99 scan that a region produced zero attack primitives/chains and carries
// zero out-of-band obfuscation, protocol, classical, or grammar-island cues, recording it
// directly into O(1) background statistics without 88d PVec2x float projection or Top-K ranking.
func (w *HTTPRegionWorkspace) trySkipPostC99ZeroSignal(index int, raw []byte) (uint8, float32, bool) {
	meta := &w.views.fields[index]
	f := w.frame.batch.slots[index]
	n := len(raw)
	if w.forceAllLamps && (f.loc == LocQuery || f.loc == LocBody) {
		return 0, 0, false
	}
	if meta.broken || meta.conflict || meta.truncated || meta.overflow || meta.noTrack ||
		meta.dotQuote || meta.invalidEscapes != 0 || meta.terminalCommand || meta.literal {
		return 0, 0, false
	}
	if meta.argument != 0 &&
		!(meta.argument == ragel.SyntaxJSON && !meta.identifier && (f.loc == LocCookie || f.loc == LocQuery || (f.loc == LocBody && (meta.container == httpJSON || meta.container == httpForm)))) &&
		!(meta.argument == ragel.SyntaxJavaScript && !meta.identifier && f.loc == LocCookie && n >= 6) &&
		!(meta.argument == ragel.SyntaxSQL && !meta.identifier && f.loc == LocCookie && n >= 6 && raw[0] >= '0' && raw[0] <= '9') {
		return 0, 0, false
	}
	sc := w.embed.sc
	st := &sc.Stats
	if f.loc == LocHeader && isProxyTrustHeaderName(f.name) {
		return 0, 0, false
	}
	isAcceptStar := f.loc == LocHeader && f.name == "accept"
	if !st.ZeroSignalCertified {
		if n == 0 || st.BytesTotal != n ||
			st.NullBytes != 0 || st.HighBytes != 0 || st.NormHighBytes != 0 ||
			st.Ctrls != 0 || !st.ValidUTF8 || st.HasFences || (st.CommentHits != 0 && !isAcceptStar) ||
			st.HexUniEsc != 0 || st.HTMLEntCount != 0 || st.EvasionUnicodeHits != 0 ||
			!printableFieldTrack(&st.RawByteMask) {
			return 0, 0, false
		}
	} else if n == 0 || st.BytesTotal != n {
		return 0, 0, false
	}
	if st.RawTrim.LastByte == '#' || (n >= 4 && hasMagicB64OrSerLead(raw)) || (st.URLEncBytes > 0 && hasNestedOrDensePercentEncoding(raw)) {
		return 0, 0, false
	}
	if !meta.identifier && f.loc != LocHeader && ((st.RawByteMask[1]|st.NormByteMask[1])&(1<<('{'-64)|1<<('}'-64))) != 0 {
		return 0, 0, false
	}
	rawShape, decShape, morphOK := w.isPostC99MorphCleanNoExec(sc)
	if !morphOK {
		return 0, 0, false
	}
	if meta.identifier {
		if st.Backslashes == 0 && f.loc != LocPath {
			const protoChars1 = (uint64(1) << ('[' - 64)) | (uint64(1) << (']' - 64)) | (uint64(1) << ('_' - 64)) |
				(uint64(1) << ('p' - 64)) | (uint64(1) << ('P' - 64)) | (uint64(1) << ('c' - 64)) | (uint64(1) << ('C' - 64))
			rawMayProto := n >= 5 && (st.RawByteMask[1]&protoChars1) != 0
			if !st.HasDecoded && st.URLEncBytes == 0 && (!rawMayProto || !hasPrototypeBytesFold(raw)) {
				w.skipZeroSignalIdentifier(index, n)
				return uint8(DimAlphaIdentPurity + 1), 1, true
			}
			if f.loc == LocCookie && st.SingleLayerURL && st.NormLen > 0 && st.NormValidUTF8 &&
				printableFieldTrack(&st.NormByteMask) &&
				(st.NormByteMask[0]&(1<<' '|1<<'<'|1<<'>'|1<<'\''|1<<'"'|1<<';'|1<<'$'|1<<'('|1<<')')) == 0 &&
				(st.NormByteMask[1]&(1<<('{'&63)|1<<('}'&63)|1<<(0x60&63)|1<<('\\'&63))) == 0 &&
				(!rawMayProto || !hasPrototypeBytesFold(raw)) &&
				(st.NormLen < 5 || (st.NormByteMask[1]&protoChars1) == 0 || !hasPrototypeBytesFold(sc.NormBytes())) {
				w.skipZeroSignalIdentifier(index, n)
				return uint8(DimAlphaIdentPurity + 1), 1, true
			}
		}
		return 0, 0, false
	}
	isCookiePair := meta.component == httpPair && f.loc == LocCookie && meta.argument == 0 && !hasPrototypeBytesFold(unsafeStrBytes(f.name))
	if (meta.component != httpValueOnly && !isCookiePair) || meta.filename || meta.fileContent {
		return 0, 0, false
	}
	if f.loc == LocPath {
		if f.name == "_protocol" || f.name == "_uri_path" ||
			!isCleanDotlessWireReqPath(w.frame.batch.wireIntegrity.reqPath) ||
			st.HasDecoded || st.URLEncBytes != 0 || st.Backslashes != 0 ||
			st.HasAnyRawByte(&nonFieldWord) || bytes.IndexByte(raw, '.') >= 0 ||
			(n >= 8 && (mayBeCleanEncodedScalar(raw) || peelURLPathBase64(raw) != 0)) {
			return 0, 0, false
		}
	}
	if fastClassicalKeyMayChangeView(f.name) ||
		((f.loc == LocQuery || f.loc == LocBody) && (isDirectiveFieldName(f.name) || (len(f.name) >= 14 && hasBeanOrBracketPrototypePath(f.name)))) {
		return 0, 0, false
	}
	hasNorm := st.HasDecoded && st.NormLen > 0
	var norm []byte
	if hasNorm {
		if !st.ZeroSignalCertified {
			if !st.NormValidUTF8 || !printableFieldTrack(&st.NormByteMask) {
				return 0, 0, false
			}
			isCleanJSONEsc := f.loc == LocBody && meta.container == httpJSON && meta.quotedRecord &&
				st.URLEncBytes == 0 && st.Backslashes > 0 && st.Backslashes == int(meta.layoutEscapes)
			isCleanSingleURL := (st.SingleLayerURL || (f.loc == LocCookie && plainURLLayer(raw, st))) &&
				meta.layers <= 1 && st.Backslashes == 0 &&
				(st.URLEncBytes >= 3 || st.QueryPlusDecoded) &&
				st.BytesTotal-st.NormLen == 2*(st.URLEncBytes/3) &&
				!maskHas(&st.NormByteMask, '%')
			if !isCleanSingleURL && !isCleanJSONEsc {
				return 0, 0, false
			}
		} else if maskHas(&st.NormByteMask, '%') {
			return 0, 0, false
		}
		if st.NormTrim.LastByte == '#' {
			return 0, 0, false
		}
		norm = sc.NormBytes()
		if len(norm) != st.NormLen {
			return 0, 0, false
		}
		if f.loc == LocCookie && st.URLEncBytes == 0 && st.QueryPlusDecoded {
			hasNorm = false
			norm = nil
		}
	} else if st.URLEncBytes != 0 || st.Backslashes != 0 {
		return 0, 0, false
	}

	view := raw
	vm := &st.RawByteMask
	if hasNorm {
		view = norm
		vm = &st.NormByteMask
	}

	isVerifiedCleanHeader := false
	if f.loc == LocHeader {
		switch f.name {
		case "user-agent":
			isVerifiedCleanHeader = !hasNorm && isStrictCleanBrowserMozillaUA(raw, &st.RawByteMask)
		case "accept", "accept-language":
			isVerifiedCleanHeader = !hasNorm && isStrictCleanAcceptHeader(raw, &st.RawByteMask)
			if isAcceptStar && !isVerifiedCleanHeader && st.CommentHits != 0 {
				return 0, 0, false
			}
		case "referer", "origin":
			if !hasNorm {
				isVerifiedCleanHeader = isStrictCleanPublicHTTPURL(raw, &st.RawByteMask)
			} else {
				isVerifiedCleanHeader = st.RawByteMask[0]&(1<<'\n'|1<<'\r'|1<<0|1<<'<'|1<<'>'|1<<'\''|1<<'"'|1<<'$') == 0 &&
					st.RawByteMask[1]&(1<<('\\'&63)|1<<('|'&63)|1<<('{'&63)|1<<(0x60&63)) == 0 &&
					!hasTailExecExt(raw) && !(maskHas(&st.RawByteMask, ';') && hasToken(raw, ";.")) &&
					isStrictCleanPublicHTTPURLSafeQueryPct(norm, vm)
			}
		case "if-none-match", "etag":
			isVerifiedCleanHeader = !hasNorm && isStrictCleanETagHeader(raw, &st.RawByteMask)
		default:
			if strings.HasPrefix(f.name, "sec-ch-ua") {
				isVerifiedCleanHeader = !hasNorm && isStrictCleanSecCHUAAny(raw, &st.RawByteMask)
			}
		}
		if !isVerifiedCleanHeader && !hasNorm {
			if _, ok := w.lookupHTTPConstHeader(index, raw, true); ok {
				isVerifiedCleanHeader = true
			} else if !fastClassicalKeyMayChangeView(f.name) && n <= 2047 && isStrictCleanStandardHeaderPreC99(f.name, raw) {
				isVerifiedCleanHeader = true
			}
		}
	}
	isVerifiedCleanFastScalar := false
	if !isVerifiedCleanHeader && !hasNorm && st.URLEncBytes == 0 && st.Backslashes == 0 && w.context.screen &&
		(!w.values.active || w.values.filtering) && w.structure == nil && w.semantic == nil &&
		w.audit.contentMin() == 0 && !w.context.securityReport.active && !w.context.telemetry.active &&
		w.context.builder == nil && w.context.route == nil {
		keyMayChange := fastClassicalKeyMayChangeView(f.name)
		if (n == 2 && (raw[0] == '{' && raw[1] == '}' || raw[0] == '[' && raw[1] == ']')) || (n == 1 && raw[0] == '*') {
			_, isVerifiedCleanFastScalar = w.lookupHTTPConstContainer(index, raw)
		} else if n >= 19 && n <= 35 && raw[4] == '-' && raw[7] == '-' && !keyMayChange && isStrictCleanISOTimestamp(raw) {
			isVerifiedCleanFastScalar = true
		} else if !keyMayChange && n <= maxHTTPFastScalarBytes && n <= w.decodeLimit() &&
			!((f.loc == LocQuery || f.loc == LocBody) && n >= 8 && (hasUpperASCII(raw) || mayBeCleanEncodedScalar(raw) || hasMixedNonHexBase64(raw) || isAlignedMixedCaseBase64Word(raw) || hexTransferSize(n, raw[0]))) {
			_, isVerifiedCleanFastScalar = w.isStrictCleanHTTPFastScalar(index, raw, true)
		}
	}
	if !isVerifiedCleanHeader && !isVerifiedCleanFastScalar && w.ranker != nil && w.ranker.mayExceedZeroSignalBand0(st) {
		return 0, 0, false
	}

	if w.context.screen {
		if st.BytesTotal >= 16 && (st.URLEncBytes != 0 || st.Backslashes != 0) {
			if (st.NormByteMask[0]|st.RawByteMask[0])&(1<<'<'|1<<'>') != 0 {
				return 0, 0, false
			}
		}
		if f.loc == LocQuery || f.loc == LocBody {
			mask0 := st.RawByteMask[0] | st.NormByteMask[0]
			mask1 := st.RawByteMask[1] | st.NormByteMask[1]
			const qSyntax = 1<<'(' | 1<<')' | 1<<'='
			if mask0&(1<<'\n') != 0 || mask1&(1<<('^'-64)) != 0 || (meta.container == httpJSON && st.Backslashes != 0) ||
				mask0&(1<<'$'|1<<':') == (1<<'$'|1<<':') ||
				mask0&((1<<')')|(1<<'*')|(1<<'=')) == ((1<<')')|(1<<'*')|(1<<'=')) ||
				mask0&qSyntax == qSyntax {
				return 0, 0, false
			}
			if mayCaptureDestination(f, meta, raw, st) {
				return 0, 0, false
			}
		}
	}

	// Strict O(1) bitmask island silence check (never run L1 DFA twice).
	if (f.loc == LocQuery || f.loc == LocBody) && !canSkipZeroSignalIsland(w, index, raw, f, meta, st, true, true) {
		return 0, 0, false
	}
	// Strict O(1) bitmask obfuscation silence check.
	if !canSkipPostC99Obfuscation(sc, raw, norm, hasNorm, f, meta, st) {
		return 0, 0, false
	}

	if !isVerifiedCleanHeader {
		if fieldDocumentCandidate(st, false, raw) || (hasNorm && fieldDocumentCandidate(st, true, norm)) {
			return 0, 0, false
		}
		if !hasNorm || w.fieldMayNeedGhost(st, norm) {
			if gm, hit := inspectGhostBitsWithStats(raw, false, true, st); hit || gm != (ghostBitsMatch{}) {
				return 0, 0, false
			}
		}
		const allClassicalChecks = classicalPlan(checkEncoded | checkExpression | checkAuthority | checkStructure | checkMarkupAuth)
		if !hasNorm && !rawShape && !st.HasAnyRawByte(&nonFieldWord) {
			if w.engine.wordNeedsClassical(raw, sc) || hasACEDPrefix(raw) ||
				((f.loc == LocQuery || f.loc == LocBody) && n >= 8 && (hasUpperASCII(raw) || mayBeCleanEncodedScalar(raw) || hasMixedNonHexBase64(raw) || isAlignedMixedCaseBase64Word(raw) || hexTransferSize(n, raw[0]))) {
				return 0, 0, false
			}
		} else {
			reqClassical := allClassicalChecks
			if ((f.loc == LocHeader && (f.name == "referer" || f.name == "origin") && isStrictCleanPublicHTTPURLSafeQueryPct(view, vm)) &&
				(!hasNorm || ((st.SingleLayerURL || plainURLLayer(raw, st)) && !hasActionablePercentDirect(raw)))) ||
				(!hasNorm && st.Backslashes == 0 && (f.loc == LocQuery || f.loc == LocBody || f.loc == LocCookie) && maskHas(vm, '@') && isStrictCleanEmailAddr(view, vm)) {
				reqClassical &^= checkAuthority
			}
			rawAbs := w.engine.fieldAbsent(sc, ragel.TrackRaw, rawShape) | ^reqClassical
			if (rawAbs & allClassicalChecks) != allClassicalChecks {
				if cm, hit := inspectClassicalField(raw, st.RawByteMask, true, rawAbs); hit || cm != (classicalInspectMatch{}) {
					return 0, 0, false
				}
			}
			if hasNorm {
				decAbs := w.engine.fieldAbsent(sc, ragel.TrackDecoded, decShape) | ^reqClassical
				if (decAbs & allClassicalChecks) != allClassicalChecks {
					if cm, hit := inspectClassicalField(norm, st.NormByteMask, true, decAbs); hit || cm != (classicalInspectMatch{}) {
						return 0, 0, false
					}
				}
			}
		}
	}

	if w.context.active && w.context.screen && f.loc == LocHeader && f.name == "referer" &&
		(bytes.HasPrefix(raw, []byte("https://")) || bytes.HasPrefix(raw, []byte("http://"))) {
		w.context.page = true
	}
	shape, fit := uint8(DimAlphaIdentPurity+1), float32(0.22)
	if (rawShape || decShape) && len(view) >= 2 &&
		((view[0] == '{' && view[len(view)-1] == '}') || (view[0] == '[' && view[len(view)-1] == ']')) {
		shape, fit = uint8(DimStructuredLike+1), 0.80
	} else if st.Spaces > 0 || (hasNorm && st.NormSpaces > 0) {
		shape, fit = uint8(DimNaturalTextLike+1), 0.80
	} else if st.Digits == 0 && st.Symbols == 0 && !hasNorm {
		fit = 1.0
	}
	w.skipZeroSignalValueStats(index, n, f.loc, f.name, shape, fit, st)
	return shape, fit, true
}

func hasDistinctTelemetryCookieKeys(s []byte) bool {
	var hashes [48]uint32
	n := 0
	rem := s
	for len(rem) > 0 {
		amp := bytes.IndexByte(rem, '&')
		var seg []byte
		if amp < 0 {
			seg, rem = rem, nil
		} else {
			seg, rem = rem[:amp], rem[amp+1:]
		}
		if len(seg) == 0 {
			return false
		}
		eq := bytes.IndexByte(seg, '=')
		if eq <= 0 || eq > 48 {
			return false
		}
		k := seg[:eq]
		if bytes.IndexByte(seg[eq+1:], '=') >= 0 {
			return false
		}
		h := uint32(2166136261)
		for i := 0; i < len(k); i++ {
			c := k[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.') {
				return false
			}
			h = (h ^ uint32(c|0x20)) * 16777619
		}
		if eqFoldASCII(k, "_method") || eqFoldASCII(k, "http_method") || eqFoldASCII(k, "x-http-method-override") ||
			eqFoldASCII(k, "content-length") || eqFoldASCII(k, "content_length") {
			return false
		}
		for i := 0; i < n; i++ {
			if hashes[i] == h {
				return false
			}
		}
		if n >= len(hashes) {
			return false
		}
		hashes[n] = h
		n++
	}
	return n > 0
}

func hasCleanSpaceParenthesizedLabelsOnly(view []byte) bool {
	inParen := false
	for i := 0; i < len(view); i++ {
		c := view[i]
		if c == '(' {
			if inParen || i == 0 || view[i-1] != ' ' {
				return false
			}
			inParen = true
			continue
		}
		if c == ')' {
			if !inParen {
				return false
			}
			inParen = false
			continue
		}
		if inParen && !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == ' ') {
			return false
		}
	}
	return !inParen
}

func isStrictCleanTelemetryCookie(sc *ragel.Scratch, raw, view []byte, hasNorm bool, name string, rm, vm *[4]uint64) bool {
	if len(raw) < 5 || len(raw) > 4096 || len(view) < 5 || len(view) > 4096 {
		return false
	}
	vCheck := view
	vmCheck := vm
	var innerMask [4]uint64
	if len(vCheck) >= 7 && vCheck[0] == '"' && vCheck[len(vCheck)-1] == '"' &&
		bytes.IndexByte(vCheck[1:len(vCheck)-1], '"') < 0 {
		vCheck = vCheck[1 : len(vCheck)-1]
		innerMask = computeBytePresenceMask(vCheck)
		vmCheck = &innerMask
	}
	// Strictly allow only [A-Za-z0-9_.\-|~+/=,&: ] (plus space-prefixed parenthesized timezone labels) on view.
	const telAllowed0 = (uint64(0x3ff) << '0') | (1 << ' ') | (1 << '&') | (1 << '(') | (1 << ')') | (1 << '+') | (1 << ',') | (1 << '-') | (1 << '.') | (1 << '/') | (1 << ':') | (1 << '=')
	const telAllowed1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64)) | (1 << ('|' - 64)) | (1 << ('~' - 64))
	if (vmCheck[0]&^telAllowed0) != 0 || (vmCheck[1]&^telAllowed1) != 0 || (vmCheck[2]|vmCheck[3]|rm[2]|rm[3]) != 0 {
		return false
	}
	if (vmCheck[0] & ((1 << '(') | (1 << ')'))) != 0 {
		if !(maskHas(vmCheck, '&') && maskHas(vmCheck, '=') && hasCleanSpaceParenthesizedLabelsOnly(vCheck)) {
			return false
		}
	}
	if raw[0] == '/' || vCheck[0] == '/' || vCheck[0] == ' ' || vCheck[len(vCheck)-1] == ' ' || vCheck[len(vCheck)-1] == '.' {
		return false
	}
	if (maskHas(vmCheck, '|') && maskHas(vmCheck, ' ')) ||
		(vCheck[0] == '-' && (maskHas(vmCheck, ' ') || maskHas(vmCheck, '='))) ||
		(len(vCheck) >= 263 && vCheck[257] == 'u') {
		return false
	}
	if hasMagicB64OrSerLead(raw) || hasMagicB64OrSerLead(vCheck) {
		return false
	}
	for _, s := range [2][]byte{raw, vCheck} {
		if len(s) >= 4 {
			c0 := s[0]
			if (c0 == 'Y' && s[1] == 'T' && s[2] == 'o' && s[3] == 'x') ||
				(c0 == 'P' && (s[1] == 'D' || s[1] == 'H' || s[1] == 'C' || s[1] == 'G' || s[1] == 'K')) {
				return false
			}
		}
	}
	if !cookiePassesEncodedScalarGuardFast(LocCookie, raw, vCheck, rm, vmCheck) {
		return false
	}
	if maskHas(vmCheck, '&') && maskHas(vmCheck, '=') && !hasDistinctTelemetryCookieKeys(vCheck) && !hppPlainDistinctAssignments(vCheck, 0) {
		return false
	}
	if maskHas(vmCheck, ':') {
		if sliceHasPrefixASCII(vCheck, "http/") || sliceHasPrefixASCII(vCheck, "data:") ||
			sliceHasPrefixASCII(vCheck, "phar:") || sliceHasPrefixASCII(vCheck, "file:") ||
			singleLineHeaderSpoofProof(vCheck).family != "" {
			return false
		}
	}
	if (rm[0]|vmCheck[0])&(1<<'.'|1<<'/') != 0 {
		if maskHas(rm, '.') && uploadFilenameMasked(raw, false, rm).family != "" {
			return false
		}
		if fieldResourcePathProofMasked(raw, name, rm).family != "" {
			return false
		}
		if hasNorm || len(vCheck) != len(raw) {
			if uploadFilenameMasked(vCheck, false, vmCheck).family != "" ||
				fieldResourcePathProofMasked(vCheck, name, vmCheck).family != "" {
				return false
			}
		}
	}
	if maskHas(vmCheck, '-') && maskLetter(vmCheck, 'f') && maskLetter(vmCheck, 'i') && hasToken(vCheck, "filename") {
		return false
	}
	return true
}

func canSkipPostC99Obfuscation(sc *ragel.Scratch, raw, norm []byte, hasNorm bool, f httpParamRef, meta *httpFieldMeta, st *ragel.StreamStats) bool {
	if canSkipZeroSignalObfuscation(raw, f, meta, st, true) {
		return true
	}
	isCookiePair := meta.component == httpPair && f.loc == LocCookie && meta.argument == 0
	isAcceptStar := f.loc == LocHeader && f.name == "accept"
	if (meta.component != httpValueOnly && !isCookiePair) || meta.filename || meta.fileContent ||
		meta.truncated || meta.broken || meta.conflict || meta.invalidEscapes != 0 ||
		len(raw) == 0 || st.BytesTotal != len(raw) ||
		st.NullBytes != 0 || st.HighBytes != 0 || st.NormHighBytes != 0 ||
		(st.CommentHits != 0 && !isAcceptStar) || st.HexUniEsc != 0 || st.HTMLEntCount != 0 || st.EvasionUnicodeHits != 0 {
		return false
	}
	rm := &st.RawByteMask
	vm := rm
	view := raw
	if hasNorm {
		vm = &st.NormByteMask
		view = norm
	}
	if (rm[2] | rm[3] | vm[2] | vm[3]) != 0 {
		return false
	}

	// 1. Exact O(1) StreamStats bitmask mirror of captureObfuscation (http_behavior.go:1138-1194).
	const syntax0 = 1<<' ' | 1<<'\t' | 1<<'<' | 1<<'>' | 1<<'(' | 1<<'=' | 1<<':' | 1<<'+' | 1<<';' | 1<<'&' | 1<<'\r' | 1<<'\n' | 1<<'*' | 1<<'%' | 1<<'$' | 1<<'\'' | 1<<'"' | 1<<8 | 1<<'\f' | 1<<'\v'
	const syntax1 = 1<<('|'&63) | 1<<(0x60&63) | 1<<('{'&63) | 1<<('['&63) | 1<<('@'&63)
	if !isCookiePair && (rm[0]|vm[0])&syntax0 == 0 && (rm[1]|vm[1])&syntax1 == 0 &&
		(meta.container != httpJSON || !maskHas(rm, '\\')) &&
		!(maskHas(vm, '\\') && maskHas(vm, '{') && maskHas(vm, '}')) &&
		(f.loc == LocHeader || !mayInspectObfuscatedParam(raw, rm, vm, &f, meta, false)) &&
		cookiePassesEncodedScalarGuardFast(f.loc, raw, view, rm, vm) &&
		!(st.URLEncBytes != 0 && (f.loc == LocQuery || meta.container == httpForm)) &&
		!(len(raw) >= 6 && len(raw) <= 64 && (raw[0] == '/' || sliceHasPrefixASCII(raw, "http/"))) {
		if (rm[0]|vm[0])&(1<<'.'|1<<'/') != 0 || (rm[1]|vm[1])&(1<<('\\'&63)|1<<('~'&63)) != 0 || (len(raw) >= 3 && len(raw) <= 4) {
			pureLongDot := st.URLEncBytes == 0 && !hasNorm && len(raw) > 4 &&
				(rm[0]|vm[0])&(1<<'/') == 0 &&
				(rm[1]|vm[1])&(1<<('\\'&63)|1<<('~'&63)) == 0
			if uploadFilenameMasked(raw, false, rm).family != "" {
				return false
			}
			if !pureLongDot {
				if fieldResourcePathProofMasked(raw, f.name, rm).family != "" {
					return false
				}
				if hasNorm && (uploadFilenameMasked(view, false, vm).family != "" ||
					fieldResourcePathProofMasked(view, f.name, vm).family != "") {
					return false
				}
			}
		}
		return true
	}

	// 2. Location-specific O(1) bitmask & C99-verified checks (mirroring captureObfuscation lines 1098-1166).
	switch f.loc {
	case LocPath:
		if !hasNorm && st.URLEncBytes == 0 && st.Backslashes == 0 &&
			bytes.IndexByte(raw, '.') < 0 && !st.HasAnyRawByte(&nonFieldWord) &&
			cookiePassesEncodedScalarGuardFast(f.loc, raw, raw, rm, rm) {
			return true
		}
	case LocCookie:
		if len(view) == 2 && view[0] == '[' && view[1] == ']' && !isCookiePair {
			return true
		}
		if !hasNorm && len(view) >= 6 && len(view) <= 254 && maskHas(vm, '@') && maskHas(vm, '.') &&
			isStrictCleanEmailAddr(view, vm) && cookiePassesEncodedScalarGuardFast(f.loc, raw, view, rm, vm) {
			return true
		}
		if len(view) >= 5 && !mayInspectObfuscatedParam(raw, rm, vm, &f, meta, false) {
			if !hasNorm {
				if !isCookiePair && len(raw) >= 12 && raw[0] == 'e' && raw[1] == 'y' && raw[2] == 'J' &&
					!maskHas(rm, 0x60) && !(maskHas(rm, '[') && maskHas(rm, '(')) &&
					!hasTailExecExt(raw) && !(maskHas(rm, ';') && hasToken(raw, ";.")) {
					if meta.benignSerialized || isStrictClean5PartJWECookie(raw, rm) {
						return true
					}
					if len(raw) <= 512 && isPureBase64Mask(rm) {
						trimmed := raw
						for len(trimmed) > 0 && trimmed[len(trimmed)-1] == '=' {
							trimmed = trimmed[:len(trimmed)-1]
						}
						var decBuf [384]byte
						if dn, err := strictRawStdB64.Decode(decBuf[:], trimmed); err == nil && isStrictCleanFlatJSONCookie(decBuf[:dn], true) {
							return true
						} else if dn, err := strictRawURLB64.Decode(decBuf[:], trimmed); err == nil && isStrictCleanFlatJSONCookie(decBuf[:dn], true) {
							return true
						}
					}
				}
				if (isPureCleanCookiePipeMask(rm) || isStrictCleanGclCookie(raw, rm) || isStrictCleanOpaqueTildeB64Cookie(raw, rm)) &&
					cookiePassesEncodedScalarGuardFast(f.loc, raw, view, rm, vm) {
					return true
				}
				if cookiePassesEncodedScalarGuardFast(f.loc, raw, view, rm, vm) {
					if isStrictCleanCookieKVList(raw, rm, f.name) {
						return true
					}
					if !isCookiePair && raw[0] == '{' && raw[len(raw)-1] == '}' && !maskHas(rm, '\\') &&
						isStrictCleanFlatJSONCookie(raw, true) {
						return true
					}
				}
			} else if st.Backslashes == 0 && cookiePassesEncodedScalarGuardFast(f.loc, raw, view, rm, vm) &&
				(plainURLLayer(raw, st) || st.SingleLayerURL) {
				if isPureCleanCookiePipeMask(vm) ||
					isStrictCleanCookieKVList(view, vm, f.name) ||
					(!isCookiePair && isStrictCleanFlatJSONCookie(view, true)) {
					return true
				}
			}
			if !isCookiePair && (!hasNorm || (st.Backslashes == 0 && (plainURLLayer(raw, st) || st.SingleLayerURL) && !maskHas(vm, '%'))) &&
				isStrictCleanTelemetryCookie(sc, raw, view, hasNorm, f.name, rm, vm) {
				return true
			}
		}
	case LocHeader:
		if !hasNorm {
			switch f.name {
			case "user-agent":
				if isStrictCleanBrowserMozillaUA(raw, rm) {
					return true
				}
			case "accept", "accept-language":
				if isStrictCleanAcceptHeader(raw, rm) {
					return true
				}
			case "referer", "origin":
				if isStrictCleanPublicHTTPURL(raw, rm) {
					return true
				}
			case "if-none-match", "etag":
				if isStrictCleanETagHeader(raw, rm) {
					return true
				}
			default:
				if strings.HasPrefix(f.name, "sec-ch-ua") && isStrictCleanSecCHUAAny(raw, rm) {
					return true
				}
			}
		}
		if !hasNorm && !meta.unfolded && len(raw) >= 4 && len(raw) <= 512 && st.B64Len == 0 &&
			f.name != "authorization" && f.name != "proxy-authorization" && f.name != "host" && f.name != "cookie" &&
			!reservedHTTPKey(unsafeStrBytes(f.name)) {
			const hdrCustomAllowed0 = (uint64(0x3ff) << '0') | (1 << '+') | (1 << '-') | (1 << '.') | (1 << '/') | (1 << ':') | (1 << '=') | (1 << ',')
			const hdrCustomAllowed1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64)) | (1 << ('|' - 64))
			if (rm[0]&^hdrCustomAllowed0) == 0 && (rm[1]&^hdrCustomAllowed1) == 0 &&
				raw[0] != '/' && raw[0] != '.' && raw[0] != '-' && raw[0] != ':' && raw[len(raw)-1] != '.' {
				const protoChars1 = (uint64(1) << ('[' - 64)) | (uint64(1) << (']' - 64)) | (uint64(1) << ('_' - 64)) |
					(uint64(1) << ('p' - 64)) | (uint64(1) << ('P' - 64)) | (uint64(1) << ('c' - 64)) | (uint64(1) << ('C' - 64))
				if !hasMagicB64OrSerLead(raw) &&
					cookiePassesEncodedScalarGuardFast(f.loc, raw, raw, rm, rm) &&
					!(maskHas(rm, '|') && maskHas(rm, ':')) &&
					!mayBeSingleLineHeaderSpoofLead(raw, rm) &&
					!tailCue(rm) &&
					(!maskHas(rm, '/') || fieldResourcePathProofMasked(raw, f.name, rm).family == "") &&
					(len(raw) < 5 || (rm[1]&protoChars1) == 0 || !hasPrototypeBytesFold(raw)) {
					return true
				}
			}
		}
		if hasNorm && (f.name == "referer" || f.name == "origin") &&
			rm[0]&(1<<'\n'|1<<'\r'|1<<0|1<<'<'|1<<'>'|1<<'\''|1<<'"'|1<<'$') == 0 &&
			rm[1]&(1<<('\\'&63)|1<<('|'&63)|1<<('{'&63)|1<<(0x60&63)) == 0 &&
			!hasTailExecExt(raw) && !(maskHas(rm, ';') && hasToken(raw, ";.")) &&
			isStrictCleanPublicHTTPURLSafeQueryPct(norm, vm) {
			return true
		}
	case LocQuery, LocBody:
		if len(view) >= 1 && len(view) <= 4 &&
			(vm[0]&nonCleanCookiePipeMask0) == 0 &&
			(vm[1]&(nonCleanCookiePipeMask1|(1<<('|'-64))|(1<<('~'-64)))) == 0 &&
			(vm[0]|rm[0])&(1<<'.'|1<<':'|1<<'/'|1<<';') == 0 &&
			dosReservedDeviceProof(view).family == "" {
			return true
		}
		if len(view) >= 3 && len(view) <= 256 &&
			!mayInspectObfuscatedParam(raw, rm, vm, &f, meta, false) &&
			view[0] != ' ' && view[len(view)-1] != ' ' &&
			(vm[0]&^(uint64(1)<<' ')) == 0 && (vm[1]&^0x07fffffe07fffffe) == 0 &&
			(view[0]|32) != 'e' &&
			!(len(view) >= 6 && view[2] == ' ' && (sliceHasPrefixASCII(view, "mv ") || sliceHasPrefixASCII(view, "cp ") || sliceHasPrefixASCII(view, "dd "))) {
			return true
		}
		if len(view) >= 6 && len(view) <= 254 && maskHas(vm, '@') && maskHas(vm, '.') &&
			isStrictCleanEmailAddr(view, vm) && cookiePassesEncodedScalarGuardFast(f.loc, raw, view, rm, vm) {
			return true
		}
		if !hasNorm && view[0] == '{' && view[len(view)-1] == '}' && !maskHas(rm, '\\') && st.B64Len == 0 &&
			cookiePassesEncodedScalarGuardFast(f.loc, raw, view, rm, vm) &&
			isStrictCleanFlatJSONCookie(view, true) {
			return true
		}
		if len(view) >= 5 && len(view) <= 4096 &&
			!mayInspectObfuscatedParam(raw, rm, vm, &f, meta, false) &&
			view[0] != ' ' && view[len(view)-1] != ' ' && (view[len(view)-1] != '.' || maskHas(vm, ' ')) &&
			view[0] != '/' && view[0] != ':' && view[0] != '-' &&
			!(maskHas(vm, ' ') && maskHas(vm, '-')) &&
			cookiePassesEncodedScalarGuardFast(f.loc, raw, view, rm, vm) &&
			!hasMagicB64OrSerLead(view) && !sliceHasPrefixASCII(view, "http/") && !sliceHasPrefixASCII(view, "data:") && !sliceHasPrefixASCII(view, "phar:") &&
			!scalarCue(view, vm) {
			const cleanTextAllowed0 = (uint64(0x3ff) << '0') | (1 << ' ') | (1 << ',') | (1 << '-') | (1 << '.') | (1 << ':')
			const cleanTextAllowed1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64))
			if (vm[0]&^cleanTextAllowed0) == 0 && (vm[1]&^cleanTextAllowed1) == 0 {
				if maskHas(vm, ':') && ((view[0]|32) == 't' || (view[0]|32) == 'h' || (view[0]|32) == 'c' || (view[0]|32) == 'x') {
					if singleLineHeaderSpoofProof(view).family != "" {
						return false
					}
				}
				if maskHas(vm, '.') || maskHas(vm, ':') {
					if maskHas(vm, '.') && maskLetter(vm, 'e') && maskLetter(vm, 'y') && maskLetter(vm, 'j') {
						return false
					}
					if uploadFilenameMasked(view, false, vm).family != "" || fieldResourcePathProofMasked(view, f.name, vm).family != "" {
						return false
					}
					if hasNorm && (maskHas(rm, '.') || maskHas(rm, ':')) {
						if uploadFilenameMasked(raw, false, rm).family != "" || fieldResourcePathProofMasked(raw, f.name, rm).family != "" {
							return false
						}
					}
				}
				return true
			}
		}
	}

	// 3. Exact O(1) negation of completeArgument -> scalarTrackProof across both Raw and SingleLayerURL tracks.
	if !isCookiePair &&
		(f.loc == LocHeader && f.name != "user-agent" ||
			f.loc == LocCookie ||
			f.loc == LocQuery ||
			(f.loc == LocBody && (meta.container == httpForm || meta.container == httpJSON))) &&
		len(raw) <= maxProofBytes &&
		(rm[0]&(1<<'\r'|1<<'\n')) == 0 &&
		(!hasNorm || (st.SingleLayerURL && st.Backslashes == 0 && (rm[0]&(1<<'$')) == 0 && (vm[0]&(1<<'\r'|1<<'\n'|1<<0x1b|1<<'%'|1<<'$')) == 0 && !(maskHas(vm, '{') && maskHas(vm, '}')))) &&
		(hasNorm || (rm[0]&(1<<'%')) == 0) &&
		!maskHas(rm, '\\') && !(maskHas(rm, '{') && maskHas(rm, '}')) &&
		(rm[0]&(1<<':'|1<<'/'|1<<';'|1<<',') != (1<<':' | 1<<'/' | 1<<';' | 1<<',')) &&
		(rm[0]&(1<<'$'|1<<':') != (1<<'$' | 1<<':')) &&
		(f.loc == LocHeader || !mayInspectObfuscatedParam(raw, rm, vm, &f, meta, false)) &&
		cookiePassesEncodedScalarGuardFast(f.loc, raw, view, rm, vm) &&
		!scalarCue(raw, rm) && (!hasNorm || !scalarCue(view, vm)) {
		return true
	}
	return false
}
