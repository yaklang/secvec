//go:build minirehs_regions

package secvec

import (
	"math/bits"
	"unsafe"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/plans/cookie"
)

func unsafeStrBytes(s string) []byte {
	if len(s) == 0 {
		return nil
	}
	return unsafe.Slice(unsafe.StringData(s), len(s))
}

// The hint and the complete decoder share the same compiled alphabet.
// A hinted assignment still requires exact validation before projection.
func mayMatchEncodedScalarFast(raw []byte, rm *[4]uint64) bool {
	return mayBeEncodedScalarMask(raw, rm) &&
		(fieldplan.ScalarTransfers().Hex(raw).Kind() != ragel.NoTransfer || len(raw) <= 344 && fieldplan.ScalarTransfers().MayField(raw, rm))
}

func (views *fieldProjections) cleanColonSlash(raw, view []byte, hasNorm bool, fieldName string, rm, vm *[4]uint64) bool {
	return views.displayField(raw, view, hasNorm, fieldName, rm, vm, nil)
}

func cleanColonSlashOutput(out ragel.RegionOutput, hasNorm bool, rm, vm *[4]uint64, pas bool, lex uint64) bool {
	tr := ragel.TrackRaw
	m := rm
	if hasNorm {
		tr = ragel.TrackDecoded
		m = vm
	}
	if lex&(1<<lexUploadConfig) != 0 {
		return false
	}
	if !outDisplayField(out, tr, m, pas) {
		return false
	}
	if hasNorm && (maskHas(rm, '.') || maskHas(rm, '/') || maskHas(rm, ':')) {
		if outHasDottedUploadCand(out, ragel.TrackRaw, rm) || outHasResourcePath(out, ragel.TrackRaw, rm, pas) {
			return false
		}
	}
	return true
}

func (views *fieldProjections) displayField(raw, view []byte, hasNorm bool, fieldName string, rm, vm *[4]uint64, x *admissionText) bool {
	n := len(view)
	if n < 3 || n > 2048 {
		return false
	}
	const allowed0 = (uint64(0x3ff) << '0') | (1 << ' ') | (1 << ',') | (1 << '-') | (1 << '.') | (1 << ':') | (1 << '/')
	const allowed1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64))
	if (vm[0]&^allowed0) != 0 || (vm[1]&^allowed1) != 0 || (vm[2]|vm[3]|rm[2]|rm[3]) != 0 {
		return false
	}
	// Punctuation allowed in a display token may also be part of a
	// serialized object. Defer both representations to the scalar parser.
	if scalarStructureCandidate(raw, view, hasNorm, rm, vm) {
		return false
	}
	c0 := view[0]
	cn := view[n-1]
	if c0 == ' ' || cn == ' ' || c0 == '/' || c0 == ':' || c0 == '-' || c0 == '.' || (cn == '.' && !maskHas(vm, ' ')) {
		return false
	}
	if (c0 == '0' && (view[1]|32) == 'x') || (maskHas(vm, ' ') && ((c0|32) == 'e' || maskHas(vm, '-') || maskHas(vm, '/'))) ||
		(view[1] == ':' && (view[2] == '/' || view[2] == '\\')) || n <= 9 && dosReservedDeviceProof(view).family != "" {
		return false
	}
	var classes ragel.Class
	if x == nil {
		r := displayText.Start(nil)
		r.Feed(view, true, nil)
		classes = r.Classes
	} else {
		classes = x.classes
	}
	if classes&(textRepeated|textBinary|textScheme) != 0 || n >= 4 && classes&textEnvelope != 0 || n >= 6 && classes&textCommand != 0 {
		return false
	}
	if maskHas(vm, ':') && singleLineHeaderSpoofProof(view).family != "" {
		return false
	}
	if maskHas(vm, '.') || maskHas(vm, '/') || maskHas(vm, ':') {
		if maskHas(vm, '.') && classes&textKeyPart != 0 {
			return false
		}
		if uploadFilenameMasked(view, false, vm).family != "" || views.reference(hasNorm).fieldResourcePath(view, fieldName, vm).family != "" {
			return false
		}
		if hasNorm && (maskHas(rm, '.') || maskHas(rm, '/') || maskHas(rm, ':')) {
			if uploadFilenameMasked(raw, false, rm).family != "" || views.reference(false).fieldResourcePath(raw, fieldName, rm).family != "" {
				return false
			}
		}
	}
	return true
}

func isProxyTrustHeaderName(name string) bool {
	return staticProxyTrustHeaderPlan.Identify(unsafeStrBytes(name)).Role != 0
}

type postC99EvalCache struct {
	cookie                                   fielddecision.FieldStep
	effects                                  fielddecision.Effects
	cookieFacts                              [2]cookieViewFacts
	classical                                [2]classicalInspectMatch
	index                                    int
	head                                     [2]uint8
	telemetry                                [2]uint8
	pubHTTP                                  [2]uint8
	coldScalar                               [2]uint8
	coldScalarTr                             [2]ragel.TrackKind
	classicalDone                            [2]bool
	classicalOK                              [2]bool
	classicalReinf                           [2]bool
	classicalAvail                           [2]bool
	morphChecked                             bool
	morphOK                                  bool
	rawShape                                 bool
	decShape                                 bool
	obfChecked                               bool
	obfClean                                 bool
	islChecked                               bool
	islClean                                 bool
	postDestCleanURL                         bool
	destinationChecked, destinationRequested bool
}

func (w *HTTPRegionWorkspace) resetPostC99Cache(index int) {
	w.postCache = postC99EvalCache{index: index}
}

func (w *HTTPRegionWorkspace) cachedPostC99MorphCleanNoExecOutput(index int, out ragel.RegionOutput) (rawShape, decShape, ok bool) {
	if w.postCache.index == index && w.postCache.morphChecked {
		return w.postCache.rawShape, w.postCache.decShape, w.postCache.morphOK
	}
	rawShape, decShape, ok = w.fieldEffectsOutput(index, out).Sparse(false)
	if w.postCache.index != index {
		w.resetPostC99Cache(index)
	}
	w.postCache.morphChecked = true
	w.postCache.morphOK = ok
	w.postCache.rawShape = rawShape
	w.postCache.decShape = decShape
	return rawShape, decShape, ok
}

func (w *HTTPRegionWorkspace) cachedPostC99MorphCleanNoExecBoolOutput(index int, out ragel.RegionOutput) bool {
	_, _, ok := w.cachedPostC99MorphCleanNoExecOutput(index, out)
	return ok
}

func (w *HTTPRegionWorkspace) cachedCanSkipObfuscationOutput(index int, out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, hasNorm bool, f httpParamRef, meta *httpFieldMeta) bool {
	if w.postCache.index == index && w.postCache.obfChecked {
		return w.postCache.obfClean
	}
	ok := w.canSkipObfuscationOutput(index, out, st, acts, hasNorm, f, meta)
	if w.postCache.index != index {
		w.resetPostC99Cache(index)
	}
	w.postCache.obfChecked = true
	w.postCache.obfClean = ok
	return ok
}

func (w *HTTPRegionWorkspace) cachedCanSkipZeroSignalIslandOutput(index int, out ragel.RegionOutput, width int, f httpParamRef, meta *httpFieldMeta, st *ragel.StreamStats, zeroEff, morphClean bool) bool {
	if zeroEff && morphClean && w.postCache.index == index && w.postCache.islChecked {
		return w.postCache.islClean
	}
	ok := canSkipZeroSignalIslandOutput(w, index, out, width, f, meta, st, zeroEff, morphClean)
	if zeroEff && morphClean {
		if w.postCache.index != index {
			w.resetPostC99Cache(index)
		}
		w.postCache.islChecked = true
		w.postCache.islClean = ok
	}
	return ok
}

func (w *HTTPRegionWorkspace) isPostDestVerifiedCleanPublicHTTPURLOutput(index int, f httpParamRef, meta *httpFieldMeta, out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, v *PVec2x) bool {
	if (f.loc != LocQuery && f.loc != LocBody) || meta.component != httpValueOnly ||
		meta.filename || meta.fileContent || meta.literal || meta.invalidEscapes != 0 ||
		meta.truncated || meta.broken || meta.conflict || meta.overflow || meta.hasNameUse(f.name, useDirective) {
		return false
	}
	if maxParamSlotAttack(v) != 0 || v[DimPrimSSRFNetScheme] != 0 || v[Dim2xSubOpenRedirect] != 0 || v[Dim2xFormatProtoAnomaly] != 0 {
		return false
	}
	width := out.Width()
	if width < 11 || width > 4096 || st.BytesTotal != width ||
		st.NullBytes != 0 || st.HighBytes != 0 || st.NormHighBytes != 0 ||
		st.Backslashes != 0 || st.HexUniEsc != 0 || st.HTMLEntCount != 0 ||
		st.CommentHits != 0 || st.EvasionUnicodeHits != 0 || st.HasFences {
		return false
	}
	if st.RawByteMask[0]&(1<<'\n'|1<<'\r'|1<<0|1<<'<'|1<<'>'|1<<'\''|1<<'"'|1<<'$') != 0 ||
		st.RawByteMask[1]&(1<<('\\'&63)|1<<('|'&63)|1<<('{'&63)|1<<('}'&63)|1<<(0x60&63)) != 0 ||
		(st.RawByteMask[2]|st.RawByteMask[3]) != 0 {
		return false
	}
	if acts.ChainWords(ragel.TrackRaw) != [ragel.DirtyChainWords]uint64{} ||
		(st.HasDecoded && acts.ChainWords(ragel.TrackDecoded) != [ragel.DirtyChainWords]uint64{}) ||
		acts.Intersects(ragel.TrackRaw, &w.engine.primitiveFlags) ||
		(st.HasDecoded && acts.Intersects(ragel.TrackDecoded, &w.engine.primitiveFlags)) ||
		acts.Flag(ragel.TrackRaw, w.engine.flags.httpExecutable) ||
		(st.HasDecoded && acts.Flag(ragel.TrackDecoded, w.engine.flags.httpExecutable)) ||
		acts.Flag(ragel.TrackRaw, w.engine.flags.headerTransition) ||
		(st.HasDecoded && acts.Flag(ragel.TrackDecoded, w.engine.flags.headerTransition)) {
		return false
	}
	if outTailEdgeBits(out, ragel.TrackRaw)&tailEdgeExec != 0 {
		return false
	}
	if !st.HasDecoded && st.URLEncBytes == 0 {
		ancRaw := outAnchorBits(acts, ragel.TrackRaw)
		return ancRaw&ancProtoVer == 0 &&
			w.isPublicHTTPOutput(index, out, ragel.TrackRaw, st, acts, true, false) &&
			!outHasResourcePath(out, ragel.TrackRaw, &st.RawByteMask, passiveResourceKey(f.name))
	}
	if !st.HasDecoded || st.NormLen <= 0 || st.NestedLayers > 2 || (st.NormByteMask[2]|st.NormByteMask[3]) != 0 {
		return false
	}
	ancDec := outAnchorBits(acts, ragel.TrackDecoded)
	return outTailEdgeBits(out, ragel.TrackDecoded)&tailEdgeExec == 0 &&
		ancDec&ancProtoVer == 0 &&
		w.isPublicHTTPOutput(index, out, ragel.TrackDecoded, st, acts, true, false) &&
		!outHasResourcePath(out, ragel.TrackDecoded, &st.NormByteMask, passiveResourceKey(f.name))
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
			case DimShannonEntropy, DimRepeatRunRatio, DimNumericPurity, DimPayloadLenLog:
				if g.upper < 1.0 {
					badGuard = true
				}
			case DimCaseFlipRate, DimTokenSwitchRate:
				// Handled in mayExceedZeroSignalBand0 (conservatively requires !st.HasDecoded when upper < 1.0).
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
				if regionPriority(p, 0) >= minHTTPValueRank {
					exceeds = true
					break
				}
			}
			if exceeds {
				continue
			}
		} else if regionPriority(b.probability, 0) >= minHTTPValueRank {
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

func (m *HTTPRegionRanker) evalZeroSignalFallbackExceeds(out ragel.RegionOutput, st *ragel.StreamStats, symDensity float32) bool {
	if len(m.trees) == 0 {
		return false
	}
	var zv [88]float32
	inv := 1 / float32(st.BytesTotal)
	zv[DimPayloadLenLog], zv[DimShannonEntropy] = zeroSignalLenAndEnt(st.BytesTotal)
	zv[DimSymbolDensity] = symDensity
	rich := float32(st.DistinctSyms) / 16
	if st.HasDecoded {
		if nr := float32(bits.OnesCount64(st.NormByteMask[0]&0xFC00FFFFFFFF0000)+bits.OnesCount64(st.NormByteMask[1]&0x7800000178000001)) / 16; nr > rich {
			rich = nr
		}
	}
	zv[DimSymbolRichness] = min(1, rich)
	zv[DimURLEncodeDensity] = min(1, float32(st.URLEncBytes)*inv)
	zv[DimEscapeDensity] = min(1, float32(st.URLEncBytes+st.Backslashes*2)*inv)
	if st.NestedLayers > 1 {
		zv[DimNestedEncodeDepth] = min(1, float32(st.NestedLayers)*0.45)
	}
	if st.LexUnclosedQuote {
		zv[DimQuoteImbalance] = 1
	}
	if st.RawMaxBracketNest > 0 || st.RawBracketImb > 0 {
		zv[DimBracketNesting] = min(1, float32(st.RawMaxBracketNest+st.RawBracketImb)/8)
	}
	if st.AlphaAdj > 0 {
		zv[DimCaseFlipRate] = min(1, float32(st.CaseFlips)/float32(st.AlphaAdj))
	}
	if st.BytesTotal > 1 {
		zv[DimTokenSwitchRate] = min(1, float32(st.TokenSwitches)/float32(st.BytesTotal-1))
	}
	if st.Spaces > 0 || (st.HasDecoded && st.NormSpaces > 0) {
		zv[DimNaturalTextLike] = 0.80
	} else {
		zv[DimStructuredLike] = 0.80
	}
	if !m.canDeferSpectrum(zv[:]) {
		return true
	}
	return regionPriority(m.fullProbability(zv[:]), 0) >= minHTTPValueRank
}

func (m *HTTPRegionRanker) mayExceedZeroSignalBand0(out ragel.RegionOutput, st *ragel.StreamStats) bool {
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
		return m.evalZeroSignalFallbackExceeds(out, st, symDensity)
	}
	for _, g := range m.bands[bandIdx].guards {
		var val float32
		switch g.feature {
		case DimAlphaIdentPurity:
			if st.Digits == 0 && st.Symbols == 0 && !st.HasDecoded {
				val = 1.0
			} else {
				val = 0.22
			}
		case DimNaturalTextLike:
			if st.Spaces > 0 || (st.HasDecoded && st.NormSpaces > 0) {
				val = 0.80
			}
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
				return m.evalZeroSignalFallbackExceeds(out, st, symDensity)
			}
		case DimCaseFlipRate:
			if g.upper < 1.0 && st.HasDecoded {
				return m.evalZeroSignalFallbackExceeds(out, st, symDensity)
			}
			if st.AlphaAdj > 0 {
				val = float32(st.CaseFlips) / float32(st.AlphaAdj)
			}
		case DimTokenSwitchRate:
			if g.upper < 1.0 && st.HasDecoded {
				return m.evalZeroSignalFallbackExceeds(out, st, symDensity)
			}
			if st.BytesTotal > 1 {
				val = float32(st.TokenSwitches) / float32(st.BytesTotal-1)
			}
		default:
			continue
		}
		if !(val <= g.upper) {
			return m.evalZeroSignalFallbackExceeds(out, st, symDensity)
		}
	}
	return false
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
	w.audit.sparseField(w, index, rawLen, w.views.fields[index].shape, 1, 0, 0)
	if w.budget.business != nil {
		var zv PVec2x
		w.business.fieldOutput(w, index, &zv, nil, ragel.ActionFacts{})
	}
	if w.trace != nil || w.wireTrace != nil {
		w.traceField(index, .01, 0)
	}
	if w.execution != nil {
		w.traceZero(index)
	}
	w.zeroSignalSkipped++
	w.zeroSignalBytes += rawLen
}

func (w *HTTPRegionWorkspace) sparseDropsZeroSignalTopK() bool {
	sel := w.selection
	return w.sparseActive && sel.ExpandAt >= minHTTPValueRank && sel.MinK <= 2 && !(sel.MinK > 0 && sel.MinK == sel.MaxK)
}

func (w *HTTPRegionWorkspace) observeNeutralWindow(win ragel.SyntaxWindow) {
	if win.End != 0 {
		for i, v := range windowFeatures(win) {
			w.zeroSigWindow[i] = max(w.zeroSigWindow[i], v)
		}
	}
}

// A sparse observation is sealed before committing a field or sharing a
// projection. A consumer may finish its own spectrum but cannot request
// the input or run another projection for that occurrence.
type sparseProjection struct {
	value    PVec2x
	spectrum pendingSpectrum
	relation ragel.ViewRelation
	window   ragel.SyntaxWindow
	decimal  bool
}

func (w *HTTPRegionWorkspace) needsSparseProjection(index int) bool {
	return w.context.builder != nil || w.context.route != nil || w.budget.business != nil ||
		index < w.sampling.active || w.trace != nil || w.wireTrace != nil ||
		w.probe != nil && w.collectGlobal && !w.probe.isSparse(w.sparseActive)
}

func (w *HTTPRegionWorkspace) admitSparseScalar(index int, raw []byte, shape uint8, fit float32, ready *scalarAdmission) {
	w.admitSparseScalarOut(index, raw, shape, fit, nil, ready)
}

func (w *HTTPRegionWorkspace) admitSparseScalarOut(index int, raw []byte, shape uint8, fit float32, out *ragel.RegionOutput, ready *scalarAdmission) {
	if !w.needsSparseProjection(index) {
		w.commitZeroSignalValue(index, len(raw), shape, fit, out, nil, nil)
		return
	}
	var result sparseProjection
	if len(raw) != 0 {
		extended := w.extendedScalarEnabled()
		var atom terminal
		if ready == nil {
			var a scalarAdmission
			atom, a = w.scalarCandidates(index, raw, extended, true, false)
			ready = &a
		} else {
			atom = ready.column.terminal()
		}
		w.bindScalarProjection(index, len(raw), shape, fit, extended, atom, ready, &result)
	}
	w.commitZeroSignalValue(index, len(raw), shape, fit, out, nil, &result)
}

func (w *HTTPRegionWorkspace) bindScalarProjection(index, width int, shape uint8, fit float32, extended bool, atom terminal, ready *scalarAdmission, result *sparseProjection) {
	var entry *httpConstHeaderEntry
	if extended && !atom.sparseAdmitted() {
		entry, _ = w.fieldProtocolEntry(index, width, true)
	}
	result.window, result.decimal = projectScalarObserver(width, shape, fit, w.views.fields[index].literal, w.collectWindows, atom, ready, entry, &result.value, &result.spectrum)
}

func (w *HTTPRegionWorkspace) commitZeroSignalValue(index, rawLen int, shape uint8, fit float32, out *ragel.RegionOutput, st *ragel.StreamStats, detail *sparseProjection) {
	if ragel.WorkEnabled && w.work != nil {
		if f, ok := w.work.index(index); ok {
			w.work.add("commit-sparse", f.loc, f.view.End-f.view.Start)
		}
	}
	f := &w.frame.batch.slots[index]
	loc, name := f.loc, f.name
	if st == nil && w.structure != nil {
		w.views.fields[index].fastScalar = true
	}
	w.totals.observeShape(&w.views, index, loc, name, shape, fit, 0)
	if w.collectGlobal {
		if w.collectWindows && loc == LocHeader {
			if st != nil {
				w.observeNeutralWindow(st.SyntaxWindow)
			} else if out != nil {
				if win, ok := out.Meta().Window(); ok {
					w.observeNeutralWindow(win)
				}
			}
		}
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
		w.audit.sparseField(w, index, rawLen, shape, fit, lenLog, ent)
	}
	w.zeroSignalValues++
	if w.execution != nil {
		w.traceZero(index)
	}
	w.zeroSignalSkipped++
	w.zeroSignalBytes += rawLen
	if detail == nil && w.trace == nil && w.wireTrace == nil {
		return
	}
	w.commitZeroSignalDetail(index, rawLen, loc, out, st, detail)
}

// Shared projections are immutable. Copy the vector only when a consumer
// needs it, outside the common summary-only commit.
func (w *HTTPRegionWorkspace) commitZeroSignalDetail(index, rawLen int, loc ParamLocation, out *ragel.RegionOutput, st *ragel.StreamStats, detail *sparseProjection) {
	needProbe := w.probe != nil && w.collectGlobal && !w.probe.isSparse(w.sparseActive)
	var score float32
	if detail != nil {
		bv, win, isDec := detail.value, detail.window, detail.decimal
		var pending *pendingSpectrum
		if detail.spectrum.n != 0 {
			projection := detail.spectrum
			pending = &projection
		}
		if w.context.builder != nil || w.context.route != nil {
			w.context.fieldAt(index, w.frame.batch.slots[index], &w.views.fields[index], &bv, 0, st)
		}
		if w.budget.business != nil {
			if pending != nil && pending.n != 0 {
				pending.finish(&bv, st)
			}
			var acts ragel.ActionFacts
			if st != nil && out != nil {
				acts = out.Actions()
			}
			w.business.fieldOutput(w, index, &bv, st, acts)
		}
		if index < w.sampling.active {
			var outVal ragel.RegionOutput
			if out != nil {
				outVal = *out
			}
			w.sampling.retainOutput(w, index, outVal, &bv, st, -1, false)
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
		score = rankFieldPrefix(w.ranker, &bv, score, st, pending)
		if needProbe {
			if pending != nil && pending.n != 0 {
				pending.finish(&bv, st)
			}
			probeMeta := w.views.fields[index]
			if st != nil {
				probeMeta.capture(detail.relation)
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
	if len(raw) < 5 {
		return false
	}
	rm := computeBytePresenceMask(raw)
	return hasPrototypeBytesFoldMasked(raw, &rm)
}

func hasPrototypeBytesFoldMasked(raw []byte, rm *[4]uint64) bool {
	return fieldPrototype(nil, false, raw, rm)
}

// Span-level decisions can depend on separators later in the same
// field. Defer these conditions until EOF instead of peeking ahead.
// Results apply only to the current spelling. A word rejection is
// terminal for both the label and general pre-admission consumers.
type httpWordFacts struct {
	mask      [4]uint64
	symbols   int
	lowerTail int
	pairs     byte
	ready, ok bool
}

func (x *httpWordFacts) projectHTTPWords(raw []byte, tables fieldplan.HTTPWordPlan) {
	*x = httpWordFacts{ready: true}
	var d httpPreWords
	it := tables.Reduce.Start(tables.Index)
	status := it.Feed(raw, true, d.observe)
	x.lowerTail = d.LowerTail
	if status != 0 {
		return
	}
	dot := maskHas(&it.Mask, '.')
	path := dot || maskHas(&it.Mask, '/') || maskHas(&it.Mask, ':')
	sep := path || maskHas(&it.Mask, ' ') || maskHas(&it.Mask, '|') || maskHas(&it.Mask, ',')
	x.ok = d.Accept(dot, path, sep, it.Pairs&fieldplan.PairAlways != 0)
	x.mask, x.symbols, x.pairs = it.Mask, it.Count, it.Pairs
}

func allIdentRunsPassEngine3Gram(view []byte, eng *payloadRulesEngine) bool {
	if eng == nil {
		return false
	}
	// A missing identifier plan previously yielded an empty WordCursor.
	if eng.identifierWords == nil {
		return true
	}
	it := identifierPreWords.Start(eng.identifierWords)
	return it.Feed(view, true, acceptIdentifierWord) == 0
}

var (
	printableWireReject = [4]uint64{0xffffffff | 1<<'%', 1<<('\\'-64) | 1<<63, ^uint64(0), ^uint64(0)}
	printableWirePlan   = ragel.CompilePercentPlan(ragel.PercentOptions{Reject: printableWireReject})
	printableCookiePlan = ragel.CompilePercentPlan(ragel.PercentOptions{PlusAsSpace: true, EscapedPlusAsSpace: true, Reject: printableWireReject})
)

func cookiePassesEncodedScalarGuardFast(loc ParamLocation, raw, view []byte, rm, vm *[4]uint64) bool {
	return (*httpFieldMeta)(nil).passesEncodedGuard(loc, raw, view, rm, vm)
}

func (meta *httpFieldMeta) passesEncodedGuard(loc ParamLocation, raw, view []byte, rm, vm *[4]uint64) bool {
	return meta.encodedGuard(nil, loc, raw, view, rm, vm)
}

func (v *fieldProjections) fieldEncodedGuard(loc ParamLocation, raw, view []byte, rm, vm *[4]uint64) bool {
	if v == nil {
		return (*httpFieldMeta)(nil).encodedGuard(nil, loc, raw, view, rm, vm)
	}
	return v.meta.encodedGuard(v, loc, raw, view, rm, vm)
}

func (meta *httpFieldMeta) encodedGuard(views *fieldProjections, loc ParamLocation, raw, view []byte, rm, vm *[4]uint64) bool {
	if (maskHas(rm, '+') && operandStarts(raw, "+A")) ||
		(maskHas(rm, '%') && sliceHasPrefixASCII(raw, "%2b")) ||
		(len(view) != len(raw) && maskHas(vm, '+') && operandStarts(view, "+A")) {
		return false
	}
	if mayBeEncodedScalarMask(raw, rm) {
		if (loc == LocQuery || loc == LocBody) && len(raw) >= 8 &&
			(mayHaveQueryBodyEncodedScalar(raw) || hasMagicB64OrSerLead(raw) || hasCaseSensitiveB64Magic(raw) ||
				(len(raw) >= 12 && findBase64DeserCandidateIdx(raw) >= 0)) {
			return false
		}
		if meta.encodedProjection(raw, rm, views).family != "" {
			return false
		}
	}
	if len(view) != len(raw) && mayBeEncodedScalarMask(view, vm) {
		if (loc == LocQuery || loc == LocBody) && len(view) >= 8 &&
			(mayHaveQueryBodyEncodedScalar(view) || hasMagicB64OrSerLead(view) || hasCaseSensitiveB64Magic(view) ||
				(len(view) >= 12 && findBase64DeserCandidateIdx(view) >= 0)) {
			return false
		}
		if encodedScalarMasked(view, vm).family != "" {
			return false
		}
	}
	return true
}

func fieldEncodedGuardOutput(st *ragel.StreamStats, ancRaw, ancView uint64, meta *httpFieldMeta, loc ParamLocation, width, viewWidth int, rm, vm *[4]uint64, hasNorm bool) bool {
	if ancRaw&(ancPlusA|ancPct2B) != 0 || (hasNorm && viewWidth != width && ancView&ancPlusA != 0) {
		return false
	}
	mayEncodedCand := func(n int, m *[4]uint64, fb byte, b64Len, uppers, digits, caseFlips int) bool {
		if b64Len > 0 {
			return true
		}
		pureHex := (m[0]&^(uint64(0x3ff)<<'0')) == 0 && (m[1]&^((uint64(0x3f)<<('A'-64))|(uint64(0x3f)<<('a'-64)))) == 0 && (m[2]|m[3]) == 0
		if n <= 384 && n&1 == 0 && pureHex && (fb == '2' || fb == '3' || fb == '6' || fb == '7') {
			return true
		}
		return n <= 344 && n%4 != 1 && isPureBase64Mask(m) &&
			(maskHas(m, '=') || maskHas(m, '+') || maskHas(m, '/') || (uppers > 0 && digits > 0 && caseFlips >= 2))
	}
	if encodedScalarShape(width, rm) {
		if loc == LocQuery || loc == LocBody {
			if ancRaw&(ancMagicB64|ancEyJ|ancACED|ancCookieSerPfx) != 0 ||
				(st != nil && mayEncodedCand(width, rm, st.RawTrim.FirstByte, st.B64Len, st.Uppers, st.Digits, st.CaseFlips)) {
				return false
			}
		} else if !(meta != nil && (meta.noEncodedProof || (!meta.truncated && meta.component == httpValueOnly && meta.cookieHead.transferExcluded(width, rm)))) &&
			(ancRaw&(ancMagicB64|ancEyJ|ancACED|ancCookieSerPfx) != 0) {
			return false
		}
	}
	if hasNorm && viewWidth != width && encodedScalarShape(viewWidth, vm) {
		if loc == LocQuery || loc == LocBody {
			if ancView&(ancMagicB64|ancEyJ|ancACED|ancCookieSerPfx) != 0 ||
				(st != nil && mayEncodedCand(viewWidth, vm, st.NormTrim.FirstByte, st.B64Len, 1, st.NormDigits, 2)) {
				return false
			}
		} else if ancView&(ancMagicB64|ancEyJ|ancACED|ancCookieSerPfx) != 0 {
			return false
		}
	}
	return true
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

func isWeekdayPrefixASCII(s []byte) bool {
	if len(s) < 16 || s[3] != ' ' {
		return false
	}
	switch string(s[:3]) {
	case "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat",
		"sun", "mon", "tue", "wed", "thu", "fri", "sat":
		return true
	default:
		return false
	}
}

func isCleanZeroEscapeGraphQLSelectionFieldOutput(w *HTTPRegionWorkspace, f httpParamRef, m *httpFieldMeta, out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts) bool {
	width := out.Width()
	if width < 12 || width > 16384 ||
		w.frame.batch.stats.GraphQLFlags&(HTTPGraphQLIntrospection|HTTPGraphQLAliasAmplification|HTTPGraphQLDirectiveOverload|HTTPGraphQLDepthExcess) != 0 {
		return false
	}
	if !(f.loc == LocQuery || (f.loc == LocBody && (m.container == httpJSON || m.container == httpForm))) {
		return false
	}
	if st.BytesTotal != width || st.NullBytes != 0 || st.HighBytes != 0 || st.NormHighBytes != 0 ||
		st.CommentHits != 0 || st.HexUniEsc != 0 || st.HTMLEntCount != 0 || st.EvasionUnicodeHits != 0 ||
		st.RawMaxBracketNest > 16 || st.RawBracketImb != 0 || st.LexUnclosedQuote || st.LexBracketImb != 0 {
		return false
	}
	tr := ragel.TrackRaw
	vm := &st.RawByteMask
	isJSONLayoutEsc := false
	if st.HasDecoded && st.NormLen > 0 {
		if (f.loc == LocQuery || m.container == httpForm) && st.SingleLayerURL && st.Backslashes == 0 && !maskHas(&st.NormByteMask, '%') {
			tr = ragel.TrackDecoded
			vm = &st.NormByteMask
		} else if f.loc == LocBody && m.container == httpJSON && st.URLEncBytes == 0 && st.Backslashes > 0 {
			isJSONLayoutEsc = true
		} else {
			return false
		}
	} else if f.loc == LocBody && m.container == httpJSON && st.URLEncBytes == 0 && st.Backslashes > 0 {
		isJSONLayoutEsc = true
	} else if st.URLEncBytes != 0 || st.Backslashes != 0 {
		return false
	}
	if (vm[2]|vm[3]) != 0 || !maskHas(vm, '{') || !maskHas(vm, '}') {
		return false
	}
	want := uint8(selectionPlain)
	if isJSONLayoutEsc {
		want = uint8(selectionLayout)
	}
	return outSelectionSyntax(out, tr)&want != 0
}

func mayRankOpaqueScalar(n int, m *[4]uint64) bool {
	return n >= 16 && isPureBase64Mask(m)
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

func (w *HTTPRegionWorkspace) admitSharedLayoutOutput(first int, copies uint8, out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, step fielddecision.FieldStep) bool {
	m := &w.views.fields[first]
	total := int(copies) + 1 + int(m.extraCopies)
	b := &w.frame.batch
	n := out.Width()
	shape, fit, ok := w.admitSparseLayoutOutput(first, out, st, acts, step)
	if !ok {
		return false
	}
	for j := first + 1; j < first+total; j++ {
		prev, next := &w.views.fields[j-1], &w.views.fields[j]
		if st.HasDecoded {
			next.layers = m.layers
		}
		w.shareValueFacts(prev, next)
		w.populatePostScanRoleMeta(j, out)
		w.postCache.nextShared(j)
		s, h, ok := w.admitSparseLayoutOutput(j, out, st, acts, step)
		if !ok || s != shape || h != fit {
			return false
		}
	}
	var source sparseProjection
	if w.needsSparseProjection(first) {
		w.prepareSparsePrefixOutput(first, out, st, &source)
	}
	for j := first; j < first+total; j++ {
		if j != first {
			w.registerField(j)
		}
		var detail *sparseProjection
		if w.needsSparseProjection(j) {
			detail = &source
		}
		w.commitZeroSignalValue(j, n, shape, fit, &out, st, detail)
	}
	for end, stop := first+int(copies)+1, first+total; end < stop; {
		next := min(stop, end+httpScanLanes)
		b.stats.BatchedFields += next - end
		b.stats.PayloadBatches++
		end = next
	}
	m.extraCopies = 0
	return true
}

// shareValueFacts requires the byte and decoder equality checked at
// enqueue. Completed structure facts apply equally during sparse admission
// and a full visit. No name, authority or policy evidence travels here.
func (m *httpFieldMeta) shareValueFacts(prev *httpFieldMeta) {
	m.noEncodedProof = m.noEncodedProof || prev.noEncodedProof
	m.rawRecord |= prev.rawRecord
	m.labelRecord |= prev.labelRecord
	m.normRecord |= prev.normRecord
	m.normCookieForm |= prev.normCookieForm
	m.businessVeto = prev.businessVeto
}

// nextShared carries only content facts from an adjacent, byte-identical
// lane in the same decoding mode. A resource proof depends on the name.
// Any final skip, telemetry, or island decision remains field-local.
func (c *postC99EvalCache) nextShared(index int) {
	if c.index+1 != index {
		*c = postC99EvalCache{index: index}
		return
	}
	prev := c.cookieFacts
	*c = postC99EvalCache{index: index, effects: c.effects, morphChecked: c.morphChecked, morphOK: c.morphOK, rawShape: c.rawShape, decShape: c.decShape}
	for tr := range prev {
		x := prev[tr]
		c.cookieFacts[tr] = cookieViewFacts{assignments: x.assignments, fileKnown: x.fileKnown, fileEvidence: x.fileEvidence}
	}
}

func plainCookieIdentifier(mask *[4]uint64) bool {
	return printableFieldTrack(mask) &&
		(mask[0]&(1<<' '|1<<'<'|1<<'>'|1<<'\''|1<<'"'|1<<';'|1<<'$'|1<<'('|1<<')')) == 0 &&
		(mask[1]&(1<<('{'&63)|1<<('}'&63)|1<<(0x60&63)|1<<('\\'&63))) == 0
}

func sparseScreenReject(loc ParamLocation, meta *httpFieldMeta, st *ragel.StreamStats) bool {
	mask0 := st.RawByteMask[0] | st.NormByteMask[0]
	if st.BytesTotal >= 16 && (st.URLEncBytes != 0 || st.Backslashes != 0) && mask0&(1<<'<'|1<<'>') != 0 {
		return true
	}
	if loc != LocQuery && loc != LocBody {
		return false
	}
	mask1 := st.RawByteMask[1] | st.NormByteMask[1]
	const qSyntax = 1<<'(' | 1<<')' | 1<<'='
	return mask0&(1<<'\n') != 0 || mask1&(1<<('^'-64)) != 0 || meta.container == httpJSON && st.Backslashes != 0 ||
		mask0&(1<<'$'|1<<':') == 1<<'$'|1<<':' ||
		mask0&(1<<')'|1<<'*'|1<<'=') == 1<<')'|1<<'*'|1<<'=' || mask0&qSyntax == qSyntax
}

// Only unresolved value layouts still require live projection here.
// The caller owns background statistics and trace publication.
func (w *HTTPRegionWorkspace) admitSparseLayoutOutput(index int, out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, step fielddecision.FieldStep) (uint8, float32, bool) {
	meta := &w.views.fields[index]
	f := &w.frame.batch.slots[index]
	n := out.Width()
	isAcceptStar := f.loc == LocHeader && f.name == "accept"
	rawShape, decShape := step.RawShape, step.DecodedShape
	hasCurlyOrBracket := ((st.RawByteMask[1] | st.NormByteMask[1]) & (1<<('{'-64) | 1<<('}'-64) | 1<<('['-64) | 1<<(']'-64))) != 0
	isCookiePair := meta.component == httpPair && f.loc == LocCookie && meta.argument == 0
	if isCookiePair {
		if meta.cookieName&cookieplan.NameBound != 0 {
			isCookiePair = meta.cookieName&cookieplan.NameKey == 0
		} else {
			isCookiePair = !hasPrototypeBytesFold(unsafeStrBytes(f.name))
		}
	}
	if (meta.component != httpValueOnly && !isCookiePair) || meta.filename || meta.fileContent {
		return 0, 0, false
	}
	if f.loc == LocPath {
		if f.name == "_protocol" || f.name == "_uri_path" ||
			!w.frame.batch.wireIntegrity.simplePath() ||
			st.HasDecoded || st.URLEncBytes != 0 || st.Backslashes != 0 ||
			st.HasAnyRawByte(&nonFieldWord) || maskHas(&st.RawByteMask, '.') ||
			meta.preCleanFlags&preCleanPathEncodedCand != 0 {
			return 0, 0, false
		}
	}
	if meta.binding(f.name).affectsValue() ||
		((f.loc == LocQuery || f.loc == LocBody) && meta.hasNameUse(f.name, useDirective)) {
		return 0, 0, false
	}
	hasNorm := st.HasDecoded && st.NormLen > 0
	if hasNorm {
		if !st.NormValidUTF8 || (st.NormByteMask[0]&0xffffffff) != 0 || maskHas(&st.NormByteMask, 0x7f) {
			return 0, 0, false
		}
		isCleanJSONEsc := f.loc == LocBody && meta.container == httpJSON && meta.quotedRecord &&
			st.URLEncBytes == 0 && st.Backslashes > 0 && st.Backslashes == int(meta.layoutEscapes)
		isCleanSingleURL := step.SingleLayer || ((st.SingleLayerURL && meta.layers <= 1 && st.BytesTotal-st.NormLen == 2*(st.URLEncBytes/3)) ||
			(f.loc == LocCookie && isCleanSingleLayerCookieURLOutput(n, meta.layers, out, st))) &&
			st.Backslashes == 0 &&
			(st.URLEncBytes >= 3 || st.QueryPlusDecoded) &&
			!maskHas(&st.NormByteMask, '%')
		if !isCleanSingleURL && !isCleanJSONEsc {
			return 0, 0, false
		}
		if st.NormTrim.LastByte == '#' {
			return 0, 0, false
		}
		if out.Meta().Length(ragel.TrackDecoded) != st.NormLen {
			return 0, 0, false
		}
		if f.loc == LocCookie && st.URLEncBytes == 0 && st.QueryPlusDecoded {
			hasNorm = false
		}
	} else if st.URLEncBytes != 0 || st.Backslashes != 0 {
		return 0, 0, false
	}

	const pureWordPunct0 = uint64(0xffffffff) | (1 << '.') | (1 << ':') | (1 << '/') | (1 << ';') | (1 << '=') |
		(1 << '%') | (1 << '+') | (1 << '<') | (1 << '>') | (1 << '\'') | (1 << '"') | (1 << '(') | (1 << ')') |
		(1 << '$') | (1 << '#') | (1 << '&') | (1 << '*') | (1 << '?')
	const pureWordPunct1 = (1 << ('\\' - 64)) | (1 << ('|' - 64)) | (1 << ('`' - 64)) | (1 << ('~' - 64)) |
		(1 << ('@' - 64)) | (1 << ('^' - 64)) | (1 << ('{' - 64)) | (1 << ('}' - 64)) |
		(1 << ('[' - 64)) | (1 << (']' - 64)) | (uint64(1) << 63)
	// The word-only exit precedes screen rejection. Preserve that
	// priority even when an inactive track carries residual punctuation.
	mayWord := !hasNorm && st.RawByteMask[0]&pureWordPunct0 == 0 && st.RawByteMask[1]&pureWordPunct1 == 0
	screenReject := w.context.screen && sparseScreenReject(f.loc, meta, st)
	if screenReject && !mayWord {
		return 0, 0, false
	}

	cueTrack := ragel.TrackRaw
	viewLen := n
	viewTrim := &st.RawTrim
	vm := &st.RawByteMask
	if hasNorm {
		cueTrack = ragel.TrackDecoded
		viewLen = st.NormLen
		viewTrim = &st.NormTrim
		vm = &st.NormByteMask
	}
	ancRaw := outAnchorBits(acts, ragel.TrackRaw)
	ancView := ancRaw
	if hasNorm {
		ancView = outAnchorBits(acts, ragel.TrackDecoded)
	}
	envelope := fieldEnvelope(st, hasNorm)
	isCleanQueryBodyFlatJSON := false
	if hasCurlyOrBracket && !meta.identifier && f.loc != LocHeader && f.loc != LocCookie {
		hasCurly := ((st.RawByteMask[1] | st.NormByteMask[1]) & (1<<('{'-64) | 1<<('}'-64))) != 0
		if viewLen >= 2 && viewLen <= 4096 &&
			envelope != 0 &&
			st.Backslashes == 0 && st.B64Len == 0 && !maskHas(&st.RawByteMask, '\\') && !maskHas(vm, '\\') &&
			(!hasNorm || (st.SingleLayerURL && !maskHas(vm, '%'))) &&
			!fieldPrototypeOutput(out, cueTrack, vm) && (viewLen == 2 || outRecordForm(out, meta, hasNorm, false, recordObjectList)) {
			isCleanQueryBodyFlatJSON = true
		} else if hasCurly {
			return 0, 0, false
		}
	}

	isVerifiedCleanHeader := false
	if f.loc == LocHeader {
		switch f.name {
		case "user-agent":
			isVerifiedCleanHeader = !hasNorm && meta.preCleanFlags&preCleanHeaderUserAgent != 0
		case "accept":
			isVerifiedCleanHeader = !hasNorm && meta.preCleanFlags&preCleanHeaderAccept != 0
			if isAcceptStar && !isVerifiedCleanHeader && st.CommentHits != 0 {
				return 0, 0, false
			}
		case "accept-language":
			isVerifiedCleanHeader = !hasNorm && meta.preCleanFlags&preCleanHeaderAcceptLang != 0
		case "referer", "origin":
			if hasNorm {
				isVerifiedCleanHeader = st.RawByteMask[0]&(1<<'\n'|1<<'\r'|1<<0|1<<'<'|1<<'>'|1<<'\''|1<<'"'|1<<'$') == 0 &&
					st.RawByteMask[1]&(1<<('\\'&63)|1<<('|'&63)|1<<('{'&63)|1<<(0x60&63)) == 0 &&
					outTailEdgeBits(out, ragel.TrackRaw)&tailEdgeExec == 0 &&
					outLexBits(out, ragel.TrackRaw)&(1<<lexSemiDot) == 0 &&
					w.isPublicHTTPOutput(index, out, ragel.TrackDecoded, st, acts, true, true)
			}
		case "if-none-match", "etag":
			isVerifiedCleanHeader = !hasNorm && meta.preCleanFlags&preCleanETag != 0
		default:
			if isSecCHUAHeaderName(f.name) {
				isVerifiedCleanHeader = !hasNorm && meta.preCleanFlags&preCleanHeaderClientHint != 0
			}
		}
		if !isVerifiedCleanHeader && !hasNorm {
			if _, ok := w.fieldProtocolEntry(index, n, true); ok {
				isVerifiedCleanHeader = true
			} else if n <= 512 && meta.preCleanFlags&preCleanStdHdr != 0 {
				isVerifiedCleanHeader = true
			}
		}
	}
	isVerifiedCleanFastScalar := viewLen == 1 && viewTrim.LeadWS == 0 && (viewTrim.FirstByte == '/' || viewTrim.FirstByte == '-')
	isVerifiedCleanCookieStruct := false
	if f.loc == LocCookie && !isCookiePair && viewLen >= 2 && viewLen <= 4096 &&
		st.Backslashes == 0 && (!hasNorm || step.SingleLayer || isCleanSingleLayerCookieURLOutput(n, meta.layers, out, st)) {
		if (viewLen == 2 && envelope != 0) ||
			(isPureCleanCookiePipeMask(vm) && !fieldPrototypeOutput(out, cueTrack, vm)) ||
			(viewLen >= 5 &&
				((viewLen >= 2 && envelope != 0 && !maskHas(vm, '\\') && outRecordForm(out, meta, hasNorm, true, recordObjectList)) ||
					(hasNorm && decodedCookieToken(viewLen, vm, meta.normCookieForm) || !hasNorm && meta.cookieWireTokenMeta(n, vm, true)) ||
					(!maskHas(vm, '.') && viewLen >= 16 && viewLen <= 512 && isPureBase64Mask(vm) && ancView&(ancMagicB64|ancEyJ|ancACED|ancCookieSerPfx) == 0) ||
					simpleCookieOutput(out, cueTrack, viewLen, vm) ||
					meta.acceptsKeyHexMeta(n, &st.RawByteMask) ||
					w.cookieTelemetryOutput(index, out, st, acts, meta, f.name, hasNorm)) &&
				!fieldPrototypeOutput(out, cueTrack, vm)) {
			isVerifiedCleanCookieStruct = true
		}
	} else if isCookiePair && viewLen >= 5 && viewLen <= 512 && st.Backslashes == 0 &&
		(!hasNorm || isCleanSingleLayerCookieURLOutput(n, meta.layers, out, st)) &&
		!maskHas(&st.RawByteMask, '<') && !maskHas(&st.RawByteMask, '?') && !maskHas(&st.RawByteMask, '`') &&
		!maskHas(vm, '<') && !maskHas(vm, '?') && !maskHas(vm, '`') &&
		!fieldPrototypeOutput(out, cueTrack, vm) {
		isVerifiedCleanCookieStruct = true
	}
	isCleanQueryBodyKVMeta := (f.loc == LocQuery || f.loc == LocBody) &&
		meta.preCleanFlags&preCleanScannedTags != 0 && !meta.hasNameUse(f.name, useRoute|useTarget) &&
		viewLen >= 12 && viewLen <= 512 && maskHas(vm, ':') && maskHas(vm, ',') && !maskHas(vm, '%') &&
		(!hasNorm || (st.SingleLayerURL && st.Backslashes == 0 && !maskHas(&st.NormByteMask, '%') && !st.QueryPlusDecoded && !maskHas(&st.RawByteMask, '+')))
	isCleanPublicHTTPURL := (f.loc == LocQuery || f.loc == LocBody) &&
		ancView&(ancHTTPPlain|ancHTTPSPlain) != 0 &&
		w.admitCleanPublicHTTPDestOutput(index, *f, meta, out, st, acts, hasNorm, cueTrack, vm, ancRaw, ancView)

	if !isVerifiedCleanHeader && !isVerifiedCleanFastScalar && !isVerifiedCleanCookieStruct && !isCleanQueryBodyFlatJSON &&
		!isCleanQueryBodyKVMeta && !isCleanPublicHTTPURL &&
		w.ranker != nil && w.ranker.mayExceedZeroSignalBand0(out, st) {
		return 0, 0, false
	}

	if mayWord && out.Meta().ZeroDecisionEffects && n >= 5 && n <= 4096 && st.B64Len == 0 &&
		!(st.Spaces > 0 && st.RawTrim.FirstByte >= '0' && st.RawTrim.FirstByte <= '9') &&
		(st.RawByteMask[2]|st.RawByteMask[3]) == 0 &&
		!st.HasAnyActiveByte(false, &maskRegexRuleCand) && !st.HasAnyActiveByte(false, &maskCfgLogCand) &&
		!mayRankOpaqueScalar(n, &st.RawByteMask) &&
		!((f.loc == LocQuery || f.loc == LocBody) && n >= 8 && meta.preCleanFlags&preCleanQueryBodyEncCand != 0) &&
		!fieldPrototypeOutput(out, ragel.TrackRaw, &st.RawByteMask) &&
		((f.loc != LocQuery && f.loc != LocBody) || outLexBits(out, ragel.TrackRaw)&(1<<lexObjTmplDanger|1<<lexScalarTmplDanger) == 0) {
		shape, fit := uint8(DimAlphaIdentPurity+1), float32(0.22)
		if st.Spaces > 0 {
			shape, fit = uint8(DimNaturalTextLike+1), 0.80
		} else if st.Digits == 0 && st.Symbols == 0 {
			fit = 1.0
		}
		return shape, fit, true
	}

	if screenReject {
		return 0, 0, false
	}
	if w.context.screen {
		if f.loc == LocQuery || f.loc == LocBody {
			requested := mayCaptureDestination(meta, n, st, acts)
			if w.postCache.index == index {
				w.postCache.destinationChecked = true
				w.postCache.destinationRequested = requested
			}
			if requested && !isCleanPublicHTTPURL {
				fb := st.RawTrim.FirstByte
				cleanNoDestColon := !hasNorm && st.URLEncBytes == 0 && st.Backslashes == 0 && st.HighBytes == 0 && st.NormHighBytes == 0 && st.NullBytes == 0 &&
					fb != '/' && !eqFoldASCII(unsafeStrBytes(f.name), "file") &&
					st.RawByteMask[0]&(1<<'/'|1<<'%'|1<<';'|1<<'='|1<<'?'|1<<'\r'|1<<'\n') == 0 &&
					st.RawByteMask[1]&(1<<('\\'-64)|1<<('@'-64)) == 0 &&
					!((fb|32 == 'm' || fb|32 == 's') && maskHas(&st.RawByteMask, '-') && maskLetter(&st.RawByteMask, 'm') && maskLetter(&st.RawByteMask, 's')) &&
					!((fb|32) == 'h' && maskHas(&st.RawByteMask, '.') && maskLetter(&st.RawByteMask, 't') && maskLetter(&st.RawByteMask, 'p'))
				if !cleanNoDestColon {
					return 0, 0, false
				}
			}
		}
	}

	isCleanFlatJSON := isCleanQueryBodyFlatJSON ||
		(isVerifiedCleanCookieStruct && viewLen >= 2 && viewTrim.LeadWS == 0 && (viewTrim.FirstByte == '{' || viewTrim.FirstByte == '['))

	if !isCleanQueryBodyKVMeta && !isCleanQueryBodyFlatJSON && !isCleanPublicHTTPURL && (f.loc == LocQuery || f.loc == LocBody) && !w.cachedCanSkipZeroSignalIslandOutput(index, out, n, *f, meta, st, true, true) {
		return 0, 0, false
	}
	if !isCleanQueryBodyKVMeta && !isVerifiedCleanHeader && !isCleanFlatJSON && !isCleanPublicHTTPURL && !w.cachedCanSkipObfuscationOutput(index, out, st, acts, hasNorm, *f, meta) {
		return 0, 0, false
	}

	if !isVerifiedCleanHeader && !isCleanQueryBodyKVMeta {
		if !isCleanFlatJSON && (acts.Register(ragel.TrackRaw, w.engine.regs.docObsFacts)&docObsDocCandidate != 0 ||
			(hasNorm && acts.Register(ragel.TrackDecoded, w.engine.regs.docObsFacts)&docObsDocCandidate != 0)) {
			return 0, 0, false
		}
		if !hasNorm || !knownPercentLayer(st, w.decodeLimit(), acts) {
			if gm, hit := evaluateGhostNarrowing(out.Facts().Narrowing(), false, true); hit || gm != (ghostBitsMatch{}) {
				return 0, 0, false
			}
		}
		const allClassicalChecks = classicalPlan(checkEncoded | checkExpression | checkAuthority | checkStructure | checkMarkupAuth)
		if !hasNorm && !rawShape && !st.HasAnyRawByte(&nonFieldWord) {
			wordBinaryCand := n >= 6 && (n > 32768 ||
				(n >= 28 && st.RawTrim.LastByte == 'B' && maskHas(&st.RawByteMask, 'G') && maskHas(&st.RawByteMask, 'M')) ||
				(maskHas(&st.RawByteMask, '.') && (acts.Flag(ragel.TrackRaw, w.engine.flags.classicalMarkup) || mayHaveRuntimeFactory(st.RawByteMask, n))))
			if wordBinaryCand || ((f.loc == LocQuery || f.loc == LocBody) && n >= 8 && meta.preCleanFlags&preCleanQueryBodyEncCand != 0) {
				return 0, 0, false
			}
			if cm, hit, _, _ := w.cachedEvalClassicalOutput(index, out, acts, ragel.TrackRaw, &w.engine.flags, 0, true); hit || cm != (classicalInspectMatch{}) {
				return 0, 0, false
			}
			if leads, ok := out.Literals(ragel.TrackRaw).Anchors(fieldplan.Leads()); !ok ||
				leads&(fieldplan.LeadSerial|fieldplan.LeadObjectStream) != 0 || (n >= 6 && leads&fieldplan.LeadZlib != 0) {
				return 0, 0, false
			}
		} else {
			allowSSRF := true
			if isCleanPublicHTTPURL || ((f.loc == LocHeader && (f.name == "referer" || f.name == "origin") && w.isPublicHTTPOutput(index, out, cueTrack, st, acts, true, true)) &&
				(!hasNorm || ((st.SingleLayerURL || plainURLWidth(n, st)) && meta.preCleanFlags&preCleanHdrActionablePct == 0))) ||
				(!hasNorm && st.Backslashes == 0 && (f.loc == LocQuery || f.loc == LocBody || f.loc == LocCookie) && maskHas(vm, '@') && outIsCleanEmail(out, ragel.TrackRaw, vm)) {
				allowSSRF = false
			}
			fx := w.fieldEffectsOutput(index, out)
			rawAbs := absentEffects(fx, false, rawShape)
			if !allowSSRF {
				rawAbs |= checkAuthority
			}
			if (rawAbs & allClassicalChecks) != allClassicalChecks {
				if cm, hit, _, av := w.cachedEvalClassicalOutput(index, out, acts, ragel.TrackRaw, &w.engine.flags, 0, allowSSRF); !av || hit || cm != (classicalInspectMatch{}) {
					return 0, 0, false
				}
			}
			if hasNorm {
				decAbs := absentEffects(fx, true, decShape)
				if !allowSSRF {
					decAbs |= checkAuthority
				}
				if (decAbs & allClassicalChecks) != allClassicalChecks {
					if cm, hit, _, av := w.cachedEvalClassicalOutput(index, out, acts, ragel.TrackDecoded, &w.engine.flags, 0, allowSSRF); !av || hit || cm != (classicalInspectMatch{}) {
						return 0, 0, false
					}
				}
			}
		}
	}

	if w.context.active && w.context.screen && f.loc == LocHeader && f.name == "referer" &&
		meta.referencePage() {
		w.context.page = true
	}
	shape, fit := uint8(DimAlphaIdentPurity+1), float32(0.22)
	if (rawShape || decShape) && viewLen >= 2 && envelope != 0 {
		shape, fit = uint8(DimStructuredLike+1), 0.80
	} else if st.Spaces > 0 || (hasNorm && st.NormSpaces > 0) {
		shape, fit = uint8(DimNaturalTextLike+1), 0.80
	} else if st.Digits == 0 && st.Symbols == 0 && !hasNorm {
		fit = 1.0
	}

	return shape, fit, true
}

func (views *fieldProjections) isStrictCleanTelemetryCookie(meta *httpFieldMeta, sc *ragel.Scratch, raw, view []byte, hasNorm bool, name string, rm, vm *[4]uint64, wire, projection *cookieViewFacts, eng *payloadRulesEngine) bool {
	if len(raw) < 5 || len(raw) > 4096 || len(view) < 5 || len(view) > 4096 {
		return false
	}
	vCheck := view
	vmCheck := vm
	var innerMask [4]uint64
	var shape labelSyntaxBits
	link := views.reference(hasNorm)
	if len(view) >= 7 && view[0] == '"' && view[len(view)-1] == '"' {
		vCheck, innerMask, link, shape = views.cookieInterior(view, hasNorm, vm)
		if shape&labelUnquoted == 0 {
			return false
		}
		projection = nil
		vmCheck = &innerMask
	}
	// Strictly allow only [A-Za-z0-9_.\-|~+/=,&:? ] (plus space-prefixed parenthesized timezone labels and KV email values) on view.
	const telAllowed0 = (uint64(0x3ff) << '0') | (1 << ' ') | (1 << '$') | (1 << '&') | (1 << '(') | (1 << ')') | (1 << '+') | (1 << ',') | (1 << '-') | (1 << '.') | (1 << '/') | (1 << ':') | (1 << ';') | (1 << '=') | (1 << '?')
	const telAllowed1 = (uint64(1) << ('@' - 64)) | (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64)) | (1 << ('|' - 64)) | (1 << ('~' - 64))
	if (vmCheck[0]&^telAllowed0) != 0 || (vmCheck[1]&^telAllowed1) != 0 || (vmCheck[2]|vmCheck[3]|rm[2]|rm[3]) != 0 {
		return false
	}
	if vmCheck[0]&(1<<'$'|1<<';'|1<<'('|1<<')') != 0 {
		if maskHas(vmCheck, ';') && maskHas(rm, ';') {
			return false
		}
		if shape == 0 {
			shape = views.labelSyntax(vCheck, hasNorm, false)
		}
		if !shape.dollar() || shape&labelBadSeparator != 0 || shape&labelParentheses == 0 {
			return false
		}
		if vmCheck[0]&(1<<'('|1<<')') != 0 && !(maskHas(vmCheck, '&') && maskHas(vmCheck, '=')) {
			return false
		}
	}
	if maskHas(vmCheck, '@') {
		if !maskHas(vmCheck, '&') || !maskHas(vmCheck, '=') || maskHas(vmCheck, '?') ||
			hasToken(vCheck, "://") || hasToken(vCheck, "@type") || hasToken(vCheck, "@class") ||
			fieldPrototype(sc, hasNorm, vCheck, vmCheck) {
			return false
		}
	}
	if maskHas(vmCheck, '?') && len(raw) >= 36 && len(raw) <= 384 && (maskHas(rm, '?') || maskHas(rm, '%')) {
		meta.selectCookieRole()
	}
	if maskHas(vmCheck, '?') && !meta.acceptsKeyHexMeta(len(raw), rm) {
		if !(maskHas(vmCheck, '&') && maskHas(vmCheck, '=') && hasToken(vCheck, "://")) {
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
	if !meta.passesEncodedGuard(LocCookie, raw, vCheck, rm, vmCheck) {
		return false
	}
	pairs := maskHas(vmCheck, '&') && maskHas(vmCheck, '=')
	labels := sc == nil && maskHas(vmCheck, ' ')
	if pairs || labels {
		var shape assignmentShape
		if labels {
			shape = inspectCookieAssignments(vCheck, true, eng, nil)
		} else {
			shape = projection.keys(vCheck)
		}
		if pairs && shape&(assignmentPlain|assignmentDistinct) == 0 || labels && shape&assignmentValidLabels == 0 {
			return false
		}
	}
	if maskHas(vmCheck, ':') {
		if sliceHasPrefixASCII(vCheck, "http/") || sliceHasPrefixASCII(vCheck, "data:") ||
			sliceHasPrefixASCII(vCheck, "phar:") || sliceHasPrefixASCII(vCheck, "file:") ||
			singleLineHeaderSpoofProof(vCheck).family != "" {
			return false
		}
	}
	if (rm[0]|vmCheck[0])&(1<<'.'|1<<'/') != 0 {
		if maskHas(rm, '.') && wire.filename(raw, rm) {
			return false
		}
		if wire.resource(raw, name, rm, views.reference(false)) {
			return false
		}
		if hasNorm || len(vCheck) != len(raw) {
			if projection.filename(vCheck, vmCheck) ||
				projection.resource(vCheck, name, vmCheck, link) {
				return false
			}
		}
	}
	if maskHas(vmCheck, '-') && maskLetter(vmCheck, 'f') && maskLetter(vmCheck, 'i') && projection.hasNameToken(vCheck, sc, hasNorm) {
		return false
	}
	return true
}

func isCleanCookiePostC99URLOutput(out ragel.RegionOutput, width int, meta *httpFieldMeta, st *ragel.StreamStats) bool {
	if isCleanSingleLayerCookieURLOutput(width, meta.layers, out, st) {
		return true
	}
	return out.Meta().ZeroDecisionEffects && st.Backslashes == 0 && st.BytesTotal == width &&
		st.NestedLayers <= 2 && meta.layers <= 2 &&
		st.HexUniEsc == 0 && st.HTMLEntCount == 0 && st.CommentHits == 0 &&
		!maskHas(&st.NormByteMask, '%')
}

func isCleanSingleLayerCookieURLOutput(width int, layers uint8, out ragel.RegionOutput, st *ragel.StreamStats) bool {
	return singleLayerCookie(width, int(layers), st, out.Literals(ragel.TrackRaw))
}

func (w *HTTPRegionWorkspace) cookieTelemetryOutput(index int, out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, meta *httpFieldMeta, name string, decoded bool) bool {
	width := out.Width()
	tr := ragel.TrackRaw
	vm := &st.RawByteMask
	viewLen := width
	viewTrim := &st.RawTrim
	if decoded {
		tr = ragel.TrackDecoded
		vm = &st.NormByteMask
		viewLen = st.NormLen
		viewTrim = &st.NormTrim
	}
	eligible := w.postCache.index == index && st.BytesTotal == width && width > 0 && !meta.truncated && (!decoded || viewLen > 0)
	if eligible {
		if x := w.postCache.telemetry[tr]; x != 0 {
			return x == cookieTelemetryMatch
		}
	}
	result := false
	if width >= 5 && width <= 4096 && viewLen >= 5 && viewLen <= 4096 &&
		(st.RawByteMask[2]|st.RawByteMask[3]|vm[2]|vm[3]) == 0 {
		const telAllowed0 = (uint64(0x3ff) << '0') | (1 << ' ') | (1 << '$') | (1 << '&') | (1 << '(') | (1 << ')') | (1 << '+') | (1 << ',') | (1 << '-') | (1 << '.') | (1 << '/') | (1 << ':') | (1 << ';') | (1 << '=') | (1 << '?') | (1 << '"')
		const telAllowed1 = (uint64(1) << ('@' - 64)) | (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64)) | (1 << ('|' - 64)) | (1 << ('~' - 64))
		if (vm[0]&^telAllowed0) == 0 && (vm[1]&^telAllowed1) == 0 &&
			viewTrim.LeadWS == 0 && viewTrim.TrailWS == 0 &&
			viewTrim.FirstByte != '/' && viewTrim.LastByte != '.' &&
			!(maskHas(vm, '|') && maskHas(vm, ' ')) &&
			!(viewTrim.FirstByte == '-' && (maskHas(vm, ' ') || maskHas(vm, '='))) &&
			!(maskHas(vm, ';') && maskHas(&st.RawByteMask, ';')) &&
			!(maskHas(vm, '?') && !(meta != nil && meta.acceptsKeyHexMeta(width, &st.RawByteMask)) &&
				!(maskHas(vm, '&') && maskHas(vm, '=') && outLexBits(out, tr)&(1<<lexProtoSep) != 0)) {
			ancRaw := outAnchorBits(acts, ragel.TrackRaw)
			ancView := outAnchorBits(acts, tr)
			lexView := outLexBits(out, tr)
			if ancRaw&(ancMagicB64|ancCookieSerPfx|ancACED) == 0 &&
				ancView&(ancMagicB64|ancCookieSerPfx|ancACED|ancDataPharHTTP|ancFileScheme) == 0 &&
				(!maskHas(vm, ':') || lexView&(1<<lexHeaderSpoof) == 0) &&
				(!maskHas(vm, '@') || (maskHas(vm, '&') && maskHas(vm, '=') && !maskHas(vm, '?') && lexView&(1<<lexProtoSep|1<<lexAtTypeClass) == 0 && !fieldPrototypeOutput(out, tr, vm))) &&
				fieldEncodedGuardOutput(st, ancRaw, ancView, meta, LocCookie, width, viewLen, &st.RawByteMask, vm, decoded) {
				pas := passiveResourceKey(name)
				if !outHasUploadFilename(out, ragel.TrackRaw, &st.RawByteMask) &&
					!outHasResourcePath(out, ragel.TrackRaw, &st.RawByteMask, pas) &&
					(!decoded || (!outHasUploadFilename(out, tr, vm) && !outHasResourcePath(out, tr, vm, pas))) &&
					!(maskHas(vm, '-') && lexView&(1<<lexCookieNameTok) != 0) {
					unwrap := viewLen >= 7 && viewTrim.FirstByte == '"' && viewTrim.LastByte == '"'
					if !maskHas(vm, '"') || unwrap {
						if maskHas(vm, '&') && maskHas(vm, '=') {
							fa := cookiePairFacts(out, tr)
							// Distinct also requires every pair to have a nonempty key.
							result = !unwrap && fa.Plain || unwrap && fa.QuotedPlain
						} else if !maskHas(vm, '$') && !maskHas(vm, '(') && !maskHas(vm, ')') && !maskHas(vm, ';') {
							result = true
						}
					}
				}
			}
		}
	}
	if eligible {
		w.postCache.telemetry[tr] = cookieTelemetryOther
		if result {
			w.postCache.telemetry[tr] = cookieTelemetryMatch
		}
	}
	return result
}

func (w *HTTPRegionWorkspace) canSkipObfuscationOutput(index int, out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, hasNorm bool, f httpParamRef, meta *httpFieldMeta) bool {
	lexRaw := outLexBits(out, ragel.TrackRaw)
	lexView := lexRaw
	if hasNorm {
		lexView = outLexBits(out, ragel.TrackDecoded)
	}
	if lexRaw&(1<<lexUploadConfig) != 0 || (hasNorm && lexView&(1<<lexUploadConfig) != 0) {
		return false
	}
	zeroEff := out.Meta().ZeroDecisionEffects
	if zeroEff && w.canSkipZeroSignalObfuscationOutput(index, out, st, acts, f, meta, true) {
		return true
	}
	width := out.Width()
	isCookiePair := meta.component == httpPair && f.loc == LocCookie && meta.argument == 0
	isAcceptStar := f.loc == LocHeader && f.name == "accept"
	if !spellingPrerequisites(meta, st, width, isCookiePair, isAcceptStar) {
		return false
	}
	rm := &st.RawByteMask
	vm := rm
	viewWidth := width
	viewTrim := &st.RawTrim
	cueTrack := ragel.TrackRaw
	if hasNorm {
		cueTrack = ragel.TrackDecoded
		vm = &st.NormByteMask
		viewWidth = st.NormLen
		viewTrim = &st.NormTrim
	}
	ancRaw := outAnchorBits(acts, ragel.TrackRaw)
	ancView := ancRaw
	if hasNorm {
		ancView = outAnchorBits(acts, ragel.TrackDecoded)
	}
	pasKey := passiveResourceKey(f.name)
	encGuardOK := fieldEncodedGuardOutput(st, ancRaw, ancView, meta, f.loc, width, viewWidth, rm, vm, hasNorm)

	// 1. Exact O(1) StreamStats bitmask mirror of captureObfuscation.
	if !isCookiePair && (f.loc != LocHeader || f.name != "user-agent") && unstructuredSpelling(width, rm, vm) &&
		encGuardOK &&
		!(st.URLEncBytes != 0 && (f.loc == LocQuery || meta.container == httpForm)) &&
		!(width <= 64 && meta.preCleanFlags&preCleanSlashOrHTTP != 0) {
		sec1OK := true
		if (rm[0]|vm[0])&(1<<'.'|1<<'/') != 0 || (rm[1]|vm[1])&(1<<('\\'&63)|1<<('~'&63)) != 0 || (width >= 3 && width <= 4) {
			if maskHas(rm, '.') && (st.RawTrim.LastByte == '.' || st.RawTrim.TrailWS != 0 ||
				(st.Freq['.'] >= 2 && (hasNorm || st.URLEncBytes != 0 || width > 512 || st.HighBytes != 0 || st.NullBytes != 0 ||
					outTailEdgeBits(out, ragel.TrackRaw)&(tailEdgeExec|tailEdgeUploadTail) != 0))) {
				sec1OK = false
			}
			pureLongDot := st.URLEncBytes == 0 && !hasNorm && width > 4 &&
				(rm[0]|vm[0])&(1<<'/') == 0 &&
				(rm[1]|vm[1])&(1<<('\\'&63)|1<<('~'&63)) == 0
			if sec1OK && outHasUploadFilename(out, ragel.TrackRaw, rm) {
				sec1OK = false
			}
			if sec1OK && !pureLongDot {
				if outHasResourcePath(out, ragel.TrackRaw, rm, pasKey) {
					sec1OK = false
				} else if hasNorm && (outHasUploadFilename(out, ragel.TrackDecoded, vm) || outHasResourcePath(out, ragel.TrackDecoded, vm, pasKey)) {
					sec1OK = false
				}
			}
		}
		if sec1OK {
			return true
		}
	}
	isZeroOrMorph := func() bool {
		return zeroEff || w.cachedPostC99MorphCleanNoExecBoolOutput(index, out)
	}

	// 2. Location-specific O(1) bitmask & C99-verified checks.
	switch f.loc {
	case LocPath:
		if !hasNorm && st.URLEncBytes == 0 && st.Backslashes == 0 &&
			!maskHas(rm, '.') && !st.HasAnyRawByte(&nonFieldWord) && encGuardOK {
			return true
		}
	case LocCookie:
		singleLayerCk := isCleanSingleLayerCookieURLOutput(width, meta.layers, out, st)
		if isCookiePair && (!hasNorm || singleLayerCk) &&
			!maskHas(rm, '<') && !maskHas(rm, '?') && !maskHas(rm, '`') && !(maskHas(rm, '[') && maskHas(rm, '(')) &&
			!maskHas(vm, '<') && !maskHas(vm, '?') && !maskHas(vm, '`') && !(maskHas(vm, '[') && maskHas(vm, '(')) {
			return true
		}
		if viewWidth == 2 && !isCookiePair && fieldEnvelope(st, hasNorm) != 0 {
			return true
		}
		if viewWidth >= 2 && viewWidth < 5 && !isCookiePair && isPureCleanCookiePipeMask(vm) && encGuardOK {
			return true
		}
		if !hasNorm && viewWidth >= 6 && viewWidth <= 254 && maskHas(vm, '@') && maskHas(vm, '.') &&
			outIsCleanEmail(out, ragel.TrackRaw, vm) && encGuardOK {
			return true
		}
		if !hasNorm && viewWidth >= 12 && !isCookiePair && meta.preCleanFlags&preCleanCookieEyJPrefix != 0 &&
			!maskHas(rm, 0x60) && !(maskHas(rm, '[') && maskHas(rm, '(')) &&
			outTailEdgeBits(out, ragel.TrackRaw)&tailEdgeExec == 0 && lexRaw&(1<<lexSemiDot) == 0 {
			if meta.benignSerialized {
				return true
			}
			if width <= 1536 && isPureBase64Mask(rm) && meta.preCleanFlags&preCleanCookieEyJCookie != 0 {
				return true
			}
		}
		if viewWidth >= 5 {
			if !hasNorm {
				if (isPureCleanCookiePipeMask(rm) || meta.dollarCookieMeta(width, rm) || meta.cookieWireTokenMeta(width, rm, true)) && encGuardOK {
					return true
				}
				if encGuardOK {
					if simpleCookieOutput(out, ragel.TrackRaw, width, rm) {
						return true
					}
					if !isCookiePair && st.RawTrim.LeadWS == 0 && st.RawTrim.TrailWS == 0 &&
						st.RawTrim.FirstByte == '{' && st.RawTrim.LastByte == '}' && !maskHas(rm, '\\') &&
						outRecordForm(out, meta, false, true, recordObject) {
						return true
					}
				}
			} else if st.Backslashes == 0 && encGuardOK && (singleLayerCk || isCleanCookiePostC99URLOutput(out, width, meta, st)) {
				if isPureCleanCookiePipeMask(vm) ||
					decodedCookieToken(viewWidth, vm, meta.normCookieForm) ||
					(!maskHas(vm, '.') && isPureBase64Mask(vm) && ancView&(ancMagicB64|ancEyJ|ancACED|ancCookieSerPfx) == 0) ||
					simpleCookieOutput(out, ragel.TrackDecoded, viewWidth, vm) ||
					(!isCookiePair && outRecordForm(out, meta, true, true, recordAny)) {
					return true
				}
			}
			if !isCookiePair && (!hasNorm || singleLayerCk) && w.cookieTelemetryOutput(index, out, st, acts, meta, f.name, hasNorm) {
				return true
			}
		}
		// Mirror captureObfuscation's zero-signal/morph-clean cookieSafeObf0/1 fast path (including
		// viewWidth 2..4 cookies) so clean cookies settle without observeOutput.
		if !isCookiePair && meta.component == httpValueOnly &&
			st.Backslashes == 0 && st.HighBytes == 0 && st.NormHighBytes == 0 &&
			!maskHas(vm, '%') && (!hasNorm || st.SingleLayerURL || st.NestedLayers <= 2) &&
			isZeroOrMorph() {
			const cookieSafeObf0 = uint64(0xffffffff) | (1 << '<') | (1 << '>') | (1 << '\'') | (1 << '"') | (1 << '(') | (1 << ')') | (1 << '#')
			const cookieSafeObf1 = (1 << ('\\' - 64)) | (1 << ('`' - 64)) | (1 << ('{' - 64)) | (1 << ('}' - 64)) | (1 << ('[' - 64)) | (1 << (']' - 64)) | (1 << ('^' - 64)) | (uint64(1) << 63)
			if viewWidth >= 2 && viewWidth <= 4096 &&
				(vm[0]&cookieSafeObf0) == 0 && (vm[1]&cookieSafeObf1) == 0 && (vm[2]|vm[3]) == 0 &&
				(viewTrim.LeadWS != 0 || viewTrim.FirstByte != '/') &&
				(viewTrim.LeadWS != 0 || viewTrim.FirstByte != '-') &&
				(viewTrim.TrailWS != 0 || viewTrim.LastByte != '.') &&
				!maskHas(vm, '$') &&
				!(maskHas(vm, ';') && (maskHas(rm, ';') || lexView&(1<<lexSemiDot|1<<lexSemiSpace) != 0)) &&
				lexView&(1<<lexDotDot|1<<lexDoubleDash|1<<lexProtoSep) == 0 &&
				ancRaw&(ancMagicB64|ancEyJ|ancACED|ancCookieSerPfx) == 0 &&
				ancView&(ancMagicB64|ancEyJ|ancACED|ancCookieSerPfx) == 0 &&
				encGuardOK &&
				!fieldPrototypeOutput(out, cueTrack, vm) &&
				(!maskHas(vm, '&') || !maskHas(vm, '=') || cookiePairFacts(out, cueTrack).Distinct) &&
				(!maskHas(vm, ':') || lexView&(1<<lexHeaderSpoof) == 0) &&
				((rm[0]|vm[0])&(1<<'.'|1<<'/') == 0 ||
					(!outHasUploadFilename(out, ragel.TrackRaw, rm) &&
						!(st.Freq['.'] >= 2 && outTailEdgeBits(out, ragel.TrackRaw)&tailEdgeUploadTail != 0) &&
						!outHasResourcePath(out, ragel.TrackRaw, rm, pasKey) &&
						(!hasNorm || (!outHasUploadFilename(out, cueTrack, vm) &&
							outTailEdgeBits(out, cueTrack)&tailEdgeUploadTail == 0 &&
							!outHasResourcePath(out, cueTrack, vm, pasKey))))) {
				return true
			}
		}
	case LocHeader:
		if !hasNorm {
			switch f.name {
			case "user-agent":
				if meta.preCleanFlags&preCleanHeaderUserAgent != 0 {
					return true
				}
			case "accept":
				if meta.preCleanFlags&preCleanHeaderAccept != 0 {
					return true
				}
			case "accept-language":
				if meta.preCleanFlags&preCleanHeaderAcceptLang != 0 {
					return true
				}
			case "referer", "origin":
				if w.isPublicHTTPOutput(index, out, ragel.TrackRaw, st, acts, false, false) {
					return true
				}
			case "if-none-match", "etag":
				if meta.preCleanFlags&preCleanETag != 0 {
					return true
				}
			default:
				if isSecCHUAHeaderName(f.name) && meta.preCleanFlags&preCleanHeaderClientHint != 0 {
					return true
				}
			}
		}
		if !hasNorm && !meta.unfolded && width >= 4 && width <= 1024 &&
			f.name != "authorization" && f.name != "proxy-authorization" && f.name != "host" && f.name != "cookie" &&
			!reservedHTTPKey(unsafeStrBytes(f.name)) {
			if width >= 16 && !maskHas(rm, '.') && meta.preCleanFlags&preCleanCookieEyJHeader != 0 {
				return true
			}
			const hdrCustomAllowed0 = (uint64(0x3ff) << '0') | (1 << '+') | (1 << '-') | (1 << '.') | (1 << '/') | (1 << ':') | (1 << '=') | (1 << ',')
			const hdrCustomAllowed1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64)) | (1 << ('|' - 64))
			if width <= 512 && (rm[0]&^hdrCustomAllowed0) == 0 && (rm[1]&^hdrCustomAllowed1) == 0 &&
				st.RawTrim.LeadWS == 0 && st.RawTrim.TrailWS == 0 &&
				st.RawTrim.FirstByte != '/' && st.RawTrim.FirstByte != '.' && st.RawTrim.FirstByte != '-' &&
				st.RawTrim.FirstByte != ':' && st.RawTrim.LastByte != '.' {
				if ancRaw&(ancMagicB64|ancEyJ|ancACED|ancCookieSerPfx) == 0 && encGuardOK &&
					!(maskHas(rm, '|') && maskHas(rm, ':')) &&
					lexRaw&(1<<lexHeaderSpoof) == 0 && !tailCue(rm) &&
					(!maskHas(rm, '/') || !outHasResourcePath(out, ragel.TrackRaw, rm, pasKey)) &&
					(width < 5 || !fieldPrototypeOutput(out, ragel.TrackRaw, rm)) {
					return true
				}
			}
		}
		if hasNorm && (f.name == "referer" || f.name == "origin") &&
			rm[0]&(1<<'\n'|1<<'\r'|1<<0|1<<'<'|1<<'>'|1<<'\''|1<<'"'|1<<'$') == 0 &&
			rm[1]&(1<<('\\'&63)|1<<('|'&63)|1<<('{'&63)|1<<(0x60&63)) == 0 &&
			outTailEdgeBits(out, ragel.TrackRaw)&tailEdgeExec == 0 &&
			lexRaw&(1<<lexSemiDot) == 0 &&
			w.isPublicHTTPOutput(index, out, ragel.TrackDecoded, st, acts, true, true) {
			return true
		}
	case LocQuery, LocBody:
		if viewWidth == 1 && viewTrim.LeadWS == 0 && (viewTrim.FirstByte == '/' || viewTrim.FirstByte == '-') {
			return true
		}
		if viewWidth >= 1 && viewWidth <= 4 &&
			(vm[0]&nonCleanCookiePipeMask0) == 0 &&
			(vm[1]&(nonCleanCookiePipeMask1|(1<<('|'-64))|(1<<('~'-64)))) == 0 &&
			(vm[0]|rm[0])&(1<<'.'|1<<':'|1<<'/'|1<<';') == 0 &&
			ancView&ancDOSReserved == 0 {
			return true
		}
		if viewWidth >= 3 && viewWidth <= 256 &&
			viewTrim.LeadWS == 0 && viewTrim.TrailWS == 0 &&
			(vm[0]&^(uint64(1)<<' ')) == 0 && (vm[1]&^0x07fffffe07fffffe) == 0 &&
			(viewTrim.FirstByte|32) != 'e' &&
			ancView&ancTwoCharCmd == 0 && !mayInspectObfuscatedParamOutput(width, rm, vm, &f, meta, false) {
			return true
		}
		if (!hasNorm || (st.SingleLayerURL && st.Backslashes == 0 && !maskHas(vm, '%') && !st.QueryPlusDecoded && !maskHas(rm, '+'))) &&
			!maskHas(rm, '\\') && !maskHas(vm, '\\') && !maskHas(rm, '"') &&
			!(maskHas(vm, ':') && meta.hasNameUse(f.name, useRoute|useTarget)) &&
			encGuardOK && cleanColonSlashOutput(out, hasNorm, rm, vm, pasKey, lexRaw|lexView) {
			return true
		}
		if viewWidth >= 6 && viewWidth <= 254 && maskHas(vm, '@') && maskHas(vm, '.') &&
			outIsCleanEmail(out, cueTrack, vm) && encGuardOK {
			return true
		}
		if (!hasNorm || (st.SingleLayerURL && st.Backslashes == 0 && !maskHas(vm, '%'))) &&
			viewWidth >= 2 && fieldEnvelope(st, hasNorm) != 0 &&
			!maskHas(rm, '\\') && !maskHas(vm, '\\') && st.B64Len == 0 &&
			encGuardOK && !fieldPrototypeOutput(out, cueTrack, vm) &&
			outRecordForm(out, meta, hasNorm, false, recordObjectList) {
			return true
		}
		if viewWidth >= 5 && viewWidth <= 4096 &&
			!mayInspectObfuscatedParamOutput(width, rm, vm, &f, meta, false) &&
			viewTrim.LeadWS == 0 && viewTrim.TrailWS == 0 &&
			(viewTrim.LastByte != '.' || maskHas(vm, ' ')) &&
			viewTrim.FirstByte != '/' && viewTrim.FirstByte != ':' && viewTrim.FirstByte != '-' &&
			!(maskHas(vm, ' ') && (maskHas(vm, '-') || (viewTrim.FirstByte >= '0' && viewTrim.FirstByte <= '9'))) &&
			encGuardOK &&
			ancView&(ancMagicB64|ancEyJ|ancACED|ancCookieSerPfx|ancDataPharHTTP|ancFileScheme) == 0 &&
			lexView&(1<<lexObjTmplDanger|1<<lexScalarTmplDanger|1<<lexCmdRecordDanger|1<<lexServerScript) == 0 {
			const cleanTextAllowed0 = (uint64(0x3ff) << '0') | (1 << ' ') | (1 << ',') | (1 << '-') | (1 << '.') | (1 << ':')
			const cleanTextAllowed1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64))
			if (vm[0]&^cleanTextAllowed0) == 0 && (vm[1]&^cleanTextAllowed1) == 0 {
				if maskHas(vm, ':') && lexView&(1<<lexHeaderSpoof) != 0 {
					return false
				}
				if maskHas(vm, '.') || maskHas(vm, ':') {
					if maskHas(vm, '.') && maskLetter(vm, 'e') && maskLetter(vm, 'y') && maskLetter(vm, 'j') {
						return false
					}
					if outHasDottedUploadCand(out, cueTrack, vm) || outHasResourcePath(out, cueTrack, vm, pasKey) {
						return false
					}
					if hasNorm && (maskHas(rm, '.') || maskHas(rm, ':')) {
						if outHasDottedUploadCand(out, ragel.TrackRaw, rm) || outHasResourcePath(out, ragel.TrackRaw, rm, pasKey) {
							return false
						}
					}
				}
				return true
			}
		}
		if meta.component == httpValueOnly && st.Backslashes == 0 && st.HighBytes == 0 && st.NormHighBytes == 0 &&
			!meta.hasNameUse(f.name, useRoute|useTarget) && (!hasNorm || (st.SingleLayerURL && !maskHas(vm, '%'))) && !maskHas(vm, '%') &&
			!mayInspectObfuscatedParamOutput(width, rm, vm, &f, meta, false) && isZeroOrMorph() {
			const qbSafeProse0 = uint64(0xffffffff) | (1 << '"') | (1 << '#') | (1 << '$') | (1 << '%') |
				(1 << '&') | (1 << '(') | (1 << ')') | (1 << '*') | (1 << '+') | (1 << '/') |
				(1 << ';') | (1 << '<') | (1 << '=') | (1 << '>') | (1 << '?')
			const qbSafeProse1 = (1 << ('@' - 64)) | (1 << ('[' - 64)) | (1 << ('\\' - 64)) | (1 << (']' - 64)) |
				(1 << ('^' - 64)) | (1 << ('`' - 64)) | (1 << ('{' - 64)) | (1 << ('}' - 64)) | (uint64(1) << 63)
			if viewWidth >= 5 && viewWidth <= 65536 &&
				(vm[0]&qbSafeProse0) == 0 && (vm[1]&qbSafeProse1) == 0 && (vm[2]|vm[3]) == 0 &&
				viewTrim.LeadWS == 0 && viewTrim.TrailWS == 0 &&
				viewTrim.FirstByte != '-' && viewTrim.FirstByte != ':' && viewTrim.FirstByte != '.' && viewTrim.LastByte != '.' &&
				(!maskHas(vm, ' ') || (!maskHas(vm, '-') && (viewTrim.FirstByte < '0' || viewTrim.FirstByte > '9'))) &&
				((viewTrim.FirstByte|32) != 'e' || !maskHas(vm, ' ')) &&
				ancView&ancTwoCharCmd == 0 &&
				lexView&(1<<lexDotDot|1<<lexDoubleDash|1<<lexDoubleQuote) == 0 &&
				ancRaw&(ancMagicB64|ancEyJ|ancACED|ancCookieSerPfx) == 0 &&
				ancView&(ancMagicB64|ancEyJ|ancACED|ancCookieSerPfx) == 0 &&
				encGuardOK &&
				!fieldPrototypeOutput(out, cueTrack, vm) &&
				(!maskHas(vm, ':') || lexView&(1<<lexHeaderSpoof) == 0) &&
				(!maskHas(vm, '.') || (((st.Freq['.'] < 2) || outTailEdgeBits(out, cueTrack)&tailEdgeUploadTail == 0) &&
					!outHasUploadFilename(out, ragel.TrackRaw, rm) &&
					!outHasResourcePath(out, ragel.TrackRaw, rm, pasKey) &&
					(!hasNorm || (!outHasUploadFilename(out, cueTrack, vm) && !outHasResourcePath(out, cueTrack, vm, pasKey))))) {
				return true
			}
		}
		if meta.component == httpValueOnly && !meta.hasNameUse(f.name, useDirective) &&
			width >= 11 && width <= 4096 && st.Backslashes == 0 && st.HighBytes == 0 && st.NormHighBytes == 0 && !st.HasFences &&
			rm[0]&(1<<'\n'|1<<'\r'|1<<0|1<<'<'|1<<'>'|1<<'\''|1<<'"'|1<<'$') == 0 &&
			rm[1]&(1<<('\\'&63)|1<<('|'&63)|1<<('{'&63)|1<<('}'&63)|1<<(0x60&63)) == 0 &&
			(rm[2]|rm[3]) == 0 && outTailEdgeBits(out, ragel.TrackRaw)&tailEdgeExec == 0 && isZeroOrMorph() &&
			(!hasNorm && st.URLEncBytes == 0 && ancRaw&ancProtoVer == 0 &&
				w.isPublicHTTPOutput(index, out, ragel.TrackRaw, st, acts, true, false) &&
				!outHasResourcePath(out, ragel.TrackRaw, rm, pasKey) ||
				hasNorm && st.NestedLayers <= 2 && (vm[2]|vm[3]) == 0 &&
					outTailEdgeBits(out, ragel.TrackDecoded)&tailEdgeExec == 0 &&
					ancView&ancProtoVer == 0 &&
					w.isPublicHTTPOutput(index, out, ragel.TrackDecoded, st, acts, true, false) &&
					!outHasResourcePath(out, ragel.TrackDecoded, vm, pasKey)) {
			return true
		}
	}

	// 3. Exact O(1) negation of completeArgument -> scalarTrackProof across both Raw and SingleLayerURL tracks.
	if !isCookiePair &&
		(f.loc == LocHeader && f.name != "user-agent" ||
			f.loc == LocCookie ||
			f.loc == LocQuery ||
			(f.loc == LocBody && (meta.container == httpForm || meta.container == httpJSON))) &&
		width <= maxProofBytes &&
		(width < 256 || !interruptedFieldMask(rm) && !interruptedFieldMask(vm)) &&
		!scalarCueMask(width, &st.RawTrim, rm, st.Freq['.']) &&
		(!hasNorm || !scalarCueMask(viewWidth, viewTrim, vm, 0)) &&
		(rm[0]&(1<<'\r'|1<<'\n')) == 0 &&
		(!hasNorm || (st.SingleLayerURL && st.Backslashes == 0 && (rm[0]&(1<<'$')) == 0 && (vm[0]&(1<<'\r'|1<<'\n'|1<<0x1b|1<<'%'|1<<'$')) == 0 && !(maskHas(vm, '{') && maskHas(vm, '}')))) &&
		(hasNorm || (rm[0]&(1<<'%')) == 0) &&
		!maskHas(rm, '\\') && !(maskHas(rm, '{') && maskHas(rm, '}')) &&
		(rm[0]&(1<<':'|1<<'/'|1<<';'|1<<',') != (1<<':' | 1<<'/' | 1<<';' | 1<<',')) &&
		(rm[0]&(1<<'$'|1<<':') != (1<<'$' | 1<<':')) &&
		(f.loc == LocHeader || !mayInspectObfuscatedParamOutput(width, rm, vm, &f, meta, false)) &&
		encGuardOK &&
		lexRaw&(1<<lexObjTmplDanger|1<<lexScalarTmplDanger|1<<lexCmdRecordDanger|1<<lexServerScript|1<<lexUploadConfig|1<<lexHeaderSpoof) == 0 &&
		(!hasNorm || lexView&(1<<lexObjTmplDanger|1<<lexScalarTmplDanger|1<<lexCmdRecordDanger|1<<lexServerScript|1<<lexUploadConfig|1<<lexHeaderSpoof) == 0) &&
		!outHasUploadFilename(out, ragel.TrackRaw, rm) &&
		!outHasResourcePath(out, ragel.TrackRaw, rm, pasKey) &&
		(!hasNorm || (!outHasUploadFilename(out, ragel.TrackDecoded, vm) && !outHasResourcePath(out, ragel.TrackDecoded, vm, pasKey))) {
		return true
	}
	return false
}

// scalarCueMask is an O(1) StreamStats bitmask guard mirroring scalarCue so
// Section 3 of canSkipObfuscationOutput never skips cold scalar/structured proofs.
func scalarCueMask(width int, trim *ragel.TrackTrimStats, m *[4]uint64, dotFreq uint16) bool {
	if width < 3 {
		return false
	}
	if m[0]&(1<<'<'|1<<'(') != 0 || m[1]&(1<<(0x60&63)|1<<('|'-64)|1<<('^'-64)) != 0 {
		return true
	}
	if m[1]&(1<<('['-64)|1<<(']'-64)) == (1<<('['-64) | 1<<(']'-64)) {
		return true
	}
	if m[0]&(1<<'=') != 0 && (m[0]&(1<<'&'|1<<';'|1<<',') != 0 || m[1]&(1<<('_'-64)) != 0) {
		return true
	}
	if m[0]&(1<<'.') != 0 && (dotFreq >= 2 || trim.LastByte == '.' || trim.TrailWS != 0 || m[0]&(1<<':') != 0 || m[2]|m[3] != 0) {
		return true
	}
	if m[0]&(1<<' '|1<<'\t') != 0 && m[0]&(1<<'/'|1<<'+'|1<<'='|1<<':'|1<<'\''|1<<'"'|1<<';'|1<<'>') != 0 {
		return true
	}
	return false
}

const (
	cookieTelemetryOther uint8 = iota + 1
	cookieTelemetryMatch
)
