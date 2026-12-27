//go:build minirehs_regions

package secvec

import (
	"errors"
	"math/bits"

	"github.com/yaklang/minirehs/ragel"
)

// HTTPValueVector is a separate local schema. 0..87 retain the payload
// prefix, 88..95 describe the carrier, 96..127 the value structure, and
// 128..159 the changes from the scanner's raw to decoded track. There are
// no route, host, sibling-count or request-label inputs. Ordinary keys
// are excluded. DimValueMixed identifies the existing joint key/value
// scan of suspicious keys. Fast scalars only provide purity indicators.
type HTTPValueVector [160]float32

const (
	DimValuePath = 88 + iota
	DimValueQuery
	DimValueBody
	DimValueHeader
	DimValueCookie
	DimValueForm
	DimValueJSON
	DimValueMixed // a suspicious key is included in the payload prefix
	DimValueDigits
	DimValueLetters
	DimValueHex
	DimValueBase64
	DimValueUpper
	DimValueLower
	DimValueSpace
	DimValueNonASCII
	DimValueDot
	DimValueEqual
	DimValuePipe
	DimValueColon
	DimValueDollar
	DimValueAmp
	DimValueComma
	DimValueTilde
	DimValueDash
	DimValueUnderscore
	DimValueSlash
	DimValueBackslash
	DimValuePercent
	DimValuePlus
	DimValueAt
	DimValueQuotes
	DimValueControls
	DimValueBraces
	DimValueGrouping
	DimValueDelimiters
	DimValueURLSafe
	DimValuePadded
	DimValueEnvelope
	DimValueDistinct
	DimValueDecoded
	DimValueCompression
	DimValueDigitDelta
	DimValueLetterDelta
	DimValueSpaceDelta
	DimValueSlashDelta
	DimValueHighDelta
	DimValueSymbolDelta
	DimValueAddedBytes
	DimValueLostBytes
	DimValueNewSeparators
	DimValueNewOperators
	DimValueNewQuotes
	DimValueNewBrackets
	DimValueNewControls
	DimValueNewPath
	DimValueResidual
	DimValueInvalidUTF8
	DimValueUTF8Changed
	DimValueNUL
	DimValueUnicode
	DimValueHTMLEntities
	DimValueHexEscapes
	DimValueLayers
	DimValueBase64Decoded
	DimValueDecodedGroups
	DimValueDecodedPairs
	DimValueDecodedURL
	DimValueDecodedEnvelope
	DimValueNewCategories
	DimValueLostCategories
	DimValueCommonCategories
)

// HTTPValueReport borrows the workspace. Values[i] always corresponds to
// Regions.Fields[i], even when slots were replaced or processing was batched.
type HTTPValueReport struct {
	HTTPInspection
	Values []HTTPValueVector
}

type httpValueScratch struct {
	lazyRatios                              bool
	globalPeaks                             *httpPeakPlan
	active, filtering, reviewing, blockPass bool
	hardAnomaly                             bool
	requestHit, requestHigh                 bool // before protocol, profile and behavior overrides
	shadowing                               bool
	basis                                   HTTPBehaviorBasis
	edge                                    bool
	edgeContent                             []ContentProfile
	letterIndex                             int // one-based ordinal if the sole anomaly is a lossy JSON projection
	markerIndex                             int // one-based control marker, packedRPCPrefix, or zero
	slots                                   []httpValueSlot
	out                                     []HTTPValueVector
}

// InspectValuesInto runs the original model and captures the additional
// per-value features in the same payload pass. Results are valid until reuse.
func (m *HTTPMultiModel) InspectValuesInto(raw []byte, cfg HTTPMultiConfig, profile *HTTPProfile, w *HTTPRegionWorkspace) (HTTPValueReport, error) {
	if w == nil {
		return HTTPValueReport{}, errors.New("secvec: HTTP region workspace required")
	}
	w.values.active = true
	defer func() { w.values.active = false }()
	r, err := m.InspectInto(raw, cfg, profile, w)
	if err != nil {
		return HTTPValueReport{}, err
	}
	for _, rank := range w.top.Finish() {
		w.values.out = append(w.values.out, w.values.slots[rank.Slot].vector)
	}
	return HTTPValueReport{HTTPInspection: r, Values: w.values.out}, nil
}

type httpValueSlot struct {
	counts                                                  httpValueCounts
	placement                                               labelPlacement
	tracks                                                  httpReviewTracks
	resolution, verified                                    HTTPResolution
	sqlEvidence, markupPair, passive, isolatedLink          bool
	computed, launch, eventLabel, clickCaption, history     bool
	timing                                                  bool
	uncorroborated, codeOrDocSuppressed, verifiedCodeDoc    bool
	proseOrSearchSuppressed                                 bool
	cleanBare, macroURL                                     bool
	verifiedTemplate, verifiedORM, verifiedStructuredDoc    bool
	activeTagSink, subshellCmd, hardSubshell, arithProbe    bool
	evidenceTier                                            uint8
	vector                                                  HTTPValueVector
	redirect, obfuscated, bare, canary, template, eventAttr bool
	tripleSlash                                             bool
}

func (s *httpValueScratch) capture(slot, index int, w *HTTPRegionWorkspace, v *PVec2x, risk float32, st *ragel.StreamStats) {
	if slot == len(s.slots) {
		s.slots = append(s.slots, httpValueSlot{})
	}
	// The filter never consumes a value without primitive evidence. A slot
	// reused for a low-risk field may retain old bytes, so check risk before
	// every read. The diagnostic path always emits all K vectors.
	if s.filtering && risk < minHTTPValueRisk {
		return
	}
	dst := &s.slots[slot]
	*dst = httpValueSlot{}
	x := &dst.vector
	copy(x[:88], v[:88])
	f := w.frame.batch.slots[index]
	meta := &w.views.fields[index]
	x[DimValuePath+locationIndex(f.loc)] = 1
	x[DimValueForm] = httpBit(meta.container == httpForm)
	x[DimValueJSON] = httpBit(meta.container == httpJSON)
	// In the exceptional mixed-key case the prefix is evidence about the
	// pair. Never describe that evidence as a clean cookie value.
	if len(w.frame.batch.rawSlices[index]) != len(f.value) {
		x[DimValueMixed] = 1
	} else if st == nil {
		// Fast paths recognize only empty, numeric, identifier or UUID/hex scalars.
		x[DimValueDigits] = httpBit(v[DimNumericPurity] == 1)
		x[DimValueLetters] = httpBit(v[DimAlphaIdentPurity] == 1)
		x[DimValueURLSafe] = httpBit(len(f.value) > 0)
	} else if st.BytesTotal > 0 {
		var counts *httpValueCounts
		if s.lazyRatios {
			counts = &dst.counts
		}
		x.structure(st, counts)
		if st.HasDecoded && st.NormLen > 0 && !meta.truncated {
			x.delta(st, w.embed.sc)
		}
	}
	if s.filtering && st != nil {
		// Retain the origin of ambiguous lexical signals while the lane
		// is live. The original embedding pools several sources together.
		sc, e := w.embed.sc, w.engine
		if v[Dim2xSubOpenRedirect] > 0 {
			for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
				if tr == ragel.TrackDecoded && !x.decoded() {
					break
				}
				dst.bare = dst.bare || sc.TrackReg(tr, e.regs.bareOpenRedirScore) > 0
				dst.obfuscated = dst.obfuscated || sc.TrackReg(tr, e.regs.obfRedirRisk) > 0
				dst.redirect = dst.redirect || sc.TrackChainHits(tr, e.ids.openRedirect) > 0
				dst.canary = dst.canary || sc.TrackHasFlag(tr, e.flags.oastCanaryHost)
			}
			rawSlice := w.frame.batch.rawSlices[index]
			var sBuf [512]byte
			checkSlash, ref := w.fieldViews(meta).navigationText(rawSlice, f.loc == LocQuery || meta.container == httpForm, maskHas(&st.RawByteMask, '%'), sBuf[:])
			if rNav, ok := ref.navigate(checkSlash, navigationDestination); ok && rNav.relative && rNav.slashes >= 3 {
				dst.tripleSlash = true
			}
		}
		if v[DimPrimXSSEventProto] > 0 || v[DimPrimXSSTagDOM] > 0 {
			dst.eventAttr = sc.TrackChainHits(ragel.TrackRaw, e.ids.xssEventAttr) > 0 ||
				x.decoded() && sc.TrackChainHits(ragel.TrackDecoded, e.ids.xssEventAttr) > 0
			if !st.HasFences {
				rawSlice := w.frame.batch.rawSlices[index]
				hasIframe := fastSeekLowerNeedle(rawSlice, "<iframe") >= 0 ||
					(x.decoded() && fastSeekLowerNeedle(sc.NormBytes(), "<iframe") >= 0)
				for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
					if tr == ragel.TrackDecoded && !x.decoded() {
						break
					}
					if sc.TrackHasFlag(tr, e.flags.hardXSS) ||
						sc.TrackUnfencedHits(tr, e.ids.xssScriptOpen) > 0 ||
						(v[DimPrimXSSTagDOM] > 0 && sc.TrackUnfencedHits(tr, e.ids.xssPseudoProto) > 0) ||
						(hasIframe && sc.TrackUnfencedHits(tr, e.ids.xssEventAttr) > 0) {
						dst.activeTagSink = true
					}
				}
			}
		}
		if v[DimPrimTemplateExpr] > 0 || v[Dim2xSubSSTIEngine] > 0 {
			dst.template = sc.TrackChainHits(ragel.TrackRaw, e.ids.sstiExprGadget) > 0 ||
				sc.TrackChainHits(ragel.TrackRaw, e.ids.sstiReflect) > 0 ||
				x.decoded() && (sc.TrackChainHits(ragel.TrackDecoded, e.ids.sstiExprGadget) > 0 ||
					sc.TrackChainHits(ragel.TrackDecoded, e.ids.sstiReflect) > 0)
			if !st.HasFences && (sc.TrackSlot(ragel.TrackRaw, e.slots.arithProbeScore) >= 90 ||
				(x.decoded() && sc.TrackSlot(ragel.TrackDecoded, e.slots.arithProbeScore) >= 90)) {
				dst.arithProbe = true
			}
		}
		if !st.HasFences && (v[DimPrimCmdShellMeta] > 0 || v[DimPrimCmdBinOS] > 0 || v[Dim2xSubCMDiUnix] > 0) {
			for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
				if tr == ragel.TrackDecoded && !x.decoded() {
					break
				}
				if sc.TrackUnfencedHits(tr, e.ids.cmdSubshell) > 0 ||
					sc.TrackHasFlag(tr, e.flags.hardCmdUnix) {
					dst.hardSubshell = true
					dst.subshellCmd = true
				} else if sc.TrackHasFlag(tr, e.flags.shellDelay) {
					dst.subshellCmd = true
				}
			}
		}
		if s.reviewing {
			dst.captureReviewTracks(sc, e)
			if s.edge && (v[Dim2xEvasionPackerObfusc] >= minHTTPValueRisk || v[DimPrimXSSEventProto] >= minHTTPValueRisk) {
				// Retain the optional counters while this lane is still live.
				// Other slots are never read by the edge gate.
				for len(s.edgeContent) <= slot {
					s.edgeContent = append(s.edgeContent, ContentProfile{})
				}
				s.edgeContent[slot] = describeContent(e, sc, w.decodeLimit(), ContentCompact)
			}
		}
		if w.context.screen {
			if v[Dim2xSubCMDiUnix] >= minHTTPValueRisk && x[DimValueMixed] == 0 {
				dst.launch = completeLaunch(sc, f, meta)
			}
			if v[DimPrimCmdShellMeta] >= minHTTPValueRisk && !meta.broken && !meta.conflict &&
				!meta.overflow && !meta.identifier && !meta.filename && !meta.truncated && !meta.noTrack &&
				meta.invalidEscapes == 0 && !meta.residual && !meta.literal && meta.component == httpValueOnly &&
				(f.loc == LocBody || f.loc == LocQuery) && !isNavigationTarget(f.name) && x[DimValueMixed] == 0 {
				dst.placement = locateOperand(e, sc, w.frame.batch.rawSlices[index], payloadSignals(v).active)
			}
			dst.verified = w.verifyStructure(index, meta, sc, v, dst)
			if w.budget.timingSeen && w.budget.timingHost != nil && v[Dim2xEvasionPackerObfusc] == .92 {
				dst.timing = timingCookie(f, meta, sc, w.engine, v, w.budget.timingHost)
			}
			if meta.historyURL && dst.bare && !dst.obfuscated && !dst.redirect {
				dst.history = recordedURL(sc, f, meta, v)
			}
			if dst.verified == 0 && f.loc == LocCookie && v[DimPrimSQLFunc] >= minHTTPValueRisk {
				dst.clickCaption = clickCaption(f, meta, sc, e, v)
			}
			if dst.eventAttr && meta.argument == ragel.SyntaxJSON {
				dst.eventLabel = w.eventLabels(index, sc, v)
			}
			if meta.argument == ragel.SyntaxSQL && dst.verified == 0 {
				dst.computed = w.computedList(f, meta, sc, v) && w.uniqueReportKey(index)
			}
			var wire *fieldProjections
			if (dst.bare || dst.redirect) && st.HasDecoded {
				wire = w.argumentProjection(meta, w.frame.batch.rawSlices[index], f.value)
			}
			dst.context(f, meta, sc, e, v, wire)
			dst.captureProvenance(w.frame.batch.rawSlices[index], f, meta, sc, e, v)
			dst.evidenceTier = computeSlotEvidenceTier(dst, sc, e, st, v)
		}
	}
}

func (s *httpValueSlot) isVerifiedBenignSyntax(r *HTTPRegion) bool {
	if s == nil || r == nil {
		return false
	}
	if !(s.verifiedTemplate || s.verifiedORM || s.verifiedStructuredDoc || s.proseOrSearchSuppressed ||
		(s.codeOrDocSuppressed && s.verifiedCodeDoc) ||
		((s.cleanBare || s.macroURL) && s.resolution == HTTPResolvedMetadataURL)) {
		return false
	}
	return r.Vector[DimHTTPParamRepeated] == 0 &&
		r.Vector[DimHTTPParamComplete] != 0 &&
		r.Vector[DimHTTPParamIncomplete] == 0 &&
		r.Vector[DimHTTPParamContainerConflict] == 0
}

func computeSlotEvidenceTier(dst *httpValueSlot, sc *ragel.Scratch, e *payloadRulesEngine, st *ragel.StreamStats, v *PVec2x) uint8 {
	if dst == nil || sc == nil || e == nil || st == nil || st.HasFences ||
		dst.verifiedTemplate || dst.verifiedORM || dst.verifiedStructuredDoc || dst.proseOrSearchSuppressed ||
		(dst.codeOrDocSuppressed && dst.verifiedCodeDoc) {
		return 0
	}
	id, fl := &e.ids, &e.flags
	var tier uint8
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !dst.vector.decoded() {
			break
		}
		if sc.TrackSlot(tr, e.slots.arithProbeScore) >= 90 ||
			sc.TrackHasFlag(tr, fl.sstiDoubleBraceGadget) ||
			sc.TrackHasFlag(tr, fl.hardSSTIStandalone) ||
			sc.TrackUnfencedHits(tr, id.sstiReflect) > 0 ||
			(sc.TrackUnfencedHits(tr, id.sstiExprGadget) > 0 && !sc.TrackHasFlag(tr, fl.templateOperand)) ||
			sc.TrackHasFlag(tr, fl.hardSQLUnionNull) ||
			sc.TrackHasFlag(tr, fl.sqlSleepCall) ||
			sc.TrackHasFlag(tr, fl.quotedMutation) ||
			sc.TrackUnfencedHits(tr, id.sqlTimeBlind) > 0 ||
			sc.TrackUnfencedHits(tr, id.sqlTimeDirect) > 0 ||
			sc.TrackUnfencedHits(tr, id.sqlErrorSys) > 0 ||
			sc.TrackUnfencedHits(tr, id.sqlQuoteTaut) > 0 ||
			sc.TrackUnfencedHits(tr, id.sqlBareTaut) > 0 ||
			(sc.TrackUnfencedHits(tr, id.sqlUnionCore) > 0 && (!sc.TrackHasFlag(tr, fl.standaloneSQL) || sc.TrackHasFlag(tr, fl.doubleDash))) ||
			(sc.TrackHasFlag(tr, fl.hardSQLCore) && (!sc.TrackHasFlag(tr, fl.standaloneSQL) || sc.TrackHasFlag(tr, fl.doubleDash))) ||
			sc.TrackHasFlag(tr, fl.hardXSS) ||
			sc.TrackHasFlag(tr, fl.inlineTagOnEvent) ||
			sc.TrackHasFlag(tr, fl.xmlNsScriptSink) ||
			sc.TrackUnfencedHits(tr, id.xssScriptOpen) > 0 ||
			sc.TrackUnfencedHits(tr, id.xssPseudoProto) > 0 ||
			(sc.TrackUnfencedHits(tr, id.xssEventAttr) > 0 && (sc.TrackUnfencedHits(tr, id.xssDangerTagSink) > 0 || sc.TrackUnfencedHits(tr, id.xssDirectCall) > 0)) ||
			dst.launch ||
			sc.TrackHasFlag(tr, fl.hardCmdUnix) ||
			sc.TrackHasFlag(tr, fl.hardCmdWin) ||
			sc.TrackUnfencedHits(tr, id.cmdShellExec) > 0 ||
			sc.TrackUnfencedHits(tr, id.cmdSubshell) > 0 ||
			sc.TrackUnfencedHits(tr, id.cmdWinPS) > 0 ||
			sc.TrackUnfencedHits(tr, id.webshellExecIn) > 0 ||
			sc.TrackUnfencedHits(tr, id.webshellPHP) > 0 ||
			sc.TrackHasFlag(tr, fl.xxeActive) ||
			sc.TrackHasFlag(tr, fl.hardXXE) ||
			sc.TrackUnfencedHits(tr, id.xxePHPFilter) > 0 ||
			sc.TrackUnfencedHits(tr, id.jndiLookup) > 0 ||
			sc.TrackHasFlag(tr, fl.oastCanaryHost) ||
			sc.TrackHasFlag(tr, fl.highRiskSSRF) ||
			sc.TrackHasFlag(tr, fl.hardDeserPHPPy) ||
			sc.TrackHasFlag(tr, fl.hardJavaSorted) ||
			(sc.TrackHasFlag(tr, fl.hardFastjsonType) && sc.TrackHasFlag(tr, fl.hardFastjsonPkg)) ||
			(sc.TrackUnfencedHits(tr, id.pathSensitiveFile) > 0 && (sc.TrackUnfencedHits(tr, id.pathDotDotMulti) > 0 || sc.TrackHasFlag(tr, fl.highRiskFile))) {
			return 4
		}
		if hasCompletedAttackChain(sc, e, tr) &&
			v[Dim2xSuppressSourceCode] < .5 && v[Dim2xSuppressProse] < .5 && v[Dim2xSuppressArticleHTML] < .5 {
			tier = 3
		}
	}
	return tier
}

func (x *HTTPValueVector) decoded() bool { return x[DimValueDecoded] != 0 }

func httpValueEnvelope(t ragel.TrackTrimStats) float32 {
	a, b := t.FirstByte, t.LastByte
	return httpBit(t.TrimLen >= 2 && ((a == '{' && b == '}') || (a == '[' && b == ']') || (a == '"' && b == '"')))
}

func httpValueByteCount(m [4]uint64) int {
	return bits.OnesCount64(m[0]) + bits.OnesCount64(m[1]) + bits.OnesCount64(m[2]) + bits.OnesCount64(m[3])
}

func (x *HTTPValueVector) structure(s *ragel.StreamStats, counts *httpValueCounts) {
	inv := 1 / float32(s.BytesTotal)
	f := &s.Freq
	if counts != nil {
		counts.capture(s, inv)
	} else {
		x[DimValueDigits] = float32(s.Digits) * inv
		x[DimValueLetters] = float32(s.Alphas) * inv
		x[DimValueHex] = float32(s.HexChars) * inv
		x[DimValueBase64] = float32(s.B64Chars) * inv
		x[DimValueUpper] = float32(s.Uppers) * inv
		x[DimValueLower] = float32(s.Lowers) * inv
		x[DimValueSpace] = float32(s.Spaces) * inv
		x[DimValueNonASCII] = float32(s.HighBytes) * inv
		for j := 0; j < len(valuePunctuation); j++ {
			x[DimValueDot+j] = float32(f[valuePunctuation[j]]) * inv
		}
	}
	for i, b := range [...]byte{'/', 0x5c, '%', '+', '@'} {
		x[DimValueSlash+i] = float32(f[b]) * inv
	}
	x[DimValueQuotes] = float32(s.QuotesSingle+s.QuotesDouble+s.QuotesTick) * inv
	x[DimValueControls] = float32(s.Ctrls) * inv
	x[DimValueBraces] = float32(int(f['{'])+int(f['}'])+int(f['['])+int(f[']'])) * inv
	x[DimValueGrouping] = float32(int(f['('])+int(f[')'])) * inv
	x[DimValueDelimiters] = float32(min(8, int(f['|'])+int(f['$'])+int(f['&'])+int(f[':'])+int(f['~']))) / 8
	x[DimValueURLSafe] = httpBit(s.Digits+s.Alphas+int(f['-'])+int(f['_'])+int(f['.'])+int(f['~']) == s.BytesTotal)
	x[DimValuePadded] = httpBit(s.RawTrim.LastByte == '=' && f['='] <= 2)
	x[DimValueEnvelope] = httpValueEnvelope(s.RawTrim)
	x[DimValueDistinct] = float32(httpValueByteCount(s.RawByteMask)) / 256
}

var httpValueCharGroups = [...][4]uint64{
	ragel.BuildByteSetMask("|&=,:$~"),
	ragel.BuildByteSetMask("<>!+*^;"),
	ragel.BuildByteSetMask("'\x22\x60"),
	ragel.BuildByteSetMask("[]{}()"),
	{0xffffffff, 1 << 63, 0, 0},
	ragel.BuildByteSetMask("./\\"),
}

func httpValueIntersects(m [4]uint64, b [4]uint64) bool {
	return m[0]&b[0]|m[1]&b[1]|m[2]&b[2]|m[3]&b[3] != 0
}

func (x *HTTPValueVector) delta(s *ragel.StreamStats, sc *ragel.Scratch) {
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
	raw, dec := sc.TrackCatHits(ragel.TrackRaw), sc.TrackCatHits(ragel.TrackDecoded)
	for i, v := range raw {
		switch {
		case v != 0 && dec[i] != 0:
			x[DimValueCommonCategories]++
		case v != 0:
			x[DimValueLostCategories]++
		case dec[i] != 0:
			x[DimValueNewCategories]++
		}
	}
}
