package secvec

import (
	"math"
	"math/bits"

	"github.com/yaklang/minirehs/ragel"
)

// 6 byte-level syntax role classes for the 6x6 Markov transition spectrum:
// 0=Alpha, 1=Digit, 2=Quote, 3=Bracket, 4=Op/Punct, 5=Space/Ctrl
const (
	synAlpha   = 0
	synDigit   = 1
	synQuote   = 2
	synBracket = 3
	synOp      = 4
	synSpace   = 5
)

var syntaxRoleLUT [256]uint8

func syntaxRole(b byte) int {
	return int(syntaxRoleLUT[b])
}

func clamp01(x float64) float32 {
	if x <= 0 {
		return 0
	}
	if x >= 1 {
		return 1
	}
	return float32(x)
}

func isWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

var (
	maskFormKVInvalid        = ragel.BuildByteSetMask(" \n\r\t<>'\"")
	maskSingleKVInvalid      = ragel.BuildByteSetMask(" \n\r\t<>'\"`;|$(){}/\\")
	maskAngleBrackets        = ragel.BuildByteSetMask("<>")
	maskURISlashInvalid      = ragel.BuildByteSetMask("<>{}\n\r")
	maskNewlines             = ragel.BuildByteSetMask("\n\r")
	maskNginxBlockInvalid    = ragel.BuildByteSetMask("'\"`$|&")
	maskSpaceDirInvalid      = ragel.BuildByteSetMask(";|&><$`'\"(){}=?")
	maskSuriHeadInvalid      = ragel.BuildByteSetMask(";|`&\r\n")
	maskYaraHeadInvalid      = ragel.BuildByteSetMask(";|`$'\"<>")
	maskURISlugInvalid       = ragel.BuildByteSetMask(" \t\r\n<>'\"")
	maskApostropheInvalid    = ragel.BuildByteSetMask("=;|`$<>")
	maskEmailTSInvalid       = ragel.BuildByteSetMask("'\"<>()[]{};|\\")
	maskDecNatInvalid        = ragel.BuildByteSetMask("<>{}[]|;$`'")
	maskProseExploitSyms     = ragel.BuildByteSetMask("'\"`;|$<>\\{}")
	maskCleanURIInvalid      = ragel.BuildByteSetMask("'\"();*, \t\r\n")
	maskXSSPseudoInvalid     = ragel.BuildByteSetMask("()<>=;`'\"%\\{}")
	maskSystemdInvalid       = ragel.BuildByteSetMask(";|`")
	maskDecCleanProseInvalid = ragel.BuildByteSetMask("<>{}[]|;$`'\"\\")
	maskSafeURIInvalid       = ragel.BuildByteSetMask("<>'`|")
	maskQuotesSingleDouble   = ragel.BuildByteSetMask("'\"")
	maskPHPSubshell          = ragel.BuildByteSetMask("$(")
	maskShellDelims5         = ragel.BuildByteSetMask(";|&`$")
	maskSSTIExprChars        = ragel.BuildByteSetMask("*_")
)

// EmbedPayloadString computes the 64-dimensional PVec for a string input.
func EmbedPayloadString(s string) PVec {
	return EmbedPayload([]byte(s))
}

// EmbedPayload2xString computes the 128-dimensional PVec2x for a bare payload string.
func EmbedPayload2xString(s string) PVec2x {
	return EmbedPayload2x([]byte(s))
}

// EmbedPayload4x computes the 256-dimensional PVec4x for a bare payload
// ([0..127] == EmbedPayload2x(raw), [128..191] = 0 transport mask, [192..255] = 64d wide multi-scale sketch).
func EmbedPayload4x(raw []byte) PVec4x {
	p2 := EmbedPayload2x(raw)
	return Upgrade2xWithWire(p2, nil, raw)
}

// EmbedPayload4xString computes the 256-dimensional PVec4x for a bare payload string.
func EmbedPayload4xString(s string) PVec4x {
	return EmbedPayload4x([]byte(s))
}

// The 64-dimensional projection still needs the sub-primitives and
// suppressors that feed genre, identity purity and the low coordinates.
// Carry the choice on the call, never in a pooled scanner.
type payloadProjection uint8

const (
	fullProjection payloadProjection = iota
	prefixProjection
)

// EmbedPayload computes the 64-dimensional explainable PVec for raw bytes.
// Guaranteed bit-identical to EmbedPayload2x(raw).ToPVec() across all payload sizes.
func EmbedPayload(raw []byte) PVec {
	return prefixProjection.embed(raw, SensitivityBalanced).ToPVec()
}

// EmbedPayload2x computes the 128-dimensional PVec2x for a standalone payload
// under SensitivityBalanced (no HTTP context: d[88] has_http_ctx == 0).
func EmbedPayload2x(raw []byte) PVec2x {
	return EmbedPayloadWithProfile(raw, SensitivityBalanced)
}

type batchSegItem struct {
	idx        int
	unclosedQ  bool
	bracketImb int
}

// EmbedPayload2xBatch computes 128-dimensional PVec2x vectors for a batch of standalone payloads
// under SensitivityBalanced, coalescing up to 8 C99-eligible non-scalar payloads into a single CGO
// ScanStreamBatch call while evaluating clean numeric/UUID/hex/identifier scalars in pure Go (0 CGO).
//
// If cap(out) >= len(inputs), results are written directly into out[:len(inputs)] with 0 heap allocations
// and that slice is returned; otherwise a new []PVec2x of length len(inputs) is allocated and returned.
// Every element out[i] is IEEE-754 bit-identical (0.0 ULP) to EmbedPayload2x(inputs[i]).
func EmbedPayload2xBatch(inputs [][]byte, out []PVec2x) []PVec2x {
	return EmbedPayload2xBatchWithProfile(inputs, SensitivityBalanced, out)
}

// EmbedPayload2xBatchWithProfile computes 128-dimensional PVec2x vectors for inputs under profile,
// amortizing CGO runtime transitions via 8-way ScanStreamBatch while guaranteeing bit-exact identity
// with EmbedPayloadWithProfile(inputs[i], profile) across all payload sizes and shapes.
func EmbedPayload2xBatchWithProfile(inputs [][]byte, profile SensitivityProfile, out []PVec2x) []PVec2x {
	return embedPayload2xBatch(inputs, profile, out, nil, nil)
}

func embedPayload2xBatch(inputs [][]byte, profile SensitivityProfile, out []PVec2x, owned *embedBatchWorkspace, httpBatch *httpParamBatch) []PVec2x {
	n := len(inputs)
	if n == 0 {
		if out == nil {
			return nil
		}
		return out[:0]
	}
	var dst []PVec2x
	if cap(out) >= n {
		dst = out[:n]
	} else {
		dst = make([]PVec2x, n)
	}

	fullProjection.batch(inputs, profile, dst, nil, owned, httpBatch)
	return dst
}

func (projection payloadProjection) batch(inputs [][]byte, profile SensitivityProfile, dst []PVec2x, prefix []PVec, owned *embedBatchWorkspace, httpBatch *httpParamBatch) {
	store := func(i int, v PVec2x) {
		if projection == prefixProjection {
			copy(prefix[i][:], v[:DimPVec])
		} else {
			dst[i] = v
		}
	}
	n := len(inputs)
	var (
		eng        *payloadRulesEngine
		bws        = owned
		shortData  [embedBatchChunk][]byte
		shortItems [embedBatchChunk]batchSegItem
		shortCnt   int
		midData    [embedBatchChunk][]byte
		midItems   [embedBatchChunk]batchSegItem
		midCnt     int
	)
	defer func() {
		if owned == nil && bws != nil {
			eng.releaseBatchWorkspace(bws)
		}
	}()

	flushChunk := func(chunkData [][]byte, chunkItems []batchSegItem, skipSubs uint64) {
		cnt := len(chunkData)
		if cnt == 0 {
			return
		}
		if httpBatch != nil {
			httpBatch.stats.PayloadBatches++
			httpBatch.stats.BatchedFields += cnt
		}
		if bws == nil {
			bws = eng.acquireBatchWorkspace(cnt)
		} else {
			bws.ensure(eng, cnt)
		}
		opts := ragel.StreamOptions{
			EnableInlineDecode:    true,
			MaxDecodeBytes:        8192,
			EnableBase64Peek:      true,
			CollectMorphology:     true,
			RoleLUT:               &syntaxRoleLUT,
			EnableWindowEntropy:   true,
			EnableSketch12:        true,
			EnableMorpheme:        true,
			SkipSubMachines:       skipSubs,
			SkipLegacyMaterialize: true,
		}
		_ = eng.prog.ScanStreamBatch(chunkData, 0, opts, bws.scPtrs[:cnt])
		for k := 0; k < cnt; k++ {
			ws := bws.ws[k]
			if httpBatch != nil && httpBatch.views != nil {
				httpBatch.views.fields[chunkItems[k].idx].capture(ws.sc)
			}
			raw := chunkData[k]
			sp := SegmentSpan{Start: 0, End: len(raw), Kind: SegKindPlain}
			var sum segmentSummary
			_ = summarizePreScannedSegment(eng, ws, raw, sp, 0, &sum)
			v2 := projection.evaluatePreScannedSegmentVector(
				eng, ws, raw, raw, sp, profile,
				chunkItems[k].unclosedQ, chunkItems[k].bracketImb,
				true, false, &sum,
			)
			finalizeSingleSegmentGenre(&v2, &sum, profile)
			store(chunkItems[k].idx, v2)
		}
	}

	for i := 0; i < n; i++ {
		raw := inputs[i]
		if httpBatch != nil {
			httpBatch.stats.InputFields++
			httpBatch.stats.PayloadBytes += len(raw)
		}
		if len(raw) == 0 {
			store(i, PVec2x{})
			continue
		}
		if len(raw) <= 64 {
			if len(raw) <= 24 && isStrictCleanNumericScalar(raw) {
				store(i, embedFastCleanNumeric(raw))
				continue
			}
			if isStrictCleanUUIDOrHex(raw) {
				store(i, embedFastCleanUUIDOrHex(raw))
				continue
			}
		}
		if eng == nil {
			eng = getRulesEngine()
		}
		if len(raw) <= 23 && isStrictCleanAlphaIdent(raw, eng) {
			store(i, embedFastCleanAlphaIdent(raw))
			continue
		}
		if len(raw) <= singleSegmentFastThreshold {
			hasFences, unclosedQ, bImb, _ := fastInspectShortSegment(raw)
			if !hasFences {
				if len(raw) <= 512 {
					shortData[shortCnt] = raw
					shortItems[shortCnt] = batchSegItem{idx: i, unclosedQ: unclosedQ, bracketImb: bImb}
					shortCnt++
					if shortCnt == embedBatchChunk {
						skipShort := (uint64(1) << eng.subs.regexDef) | (uint64(1) << eng.subs.configLog)
						flushChunk(shortData[:shortCnt], shortItems[:shortCnt], skipShort)
						shortCnt = 0
					}
				} else {
					midData[midCnt] = raw
					midItems[midCnt] = batchSegItem{idx: i, unclosedQ: unclosedQ, bracketImb: bImb}
					midCnt++
					if midCnt == embedBatchChunk {
						skipMid := (uint64(1) << eng.subs.regexDef) | (uint64(1) << eng.subs.configLog) |
							(uint64(1) << eng.subs.uriRedir) | (uint64(1) << eng.subs.shortShellTail)
						flushChunk(midData[:midCnt], midItems[:midCnt], skipMid)
						midCnt = 0
					}
				}
				continue
			}
		}
		if httpBatch != nil {
			httpBatch.stats.ScalarFields++
			if httpBatch.views != nil {
				httpBatch.views.fields[i].noTrack = true
			}
		}
		store(i, projection.embed(raw, profile))
	}

	if shortCnt > 0 {
		skipShort := (uint64(1) << eng.subs.regexDef) | (uint64(1) << eng.subs.configLog)
		flushChunk(shortData[:shortCnt], shortItems[:shortCnt], skipShort)
	}
	if midCnt > 0 {
		skipMid := (uint64(1) << eng.subs.regexDef) | (uint64(1) << eng.subs.configLog) |
			(uint64(1) << eng.subs.uriRedir) | (uint64(1) << eng.subs.shortShellTail)
		flushChunk(midData[:midCnt], midItems[:midCnt], skipMid)
	}
}

// EmbedPayloadBatch computes 64-dimensional PVec vectors for a batch of standalone payloads,
// guaranteed bit-identical to EmbedPayload(inputs[i]) (and EmbedPayload2x(inputs[i]).ToPVec()).
func EmbedPayloadBatch(inputs [][]byte, out []PVec) []PVec {
	n := len(inputs)
	if n == 0 {
		if out == nil {
			return nil
		}
		return out[:0]
	}
	var dst []PVec
	if cap(out) >= n {
		dst = out[:n]
	} else {
		dst = make([]PVec, n)
	}
	prefixProjection.batch(inputs, SensitivityBalanced, nil, dst, nil, nil)
	return dst
}

// Invalid bytes have bit 7 set. Bit zero records the presence
// of a digit independently from case. Check each group before continuing.
var hexClasses = func() (a [256]byte) {
	for i := range a {
		b := byte(i)
		switch {
		case b-'0' < 10:
			a[i] = 1
		case (b|32)-'a' >= 6:
			a[i] = 128
		}
	}
	return
}()

// Each UUID group and each supported digest is a multiple of four bytes.
func hexClass(raw []byte) byte {
	var v byte
	for len(raw) >= 4 {
		v |= hexClasses[raw[0]] | hexClasses[raw[1]] | hexClasses[raw[2]] | hexClasses[raw[3]]
		if v >= 128 {
			return v
		}
		raw = raw[4:]
	}
	if len(raw) != 0 {
		return 128
	}
	return v
}

// A canonical UUID may consist entirely of letters. The 32, 40 and
// 64 byte digest gates also require at least one decimal digit.
func isStrictCleanUUIDOrHex(raw []byte) bool {
	switch len(raw) {
	case 36:
		return raw[8] == '-' && raw[13] == '-' && raw[18] == '-' && raw[23] == '-' &&
			hexClass(raw[:8])|hexClass(raw[9:13])|hexClass(raw[14:18])|hexClass(raw[19:23])|hexClass(raw[24:]) < 128
	case 32, 40, 64:
		return hexClass(raw) == 1
	}
	return false
}

// The strict scalar gates admit at most 64 bytes. That also bounds each
// byte lane of their packed transition accumulators to 63.
var scalarLenLog = func() (a [65]float32) {
	for i := range a {
		a[i] = clamp01(math.Log1p(float64(i)) / math.Log1p(4096.0))
	}
	return
}()

// Integer and fractional forms share their entire digit prefix. The
// decimal-only consumers deliberately ignore the fractional output.
var numberForms = compileWireForms(`[+-]?[0-9]+`, `-?[0-9]+\.[0-9]{1,8}`)

const (
	integerForm uint64 = 1 << iota
	fractionForm
)

func isStrictCleanNumericScalar(raw []byte) bool {
	return len(raw) > 0 && len(raw) <= maxPendingDecimal && numberForms.Classify(raw)&integerForm != 0
}

func cleanNumberLiteral(raw []byte) bool {
	n := len(raw)
	if n == 0 || n > maxPendingDecimal {
		return false
	}
	shape := numberForms.Classify(raw)
	return shape&integerForm != 0 || n <= 20 && shape&fractionForm != 0
}

func isStrictCleanAlphaIdent(raw []byte, eng *payloadRulesEngine) bool {
	n := len(raw)
	if n == 0 || n > 23 || raw[0] == '-' {
		return false
	}
	if n >= 8 && raw[0] == 'P' && (raw[1] == 'D' || raw[1] == 'H') {
		return false
	}
	tags, hits, word := eng.identifierWords.MatchWord(raw)
	return word && hits == 0 && tags&wordHasLetter != 0
}

// evaluateSegmentVector runs the single-pass minirehs/ragel compiled program and byte morphology
// over seg, populating a full 128d PVec2x ([0..87]) with zero substring-loop scans.
func hasRawOrDecFlag(sc *ragel.Scratch, hasDec bool, f ragel.FlagID) bool {
	if sc.TrackHasFlag(ragel.TrackRaw, f) {
		return true
	}
	return hasDec && sc.TrackHasFlag(ragel.TrackDecoded, f)
}

func (projection payloadProjection) evaluateSegmentVector(
	eng *payloadRulesEngine,
	ws *embedWorkspace,
	fullDoc []byte,
	seg []byte,
	sp SegmentSpan,
	initCtx ragel.ContextFlag,
	profile SensitivityProfile,
	docUnclosedQuote bool,
	docBracketImb int,
	allowNeedleFocus bool,
	reuseCleanSummary bool,
	outSum *segmentSummary,
) PVec2x {
	if len(seg) == 0 {
		return PVec2x{}
	}

	if reuseCleanSummary {
		skipAll := (uint64(1) << eng.subs.uriRedir) | (uint64(1) << eng.subs.shortShellTail) |
			(uint64(1) << eng.subs.regexDef) | (uint64(1) << eng.subs.configLog)
		_, _ = eng.prog.ScanStream(seg, initCtx, ragel.StreamOptions{
			CollectMorphology:     true,
			RoleLUT:               &syntaxRoleLUT,
			EnableWindowEntropy:   true,
			EnableSketch12:        true,
			SkipSubMachines:       skipAll,
			SkipLegacyMaterialize: true,
		}, ws.sc)
		ws.cv.reset()
	} else {
		_ = scanSegmentSummary(eng, ws, seg, sp, initCtx, outSum)
	}
	return projection.evaluatePreScannedSegmentVector(
		eng, ws, fullDoc, seg, sp, profile,
		docUnclosedQuote, docBracketImb, allowNeedleFocus, reuseCleanSummary, outSum,
	)
}

func (projection payloadProjection) evaluatePreScannedSegmentVector(
	eng *payloadRulesEngine,
	ws *embedWorkspace,
	fullDoc []byte,
	seg []byte,
	sp SegmentSpan,
	profile SensitivityProfile,
	docUnclosedQuote bool,
	docBracketImb int,
	allowNeedleFocus bool,
	reuseCleanSummary bool,
	outSum *segmentSummary,
) PVec2x {
	var v PVec2x
	projection.projectScannedSegment(eng, ws, fullDoc, seg, sp, profile, docUnclosedQuote, docBracketImb, allowNeedleFocus, reuseCleanSummary, outSum, &v, nil, nil)
	return v
}

const maxEmbedChains = 64

var (
	zeroEmbedChainScores [maxEmbedChains]float32
	zeroEmbedBigram      [ragel.MaxCategories][ragel.MaxCategories]uint16
)

func (projection payloadProjection) projectScannedSegment(
	eng *payloadRulesEngine,
	ws *embedWorkspace,
	fullDoc []byte,
	seg []byte,
	sp SegmentSpan,
	profile SensitivityProfile,
	docUnclosedQuote bool,
	docBracketImb int,
	allowNeedleFocus bool,
	reuseCleanSummary bool,
	outSum *segmentSummary,
	v2 *PVec2x, pending *pendingSpectrum, wire *fieldProjections,
) (primitives bool) {
	ws.witness.ready, ws.witness.morphologyOnly = false, false
	outSum.serializedContent = 0
	outSum.benignSerialized = false
	if len(seg) == 0 {
		return false
	}
	outSum.inCodeFence = sp.StartsFence || sp.Kind == SegKindMarkdownFence || sp.Kind == SegKindHTMLCodeBlock ||
		(outSum.fencedAtkScore > 0 && outSum.unfencedAtkScore < 0.45)

	// Determine whether fenced examples inside this segment are suppressed by authentic article prose
	lexClean := !docUnclosedQuote && docBracketImb <= 2
	authenticFencedDoc := outSum.fencedAtkScore > 0 && outSum.unfencedAtkScore < 0.45 && !outSum.hardExploit &&
		((outSum.unfencedProseByte >= 450 && outSum.docArticleSignal >= 0.45) || (profile == SensitivityCodeAndDocSafe && outSum.unfencedProseByte >= 64)) &&
		profile != SensitivityStrict

	flags := &eng.flags
	outerJSON := isCleanOuterJSONTrack(ws.sc, ragel.TrackRaw, eng)
	if len(fullDoc) != len(seg) {
		outerJSON = ws.docOuterJSON
	}
	decEscOrEncAttack := ws.cv.hasDecoded && (ws.sc.TrackHasFlag(ragel.TrackDecoded, flags.startsMarkupEsc) ||
		(ws.cv.urlEncBytes >= 9 && float64(ws.cv.urlEncBytes)/math.Max(float64(len(seg)), 1.0) >= 0.12))
	codeBalanceOK := lexClean || len(seg) >= 384 || (len(seg) >= 160 && docBracketImb <= 6)
	rawStartsMarkup := ws.sc.TrackHasFlag(ragel.TrackRaw, flags.startsMarkupEsc)
	isCleanMinJS := !outerJSON && !decEscOrEncAttack && codeBalanceOK && !outSum.hardExploit && outSum.packerSignal < 0.45 && outSum.webshellInSignal < 0.55 &&
		outSum.minJSSignal >= 0.48 && len(seg) >= 70 && !rawStartsMarkup &&
		!ws.sc.TrackHasFlag(ragel.TrackRaw, flags.minJSSQLBlock)
	isCleanSrcCode := !outerJSON && !decEscOrEncAttack && codeBalanceOK && !outSum.hardExploit && outSum.packerSignal < 0.45 && outSum.webshellInSignal < 0.55 &&
		outSum.sourceCodeSignal >= 0.48 && len(seg) >= 48 && !rawStartsMarkup

	// Preserve a whole active element ahead of any generic text window.
	// Detection and non-refocusing HTTP scans keep their original lane.
	morphSrc := seg
	if allowNeedleFocus && !isCleanMinJS && !isCleanSrcCode && !authenticFencedDoc {
		if seg[0] == '<' && !outSum.inCodeFence && len(seg) == len(fullDoc) {
			if end := scriptElementEnd(ws.sc, eng, seg); end != 0 {
				morphSrc = seg[:end]
			}
		}
		if len(morphSrc) == len(seg) && outSum.unfencedAtkScore >= 0.72 && outSum.needleRelFrom >= 0 && outSum.needleRelTo > outSum.needleRelFrom &&
			(len(seg) > 360 || (len(seg) > 96 && hasLongIdenticalByteRun(seg, 48))) {
			fLo, fHi := tightenNeedleBounds(seg, int(outSum.needleRelFrom), int(outSum.needleRelTo))
			if fHi-fLo >= 8 {
				morphSrc = seg[fLo:fHi]
			}
		}
	}

	if len(morphSrc) != len(seg) {
		wire = nil
	}
	// Copy Ragel chain & bigram results onto local fixed arrays BEFORE any needle-focus scan
	// (avoid zeroing 2.3 KiB of stack arrays on the ~95% of HTTP fields with zero chain hits).
	useUnfenced := profile != SensitivityStrict && (authenticFencedDoc || profile == SensitivityCodeAndDocSafe)
	chainScores := &zeroEmbedChainScores
	bg := &zeroEmbedBigram

	hasDec := ws.cv.hasDecoded
	hasB64 := ws.cv.b64Len > 0
	zeroChains := reuseCleanSummary || outSum.zeroChainHits
	if !zeroChains {
		numC := eng.prog.NumChains()
		clear(ws.chainScores[:min(numC, maxEmbedChains)])
		activeMask := activeChainMask(ws.sc, hasDec, hasB64)
		if numC < maxEmbedChains {
			activeMask &= (uint64(1) << numC) - 1
		}
		for activeMask != 0 {
			c := bits.TrailingZeros64(activeMask)
			activeMask &= activeMask - 1
			if c >= numC || c >= maxEmbedChains {
				break
			}
			ws.chainScores[c] = chainActivationScore(ws.sc, hasDec, hasB64, ragel.ChainID(c), useUnfenced)
		}
		chainScores = &ws.chainScores
		rawBG := ws.sc.TrackBigram(ragel.TrackRaw)
		if !hasDec {
			if rawBG != nil {
				bg = rawBG
			}
		} else {
			decBG := ws.sc.TrackBigram(ragel.TrackDecoded)
			if decBG == nil {
				if rawBG != nil {
					bg = rawBG
				}
			} else {
				for r := 0; r < NumOperatorCats; r++ {
					for col := 0; col < NumOperatorCats; col++ {
						var v uint16
						if rawBG != nil {
							v = rawBG[r][col]
						}
						if decBG[r][col] > v {
							v = decBG[r][col]
						}
						ws.mergedBigram[r][col] = v
					}
				}
				bg = &ws.mergedBigram
			}
		}
	}

	getChain := func(id ragel.ChainID) float32 {
		return chainScores[id]
	}

	preFocusJavaSerMagic := ws.sc.HasFlag(eng.flags.javaSerMagic)
	preFocusB64Sketch := ws.sc.Stats.B64Sketch12
	if len(morphSrc) < len(seg) {
		// Re-run ScanStream strictly on the localized needle slice without altering ws.cv
		needleSkip := (uint64(1) << eng.subs.regexDef) | (uint64(1) << eng.subs.configLog)
		if len(morphSrc) > 512 {
			needleSkip |= (uint64(1) << eng.subs.uriRedir) | (uint64(1) << eng.subs.shortShellTail)
		}
		_, _ = eng.prog.ScanStream(morphSrc, 0, ragel.StreamOptions{
			EnableInlineDecode:    hasDec,
			MaxDecodeBytes:        8192,
			EnableBase64Peek:      hasB64,
			CollectMorphology:     true,
			RoleLUT:               &syntaxRoleLUT,
			EnableWindowEntropy:   true,
			EnableSketch12:        true,
			EnableMorpheme:        true,
			SkipSubMachines:       needleSkip,
			SkipLegacyMaterialize: true,
		}, ws.sc)
	}

	// ==================== Read Online Byte Morphology & Statistical Pass [0..23] ====================
	st := &ws.sc.Stats
	n := len(morphSrc)
	origLen := len(fullDoc)
	if len(morphSrc) < len(seg) {
		origLen = len(morphSrc)
	}

	spaces, weirdSpaces, ctrls, highBytes, symbols := st.Spaces, st.WeirdSpaces, st.Ctrls, st.HighBytes, st.Symbols
	slashes, backslashes, quotesSingle, quotesDouble, quotesTick := st.Slashes, st.Backslashes, st.QuotesSingle, st.QuotesDouble, st.QuotesTick
	vowels, alphas, uppers := st.Vowels, st.Alphas, st.Uppers
	bracketImbalance := st.RawBracketImb
	fn := float64(n)
	validUTF8 := highBytes == 0 || st.ValidUTF8

	eng.projectByteStats(ws.sc, n, origLen, ws.cv.b64Len, v2)
	v2[DimStructuredLike] = computeStructuredLikeTrack(
		ws.sc, ragel.TrackRaw, eng,
		ws.sc.TrackHasFlag(ragel.TrackRaw, flags.xmlCloseTag),
		ws.sc.TrackHasFlag(ragel.TrackRaw, flags.htmlDocMarkup),
	)
	v2[DimURIPathLike] = computeURIPathLikeTrack(ws.sc, eng, slashes, backslashes, spaces, highBytes)
	v2[DimNaturalTextLike] = computeNaturalTextLike(n, validUTF8, highBytes, alphas, vowels, spaces, symbols)
	rawBin := float64(ctrls) / fn
	if !validUTF8 && highBytes > 0 {
		rawBin += float64(highBytes) / fn
	}
	v2[DimBinaryCtrlRatio] = clamp01(rawBin * 2.5)

	unclosedQ := docUnclosedQuote
	realBImb := docBracketImb
	if len(morphSrc) < len(fullDoc) {
		unclosedQ = quotesSingle%2 == 1 || quotesDouble%2 == 1 || quotesTick%2 == 1
		realBImb = bracketImbalance
	}
	eng.projectEncodingAndDelimiters(ws.sc, &ws.cv, len(seg), n, unclosedQ, realBImb, v2)

	var normView []byte
	decViewActive := st.HasDecoded && len(ws.sc.NormBytes()) > 0
	if decViewActive {
		normView = ws.sc.NormBytes()
		// Preserve structured/prose/URI morphology when input was URL-encoded in HTTP query/form transport!
		if ws.cv.urlEncBytes >= 3 {
			if ds := computeStructuredLikeTrack(
				ws.sc, ragel.TrackDecoded, eng,
				ws.sc.TrackHasFlag(ragel.TrackDecoded, flags.xmlCloseTag),
				ws.sc.TrackHasFlag(ragel.TrackDecoded, flags.htmlDocMarkup),
			); ds > v2[DimStructuredLike] {
				v2[DimStructuredLike] = ds
			}
			if !outerJSON && isCleanOuterJSONTrack(ws.sc, ragel.TrackDecoded, eng) {
				outerJSON = true
				isCleanMinJS = false
				isCleanSrcCode = false
			}
			projectNormalizedText(ws.sc, v2)
		}
	} else if uppers == 0 {
		normView = morphSrc
	}
	rawOnly := !decViewActive
	activeTr := ragel.TrackRaw
	if !rawOnly {
		activeTr = ragel.TrackDecoded
	}

	// Snapshot Raw / Decoded Ragel Flags and Slots for morphSrc / normView
	flagSQLCommentDash := hasRawOrDecFlag(ws.sc, decViewActive, flags.sqlCommentDash)
	flagDoubleDash := hasRawOrDecFlag(ws.sc, decViewActive, flags.doubleDash)
	flagHighRiskSSRF := hasRawOrDecFlag(ws.sc, decViewActive, flags.highRiskSSRF)
	flagJavaSerMagic := preFocusJavaSerMagic || ws.sc.HasFlag(flags.javaSerMagic)
	flagTmplDelims := hasRawOrDecFlag(ws.sc, decViewActive, flags.tmplDelims)
	flagHardJavaSorted := hasRawOrDecFlag(ws.sc, decViewActive, flags.hardJavaSorted)

	arithSlot := ws.sc.TrackSlot(ragel.TrackRaw, eng.slots.arithProbeScore)
	if decViewActive {
		if ds := ws.sc.TrackSlot(ragel.TrackDecoded, eng.slots.arithProbeScore); ds > arithSlot {
			arithSlot = ds
		}
	}
	arithProbe := float32(arithSlot) / 100.0

	commScore := float64(ws.cv.commentHits)*0.40 + float64(ws.cv.nullBytes)*0.70
	commTr := ragel.TrackRaw
	if !rawOnly {
		commTr = ragel.TrackDecoded
	}
	if flagSQLCommentDash || (flagDoubleDash && ws.sc.TrackHasFlag(commTr, flags.trimSufDoubleDash)) ||
		((!rawOnly || st.Freq['#'] > 0) && trackTrimStats(st, !rawOnly).LastByte == '#') {
		if !ws.sc.TrackHasFlag(commTr, flags.trimPfxHash) && v2[DimURIPathLike] < 0.85 {
			commScore += 0.55
		}
	}
	if (isCleanMinJS || isCleanSrcCode) && ws.cv.nullBytes == 0 {
		commScore *= 0.18
	}
	v2[DimCommentNullSignal] = clamp01(commScore)
	if spaces+ws.cv.commentHits > 0 {
		v2[DimWeirdWhitespace] = clamp01(float64(weirdSpaces+ws.cv.commentHits) / float64(spaces+ws.cv.commentHits))
	}
	v2[DimEscapeDensity] = clamp01(float64(backslashes+ws.cv.hexUniEsc) / math.Max(fn, 6.0) * 4.0)
	// Without chain activity the operator scores and the merged bigram
	// matrix above are zero. Stand-alone flags, literal syntax, packing
	// and binary density can still change the vector. Document and
	// morphology projections run in both cases.
	ids := &eng.ids
	var act primitiveFacts
	if !zeroChains || eng.independentPrimitive(ws, v2, arithProbe, flagJavaSerMagic, decViewActive) {
		primitives = true
		act = eng.projectPrimitives(v2, ws, outSum, profile, chainScores, bg, morphSrc, normView, activeTr, arithProbe, flagJavaSerMagic, isCleanMinJS, isCleanSrcCode)
	} else if n <= 64 && len(seg) == len(fullDoc) && n == len(seg) && !hasDec && !hasB64 &&
		!isCleanSrcCode && !isCleanMinJS && !authenticFencedDoc && outSum.docArticleSignal < .50 &&
		!flagTmplDelims && ws.cv.evasionUnicodeHits == 0 && v2[DimNaturalTextLike] < .68 &&
		v2[DimURIPathLike] < .85 && v2[DimStructuredLike] < .85 && !st.HasAnyRawByte(&nonScalarBytes) &&
		!ws.sc.TrackHasFlag(activeTr, flags.uriSchemeHTTP) &&
		(st.Freq['-'] < 2 || !isCleanEmailOrTimestampTrack(ws.sc, activeTr, eng)) {
		// Keep the scan's actual purity, divergence, hash and comment
		// signals. This alphabet has no regex/config lead or whitespace,
		// and the independent primitives and document gates are closed.
		if v2[DimB64JWTLike] >= .85 {
			v2[Dim2xSuppressCleanStruct] = .95
		}
		if st.BytesTotal == n && !mayHaveGhostBits(st.RawByteMask) {
			if cm, ok := wire.literals(ws.sc, ragel.TrackRaw, len(morphSrc)).classicalView(morphSrc, "", st.RawByteMask, n, true, absentClassical(ws.sc, ragel.TrackRaw, eng), wire); !ok && cm.serialized == 0 {
				ws.witness = segmentWitness{ready: true, decodedReady: true}
			}
		}
		projectSpectrum(v2, st, n, nil, false, nil, pending)
		return false
	}

	// Project zero-prim v0.3.5 GhostBits, compressed/multi-format deserialization, and classical CWE
	// state-machine witnesses into [0..127] without perturbing already-scored Ragel primitives.
	if !outSum.inCodeFence && !isCleanMinJS && !isCleanSrcCode && !authenticFencedDoc && outSum.docArticleSignal < 0.50 {
		if eng.projectGhostBitsAndClassicalVector(v2, &act, outSum, morphSrc, normView, decViewActive, ws, wire) {
			primitives = true
		}
		ws.witness.ready = len(morphSrc) == len(seg) && st.BytesTotal == len(seg)
	}

	// Read regular expression, configuration and log scores.
	var regexRuleScore, cfgLogScore float32
	isRobotsDoc := getChain(ids.crawlerRobots) >= 0.75
	if validUTF8 && !outerJSON && !isCleanMinJS && !isCleanSrcCode && !authenticFencedDoc && outSum.docArticleSignal < 0.50 && profile != SensitivityStrict {
		if st.Freq[0] == 0 && n >= 4 && st.HasAnyRawByte(&maskRegexRuleCand) && possibleRegexDocument(st, false, morphSrc) {
			regexRuleScore = float32(ws.regexDefEval.evalBytes(morphSrc)) * 0.01
		}
		if regexRuleScore == 0 && decViewActive && ws.cv.urlEncBytes >= 3 && len(normView) >= 4 && st.HasAnyActiveByte(true, &maskRegexRuleCand) && possibleRegexDocument(st, true, normView) {
			regexRuleScore = float32(ws.regexDefEval.evalBytes(normView)) * 0.01
		}
		if regexRuleScore >= 0.80 {
			for d := 24; d <= 39; d++ {
				v2[d] *= 0.08
			}
			for d := 64; d <= 75; d++ {
				v2[d] *= 0.08
			}
			for d := Dim2xSubOpenRedirect; d <= Dim2xSubURLAuthorityRisk; d++ {
				v2[d] *= 0.08
			}
			v2[DimStructuredLike] = 0.52
			if v2[DimEscapeDensity] < 0.80 {
				v2[DimEscapeDensity] = 0.80
			}
			if v2[DimSymbolRichness] < 0.58 {
				v2[DimSymbolRichness] = 0.58
			}
			if v2[DimSymbolDensity] < 0.26 {
				v2[DimSymbolDensity] = 0.26
			}
			v2[DimBracketNesting] = 0.34
			if v2[DimQuoteImbalance] > 0.22 {
				v2[DimQuoteImbalance] = 0.22
			}
			v2[DimCommentNullSignal] *= 0.15
			v2[DimWeirdWhitespace] *= 0.25
			v2[DimURIPathLike] *= 0.15
			v2[DimNaturalTextLike] *= 0.18
			v2[DimAlphaIdentPurity] *= 0.20
			v2[DimNumericPurity] *= 0.20
			v2[DimNestedEncodeDepth] = 0
			if v2[DimURLEncodeDensity] < 0.70 {
				v2[DimURLEncodeDensity] *= 0.20
			}
			v2[Dim2xSuppressCleanStruct] = 0.98
		} else if !isRobotsDoc {
			hasHighConfExploitChain := flagHighRiskSSRF || (primitives && (act.unionScore >= 0.72 || act.stackDML >= 0.72 || v2[DimPrimTautology] >= 0.75 ||
				v2[DimPrimSQLFunc] >= 0.75 || v2[DimPrimPathTraversal] >= 0.65 || v2[DimPrimXSSEventProto] >= 0.72 ||
				getChain(ids.xssScriptOpen) >= 0.72 || getChain(ids.xssDangerTagSink) >= 0.75 || v2[DimPrimCmdShellMeta] >= 0.72 ||
				act.jndiScore >= 0.72 || v2[DimPrimTemplateExpr] >= 0.75 || v2[DimPrimXXEEntity] >= 0.75 || act.dJava >= 0.75 || act.dPHPPy >= 0.75 ||
				act.wsExecIn >= 0.72 || getChain(ids.webshellPHP) >= 0.72 || act.packerScore >= 0.75 || v2[Dim2xFormatProtoAnomaly] >= 0.75 ||
				act.jwtTamper >= 0.75 || v2[DimPrimNoSQLLDAP] >= 0.75 || v2[DimPrimPromptInj] >= 0.75 ||
				getChain(ids.ssrfDangerScheme) >= 0.75 || act.redirScore >= 0.75))
			if !hasHighConfExploitChain {
				if act.cleanSystemd {
					cfgLogScore = 0.94
				} else {
					if st.Freq[0] == 0 && n >= 24 && st.HasAnyRawByte(&maskCfgLogCand) && possibleTrackLog(ws.sc, false, morphSrc, flags.logEscapedSpace) {
						cfgLogScore = float32(ws.cfgLogEval.evalBytes(morphSrc)) * 0.01
					}
					if cfgLogScore == 0 && decViewActive && ws.cv.urlEncBytes >= 3 && len(normView) >= 24 && st.HasAnyActiveByte(true, &maskCfgLogCand) && possibleTrackLog(ws.sc, true, normView, flags.logEscapedSpace) {
						cfgLogScore = float32(ws.cfgLogEval.evalBytes(normView)) * 0.01
					}
				}
			}
			if cfgLogScore >= 0.80 {
				for d := 24; d <= 39; d++ {
					v2[d] *= 0.10
				}
				for d := 64; d <= 75; d++ {
					v2[d] *= 0.10
				}
				for d := Dim2xSubOpenRedirect; d <= Dim2xSubURLAuthorityRisk; d++ {
					v2[d] *= 0.10
				}
				v2[DimStructuredLike] = 0.68
				if v2[DimWeirdWhitespace] < 0.34 {
					v2[DimWeirdWhitespace] = 0.34
				} else if v2[DimWeirdWhitespace] > 0.44 {
					v2[DimWeirdWhitespace] = 0.44
				}
				if v2[DimEscapeDensity] > 0.18 {
					v2[DimEscapeDensity] = 0.18
				}
				if v2[DimNaturalTextLike] < 0.38 {
					v2[DimNaturalTextLike] = 0.38
				} else if v2[DimNaturalTextLike] > 0.50 {
					v2[DimNaturalTextLike] = 0.50
				}
				if v2[DimQuoteImbalance] > 0.20 {
					v2[DimQuoteImbalance] = 0.20
				}
				v2[DimCommentNullSignal] *= 0.15
				v2[DimURIPathLike] *= 0.20
				v2[DimAlphaIdentPurity] *= 0.20
				v2[DimNumericPurity] *= 0.20
				v2[DimNestedEncodeDepth] = 0
				if v2[DimURLEncodeDensity] < 0.70 {
					v2[DimURLEncodeDensity] *= 0.20
				}
				v2[Dim2xSuppressProse] = 0.64
				v2[Dim2xSuppressCleanStruct] = 0.74
			}
		}
	}

	// ==================== Group 1E [60..63]: Traffic Context, System Config & Unicode Evasion ====================
	var maxCorePrim, maxExploitPrim float32
	if primitives {
		// Only the two endpoints of the first group are absent from
		// the core score. The later groups are identical.
		for _, span := range [...][2]int{{25, 39}, {64, 76}, {Dim2xSubOpenRedirect, Dim2xSubURLAuthorityRisk + 1}} {
			for d := span[0]; d < span[1]; d++ {
				if v2[d] > maxCorePrim {
					maxCorePrim = v2[d]
				}
			}
		}
		maxExploitPrim = maxCorePrim
		if v2[24] > maxExploitPrim {
			maxExploitPrim = v2[24]
		}
		if v2[39] > maxExploitPrim {
			maxExploitPrim = v2[39]
		}
	}

	reconScore := getChain(ids.reconScanner)
	if reconScore > 0 {
		competingPrim := maxExploitPrim
		if ws.sc.HasFlag(flags.vulnAssessProbe) &&
			!ws.sc.HasFlag(flags.sstiDoubleBraceGadget) && !ws.sc.HasFlag(flags.hardSSTIStandalone) &&
			getChain(ids.sstiReflect) < 0.70 && ws.sc.TrackSlot(activeTr, eng.slots.arithProbeScore) == 0 {
			competingPrim = 0
			for _, span := range [...][2]int{{24, 40}, {64, 76}, {Dim2xSubOpenRedirect, Dim2xSubURLAuthorityRisk + 1}} {
				for d := span[0]; d < span[1]; d++ {
					if d == DimPrimTemplateExpr || d == Dim2xSubSSTIEngine {
						continue
					}
					if v2[d] > competingPrim {
						competingPrim = v2[d]
					}
				}
			}
		}
		if outSum.inCodeFence || regexRuleScore >= 0.80 || cfgLogScore >= 0.80 ||
			act.cleanSystemd || (act.openAPIRef && competingPrim < 0.35) ||
			isCleanMinJS || isCleanSrcCode || outSum.docArticleSignal >= 0.45 || outSum.proseSignal >= 0.65 {
			reconScore *= 0.08
		} else if competingPrim >= 0.70 || v2[DimPrimSSRFNetScheme] >= 0.70 {
			reconScore *= 0.15
		}
	}
	v2[DimReconScannerSignal] = reconScore

	crawlerRaw := maxF32(getChain(ids.crawlerAgent), getChain(ids.crawlerRobots))
	if crawlerRaw > 0 {
		if maxExploitPrim >= 0.45 || reconScore >= 0.65 || regexRuleScore >= 0.80 {
			crawlerRaw = 0
		}
	}
	v2[DimCrawlerBotSignal] = crawlerRaw
	if crawlerRaw >= 0.70 && act.crlfScore < 0.70 {
		v2[DimWeirdWhitespace] *= 0.15
	}

	if act.cleanSystemd {
		v2[DimBenignConfigSysSignal] = 0.94
	} else if cfgLogScore >= 0.80 {
		v2[DimBenignConfigSysSignal] = 0.90
	} else if act.openAPIRef && maxExploitPrim < 0.35 {
		v2[DimBenignConfigSysSignal] = 0.88
	}

	if ws.cv.evasionUnicodeHits > 0 {
		v2[DimEvasionUnicodeSplit] = clamp01(float64(ws.cv.evasionUnicodeHits) / 3.0)
	}

	// ==================== Benign Genre Suppressors [76..81] ====================
	if reconScore > maxCorePrim {
		maxCorePrim = reconScore
	}

	// 77: suppress_minified_js
	if isCleanMinJS && act.wsExecIn < 0.70 && !flagHardJavaSorted && v2[DimPrimPathTraversal] == 0 && v2[DimPrimSSRFNetScheme] < 0.5 && act.jndiScore == 0 && !(getChain(ids.sstiExprGadget) >= 0.75 && getChain(ids.sstiReflect) >= 0.70) {
		v2[Dim2xSuppressMinifiedJS] = clamp01(0.72 + float64(outSum.minJSSignal)*0.28)
		v2[DimNaturalTextLike] *= 0.25
	}
	// 78: suppress_source_code
	if isCleanSrcCode && act.wsExecIn < 0.70 && !flagHardJavaSorted && v2[DimPrimPromptInj] < 0.45 && v2[DimPrimPathTraversal] < 0.35 && act.jndiScore == 0 && !(getChain(ids.sstiExprGadget) >= 0.75 && getChain(ids.sstiReflect) >= 0.70) {
		v2[Dim2xSuppressSourceCode] = clamp01(0.72 + float64(outSum.sourceCodeSignal)*0.28)
		v2[DimNaturalTextLike] *= 0.25
	}
	// 79: suppress_article_html
	if validUTF8 && regexRuleScore < 0.80 && cfgLogScore < 0.80 && v2[DimPrimPromptInj] < 0.28 && v2[Dim2xEvasionPackerObfusc] < 0.30 {
		if authenticFencedDoc {
			dampBenignDocumentPrimitives(v2)
			v2[Dim2xSuppressArticleHTML] = 0.95
			v2[Dim2xSuppressProse] = 0.88
		} else if outSum.docArticleSignal >= 0.50 && v2[DimPrimXSSEventProto] == 0 && v2[DimPrimXXEEntity] == 0 &&
			getChain(ids.xssDangerTagSink) < 0.70 && getChain(ids.xssScriptOpen) == 0 &&
			act.wsExecIn < 0.70 && getChain(ids.webshellPHP) < 0.70 && act.dJava < 0.75 && act.dPHPPy < 0.75 &&
			(v2[DimNaturalTextLike] >= 0.30 || st.Freq['\n'] >= 2 || (!rawOnly && st.NormNewlines >= 2) || outSum.docArticleSignal >= 0.72) {
			v2[Dim2xSuppressArticleHTML] = clamp01(0.76 + float64(outSum.docArticleSignal)*0.22)
		}
	}
	// 76: suppress_prose
	if !act.explicitSQL && validUTF8 && regexRuleScore < 0.80 && cfgLogScore < 0.80 && crawlerRaw < 0.70 && v2[DimPrimPromptInj] < 0.25 && maxCorePrim < 0.38 && v2[DimQuoteImbalance] < 0.48 &&
		v2[DimCommentNullSignal] < 0.25 && v2[Dim2xEvasionPackerObfusc] < 0.30 && v2[Dim2xFormatProtoAnomaly] < 0.30 {
		suppressPlainText(st, !rawOnly, ws.cv.urlEncBytes >= 3 && maxCorePrim == 0 && v2[DimPrimSQLDML] == 0,
			spacedProse(spaces, !rawOnly, st, outSum.proseSignal), v2)
	}
	// URI suppression can change the prefix only via the high-score
	// identity-purity adjustment below. It never selects a damping
	// genre, and the attack and prose damping thresholds are disjoint.
	maxAtk := maxF32(maxExploitPrim, reconScore)
	needPurity := maxAtk >= 0.70 && v2[DimAlphaIdentPurity] != 0
	if projection == fullProjection || needPurity {
		// 80: suppress_safe_uri
		if regexRuleScore < 0.80 && cfgLogScore < 0.80 && act.crlfScore < 0.70 && reconScore < 0.50 && v2[DimPrimSSRFNetScheme] == 0 && v2[DimPrimPathTraversal] == 0 && v2[DimPrimXSSEventProto] == 0 &&
			v2[DimPrimXSSTagDOM] == 0 && v2[DimQuoteImbalance] < 0.45 && act.redirScore == 0 && maxCorePrim == 0 && v2[DimPrimSQLDML] < 0.35 &&
			act.obfSSRF == 0 && !flagTmplDelims {
			suppressSafeURI(ws.sc, eng, activeTr, v2)
		}
	}
	// 81: suppress_clean_struct
	if regexRuleScore < 0.80 && cfgLogScore < 0.80 && !flagTmplDelims && maxCorePrim == 0 && v2[DimPrimSQLDML] < 0.35 && v2[DimPrimPromptInj] == 0 && act.dJava == 0 && act.dPHPPy == 0 &&
		v2[Dim2xEvasionPackerObfusc] == 0 && v2[Dim2xFormatProtoAnomaly] == 0 && act.jwtTamper == 0 && v2[Dim2xSuppressArticleHTML] < 0.60 {
		suppressCleanStructure(st, v2)
	}

	// 82: multi_prim_confirm & 83: short_probe_risk
	if (projection == fullProjection && maxAtk >= .35) || needPurity {
		var maxSupp float32
		for d := Dim2xSuppressProse; d <= Dim2xSuppressCleanStruct; d++ {
			if v2[d] > maxSupp {
				maxSupp = v2[d]
			}
		}
		if v2[DimCrawlerBotSignal] > maxSupp {
			maxSupp = v2[DimCrawlerBotSignal]
		}
		if v2[DimBenignConfigSysSignal] > maxSupp {
			maxSupp = v2[DimBenignConfigSysSignal]
		}
		if maxSupp < .35 {
			if projection == fullProjection {
				breakout := math.Max(
					math.Max(float64(v2[DimQuoteImbalance]), float64(v2[DimNestedEncodeDepth])),
					math.Max(float64(v2[DimWeirdWhitespace]), float64(v2[DimCommentNullSignal])),
				)

				v2[Dim2xMultiPrimConfirm] = clamp01(math.Sqrt(float64(maxAtk)*math.Max(breakout, 0.45)) * (1.0 - float64(maxSupp)))
				if (v2[DimPrimSensitivePath] >= 0.80 || v2[DimPrimPathTraversal] >= 0.70) && v2[Dim2xMultiPrimConfirm] < 0.76 {
					v2[Dim2xMultiPrimConfirm] = 0.76
				}
			}
			if maxAtk >= 0.70 {
				v2[DimAlphaIdentPurity] *= 0.15
			}
		}
		if projection == fullProjection && len(morphSrc) <= 20 && maxAtk >= 0.65 && maxSupp < 0.30 {
			v2[Dim2xShortProbeRisk] = 0.90
		}
	}
	// ==================== Grey-Box Spectrum [40..47] & Opaque Sketch [48..59] ====================
	if zeroChains {
		bg = nil
	}
	var base64 *[SketchDimCount]float32
	if ws.cv.b64Len >= 6 {
		base64 = &preFocusB64Sketch
	}
	// The scanner state may now describe only a localized subspan.
	if len(morphSrc) != len(seg) {
		pending = nil
	}
	projectSpectrum(v2, st, n, bg, decViewActive, base64, pending)
	return primitives
}

// Encoding density refers to the original segment. Quotes and nesting
// refer to the morphology window, which can be a smaller focused span.
func (eng *payloadRulesEngine) projectEncodingAndDelimiters(
	sc *ragel.Scratch, cv *canonicalView, segmentBytes, focusBytes int,
	unclosedQuote bool, bracketImbalance int, v2 *PVec2x,
) {
	st := &sc.Stats
	quotesSingle, quotesDouble, quotesTick := st.QuotesSingle, st.QuotesDouble, st.QuotesTick
	// Group 1C [16..23]
	v2[DimURLEncodeDensity] = clamp01(float64(cv.urlEncBytes) / math.Max(float64(segmentBytes), 1.0) * 1.5)
	nestScore := float64(cv.nestedLayers) * 0.45
	if cv.hexUniEsc > 0 {
		nestScore += 0.30
	}
	if cv.htmlEntCount > 0 {
		nestScore += 0.25
	}
	if cv.b64Len >= 8 && v2[DimB64JWTLike] < 0.85 {
		nestScore += 0.25
	}
	v2[DimNestedEncodeDepth] = clamp01(nestScore)

	totalQuotes := quotesSingle + quotesDouble + quotesTick
	quoteScore := float64(totalQuotes) / math.Max(float64(focusBytes), 8.0) * 2.4
	if unclosedQuote {
		if !(quotesSingle == 1 && quotesDouble == 0 && quotesTick == 0 && st.Spaces >= 2 && sc.TrackHasFlag(ragel.TrackRaw, eng.flags.morphApostropheProse)) {
			quoteScore += 0.58
		}
	} else if quoteScore > 0.42 {
		quoteScore = 0.42
	}
	v2[DimQuoteImbalance] = clamp01(quoteScore)
	v2[DimBracketNesting] = clamp01(float64(minInt(st.RawMaxBracketNest, 4))*0.14 + float64(bracketImbalance)*0.28)
}

func projectNormalizedText(sc *ragel.Scratch, v2 *PVec2x) {
	st := &sc.Stats
	if v2[DimStructuredLike] < 0.50 && trackHasByte(sc, ragel.TrackDecoded, ' ') && v2[DimNaturalTextLike] < 0.72 && !st.HasAnyActiveByte(true, &maskDecNatInvalid) {
		nHigh := st.NormHighBytes
		if nt := computeNaturalTextLike(st.NormLen, nHigh == 0 || st.NormValidUTF8, nHigh, st.NormAlphas, st.NormVowels, st.NormSpaces, st.NormSymbols); nt > v2[DimNaturalTextLike] {
			v2[DimNaturalTextLike] = nt
		}
	}
}

func spacedProse(spaces int, decoded bool, st *ragel.StreamStats, score float32) bool {
	return (spaces >= 4 || decoded && st.NormBlanks >= 4) && score >= 0.33
}

func raisePlainTextSuppression(v2 *PVec2x) {
	if v2[Dim2xSuppressProse] < 0.94 {
		v2[Dim2xSuppressProse] = 0.94
	}
}

// URL-encoded prose can also reduce the encoding coordinates. Preserve
// the distinction between the active track and a plain text signal.
func suppressPlainText(st *ragel.StreamStats, decoded, allowEncodedProse, proseSignal bool, v2 *PVec2x) {
	decCleanProse := allowEncodedProse &&
		v2[DimNaturalTextLike] >= 0.72 && !st.HasAnyActiveByte(decoded, &maskDecCleanProseInvalid)
	if proseSignal ||
		(v2[DimNaturalTextLike] >= 0.68 && v2[DimSymbolDensity] < 0.14) || decCleanProse {
		raisePlainTextSuppression(v2)
		if decCleanProse {
			v2[DimNestedEncodeDepth] = 0
			v2[DimURLEncodeDensity] *= 0.25
		}
	}
}

// Use the active track for URI punctuation, paths and identifiers. The
// raw URI score can still contribute when normalization was active.
func suppressSafeURI(sc *ragel.Scratch, eng *payloadRulesEngine, activeTr ragel.TrackKind, v2 *PVec2x) {
	st, flags := &sc.Stats, &eng.flags
	rawOnly := activeTr == ragel.TrackRaw
	slashes := st.Slashes
	var safeURIPunctOK bool
	if rawOnly {
		safeURIPunctOK = st.QuotesSingle == 0 && st.QuotesTick == 0 && st.Freq['<']+st.Freq['>']+st.Freq['|'] == 0
	} else {
		safeURIPunctOK = !st.HasAnyActiveByte(true, &maskSafeURIInvalid)
	}

	if !safeURIPunctOK {
		return
	}
	trimSt := trackTrimStats(st, !rawOnly)
	var noSpaces bool
	var slashCnt int
	var checkEmailOrTS bool
	if rawOnly {
		noSpaces = st.Freq[' '] == 0 || trimSt.TrimSpaces == 0
		slashCnt = slashes
		checkEmailOrTS = st.Freq['@'] > 0 || st.Freq[':'] > 0 || st.Freq['-'] >= 2 || slashes >= 2
	} else {
		noSpaces = st.NormBlanks == 0 || trimSt.TrimSpaces == 0
		slashCnt = st.NormSlashes
		checkEmailOrTS = true
	}
	normIsHTTP := noSpaces && sc.TrackHasFlag(activeTr, flags.uriSchemeHTTP)
	normIsCleanPath := trimSt.TrimLen >= 4 && sc.TrackHasFlag(activeTr, flags.cleanSingleSlashPath) &&
		slashCnt >= 2 && noSpaces && v2[DimPrimSensitivePath] == 0
	if (v2[DimURIPathLike] >= 0.85 || normIsHTTP || normIsCleanPath) && !sc.TrackHasFlag(activeTr, flags.trimPfxDoubleSlash) {
		v2[Dim2xSuppressSafeURI] = 0.92
	} else if checkEmailOrTS && isCleanEmailOrTimestampTrack(sc, activeTr, eng) {
		v2[Dim2xSuppressSafeURI] = 0.95
	}
}

func suppressCleanStructure(st *ragel.StreamStats, v2 *PVec2x) {
	if v2[DimB64JWTLike] >= 0.85 && st.RawTrim.LastByte != '.' {
		v2[Dim2xSuppressCleanStruct] = 0.95
	} else if v2[DimStructuredLike] >= 0.85 && v2[DimQuoteImbalance] < 0.50 {
		v2[Dim2xSuppressCleanStruct] = 0.90
		if v2[DimURLEncodeDensity] < 0.65 {
			v2[DimNestedEncodeDepth] = 0
			v2[DimURLEncodeDensity] *= 0.25
		}
	}
}

// projectByteStats writes the byte statistics shared by every scanned
// field and segment. Its denominators use the selected morphology span
// except for the length coordinate, which also accounts for its document.
func (eng *payloadRulesEngine) projectByteStats(sc *ragel.Scratch, n, origLen, b64Len int, v2 *PVec2x) {
	st := &sc.Stats
	half := n / 2
	digits, alphas, uppers, lowers, b64Chars := st.Digits, st.Alphas, st.Uppers, st.Lowers, st.B64Chars
	symbols, distinctSyms := st.Symbols, st.DistinctSyms
	caseFlips, alphaAdj, repeatAdj, periodicAdj, tokenSwitches := st.CaseFlips, st.AlphaAdj, st.RepeatAdj, st.PeriodicAdj, st.TokenSwitches
	fn := float64(n)
	v2[DimNumericPurity] = computeNumericPurityTrack(sc, eng, n, digits, symbols, alphas)
	v2[DimAlphaIdentPurity] = computeAlphaIdentPurityTrack(sc, eng, n, alphas, digits, symbols, st.Spaces)
	v2[DimHashLike] = computeHashUUIDLikeTrack(sc, eng, digits, alphas)
	v2[DimB64JWTLike] = computeB64JWTLikeTrack(sc, eng, n, b64Chars, uppers, lowers, digits, caseFlips, b64Len)
	if v2[DimB64JWTLike] >= 0.85 && v2[DimAlphaIdentPurity] > 0.28 {
		v2[DimAlphaIdentPurity] = 0.28
	}
	// Group 1B [8..15]
	if origLen < len(scalarLenLog) {
		v2[DimPayloadLenLog] = scalarLenLog[origLen]
	} else {
		v2[DimPayloadLenLog] = clampScalar01(math.Log1p(float64(origLen)) / math.Log1p(4096.0))
	}
	v2[DimShannonEntropy] = clampScalar01(rawHistogramEntropy(sc, n) / 8.0)
	if st.HasWinEntropy && st.MaxWinEntropy > st.MinWinEntropy {
		v2[DimEntropyJump] = clampScalar01((st.MaxWinEntropy - st.MinWinEntropy) / 5.0)
	}
	denomSym := n
	if denomSym > 20 {
		denomSym = 20
	}
	v2[DimSymbolRichness] = clampScalar01(float64(distinctSyms) / float64(denomSym))
	v2[DimSymbolDensity] = clampScalar01(float64(symbols) / fn)
	if alphaAdj > 0 {
		v2[DimCaseFlipRate] = clampScalar01(float64(caseFlips) / float64(alphaAdj) * 1.6)
	}
	if n > 2 {
		runScore := max(float64(repeatAdj)/float64(n-1), 0.75*float64(periodicAdj)/float64(n-1))
		v2[DimRepeatRunRatio] = clampScalar01(runScore)
		v2[DimTokenSwitchRate] = clampScalar01(float64(tokenSwitches) / float64(n-1) * 1.4)
	}

	if half >= 4 {
		var l1 float64
		tailN := float64(n - half)
		headN := float64(half)
		for r := 0; r < 6; r++ {
			l1 += math.Abs(float64(st.HeadRoles[r])/headN - float64(st.TailRoles[r])/tailN)
		}
		v2[DimHeadTailDiverge] = clampScalar01(l1 * 0.5)
	}
}

var nonScalarBytes = func() [4]uint64 {
	m := ragel.BuildByteSetMask("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_+-")
	for i := range m {
		m[i] = ^m[i]
	}
	return m
}()

func projectSpectrum(v *PVec2x, st *ragel.StreamStats, n int, bg *[ragel.MaxCategories][ragel.MaxCategories]uint16,
	normalized bool, base64 *[SketchDimCount]float32, pending *pendingSpectrum) {
	// The HTTP selector can reject a candidate using the other
	// coordinates. Never let the local merged bigram array escape.
	if pending != nil && bg == nil {
		pending.n, pending.normalized, pending.merge = n, normalized, base64 != nil
		return
	}
	if n > 1 {
		projectSyntaxSpectrum(&st.Trans, n-1, bg, v[TransitionDimStart:SketchDimStart])
	}
	projectViewSketch(v, st, normalized, base64, pending)
}

// Decimal scalars stop at 24 bytes. The longest accepted hex digest
// needs 62 rolling keys. The first key is a trigram and each
// subsequent key also contains the three-byte suffix. Neither the
// ranker nor the winners need to read the input a second time.
const (
	maxPendingDecimal = 24
	maxPendingScalar  = 64
	maxPendingRaw     = 768
)

type rollingGramKeys [maxPendingScalar - 2]uint32

type pendingSpectrum struct {
	packed                            uint64
	n                                 int
	normalized, merge, normalizedKeys bool
	packedKeyBytes                    uint16
	grams                             []uint32
	lazyRaw                           []byte
}

func projectLazyRawGrams(raw []byte, dst *[SketchDimCount]float32) {
	clear(dst[:])
	var gram uint32
	for i, b := range raw {
		gram = gram<<8 | uint32(asciiLowerLUT[b])
		if i >= 2 {
			if i >= 3 {
				sketchGram4(uint64(gram), dst)
			}
			sketchGram3(uint64(gram&0xffffff), dst)
		}
	}
	normalizeGram(dst)
}

func (p *pendingSpectrum) finishScalar(v []float32) {
	n := p.n
	if n > 1 && n <= 256 {
		writePackedSpectrum(p.packed, n-1, n-1, v[TransitionDimStart:SketchDimStart])
	}
	if n < 3 {
		return
	}
	dst := (*[SketchDimCount]float32)(v[SketchDimStart : SketchDimStart+SketchDimCount])
	if len(p.lazyRaw) >= 3 {
		projectLazyRawGrams(p.lazyRaw[:n], dst)
	} else if p.packedKeyBytes != 0 {
		projectRegionGrams(dst, p.grams, p.packedKeyBytes)
	} else if p.grams != nil {
		klen := n - 2
		if len(p.grams) < klen {
			klen = len(p.grams)
		}
		projectGramKeys(dst, p.grams[:klen])
	} else {
		normalizeGram(dst)
	}
}

func (p *pendingSpectrum) finish(v *PVec2x, st *ragel.StreamStats) {
	n := p.n
	if st == nil {
		p.finishScalar(v[:])
		p.n = 0
		return
	}
	p.n = 0
	if n > 1 {
		projectSyntaxSpectrum(&st.Trans, n-1, nil, v[TransitionDimStart:SketchDimStart])
	}
	var base64 *[SketchDimCount]float32
	if p.merge {
		base64 = &st.B64Sketch12
	}
	projectViewSketch(v, st, p.normalized, base64, p)
}

// Match the streaming additions in order, including the final trigram.
// All callers have at least three bytes and own a complete key prefix.
func projectGramKeys(dst *[SketchDimCount]float32, keys []uint32) {
	clear(dst[:])
	sketchGram3(uint64(keys[0]), dst)
	for _, key := range keys[1:] {
		sketchGram4(uint64(key), dst)
		sketchGram3(uint64(key&0xffffff), dst)
	}
	normalizeGram(dst)
}

// Packed keys contain the complete four-gram at each group boundary.
// Recover intermediate keys from adjacent words, preserving the exact
// sequence of float32 updates. Only the last group may be partial.
func projectRegionGrams(dst *[SketchDimCount]float32, keys []uint32, n uint16) {
	if n == 0 {
		projectGramKeys(dst, keys)
		return
	}
	clear(dst[:])
	prev := keys[0]
	sketchGram3(uint64(prev>>8), dst)
	sketchGram4(uint64(prev), dst)
	sketchGram3(uint64(prev&0xffffff), dst)
	left := int(n) - 4
	for _, key := range keys[1:] {
		count := min(4, left)
		word := uint64(prev)<<32 | uint64(key<<uint((4-count)*8))
		for j := 1; j <= count; j++ {
			gram := uint32(word >> uint((4-j)*8))
			sketchGram4(uint64(gram), dst)
			sketchGram3(uint64(gram&0xffffff), dst)
		}
		prev = key
		left -= count
	}
	normalizeGram(dst)
}

func projectViewSketch(v2 *PVec2x, st *ragel.StreamStats, decViewActive bool, b64Sk *[SketchDimCount]float32, pending *pendingSpectrum) {
	if pending != nil && pending.normalizedKeys == decViewActive && len(pending.grams) != 0 {
		projectRegionGrams((*[SketchDimCount]float32)(v2[SketchDimStart:]), pending.grams, pending.packedKeyBytes)
	} else if decViewActive {
		copy(v2[SketchDimStart:SketchDimStart+SketchDimCount], st.NormSketch12[:])
	} else {
		copy(v2[SketchDimStart:SketchDimStart+SketchDimCount], st.RawSketch12[:])
	}
	if b64Sk != nil {
		var normSq float64
		for i := 0; i < SketchDimCount; i++ {
			merged := v2[SketchDimStart+i] + 0.6*b64Sk[i]
			v2[SketchDimStart+i] = merged
			normSq += float64(merged * merged)
		}
		if normSq > 1e-12 {
			inv := float32(1.0 / math.Sqrt(normSq))
			for i := 0; i < SketchDimCount; i++ {
				v2[SketchDimStart+i] *= inv
			}
		}
	}
}

// projectSyntaxSpectrum projects the 6x6 byte-role Markov transitions together with the
// 12x12 minirehs/ragel operator Bigram transition matrix into the 8 grey-box dimensions [40..47].
// Uses exact zero-sum, pairwise-orthogonal rows from a 36x36 Paley Hadamard matrix and H16 rows.
var hadamard36Masks = [TransitionDimCount]uint64{
	0xd18b3462f, 0xa316a8c5f, 0x462d918bf, 0x8c5b2317d,
	0x2e747462d, 0x5ce868c5b, 0xb9d0518b7, 0x73a0e316d,
}

var hadamard36ColMask [36]uint8
var hadamard36Packed [36]uint64

func init() {
	for t := 0; t < 36; t++ {
		var m uint8
		bit := uint64(1) << uint(t)
		for k := 0; k < TransitionDimCount; k++ {
			if hadamard36Masks[k]&bit != 0 {
				m |= uint8(1) << uint(k)
				hadamard36Packed[t] |= uint64(1) << uint(8*k)
			}
		}
		hadamard36ColMask[t] = m
	}
	initScalarTables()
}

// Each lane counts the positive transitions in one Hadamard row.
// The observed sum can differ from the normalization denominator.
func writePackedSpectrum(packed uint64, sum, total int, dst []float32) {
	scale := 1.5 / float64(maxInt(total, 1))
	for k := range TransitionDimCount {
		v := float64(2*int(byte(packed))-sum) * scale
		dst[k] = float32(min(1.0, max(-1.0, v)))
		packed >>= 8
	}
}

func projectSyntaxSpectrum(trans *[36]int, totalByteTrans int, opBigram *[ragel.MaxCategories][ragel.MaxCategories]uint16, dst []float32) {
	// Every row of hadamard36Masks has exactly 18 +1s and 18 -1s (zero-sum), so the
	// -1/36 centering constant cancels identically:
	//   sum_t s_{k,t} * (trans[t]/T - 1/36) == (2*sum_{t:s=+1} trans[t] - sum_t trans[t]) / T.
	// Each byte lane sums the positive columns of one row. For short
	// inputs the total fits in a byte, so lanes cannot carry into one
	// another. Keep operator projection and large inputs on the full path.
	if opBigram == nil && totalByteTrans <= 255 {
		var packed uint64
		sum := 0
		for i := range trans {
			packed += hadamard36Packed[i] * uint64(trans[i])
			sum += trans[i]
		}
		if uint(sum) <= 255 {
			writePackedSpectrum(packed, sum, totalByteTrans, dst)
			return
		}
	}
	var sumPos [TransitionDimCount]int
	sumAll := 0
	for t := 0; t < 36; t++ {
		c := trans[t]
		if c == 0 {
			continue
		}
		sumAll += c
		m := hadamard36ColMask[t]
		if m&0x01 != 0 {
			sumPos[0] += c
		}
		if m&0x02 != 0 {
			sumPos[1] += c
		}
		if m&0x04 != 0 {
			sumPos[2] += c
		}
		if m&0x08 != 0 {
			sumPos[3] += c
		}
		if m&0x10 != 0 {
			sumPos[4] += c
		}
		if m&0x20 != 0 {
			sumPos[5] += c
		}
		if m&0x40 != 0 {
			sumPos[6] += c
		}
		if m&0x80 != 0 {
			sumPos[7] += c
		}
	}
	scale := 1.5 / float64(maxInt(totalByteTrans, 1))

	var opTotal int
	var nzIdx [NumOperatorCats * NumOperatorCats]uint8
	var nzScaled [NumOperatorCats * NumOperatorCats]float64
	nNZ := 0
	if opBigram != nil {
		for r := 0; r < NumOperatorCats; r++ {
			for c := 0; c < NumOperatorCats; c++ {
				cnt := opBigram[r][c]
				if cnt != 0 {
					opTotal += int(cnt)
					nzIdx[nNZ] = uint8((r*NumOperatorCats + c) & 15)
					nzScaled[nNZ] = float64(cnt)
					nNZ++
				}
			}
		}
		if opTotal > 0 {
			invOp := 1.0 / float64(opTotal)
			for j := 0; j < nNZ; j++ {
				nzScaled[j] *= invOp
			}
		}
	}

	if opTotal == 0 {
		for k := 0; k < TransitionDimCount; k++ {
			val := float64(2*sumPos[k]-sumAll) * scale
			if val < -1 {
				val = -1
			} else if val > 1 {
				val = 1
			}
			dst[k] = float32(val)
		}
		return
	}

	for k := 0; k < TransitionDimCount; k++ {
		val := float64(2*sumPos[k]-sumAll) * scale
		row := uint8(k + 1)
		var opAcc float64
		for j := 0; j < nNZ; j++ {
			v := row & nzIdx[j]
			v ^= v >> 2
			v ^= v >> 1
			if (v & 1) != 0 {
				opAcc -= nzScaled[j]
			} else {
				opAcc += nzScaled[j]
			}
		}
		val = 0.78*val + 0.35*opAcc
		if val < -1 {
			val = -1
		} else if val > 1 {
			val = 1
		}
		dst[k] = float32(val)
	}
}

// Necessary O(1) byte-presence masks for non-zero regexDefCoreLexer and configLogCoreLexer scores.
var (
	maskRegexRuleCand = ragel.BuildByteSetMask("^/\\[(:")
	maskCfgLogCand    = ragel.BuildByteSetMask("\n\r\\:=[")
)

// Necessary conditions for the standalone regex and log lexers. A regular
// URL or a key/value pair often contains '/', ':' and '=' without any
// possible document syntax. Keep the escaped lexer unless both tracks
// have reached an unconditional rejection.
var (
	classSyntax = ragel.BuildByteSetMask("*+?{")
	slashSyntax = ragel.BuildByteSetMask("^[$*+?{|")
)

func possibleRegexDocument(st *ragel.StreamStats, decoded bool, data []byte) bool {
	trim, mask := &st.RawTrim, &st.RawByteMask
	if decoded {
		trim, mask = &st.NormTrim, &st.NormByteMask
	}
	// A bare regex needs an escape, a (? group, both anchors, or a
	// character class and a quantifier. A slash delimited expression
	// can also score with a single operator or anchor.
	const group = 1<<'(' | 1<<'?'
	if mask[1]&(1<<('\\'-64)) != 0 || mask[0]&group == group ||
		trim.FirstByte == '^' && trim.LastByte == '$' ||
		mask[1]&(1<<('['-64)) != 0 && st.HasAnyActiveByte(decoded, &classSyntax) {
		return true
	}
	i := trim.FirstNonWS
	if uint(i) >= uint(len(data)) {
		return true
	}
	head := data[i:]
	first := asciiLowerLUT[trim.FirstByte]
	switch first {
	case '/':
		return st.HasAnyActiveByte(decoded, &slashSyntax)
	case 'm':
		if len(head) > 1 && head[1] == '/' {
			return st.HasAnyActiveByte(decoded, &slashSyntax)
		}
	case 'r':
		if trim.LastByte == '}' && sliceHasPrefixASCII(head, "rule ") {
			return true
		}
	case 's':
		if sliceHasPrefixASCII(head, "secrule ") || sliceHasPrefixASCII(head, "secaction ") {
			return true
		}
	}
	const block = 1<<'(' | 1<<';'
	if trim.LastByte == ')' && mask[0]&block == block &&
		(sliceHasPrefixASCII(head, "alert ") || sliceHasPrefixASCII(head, "drop ") ||
			sliceHasPrefixASCII(head, "pass ") || sliceHasPrefixASCII(head, "reject ")) {
		return true
	}
	// The remaining case is a YAML rule containing a standalone
	// expression. With no escapes, the first significant line has to
	// start with a known key, a comment or a list item. Use the same
	// key table as the lexer. A colon and a slash in a URL do not
	// require walking the entire field through that lexer.
	const caret = 1 << ('^' - 64)
	if mask[0]&(1<<':') == 0 || mask[0]&(1<<'/') == 0 &&
		(mask[1]&caret == 0 || mask[0]&(1<<'$') == 0) {
		return false
	}
	if first == '#' || first == '-' {
		return true
	}
	for _, key := range yamlRuleKeyPrefixes {
		if first == key[0] && sliceHasPrefixASCII(head, key) {
			return true
		}
	}
	return false
}

// A run of 65 whitespace bytes contains a complete four-byte probe
// starting at a multiple of 62, even when the run begins just after a
// probe. A hit only enables the full lexer, which resolves the actual gap.
func possibleSpaceOverflow(data []byte) bool {
	// Keep lookahead bounded by the raw lexer budget. Oversize
	// documents may still contain a short block after trimming.
	if len(data) > configLogByteLimit+configPendingSpace {
		return true
	}
	const stride = configPendingSpace + 1 - 3
	for i := 0; i <= len(data)-4; i += stride {
		if trimWSLUT[data[i]] && trimWSLUT[data[i+1]] && trimWSLUT[data[i+2]] && trimWSLUT[data[i+3]] {
			return true
		}
	}
	return false
}

func possibleLogDocument(st *ragel.StreamStats, decoded bool, data []byte) bool {
	return possibleLogView(st, decoded, data, true)
}

func possibleTrackLog(sc *ragel.Scratch, decoded bool, data []byte, escapedWS ragel.FlagID) bool {
	tr := ragel.TrackRaw
	if decoded {
		tr = ragel.TrackDecoded
	}
	return possibleLogView(&sc.Stats, decoded, data, sc.TrackHasFlag(tr, escapedWS))
}

func possibleLogView(st *ragel.StreamStats, decoded bool, data []byte, escapedSpace bool) bool {
	trim, mask, spaces := &st.RawTrim, &st.RawByteMask, st.Spaces
	if decoded {
		trim, mask, spaces = &st.NormTrim, &st.NormByteMask, st.NormSpaces
	}
	// Trimming cannot discard non-space bytes. A document over the
	// raw limit also exceeds the shorter JSON-unescape limit.
	if len(data)-spaces > configLogByteLimit || trim.FirstByte == '<' || mask[1]&(1<<('`'-64)) != 0 {
		return false
	}
	if mask[0]&(1<<'\n') != 0 || spaces > configPendingSpace && possibleSpaceOverflow(data) {
		return true
	}
	// Only these escapes can add whitespace to the JSON view. Keep
	// the lexer on a possible escape (including an escaped backslash
	// before n, r or t), or when no track observations are available.
	escaped := mask[1]&(1<<('\\'-64)) != 0 && len(data) <= configJSONByteLimit
	if escaped && escapedSpace {
		return true
	}
	// A single structured log needs a space, an opening bracket
	// or a level/key assignment. JSON escapes cannot create these.
	if mask[0]&(1<<' '|1<<'=') == 0 && mask[1]&(1<<('['-64)) == 0 {
		return false
	}
	// Only isStructuredLogLineBounded can score a single line. Inspect
	// fixed prefix positions and the already collected presence mask.
	if uint(trim.FirstNonWS) >= uint(len(data)) {
		return true
	}
	line := data[trim.FirstNonWS:]
	if len(line) < 24 {
		return false
	}
	if mask[1]&(1<<('['-64)) != 0 {
		const access = 1<<' ' | 1<<'-' | 1<<'/' | 1<<'"'
		if trim.FirstByte == '[' || mask[0]&access == access {
			return true
		}
	}
	if escaped {
		// Escape removal may shift positions, but cannot introduce a
		// date, month or logfmt initial. Keep every possible first byte.
		switch asciiLowerLUT[trim.FirstByte] {
		case '1', '2', 't', 'l', 'j', 'f', 'm', 'a', 's', 'o', 'n', 'd':
			return true
		}
		return false
	}
	switch asciiLowerLUT[trim.FirstByte] {
	case '1', '2':
		return line[4] == '-' && line[7] == '-' && line[13] == ':' && line[16] == ':'
	case 't':
		return sliceHasPrefixASCII(line, "ts=20") || sliceHasPrefixASCII(line, "time=")
	case 'l':
		return sliceHasPrefixASCII(line, "level=")
	}
	return line[3] == ' ' && line[6] == ' ' && line[9] == ':' && line[12] == ':'
}

// IsBenignRegexOrRulePayload reports whether s is a well-formed, non-threat regular expression
// pattern (PCRE/RE2/JS/JSON-Schema) or defensive WAF/Suricata/ModSecurity/YARA rule signature.
func IsBenignRegexOrRulePayload(s string) bool {
	if len(s) < 4 {
		return false
	}
	eng := getRulesEngine()
	ws := eng.acquireWorkspace()
	ok := ws.regexDefEval.evalString(s) >= 80
	eng.releaseWorkspace(ws)
	return ok
}

// IsBenignConfigOrLogBlock reports whether s is a clean, non-threat configuration block
// (INI/TOML/YAML/Nginx/.conf), structured application/access log block, or operational text block.
func IsBenignConfigOrLogBlock(s string) bool {
	if len(s) < 24 {
		return false
	}
	eng := getRulesEngine()
	ws := eng.acquireWorkspace()
	ok := ws.cfgLogEval.evalString(s) >= 80
	eng.releaseWorkspace(ws)
	return ok
}

func computeNaturalTextLike(origLen int, validUTF8 bool, highBytes, alphas, vowels, spaces, symbols int) float32 {
	if !validUTF8 || origLen < 6 {
		return 0
	}
	fn := float64(origLen)
	symRatio := float64(symbols) / fn
	if highBytes >= 6 && symRatio < 0.15 {
		return clamp01(0.65 + 0.35*(float64(highBytes)/fn))
	}
	if spaces >= 1 && float64(alphas)/fn >= 0.50 && symRatio < 0.15 {
		vRatio := float64(vowels) / math.Max(float64(alphas), 1.0)
		if vRatio >= 0.22 && vRatio <= 0.58 {
			return clamp01(0.60 + math.Min(0.40, float64(spaces)/fn*2.0))
		}
	}
	return 0
}

var (
	entropyLog2LUT   [4097]float64
	entropyCLog2CLUT [4097]float64
)

func init() {
	for i := 0; i < 256; i++ {
		b := byte(i)
		switch {
		case (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_' || b >= 0x80:
			syntaxRoleLUT[i] = synAlpha
		case b >= '0' && b <= '9':
			syntaxRoleLUT[i] = synDigit
		case b == '\'' || b == '"' || b == '`':
			syntaxRoleLUT[i] = synQuote
		case b == '(' || b == ')' || b == '[' || b == ']' || b == '{' || b == '}' || b == '<' || b == '>':
			syntaxRoleLUT[i] = synBracket
		case b <= 0x20 || b == 0x7f:
			syntaxRoleLUT[i] = synSpace
		default:
			syntaxRoleLUT[i] = synOp
		}
	}
	for i := 1; i < len(entropyLog2LUT); i++ {
		l := math.Log2(float64(i))
		entropyLog2LUT[i] = l
		entropyCLog2CLUT[i] = float64(i) * l
	}
}

// A region may have computed entropy with its histogram. Older scanners
// and arbitrary spans still use the same ordered sparse reduction.
func rawHistogramEntropy(sc *ragel.Scratch, n int) float64 {
	st := &sc.Stats
	if n == st.BytesTotal {
		if q, ok := any(sc).(interface{ CachedRawEntropy() (float64, bool) }); ok {
			if h, valid := q.CachedRawEntropy(); valid {
				return h
			}
		}
	}
	return shannonEntropyMasked(&st.Freq, &st.RawByteMask, n)
}

func shannonEntropyMasked(freq *[256]uint16, mask *[4]uint64, total int) float64 {
	if total <= 1 {
		return 0
	}
	var sum float64
	// Every count is bounded by total. Keep the same byte order as the
	// long-field loop, using the zero entries for counts 0 and 1.
	const short = len(entropyCLog2CLUT) - 1 // 4096
	if total < short {
		for w, m := range mask {
			for ; m != 0; m &= m - 1 {
				c := freq[uint8(w<<6|bits.TrailingZeros64(m))]
				sum += entropyCLog2CLUT[int(c)&(short-1)]
			}
		}
		return max(0, entropyLog2LUT[total]-sum/float64(total))
	}
	for w := 0; w < 4; w++ {
		base := w << 6
		for m := mask[w]; m != 0; {
			bit := bits.TrailingZeros64(m)
			m &= m - 1
			c := int(freq[base|bit])
			if c <= 1 {
				continue
			}
			if c < len(entropyCLog2CLUT) {
				sum += entropyCLog2CLUT[c]
			} else {
				fc := float64(c)
				sum += fc * math.Log2(fc)
			}
		}
	}
	var log2Tot float64
	if total < len(entropyLog2LUT) {
		log2Tot = entropyLog2LUT[total]
	} else {
		log2Tot = math.Log2(float64(total))
	}
	h := log2Tot - sum/float64(total)
	if h < 0 {
		return 0
	}
	return h
}

func shannonEntropy(freq *[256]uint16, total int) float64 {
	if total <= 1 {
		return 0
	}
	var sum float64
	for i := 0; i < 256; i++ {
		c := int(freq[i])
		if c <= 1 {
			continue
		}
		if c < len(entropyCLog2CLUT) {
			sum += entropyCLog2CLUT[c]
		} else {
			fc := float64(c)
			sum += fc * math.Log2(fc)
		}
	}
	var log2Tot float64
	if total < len(entropyLog2LUT) {
		log2Tot = entropyLog2LUT[total]
	} else {
		log2Tot = math.Log2(float64(total))
	}
	h := log2Tot - sum/float64(total)
	if h < 0 {
		return 0
	}
	return h
}

func computeLocalEntropyJump(src []byte) float32 {
	const win = 24
	if len(src) < win*2 {
		return 0
	}
	minH := 8.0
	maxH := 0.0
	step := 12
	if len(src) > 512 {
		step = len(src) / 32
	}
	log2Win := entropyLog2LUT[win]
	invWin := 1.0 / float64(win)
	var f [256]uint8
	var touched [win]byte
	for start := 0; start+win <= len(src); start += step {
		nt := 0
		// Before each append nt <= the current index. Counts fit in
		// seven bits, so only zero wraps to a set high bit. Repeats
		// overwrite the unused slot without changing first-seen order.
		for _, b := range src[start : start+win] {
			c := f[b]
			touched[nt] = b
			nt += int((c - 1) >> 7)
			f[b] = c + 1
		}
		var sum float64
		// The table contribution for a singleton is exactly zero.
		for _, b := range touched[:nt] {
			sum += entropyCLog2CLUT[f[b]]
			f[b] = 0
		}
		// Match the streaming scanner's rounding before subtraction, even
		// on targets that can fuse a multiply and subtract.
		h := log2Win - float64(sum*invWin)
		if h < 0 {
			h = 0
		}
		if h < minH {
			minH = h
		}
		if h > maxH {
			maxH = h
		}
	}
	if maxH <= minH {
		return 0
	}
	return clamp01((maxH - minH) / 5.0)
}

func fillNgramSketch(buf []byte, dst []float32) {
	if len(dst) == SketchDimCount {
		fillNgramSketch12(buf, (*[SketchDimCount]float32)(dst))
		return
	}
	for i := range dst {
		dst[i] = 0
	}
	n := len(buf)
	nb := uint64(len(dst))
	if n == 0 || nb == 0 {
		return
	}
	if n < 3 {
		h := uint64(0x9e3779b97f4a7c15)
		for i := 0; i < n; i++ {
			h = (h ^ uint64(asciiLowerLUT[buf[i]])) * 0xbf58476d1ce4e5b9
		}
		b := int(h % nb)
		if (h>>4)&1 == 0 {
			dst[b] = 1.0
		} else {
			dst[b] = -1.0
		}
		return
	}
	for i := 0; i+2 < n; i++ {
		b0 := uint64(asciiLowerLUT[buf[i]])
		b1 := uint64(asciiLowerLUT[buf[i+1]])
		b2 := uint64(asciiLowerLUT[buf[i+2]])
		g3 := (b0 << 16) | (b1 << 8) | b2
		h := (g3 ^ 0x517cc1b727220a95) * 0xbf58476d1ce4e5b9
		h ^= h >> 27
		h *= 0x94d049bb133111eb
		h ^= h >> 31
		bucket := int(h % nb)
		if (h>>5)&1 == 0 {
			dst[bucket] += 1.0
		} else {
			dst[bucket] -= 1.0
		}
		if i+3 < n {
			g4 := (g3 << 8) | uint64(asciiLowerLUT[buf[i+3]])
			h4 := (g4 ^ 0x9e3779b97f4a7c15) * 0x94d049bb133111eb
			h4 ^= h4 >> 29
			b4 := int(h4 % nb)
			if (h4>>6)&1 == 0 {
				dst[b4] += 0.75
			} else {
				dst[b4] -= 0.75
			}
		}
	}
	var sq float64
	for _, x := range dst {
		sq += float64(x * x)
	}
	if sq > 1e-12 {
		inv := float32(1.0 / math.Sqrt(sq))
		for i := range dst {
			dst[i] *= inv
		}
	}
}

// A hash bit selects the sign of a positive gram weight.
func signedGram(weight float32, bit uint64) float32 {
	return math.Float32frombits(math.Float32bits(weight) | uint32(bit)<<31)
}

func sketchGram3(g uint64, dst *[SketchDimCount]float32) {
	h := (g ^ 0x517cc1b727220a95) * 0xbf58476d1ce4e5b9
	h ^= h >> 27
	h *= 0x94d049bb133111eb
	h ^= h >> 31
	dst[int(h%SketchDimCount)] += signedGram(1, h>>5)
}

func sketchGram4(g uint64, dst *[SketchDimCount]float32) {
	h := (g ^ 0x9e3779b97f4a7c15) * 0x94d049bb133111eb
	h ^= h >> 29
	dst[int(h%SketchDimCount)] += signedGram(.75, h>>6)
}

func normalizeGram(dst *[SketchDimCount]float32) {
	var sq float64
	for _, x := range dst {
		sq += float64(x * x)
	}
	if sq > 1e-12 {
		inv := float32(1.0 / math.Sqrt(sq))
		for i := range dst {
			dst[i] *= inv
		}
	}
}

func shortGram(gram uint32, n int, dst *[SketchDimCount]float32) {
	if n == 0 {
		return
	}
	h := uint64(0x9e3779b97f4a7c15)
	if n > 1 {
		h = (h ^ uint64(gram>>8)) * 0xbf58476d1ce4e5b9
	}
	h = (h ^ uint64(byte(gram))) * 0xbf58476d1ce4e5b9
	dst[int(h%SketchDimCount)] = signedGram(1, h>>4)
}

// Keep the fixed-width 3/4-gram order identical to the scalar path.
func fillNgramSketch12(buf []byte, dst *[SketchDimCount]float32) {
	*dst = [SketchDimCount]float32{}
	var gram uint32
	for i, b := range buf {
		gram = gram<<8 | uint32(asciiLowerLUT[b])
		if i >= 2 {
			if i >= 3 {
				sketchGram4(uint64(gram), dst)
			}
			sketchGram3(uint64(gram&0xffffff), dst)
		}
	}
	if len(buf) < 3 {
		shortGram(gram, len(buf), dst)
	} else {
		normalizeGram(dst)
	}
}
