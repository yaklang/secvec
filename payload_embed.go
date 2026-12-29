package secvec

import (
	"math"
	"math/bits"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/vecplan"
)

var syntaxRoleLUT = fieldplan.SyntaxRoles()

func syntaxRole(b byte) int {
	return int(syntaxRoleLUT[b])
}

func isWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

var (
	maskFormKVInvalid     = ragel.BuildByteSetMask(" \n\r\t<>'\"")
	maskSingleKVInvalid   = ragel.BuildByteSetMask(" \n\r\t<>'\"`;|$(){}/\\")
	maskAngleBrackets     = ragel.BuildByteSetMask("<>")
	maskURISlashInvalid   = ragel.BuildByteSetMask("<>{}\n\r")
	maskNewlines          = ragel.BuildByteSetMask("\n\r")
	maskNginxBlockInvalid = ragel.BuildByteSetMask("'\"`$|&")
	maskSpaceDirInvalid   = ragel.BuildByteSetMask(";|&><$`'\"(){}=?")
	maskSuriHeadInvalid   = ragel.BuildByteSetMask(";|`&\r\n")
	maskYaraHeadInvalid   = ragel.BuildByteSetMask(";|`$'\"<>")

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
			NarrowingText:         ghostNarrowText,
			NarrowingMask:         ghostNarrowMask,
		}
		_ = eng.prog.ScanStreamBatch(chunkData, 0, opts, bws.scPtrs[:cnt])
		for k := 0; k < cnt; k++ {
			ws := bws.ws[k]
			if httpBatch != nil && httpBatch.views != nil {
				httpBatch.views.fields[chunkItems[k].idx].capture(ws.sc.ViewRelation())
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

	committed := 0
	for i := 0; i < n; i++ {
		if httpBatch != nil {
			httpBatch.stats.InputFields++
			if committed < len(httpBatch.projectedSlots) && httpBatch.projectedSlots[committed] == i {
				f := &httpBatch.committed[committed]
				committed++
				width := f.End - f.Start
				httpBatch.stats.ProjectedFields++
				httpBatch.stats.ProjectedBytes += width
				httpBatch.stats.PayloadBytes += width
				if httpBatch.views != nil {
					httpBatch.views.fields[i].capture(f.Relation)
				}
				var row PVec2x
				src := f.ModelPrefix()
				copy(row[:len(src)], src[:])
				store(i, row)
				continue
			}
			httpBatch.stats.PayloadBytes += len(inputs[i])
		}
		raw := inputs[i]
		if len(raw) == 0 {
			store(i, PVec2x{})
			continue
		}
		if t := readTerminal(raw); t.admitted {
			store(i, t.project(false))
			continue
		}
		if eng == nil {
			eng = getRulesEngine()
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

// An all-letter UUID is valid. The shorter digest forms require at
// least one digit. Both constraints are resolved on the same transition.
var digestForms = fieldplan.CompileWireForms(fieldplan.HexWordPattern, fieldplan.LetterWordPattern)
var canonicalUUID = fieldplan.CompileWireForms(fieldplan.UUIDPattern)

var digestPresence = digestForms.CompilePresence(3)

func isStrictCleanUUIDOrHex(raw []byte) bool {
	return cleanDigest(raw, nil)
}

func cleanDigest(raw []byte, exact *[2]uint64) bool {
	switch len(raw) {
	case 36:
		return raw[8] == '-' && raw[13] == '-' && raw[18] == '-' && raw[23] == '-' && canonicalUUID.Classify(raw) != 0
	case 32, 40, 64:
		return digestPresence.Classify(raw, exact) == 1
	}
	return false
}

// Integer and fractional forms share their entire digit prefix. The
// decimal-only consumers deliberately ignore the fractional output.
var numberForms = fieldplan.CompileWireForms(`[+-]?[0-9]+`, `-?[0-9]+\.[0-9]{1,8}`)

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

func admitsIdentifier(raw []byte, eng *payloadRulesEngine, lettersOnly bool) bool {
	n := len(raw)
	if n == 0 || n > 23 || raw[0] == '-' {
		return false
	}
	if n >= 8 && raw[0] == 'P' && (raw[1] == 'D' || raw[1] == 'H') {
		return false
	}
	tags, hits, word := eng.identifierWords.MatchWord(raw)
	return word && hits == 0 && tags&wordHasLetter != 0 && (!lettersOnly || tags&wordNonAlpha == 0)
}

func isStrictCleanAlphaIdent(raw []byte, eng *payloadRulesEngine) bool {
	return admitsIdentifier(raw, eng, false)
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
			NarrowingText:         ghostNarrowText,
			NarrowingMask:         ghostNarrowMask,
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
	q := vectorFrame{projection: projection, profile: profile, whole: len(fullDoc), segment: len(seg), unclosed: docUnclosedQuote, imbalance: docBracketImb}
	in := eng.chainInput(&ws.sc.Stats, ws.sc.Actions())
	q.prepare(&in, &ws.cv, sp, outSum, ws.docOuterJSON, reuseCleanSummary, &ws.operators)
	morphSrc := seg
	if allowNeedleFocus && q.allowsFocus() {
		morphSrc = ws.focusSegment(eng, seg, outSum, len(seg) == len(fullDoc))
		if len(morphSrc) != len(seg) {
			wire = nil
		}
	}

	st := &ws.sc.Stats
	pi := eng.primitiveInput(ws)
	q.width = len(morphSrc)
	if q.coordinates(&pi, &eng.slots, rawHistogramEntropy(ws.sc, q.width), outSum, v2, pending) {
		n := q.width
		if st.BytesTotal == n && !mayHaveGhostBits(st.RawByteMask) {
			if cm, ok := wire.literals(ws.sc, ragel.TrackRaw, len(morphSrc)).classicalView(morphSrc, 0, st.RawByteMask, n, true, classicalExclusions(ws.sc.Actions(), ragel.TrackRaw, &eng.flags), wire); !ok && cm.serialized == 0 {
				ws.witness = segmentWitness{ready: true, decodedReady: true}
			}
		}
		return false
	}
	if q.wantsWitness(outSum) {
		collectSegmentWitness(&ws.witness, morphSrc, ws.sc, &eng.flags, wire)
		q.consumeWitness(&ws.witness, v2, outSum, st)
	}
	var doc documentScores
	if q.wantsDocument(outSum) {
		doc = ws.collectDocumentEvidence(&q, &eng.flags, &eng.ids, morphSrc, v2)
	}
	return q.finish(&pi, &eng.slots, doc, outSum, v2, pending)
}

func (ws *embedWorkspace) focusSegment(eng *payloadRulesEngine, seg []byte, outSum *segmentSummary, whole bool) []byte {
	morphSrc := seg

	if seg[0] == '<' && !outSum.inCodeFence && whole {
		if end := scriptElementEnd(ws.sc, eng, seg); end != 0 {
			morphSrc = seg[:end]
		}
	}
	if len(morphSrc) == len(seg) && outSum.unfencedAtkScore >= 0.72 && outSum.needleRelFrom >= 0 && outSum.needleRelTo > outSum.needleRelFrom &&
		(len(seg) > 360 || (len(seg) > 96 && vecplan.WindowRuns().Contains(seg))) {
		fLo, fHi := tightenNeedleBounds(seg, int(outSum.needleRelFrom), int(outSum.needleRelTo))
		if fHi-fLo >= 8 {
			morphSrc = seg[fLo:fHi]
		}
	}
	if len(morphSrc) < len(seg) {
		// Re-run ScanStream strictly on the localized needle slice without altering ws.cv
		needleSkip := (uint64(1) << eng.subs.regexDef) | (uint64(1) << eng.subs.configLog)
		if len(morphSrc) > 512 {
			needleSkip |= (uint64(1) << eng.subs.uriRedir) | (uint64(1) << eng.subs.shortShellTail)
		}
		_, _ = eng.prog.ScanStream(morphSrc, 0, ragel.StreamOptions{
			EnableInlineDecode:    ws.cv.hasDecoded,
			MaxDecodeBytes:        8192,
			EnableBase64Peek:      ws.cv.b64Len > 0,
			CollectMorphology:     true,
			RoleLUT:               &syntaxRoleLUT,
			EnableWindowEntropy:   true,
			EnableSketch12:        true,
			EnableMorpheme:        true,
			SkipSubMachines:       needleSkip,
			SkipLegacyMaterialize: true,
			NarrowingText:         ghostNarrowText,
			NarrowingMask:         ghostNarrowMask,
		}, ws.sc)
	}

	return morphSrc
}

func (ws *embedWorkspace) collectDocumentEvidence(q *vectorFrame, flags *payloadFlagIDs, ids *payloadChainIDs, morphSrc []byte, v2 *PVec2x) documentScores {
	st := &ws.sc.Stats
	n := len(morphSrc)
	decViewActive := q.decoded
	var normView []byte
	if decViewActive {
		normView = ws.sc.NormBytes()
	}
	var regexRuleScore, cfgLogScore float32
	if st.Freq[0] == 0 && n >= 4 && st.HasAnyRawByte(&maskRegexRuleCand) && trackRegexDocument(ws.sc, st, false, morphSrc) {
		regexRuleScore = float32(ws.regexDefEval.evalBytes(morphSrc)) * 0.01
	}
	if regexRuleScore == 0 && decViewActive && ws.cv.urlEncBytes >= 3 && len(normView) >= 4 && st.HasAnyActiveByte(true, &maskRegexRuleCand) && trackRegexDocument(ws.sc, st, true, normView) {
		regexRuleScore = float32(ws.regexDefEval.evalBytes(normView)) * 0.01
	}
	if regexRuleScore < .8 && q.mayUseConfig(ids, v2) {
		if q.act.cleanSystemd {
			cfgLogScore = .94
		} else {
			if st.Freq[0] == 0 && n >= 24 && st.HasAnyRawByte(&maskCfgLogCand) && possibleTrackLog(ws.sc, false, morphSrc, flags.logEscapedSpace) {
				cfgLogScore = float32(ws.cfgLogEval.evalBytes(morphSrc)) * 0.01
			}
			if cfgLogScore == 0 && decViewActive && ws.cv.urlEncBytes >= 3 && len(normView) >= 24 && st.HasAnyActiveByte(true, &maskCfgLogCand) && possibleTrackLog(ws.sc, true, normView, flags.logEscapedSpace) {
				cfgLogScore = float32(ws.cfgLogEval.evalBytes(normView)) * 0.01
			}
		}
	}

	return documentScores{regexRuleScore, cfgLogScore}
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

func projectViewSketch(v2 *PVec2x, st *ragel.StreamStats, decViewActive bool, b64Sk *[SketchDimCount]float32, pending *pendingSpectrum) {
	if pending == nil || !pending.deferred.Write((*[SketchDimCount]float32)(v2[SketchDimStart:]), decViewActive) {
		view := &st.RawSketch12
		if decViewActive {
			view = &st.NormSketch12
		}
		copy(v2[SketchDimStart:SketchDimStart+SketchDimCount], view[:])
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

var hadamard36ColMask [36]uint8
var hadamard36Packed [36]uint64

func init() {
	masks := fieldplan.TransitionMasks()
	for t := 0; t < 36; t++ {
		var m uint8
		bit := uint64(1) << uint(t)
		for k := 0; k < TransitionDimCount; k++ {
			if masks[k]&bit != 0 {
				m |= uint8(1) << uint(k)
				hadamard36Packed[t] |= uint64(1) << uint(8*k)
			}
		}
		hadamard36ColMask[t] = m
	}
}

func projectSyntaxSpectrum(trans *[36]int, totalByteTrans int, opBigram *[ragel.MaxCategories][ragel.MaxCategories]uint16, dst []float32) {
	// Every row of fieldplan.TransitionMasks() has exactly 18 +1s and 18 -1s (zero-sum), so the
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

func trackRegexDocument(sc *ragel.Scratch, st *ragel.StreamStats, decoded bool, data []byte) bool {
	trim, mask := &st.RawTrim, &st.RawByteMask
	if decoded {
		trim, mask = &st.NormTrim, &st.NormByteMask
	}
	active := mask
	if decoded && !st.HasDecoded {
		active = &st.RawByteMask
	}
	need := regexDemand(len(data), trim, mask, active)
	if need == 0 || need == docLex {
		return need == docLex
	}
	return need.atOrigin(sc, decoded, data, trim.FirstNonWS)
}

func possibleSpaceOverflowStats(n, maxWSRun int) bool {
	return n > configLogByteLimit+configPendingSpace || maxWSRun > configPendingSpace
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

func possibleTrackLog(sc *ragel.Scratch, decoded bool, data []byte, escapedWS ragel.FlagID) bool {
	tr := ragel.TrackRaw
	if decoded {
		tr = ragel.TrackDecoded
	}
	return trackLogDocument(sc, &sc.Stats, decoded, data, sc.TrackHasFlag(tr, escapedWS))
}

func trackLogDocument(sc *ragel.Scratch, st *ragel.StreamStats, decoded bool, data []byte, escapedSpace bool) bool {
	trim, mask, spaces, maxWS := &st.RawTrim, &st.RawByteMask, st.Spaces, st.RawMaxWSRun
	hasStats := st.BytesTotal > 0
	if decoded {
		trim, mask, spaces, maxWS = &st.NormTrim, &st.NormByteMask, st.NormSpaces, st.NormMaxWSRun
		hasStats = st.HasDecoded && st.NormLen > 0
	}
	need := logDemand(len(data), spaces, trim, mask, escapedSpace)
	gapHit := false
	if need&docGap != 0 {
		if hasStats {
			gapHit = possibleSpaceOverflowStats(len(data), maxWS)
		} else {
			gapHit = possibleSpaceOverflow(data)
		}
	}
	if need == docLex || gapHit {
		return true
	}
	if need&^docGap == 0 {
		return false
	}
	line := data[trim.FirstNonWS:]
	switch need &^ docGap {
	case docDate:
		return line[4] == '-' && line[7] == '-' && line[13] == ':' && line[16] == ':'
	case docTime, docLevel:
		return need.atOrigin(sc, decoded, data, trim.FirstNonWS)
	default:
		return line[3] == ' ' && line[6] == ' ' && line[9] == ':' && line[12] == ':'
	}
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

var (
	entropyLog2LUT   [4097]float64
	entropyCLog2CLUT [4097]float64
)

func init() {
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
