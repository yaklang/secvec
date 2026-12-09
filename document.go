package secvec

import (
	"bytes"
	"math"
	"unicode/utf8"

	"github.com/yaklang/minirehs/ragel"
)

// SensitivityProfile controls how fenced code blocks, code/JS bundles, and prose
// contexts are arbitrated during payload embedding and document analysis.
type SensitivityProfile uint8

const (
	// SensitivityBalanced (default for WAF/NDR): suppresses balanced .min.js bundles,
	// engineering source files, and fenced PoC examples inside authentic articles,
	// while elevating any unfenced attack or embedded needle-in-a-haystack injection.
	SensitivityBalanced SensitivityProfile = iota
	// SensitivityStrict: high-alert mode for scalar/form parameters; high-depth attack
	// chains trigger even when wrapped inside Markdown/HTML code fences.
	SensitivityStrict
	// SensitivityCodeAndDocSafe: dedicated mode for rich-text CMS editors, git/code
	// platforms, and AI RAG knowledge bases with stronger code/article suppression.
	SensitivityCodeAndDocSafe
)

// SegmentFinding reports an anomalous or high-depth segment detected inside a document.
type SegmentFinding struct {
	Index         int     `json:"index"`
	ByteStart     int     `json:"byte_start"`
	ByteEnd       int     `json:"byte_end"`
	InCodeFence   bool    `json:"in_code_fence"`
	AttackScore   float32 `json:"attack_score"`
	MaxChainDepth float32 `json:"max_chain_depth"`
	DominantChain string  `json:"dominant_chain"`
	Vec           PVec2x  `json:"-"`
}

// DefaultTopNFindings is the default upper bound on localized SegmentFindings extracted
// and streaming dense-attack segments evaluated per document.
const DefaultTopNFindings = 3

// DocumentReport summarizes multi-segment genre coherence, outlier contrast,
// localized Top-N findings, high-density bomb telemetry, and the prefix-consistent aggregated PVec2x.
type DocumentReport struct {
	AggregatedVec       PVec2x           `json:"aggregated_vec"`
	DominantGenre       string           `json:"dominant_genre"` // "attack" | "minified_js" | "source_code" | "tech_article" | "structured" | "prose"
	SegmentCount        int              `json:"segment_count"`
	ScannedBytes        int              `json:"scanned_bytes,omitempty"`
	OperatorDensity     float32          `json:"operator_density,omitempty"`
	TopNTruncated       bool             `json:"top_n_truncated,omitempty"`
	HighDensityBomb     bool             `json:"high_density_bomb,omitempty"`
	MinifiedJSCoherence float32          `json:"minified_js_coherence"`
	SourceCodeCoherence float32          `json:"source_code_coherence"`
	FencedAttackRatio   float32          `json:"fenced_attack_ratio"`
	OutlierContrast     float32          `json:"outlier_contrast"`
	Findings            []SegmentFinding `json:"findings,omitempty"`
}

type segmentSummary struct {
	span              SegmentSpan
	inCodeFence       bool
	hasEnc            bool
	zeroChainHits     bool
	hardExploit       bool
	needleFromDecoded bool
	fencedAtkScore    float32
	unfencedAtkScore  float32
	strictAtkScore    float32
	maxChainDepth     float32
	dominantChainID   int
	needleRelFrom     int32
	needleRelTo       int32
	minJSSignal       float32
	sourceCodeSignal  float32
	docArticleSignal  float32
	proseSignal       float32
	packerSignal      float32
	protoFmtSignal    float32
	webshellInSignal  float32
	unfencedProseByte int
}

const maxBoundedDocBytes = 65536

type docSampleMapChunk struct {
	sampStart int
	sampEnd   int
	rawStart  int
	rawEnd    int
}

func alignDocOffsetUTF8(raw []byte, pos int, forward bool) int {
	if pos < 0 {
		return 0
	}
	if pos >= len(raw) {
		return len(raw)
	}
	for pos > 0 && pos < len(raw) && (raw[pos]&0xC0) == 0x80 {
		if forward {
			pos++
		} else {
			pos--
		}
	}
	return pos
}

func alignDocWindowBoundary(raw []byte, target int, forward bool) int {
	lo := maxInt(0, target-256)
	hi := minInt(len(raw), target+256)
	// Prefer '\n' boundary within +-256B, fallback to ';'
	bestSemi := -1
	if forward {
		for k := target; k < hi; k++ {
			if raw[k] == '\n' {
				return alignDocOffsetUTF8(raw, k+1, true)
			}
			if bestSemi < 0 && raw[k] == ';' {
				bestSemi = k + 1
			}
		}
		for k := target - 1; k >= lo; k-- {
			if raw[k] == '\n' {
				return alignDocOffsetUTF8(raw, k+1, true)
			}
			if bestSemi < 0 && raw[k] == ';' {
				bestSemi = k + 1
			}
		}
	} else {
		for k := target; k >= lo; k-- {
			if raw[k] == '\n' {
				return alignDocOffsetUTF8(raw, k+1, false)
			}
			if bestSemi < 0 && raw[k] == ';' {
				bestSemi = k + 1
			}
		}
		for k := target + 1; k < hi; k++ {
			if raw[k] == '\n' {
				return alignDocOffsetUTF8(raw, k+1, false)
			}
			if bestSemi < 0 && raw[k] == ';' {
				bestSemi = k + 1
			}
		}
	}
	if bestSemi >= 0 {
		return alignDocOffsetUTF8(raw, bestSemi, forward)
	}
	return alignDocOffsetUTF8(raw, target, forward)
}

func sampleLargeDocument(raw []byte) ([]byte, func(int) int) {
	n := len(raw)
	const winSize = 16384
	targets := [4][2]int{
		{0, winSize},
		{(n - winSize) / 3, (n-winSize)/3 + winSize},
		{(2 * (n - winSize)) / 3, (2*(n-winSize))/3 + winSize},
		{n - winSize, n},
	}
	var out bytes.Buffer
	out.Grow(maxBoundedDocBytes + 128)
	chunks := make([]docSampleMapChunk, 0, 4)

	inFence := false
	scanPos := 0
	prevEnd := 0

	for idx, tg := range targets {
		wStart := tg[0]
		if idx > 0 {
			wStart = alignDocWindowBoundary(raw, wStart, false)
		}
		if wStart < prevEnd {
			wStart = prevEnd
		}
		wEnd := tg[1]
		if idx < 3 {
			wEnd = alignDocWindowBoundary(raw, wEnd, true)
		} else {
			wEnd = n
		}
		if wEnd <= wStart {
			continue
		}
		if wStart > scanPos {
			if bytes.Count(raw[scanPos:wStart], []byte("```"))%2 == 1 {
				inFence = !inFence
			}
		}
		if out.Len() > 0 {
			out.WriteByte('\n')
		}
		if inFence {
			out.WriteString("```\n")
		}
		sStart := out.Len()
		out.Write(raw[wStart:wEnd])
		sEnd := out.Len()
		chunks = append(chunks, docSampleMapChunk{
			sampStart: sStart,
			sampEnd:   sEnd,
			rawStart:  wStart,
			rawEnd:    wEnd,
		})
		winFenceParity := bytes.Count(raw[wStart:wEnd], []byte("```"))%2 == 1
		inFenceAfter := inFence != winFenceParity
		if inFenceAfter {
			out.WriteString("\n```\n")
		}
		inFence = inFenceAfter
		scanPos = wEnd
		prevEnd = wEnd
	}

	sampled := out.Bytes()
	mapOffset := func(off int) int {
		if len(chunks) == 0 {
			return off
		}
		for _, ch := range chunks {
			if off < ch.sampStart {
				return ch.rawStart
			}
			if off <= ch.sampEnd {
				return ch.rawStart + (off - ch.sampStart)
			}
		}
		return chunks[len(chunks)-1].rawEnd
	}
	return sampled, mapOffset
}

// AnalyzeDocument runs zero-copy syntax-aware segmentation and single-pass streaming
// minirehs/ragel evaluation across arbitrarily large inputs, extracting up to DefaultTopNFindings
// localized anomaly byte spans, high-density bomb telemetry, and the aggregated PVec2x.
func AnalyzeDocument(raw []byte, profile SensitivityProfile) DocumentReport {
	return analyzeDocumentInternal(raw, profile, true, DefaultTopNFindings)
}

// AnalyzeDocumentTopN runs the single-pass streaming analyzer while capping both dense-attack
// streaming evaluation and localized SegmentFindings extraction at topN (defaults to DefaultTopNFindings when <= 0).
func AnalyzeDocumentTopN(raw []byte, profile SensitivityProfile, topN int) DocumentReport {
	if topN <= 0 {
		topN = DefaultTopNFindings
	}
	return analyzeDocumentInternal(raw, profile, true, topN)
}

// EmbedPayloadWithProfile computes the 128d PVec2x under the requested SensitivityProfile.
// EmbedPayload2x(raw) is identical to EmbedPayloadWithProfile(raw, SensitivityBalanced),
// and EmbedPayload(raw) is bit-identical to EmbedPayload2x(raw).ToPVec().
func EmbedPayloadWithProfile(raw []byte, profile SensitivityProfile) PVec2x {
	rep := analyzeDocumentInternal(raw, profile, false, DefaultTopNFindings)
	return rep.AggregatedVec
}

func hasLongIdenticalByteRun(raw []byte, minRun int) bool {
	n := len(raw)
	if n < minRun || minRun <= 1 {
		return false
	}
	if minRun < 8 {
		run := 1
		prev := raw[0]
		for i := 1; i < n; i++ {
			b := raw[i]
			if b == prev && b != '\n' && b != '\r' {
				run++
				if run >= minRun {
					return true
				}
			} else {
				prev = b
				run = 1
			}
		}
		return false
	}
	// Exact stride-probing: any contiguous run of >= minRun identical bytes MUST cross at least
	// one multiple of step = minRun/2 with raw[pos] == raw[pos-1].
	step := minRun >> 1
	for pos := step; pos < n; pos += step {
		b := raw[pos]
		if b != raw[pos-1] || b == '\n' || b == '\r' {
			continue
		}
		lo := pos - 1
		for lo > 0 && raw[lo-1] == b {
			lo--
		}
		hi := pos + 1
		limit := lo + minRun
		if limit > n {
			return false
		}
		for hi < limit && raw[hi] == b {
			hi++
		}
		if hi-lo >= minRun {
			return true
		}
		if hi > pos {
			pos = hi
		}
	}
	return false
}

func collapseIdenticalByteRuns(raw []byte, keepRun int) ([]byte, func(int) int) {
	n := len(raw)
	if n == 0 || keepRun < 8 {
		return raw, nil
	}
	out := make([]byte, 0, minInt(n, 4096))
	chunks := make([]docSampleMapChunk, 0, 8)
	i := 0
	for i < n {
		b := raw[i]
		if b == '\n' || b == '\r' {
			segStart := i
			for i < n && (raw[i] == '\n' || raw[i] == '\r') {
				i++
			}
			sStart := len(out)
			out = append(out, raw[segStart:i]...)
			chunks = append(chunks, docSampleMapChunk{
				sampStart: sStart,
				sampEnd:   len(out),
				rawStart:  segStart,
				rawEnd:    i,
			})
			continue
		}
		j := i + 1
		for j < n && raw[j] == b {
			j++
		}
		if j-i > keepRun {
			sStart := len(out)
			out = append(out, raw[i:i+keepRun]...)
			chunks = append(chunks, docSampleMapChunk{
				sampStart: sStart,
				sampEnd:   len(out),
				rawStart:  i,
				rawEnd:    j,
			})
		} else {
			// Group ordinary non-run spans into single chunks where possible
			if len(chunks) > 0 && chunks[len(chunks)-1].rawEnd == i && chunks[len(chunks)-1].sampEnd == len(out) &&
				chunks[len(chunks)-1].rawEnd-chunks[len(chunks)-1].rawStart == chunks[len(chunks)-1].sampEnd-chunks[len(chunks)-1].sampStart {
				out = append(out, raw[i:j]...)
				chunks[len(chunks)-1].sampEnd = len(out)
				chunks[len(chunks)-1].rawEnd = j
			} else {
				sStart := len(out)
				out = append(out, raw[i:j]...)
				chunks = append(chunks, docSampleMapChunk{
					sampStart: sStart,
					sampEnd:   len(out),
					rawStart:  i,
					rawEnd:    j,
				})
			}
		}
		i = j
	}
	mapOffset := func(off int) int {
		if len(chunks) == 0 {
			return off
		}
		lo, hi := 0, len(chunks)-1
		for lo <= hi {
			mid := (lo + hi) >> 1
			ch := chunks[mid]
			if off < ch.sampStart {
				hi = mid - 1
			} else if off > ch.sampEnd {
				lo = mid + 1
			} else {
				delta := off - ch.sampStart
				mapped := ch.rawStart + delta
				if mapped > ch.rawEnd {
					mapped = ch.rawEnd
				}
				return mapped
			}
		}
		return chunks[len(chunks)-1].rawEnd
	}
	return out, mapOffset
}

func analyzeDocumentInternal(raw []byte, profile SensitivityProfile, buildFindings bool, topN int) DocumentReport {
	if topN <= 0 {
		topN = DefaultTopNFindings
	}
	var mapOffset func(int) int
	scanRaw := raw
	collapsedBomb := false
	if len(raw) >= 2048 && hasLongIdenticalByteRun(raw, 1024) {
		scanRaw, mapOffset = collapseIdenticalByteRuns(raw, 128)
		if len(raw) >= 16384 && len(scanRaw)*4 < len(raw) {
			collapsedBomb = true
		}
	}
	if len(scanRaw) > maxBoundedDocBytes {
		sampRaw, sampMap := sampleLargeDocument(scanRaw)
		scanRaw = sampRaw
		if sampMap != nil {
			if prevMap := mapOffset; prevMap != nil {
				mapOffset = func(off int) int {
					return prevMap(sampMap(off))
				}
			} else {
				mapOffset = sampMap
			}
		}
	}
	rep := analyzeDocumentCore(scanRaw, profile, buildFindings, topN)
	if collapsedBomb && rep.DominantGenre == "attack" {
		rep.HighDensityBomb = true
	}
	if mapOffset != nil {
		rep.ScannedBytes = mapOffset(rep.ScannedBytes)
		if buildFindings {
			for i := range rep.Findings {
				rep.Findings[i].ByteStart = mapOffset(rep.Findings[i].ByteStart)
				rep.Findings[i].ByteEnd = mapOffset(rep.Findings[i].ByteEnd)
			}
		}
	}
	return rep
}

func analyzeDocumentCore(raw []byte, profile SensitivityProfile, buildFindings bool, topN int) DocumentReport {
	var rep DocumentReport
	if len(raw) == 0 {
		rep.DominantGenre = "prose"
		return rep
	}
	if topN <= 0 {
		topN = DefaultTopNFindings
	}

	// Ultra-fast zero-CGO shortcut for clean pure numeric scalars, standard UUID/hex hashes, & clean short identifiers
	if len(raw) <= 64 {
		if len(raw) <= 24 && isStrictCleanNumericScalar(raw) {
			rep.SegmentCount = 1
			rep.ScannedBytes = len(raw)
			rep.DominantGenre = "structured"
			rep.AggregatedVec = embedFastCleanNumeric(raw)
			return rep
		}
		if isStrictCleanUUIDOrHex(raw) {
			rep.SegmentCount = 1
			rep.ScannedBytes = len(raw)
			rep.DominantGenre = "structured"
			rep.AggregatedVec = embedFastCleanUUIDOrHex(raw)
			return rep
		}
	}

	eng := getRulesEngine()
	if len(raw) <= 23 && isStrictCleanAlphaIdent(raw, eng) {
		v2 := embedFastCleanAlphaIdent(raw)
		rep.SegmentCount = 1
		rep.ScannedBytes = len(raw)
		if v2[Dim2xSuppressCleanStruct] >= 0.65 {
			rep.DominantGenre = "structured"
		} else {
			rep.DominantGenre = "prose"
		}
		rep.AggregatedVec = v2
		return rep
	}

	ws := eng.acquireWorkspace()
	defer eng.releaseWorkspace(ws)

	targetSeg := defaultTargetSegmentBytes
	if len(raw) > 12288 {
		targetSeg = 3584
	}
	spans, unclosedDocQ, docBracketImb := splitSegmentsInto(raw, targetSeg, ws.spans[:0])
	numSegs := len(spans)
	rep.SegmentCount = numSegs
	rep.ScannedBytes = len(raw)

	// Fast single-segment path (len(raw) <= 1536B)
	if numSegs == 1 {
		var sum segmentSummary
		v2 := evaluateSegmentVector(eng, ws, raw, raw, spans[0], 0, profile, unclosedDocQ, docBracketImb, true, false, &sum)
		rep.AggregatedVec = v2
		rep.MinifiedJSCoherence = v2[Dim2xSuppressMinifiedJS]
		rep.SourceCodeCoherence = v2[Dim2xSuppressSourceCode]
		unfOps := rawScratchCatSum(ws.scRaw)
		if ws.cv.hasDecoded {
			if decOps := rawScratchCatSum(ws.scDec); decOps > unfOps {
				unfOps = decOps
			}
		}
		if !sum.inCodeFence && unfOps > 0 {
			opsPerKB := float64(unfOps) * 1024.0 / float64(maxInt(len(raw), 64))
			rep.OperatorDensity = clamp01(opsPerKB / 24.0)
			if len(raw) >= 1024 && unfOps >= 28 && opsPerKB >= 20.0 {
				rep.HighDensityBomb = true
			}
		}
		if sum.fencedAtkScore > 0 && sum.unfencedAtkScore < 0.45 {
			rep.FencedAttackRatio = 1.0
		}
		effAtk := sum.unfencedAtkScore
		if profile == SensitivityStrict || (sum.unfencedProseByte < 48 && sum.fencedAtkScore > effAtk && profile != SensitivityCodeAndDocSafe) {
			effAtk = sum.strictAtkScore
		}
		rep.OutlierContrast = effAtk
		rep.DominantGenre = classifySingleGenre(&v2, effAtk)
		if rep.DominantGenre != "attack" && profile != SensitivityStrict {
			switch rep.DominantGenre {
			case "minified_js", "source_code", "tech_article":
				dampBenignDocumentPrimitives(&v2)
				rep.AggregatedVec = v2
			case "prose":
				hasStructAnomaly := v2[DimQuoteImbalance] >= 0.40 || v2[DimCommentNullSignal] >= 0.30 ||
					v2[DimBracketNesting] >= 0.28 || v2[DimSymbolDensity] >= 0.11 || maxVecPrimitive(&v2) >= 0.35
				if effAtk < 0.25 && !hasStructAnomaly && !sum.hardExploit && (sum.unfencedProseByte >= 64 || sum.docArticleSignal >= 0.38) {
					dampBenignDocumentPrimitives(&v2)
					if v2[Dim2xSuppressProse] < 0.90 {
						v2[Dim2xSuppressProse] = 0.90
					}
					rep.AggregatedVec = v2
				}
			}
		}
		if buildFindings && effAtk >= 0.45 && rep.DominantGenre == "attack" {
			bStart, bEnd := spans[0].Start, spans[0].End
			if sum.needleRelFrom >= 0 && sum.needleRelTo > sum.needleRelFrom && len(raw) > 384 {
				bStart = maxInt(0, int(sum.needleRelFrom)-48)
				bEnd = minInt(len(raw), int(sum.needleRelTo)+64)
			}
			domName := ""
			if sum.dominantChainID >= 0 {
				domName = eng.prog.ChainName(ragel.ChainID(sum.dominantChainID))
			}
			rep.Findings = []SegmentFinding{{
				Index:         0,
				ByteStart:     bStart,
				ByteEnd:       bEnd,
				InCodeFence:   sum.inCodeFence,
				AttackScore:   effAtk,
				MaxChainDepth: sum.maxChainDepth,
				DominantChain: domName,
				Vec:           v2,
			}}
		}
		return rep
	}

	// ==================== Single-Pass Streaming Multi-Segment Pipeline (> 1.5KB .. MBs) ====================
	// Instead of running located ScanAllMatches across an entire 64KB buffer (which explodes in
	// mvscan_db_nfa_find_all when adversarial tokens repeat hundreds of times), we stream one L1-cache-resident
	// segment at a time using existence-only gateDB + micro-window flood guards + Top-N saturation!
	lexClean := !unclosedDocQ && docBracketImb <= 3

	var evals []segmentSummary
	if numSegs <= len(ws.segEvals) {
		evals = ws.segEvals[:numSegs]
	} else {
		evals = make([]segmentSummary, numSegs)
	}

	anySpanFenced := false
	for i := 0; i < numSegs; i++ {
		if spans[i].StartsFence || spans[i].Kind == SegKindMarkdownFence || spans[i].Kind == SegKindHTMLCodeBlock {
			anySpanFenced = true
			break
		}
	}

	curCtx := ragel.ContextFlag(0)
	jsSegHits := 0
	srcSegHits := 0
	docSegHits := 0
	nonTrivialSegs := 0
	var jsSum, jsSqSum float64
	var maxPacker, maxWebshellIn float32
	totalUnfencedProseBytes := 0
	var fencedAtkMass, totalAtkMass float64

	evaluatedSegs := 0
	denseSegCount := 0
	totalUnfencedOpHits := 0
	confidentAtkSegs := 0
	encFloodSegs := 0
	encFloodDetected := false

	floodActive := false
	floodPrimed := false
	var floodMask gateMask
	var floodCharMask [4]uint64
	var floodEval segmentSummary

	var encFloodCharMask [4]uint64
	var encFloodEval segmentSummary

	denseAtkActive := false
	var denseAtkMask gateMask
	var denseAtkEval segmentSummary

	for i := 0; i < numSegs; i++ {
		sp := spans[i]
		seg := raw[sp.Start:sp.End]
		evaluatedSegs = i + 1
		rep.ScannedBytes = sp.End
		inFenceBefore := sp.StartsFence || (curCtx&ragel.CtxCodeFenceMask) != 0

		var segEncMask uint8
		var segHasHigh bool
		ws.lowBuf, segEncMask, segHasHigh = asciiLowerAndInspectMask(ws.lowBuf, seg)
		lowSeg := ws.lowBuf
		segHasEnc := segEncMask != 0

		// Once Top-N dense partial-chain or encoding-flood segments (>= topN) have already confirmed
		// HighDensityBomb, check the 256-bit byte-presence mask: if lowSeg introduces ZERO novel characters,
		// reuse the flood summary in O(1) without redundant CGO NFA scans (while still scanning the tail
		// segment and any segment introducing even 1 novel byte!).
		skipGateViaCharMask := false
		skipEncViaCharMask := false
		gateProbeTail512 := false
		if floodActive && denseSegCount >= 2 && !segHasEnc && !inFenceBefore {
			cm := computeBytePresenceMask(lowSeg)
			if isByteMaskSubset(cm, floodCharMask) {
				if i+1 < numSegs {
					skipGateViaCharMask = true
				} else if len(lowSeg) > 512 {
					gateProbeTail512 = true
				}
				rep.TopNTruncated = true
			}
		} else if encFloodDetected && encFloodSegs >= 2 && segHasEnc && (segEncMask&encKindBase64) == 0 &&
			!inFenceBefore && i+1 < numSegs {
			cm := computeBytePresenceMask(lowSeg)
			if isByteMaskSubset(cm, encFloodCharMask) {
				skipEncViaCharMask = true
				rep.TopNTruncated = true
			}
		}

		if skipGateViaCharMask {
			evals[i] = floodEval
			evals[i].span = sp
			denseSegCount++
			totalUnfencedOpHits += 24
		} else if skipEncViaCharMask {
			evals[i] = encFloodEval
			evals[i].span = sp
			encFloodSegs++
		} else {
			var segMask gateMask
			var segPatHits int
			if gateProbeTail512 {
				segMask, segPatHits = eng.scanGate(&ws.gs, lowSeg[len(lowSeg)-512:])
			} else if len(lowSeg) >= 4096 && !inFenceBefore {
				segMask, segPatHits = eng.scanGate(&ws.gs, lowSeg[:512])
				if segPatHits < 2 || (segMask[0]&eng.fenceGateMask) != 0 ||
					!isByteMaskSubset(computeBytePresenceMask(lowSeg[512:]), computeBytePresenceMask(lowSeg[:512])) {
					restMask, restHits := eng.scanGate(&ws.gs, lowSeg[512:])
					if restHits > 0 {
						for w := 0; w < len(segMask); w++ {
							segMask[w] |= restMask[w]
						}
						segPatHits += restHits
					}
				}
			} else {
				segMask, segPatHits = eng.scanGate(&ws.gs, lowSeg)
			}
			segHasFenceGate := (segMask[0] & eng.fenceGateMask) != 0
			if segHasFenceGate {
				anySpanFenced = true
			}

			// 1. Fast genre reuse on long homogeneous clean JS/code bundles (verified 0 Ragel hits by gateDB SIMD scan!)
			if numSegs >= 6 && segPatHits == 0 && !segHasEnc && !segHasHigh && i >= 1 && !inFenceBefore &&
				evals[i-1].strictAtkScore == 0 && (evals[i-1].minJSSignal >= 0.55 || evals[i-1].sourceCodeSignal >= 0.55) {
				evals[i] = evals[i-1]
				evals[i].span = sp
			} else if denseAtkActive && segPatHits > 0 && !segHasEnc && !inFenceBefore && !segHasFenceGate &&
				isGateMaskSubset(segMask, denseAtkMask) {
				// 2A. Dense Full-Attack Flood O(1) Mask Reuse (Bomb 1): identical/subset dense attack pattern set
				// already evaluated to unfencedAtkScore >= 0.80 — skip redundant located NFA re-scans!
				evals[i] = denseAtkEval
				evals[i].span = sp
				denseSegCount++
				totalUnfencedOpHits += 24
			} else if floodActive && segPatHits > 0 && !segHasEnc && !inFenceBefore && !segHasFenceGate &&
				isGateMaskSubset(segMask, floodMask) {
				// 2B. Partial Sub-Chain Flood O(1) Mask Reuse (Bomb 2): every atomic pattern in lowSeg is already
				// in the verified partial-flood mask (zero new Step-1/Step-2 tokens or hidden exploit families!)
				evals[i] = floodEval
				evals[i].span = sp
				denseSegCount++
				totalUnfencedOpHits += 24
			} else {
				segInitCtx := curCtx
				if !sp.StartsFence && sp.Kind != SegKindMarkdownFence && sp.Kind != SegKindHTMLCodeBlock {
					segInitCtx = 0
				}
				throttleEnc := encFloodSegs >= 2 && i+1 < numSegs
				endCtx, segOpHits, segIsDense, segIsEncFlood := evalStreamedSegment(
					eng, ws, seg, lowSeg, segMask, segPatHits, segHasFenceGate,
					segEncMask, segHasHigh, throttleEnc, sp, segInitCtx, &evals[i],
				)
				evals[i].inCodeFence = sp.StartsFence || sp.Kind == SegKindMarkdownFence || sp.Kind == SegKindHTMLCodeBlock
				if evals[i].inCodeFence {
					curCtx = endCtx
				} else {
					curCtx = 0
				}

				if !evals[i].inCodeFence {
					totalUnfencedOpHits += segOpHits
					if segIsDense {
						denseSegCount++
						if len(lowSeg) >= 5120 {
							denseSegCount++ // Double-length hardMax segment (>=5KB) counts as 2 dense units
						}
					}
				}
				if segIsEncFlood && evals[i].strictAtkScore < 0.48 {
					encFloodSegs++
					encFloodEval = evals[i]
					encCM := computeBytePresenceMask(lowSeg)
					for w := 0; w < 4; w++ {
						encFloodCharMask[w] |= encCM[w]
					}
					if encFloodSegs >= 2 {
						encFloodDetected = true
					}
				}
				// Activate dense full-attack mask cache on high-density unfenced attack floods
				if !denseAtkActive && segIsDense && !segHasEnc && !evals[i].inCodeFence && !segHasFenceGate &&
					evals[i].unfencedAtkScore >= 0.80 {
					denseAtkActive = true
					denseAtkMask = segMask
					denseAtkEval = evals[i]
				}
				// Activate sub-chain flood mask cache once a dense partial-chain flood segment (without completion) is observed
				if !floodActive && segIsDense && !segHasEnc && !evals[i].inCodeFence && !segHasFenceGate &&
					evals[i].unfencedAtkScore < 0.48 {
					if segOpHits >= segPatHits*2 || segPatHits <= 2 || evals[i].maxChainDepth <= 0.50 || floodPrimed {
						floodActive = true
						floodMask = segMask
						floodCharMask = computeBytePresenceMask(lowSeg)
						floodEval = evals[i]
					} else {
						floodPrimed = true
					}
				}
			}
		}

		if hasAtLeastNonSpace(seg, 40) {
			nonTrivialSegs++
			if !evals[i].inCodeFence {
				jsVal := float64(evals[i].minJSSignal)
				jsSum += jsVal
				jsSqSum += jsVal * jsVal
				if evals[i].minJSSignal >= 0.45 {
					jsSegHits++
				}
				if evals[i].sourceCodeSignal >= 0.45 {
					srcSegHits++
				}
			}
			if evals[i].docArticleSignal >= 0.40 || evals[i].inCodeFence {
				docSegHits++
			}
		}
		if evals[i].packerSignal > maxPacker {
			maxPacker = evals[i].packerSignal
		}
		if evals[i].webshellInSignal > maxWebshellIn {
			maxWebshellIn = evals[i].webshellInSignal
		}
		if !evals[i].inCodeFence {
			totalUnfencedProseBytes += evals[i].unfencedProseByte
		}
		if evals[i].inCodeFence && evals[i].strictAtkScore >= 0.45 {
			fencedAtkMass += float64(evals[i].strictAtkScore)
			totalAtkMass += float64(evals[i].strictAtkScore)
		} else if !evals[i].inCodeFence && evals[i].unfencedAtkScore >= 0.45 {
			totalAtkMass += float64(evals[i].unfencedAtkScore)
		}

		// 3. Streaming Top-N Attack Early Bailout: once topN irrevocable unfenced attack segments
		// saturate during a high-density attack flood, stop scanning trailing bomb segments immediately!
		if !evals[i].inCodeFence && evals[i].unfencedAtkScore >= 0.80 &&
			(evals[i].hardExploit || (!anySpanFenced && jsSegHits == 0 && srcSegHits == 0 && docSegHits == 0 &&
				evals[i].minJSSignal < 0.35 && evals[i].sourceCodeSignal < 0.35)) {
			confidentAtkSegs++
			if !anySpanFenced && confidentAtkSegs >= topN && denseSegCount >= 2 {
				rep.HighDensityBomb = true
				if i+1 < numSegs {
					rep.TopNTruncated = true
				}
				break
			}
		}
	}

	evals = evals[:evaluatedSegs]

	// 1. Compute Cross-Segment MinifiedJSCoherence & SourceCodeCoherence
	// (Note: multi-segment .min.js bundles and Python/Go source files often contain regex literals /['"]/g
	// or triple-quoted docstrings """...""", so we check !startsWithMarkupEscape(raw) instead of naive quote parity!)
	outerDocJSON := isCleanOuterJSON(raw)
	denomSeg := float64(maxInt(nonTrivialSegs, 1))
	if !outerDocJSON && !startsWithMarkupEscape(raw) && maxPacker < 0.50 && maxWebshellIn < 0.50 {
		jsMean := jsSum / denomSeg
		jsVar := (jsSqSum / denomSeg) - jsMean*jsMean
		if jsVar < 0 {
			jsVar = 0
		}
		cv := 0.0
		if jsMean > 0.05 {
			cv = math.Sqrt(jsVar) / jsMean
		}
		stability := math.Max(0.42, 1.0-0.28*cv)
		jsCov := float64(jsSegHits) / denomSeg
		hasOpeningJSModuleHdr := !anySpanFenced && evaluatedSegs >= 2 && jsSegHits >= 2 &&
			(docSegHits == 0 || float64(docSegHits) <= float64(jsSegHits)*0.5) &&
			(evals[0].minJSSignal >= 0.48 || evals[1].minJSSignal >= 0.48) &&
			(float64(totalUnfencedProseBytes) < float64(maxInt(rep.ScannedBytes, 1))*0.35 || evaluatedSegs >= 8)
		if jsCov >= 0.15 || jsMean >= 0.18 || hasOpeningJSModuleHdr {
			rep.MinifiedJSCoherence = clamp01((0.60*jsCov + 0.62*jsMean) * stability)
			if ((jsSegHits >= 1 && docSegHits == 0 && totalUnfencedProseBytes == 0) || hasOpeningJSModuleHdr) && rep.MinifiedJSCoherence < 0.52 {
				rep.MinifiedJSCoherence = 0.52
			}
		}
		srcCov := float64(srcSegHits) / denomSeg
		if srcCov >= 0.24 || (srcSegHits >= 1 && docSegHits == 0 && totalUnfencedProseBytes == 0) {
			rep.SourceCodeCoherence = clamp01(0.46 + 0.72*srcCov)
		}
	}

	if totalAtkMass > 0 {
		rep.FencedAttackRatio = clamp01(fencedAtkMass / totalAtkMass)
	}

	// 2. Compute Effective Segment Attack Scores, OperatorDensity, HighDensityBomb & Outlier Contrast
	isCoherentCodeOrJS := rep.MinifiedJSCoherence >= 0.45 || rep.SourceCodeCoherence >= 0.45
	authenticArticle := totalUnfencedProseBytes >= 140 && (docSegHits >= 2 || (evaluatedSegs >= 2 && docSegHits >= 1))

	scannedKB := float64(maxInt(rep.ScannedBytes, 256)) / 1024.0
	opsPerKB := float64(totalUnfencedOpHits) / scannedKB
	rep.OperatorDensity = clamp01(opsPerKB / 24.0)
	if encFloodDetected || denseSegCount >= 3 ||
		(rep.ScannedBytes >= 4096 && totalUnfencedOpHits >= 64 && opsPerKB >= 14.0) {
		rep.HighDensityBomb = true
	}

	var scores []float32
	var sortedScores []float32
	if evaluatedSegs <= len(ws.scores) {
		scores = ws.scores[:evaluatedSegs]
		sortedScores = ws.sortedScores[:evaluatedSegs]
	} else {
		scores = make([]float32, evaluatedSegs)
		sortedScores = make([]float32, evaluatedSegs)
	}
	bestOutlierIdx := -1
	var bestOutlierScore float32
	var bestOutlierDepth float32
	bestStrictIdx := 0
	var bestStrictScore float32

	for i := 0; i < evaluatedSegs; i++ {
		ev := &evals[i]
		var eff float32
		switch profile {
		case SensitivityStrict:
			eff = ev.strictAtkScore
		case SensitivityCodeAndDocSafe:
			if ev.inCodeFence {
				eff = 0
			} else {
				eff = ev.unfencedAtkScore
			}
		default: // SensitivityBalanced
			if ev.inCodeFence && authenticArticle {
				eff = ev.unfencedAtkScore * 0.10
			} else if ev.inCodeFence && !authenticArticle {
				eff = ev.strictAtkScore
			} else {
				eff = ev.unfencedAtkScore
			}
		}
		// Inside a verified coherent .min.js bundle or multi-language engineering source file,
		// damp incidental SQL/HTML string constants unless a genuine packer, WebShell superglobal, or hard exploit fires!
		if isCoherentCodeOrJS && profile != SensitivityStrict && !ev.hardExploit && ev.packerSignal < 0.45 && ev.webshellInSignal < 0.55 {
			eff *= 0.15
		}
		scores[i] = eff
		if eff > bestOutlierScore || (eff > 0 && eff == bestOutlierScore && ev.maxChainDepth > bestOutlierDepth) {
			bestOutlierScore = eff
			bestOutlierDepth = ev.maxChainDepth
			bestOutlierIdx = i
		}
		if ev.strictAtkScore > bestStrictScore {
			bestStrictScore = ev.strictAtkScore
			bestStrictIdx = i
		}
	}

	// Compute median segment score for OutlierContrast = maxScore - medianScore (zero-alloc insertion sort)
	copy(sortedScores, scores)
	sortFloat32Asc(sortedScores)
	medianScore := sortedScores[evaluatedSegs/2]
	if bestOutlierScore > medianScore {
		rep.OutlierContrast = bestOutlierScore - medianScore
	}

	// 3. Arbitrate Dominant Genre & Construct Prefix-Consistent AggregatedVec!
	// Case A: Unfenced Attack / Needle-in-a-Haystack Outlier Detected!
	if bestOutlierIdx >= 0 && bestOutlierScore >= 0.48 && (!isCoherentCodeOrJS || profile == SensitivityStrict || evals[bestOutlierIdx].hardExploit) {
		rep.DominantGenre = "attack"
		winEv := &evals[bestOutlierIdx]
		winSpan := winEv.span
		winBytes := raw[winSpan.Start:winSpan.End]

		// Focus tightly around the exact needle line or JSON string value so surrounding
		// 2KB..4KB prose/JSON padding cannot dilute N-gram sketch [48..63] or morphology [0..23]!
		focusBytes := winBytes
		if !winEv.inCodeFence && len(winBytes) > 64 && winEv.needleRelFrom >= 0 && winEv.needleRelTo > winEv.needleRelFrom {
			fLo, fHi := tightenNeedleBounds(winBytes, int(winEv.needleRelFrom), int(winEv.needleRelTo))
			if fHi-fLo >= 8 {
				focusBytes = winBytes[fLo:fHi]
			}
		}
		var dummy segmentSummary
		winVec := evaluateSegmentVector(eng, ws, focusBytes, focusBytes, SegmentSpan{Start: 0, End: len(focusBytes)}, 0, SensitivityStrict, true, 1, false, false, &dummy)
		if maxVecPrimitive(&winVec) < 0.25 && len(focusBytes) < len(winBytes) {
			winVec = evaluateSegmentVector(eng, ws, winBytes, winBytes, SegmentSpan{Start: 0, End: len(winBytes)}, 0, SensitivityStrict, true, 1, false, false, &dummy)
		}
		// Clear benign suppressors & surrounding carrier morphology on confirmed unfenced outlier injection
		for d := Dim2xSuppressProse; d <= Dim2xSuppressCleanStruct; d++ {
			winVec[d] = 0
		}
		winVec[DimNaturalTextLike] *= 0.12
		winVec[DimStructuredLike] *= 0.15
		if winVec[Dim2xMultiPrimConfirm] < 0.85 {
			winVec[Dim2xMultiPrimConfirm] = 0.85
		}
		rep.AggregatedVec = winVec

		if buildFindings {
			// Rank candidate segments by AttackScore descending (with bestOutlierIdx pinned first)
			// and cap extracted findings & vector evaluations strictly to Top-N!
			var candBuf [64]int
			cands := candBuf[:0]
			if evaluatedSegs > len(candBuf) {
				cands = make([]int, 0, evaluatedSegs)
			}
			cands = append(cands, bestOutlierIdx)
			for i := 0; i < evaluatedSegs; i++ {
				if i != bestOutlierIdx && scores[i] >= 0.18 {
					cands = append(cands, i)
				}
			}
			// Insertion-sort secondary candidates cands[1:] by score descending, tie-broken by depth
			for k := 2; k < len(cands); k++ {
				idx := cands[k]
				j := k - 1
				for j >= 1 {
					prev := cands[j]
					if scores[idx] > scores[prev] ||
						(scores[idx] == scores[prev] && evals[idx].maxChainDepth > evals[prev].maxChainDepth) {
						cands[j+1] = prev
						j--
					} else {
						break
					}
				}
				cands[j+1] = idx
			}
			if len(cands) > topN {
				rep.TopNTruncated = true
				cands = cands[:topN]
			}
			rep.Findings = make([]SegmentFinding, 0, len(cands))
			for _, i := range cands {
				ev := &evals[i]
				bStart, bEnd := ev.span.Start, ev.span.End
				if !ev.inCodeFence && !ev.needleFromDecoded && (bEnd-bStart) > 2400 && ev.needleRelFrom >= 0 && ev.needleRelTo > ev.needleRelFrom {
					segRaw := raw[ev.span.Start:ev.span.End]
					nLo, nHi := tightenParagraphOrRecordBounds(segRaw, int(ev.needleRelFrom), int(ev.needleRelTo))
					bStart = ev.span.Start + nLo
					bEnd = ev.span.Start + nHi
				}
				domName := ""
				if ev.dominantChainID >= 0 {
					domName = eng.prog.ChainName(ragel.ChainID(ev.dominantChainID))
				}
				var segVec PVec2x
				if i == bestOutlierIdx {
					segVec = winVec
				} else {
					segRaw := raw[ev.span.Start:ev.span.End]
					sb := raw[bStart:bEnd]
					if !ev.inCodeFence && len(segRaw) > 200 && ev.needleRelFrom >= 0 && ev.needleRelTo > ev.needleRelFrom {
						fLo, fHi := tightenNeedleBounds(segRaw, int(ev.needleRelFrom), int(ev.needleRelTo))
						if fHi-fLo >= 8 {
							sb = segRaw[fLo:fHi]
						}
					}
					segVec = evaluateSegmentVector(eng, ws, sb, sb, SegmentSpan{Start: 0, End: len(sb)}, 0, SensitivityStrict, true, 1, false, false, &dummy)
				}
				rep.Findings = append(rep.Findings, SegmentFinding{
					Index:         i,
					ByteStart:     bStart,
					ByteEnd:       bEnd,
					InCodeFence:   ev.inCodeFence,
					AttackScore:   scores[i],
					MaxChainDepth: ev.maxChainDepth,
					DominantChain: domName,
					Vec:           segVec,
				})
			}
		}
		return rep
	}

	// Case B: Coherent Benign Document (.min.js bundle, multi-language source file, tech article, large JSON, or prose)
	// Pick a representative non-fenced segment (or representative middle segment) and infuse document-wide coherence!
	repIdx := 0
	for i := 0; i < evaluatedSegs; i++ {
		if !evals[i].inCodeFence && len(bytes.TrimSpace(raw[evals[i].span.Start:evals[i].span.End])) >= 48 {
			repIdx = i
			break
		}
	}
	if profile == SensitivityStrict && bestStrictScore >= 0.48 {
		repIdx = bestStrictIdx
	}
	repSpan := evals[repIdx].span
	repSeg := raw[repSpan.Start:repSpan.End]
	repSum := evals[repIdx]
	reuseClean := repSum.strictAtkScore == 0 && !repSum.hasEnc && repSum.packerSignal == 0 && repSum.protoFmtSignal == 0
	maxRepBytes := 0
	if rep.HighDensityBomb {
		maxRepBytes = 512
	} else if reuseClean {
		maxRepBytes = 1024
	}
	if maxRepBytes > 0 && len(repSeg) > maxRepBytes {
		cut := maxRepBytes
		// Rewind to a clean UTF-8 rune boundary (and avoid splitting a trailing %XX escape)
		for cut > 0 && (repSeg[cut]&0xC0) == 0x80 {
			cut--
		}
		if cut >= 2 && (repSeg[cut-1] == '%' || repSeg[cut-2] == '%') {
			if repSeg[cut-1] == '%' {
				cut--
			} else {
				cut -= 2
			}
		}
		if cut > 0 {
			repSeg = repSeg[:cut]
			repSpan.End = repSpan.Start + cut
		}
	}
	baseVec := evaluateSegmentVector(eng, ws, raw, repSeg, repSpan, 0, profile, unclosedDocQ, docBracketImb, false, reuseClean, &repSum)

	switch {
	case rep.MinifiedJSCoherence >= 0.45 && rep.MinifiedJSCoherence >= rep.SourceCodeCoherence:
		rep.DominantGenre = "minified_js"
		if profile != SensitivityStrict {
			dampBenignDocumentPrimitives(&baseVec)
		}
		if sc := clamp01(float64(rep.MinifiedJSCoherence)*0.35 + 0.65); sc > baseVec[Dim2xSuppressMinifiedJS] {
			baseVec[Dim2xSuppressMinifiedJS] = sc
		}
	case rep.SourceCodeCoherence >= 0.45:
		rep.DominantGenre = "source_code"
		if profile != SensitivityStrict {
			dampBenignDocumentPrimitives(&baseVec)
		}
		if sc := clamp01(float64(rep.SourceCodeCoherence)*0.35 + 0.65); sc > baseVec[Dim2xSuppressSourceCode] {
			baseVec[Dim2xSuppressSourceCode] = sc
		}
	case authenticArticle && (docSegHits >= 1 || rep.FencedAttackRatio >= 0.50):
		rep.DominantGenre = "tech_article"
		if profile != SensitivityStrict {
			dampBenignDocumentPrimitives(&baseVec)
			baseVec[DimURIPathLike] = 0
		}
		if baseVec[DimNaturalTextLike] < 0.82 {
			baseVec[DimNaturalTextLike] = 0.82
		}
		if baseVec[Dim2xSuppressArticleHTML] < 0.96 {
			baseVec[Dim2xSuppressArticleHTML] = 0.96
		}
		if baseVec[Dim2xSuppressProse] < 0.92 {
			baseVec[Dim2xSuppressProse] = 0.92
		}
	case (outerDocJSON || baseVec[DimStructuredLike] >= 0.80) && lexClean:
		rep.DominantGenre = "structured"
		if profile != SensitivityStrict {
			dampBenignDocumentPrimitives(&baseVec)
		}
		if baseVec[DimStructuredLike] < 0.94 {
			baseVec[DimStructuredLike] = 0.94
		}
		if baseVec[Dim2xSuppressCleanStruct] < 0.92 {
			baseVec[Dim2xSuppressCleanStruct] = 0.92
		}
	case baseVec[Dim2xSuppressCleanStruct] >= 0.70 && !outerDocJSON:
		rep.DominantGenre = "structured"
	default:
		rep.DominantGenre = "prose"
		if authenticArticle && profile != SensitivityStrict {
			dampBenignDocumentPrimitives(&baseVec)
			baseVec[DimURIPathLike] = 0
			if baseVec[DimNaturalTextLike] < 0.82 {
				baseVec[DimNaturalTextLike] = 0.82
			}
			if baseVec[Dim2xSuppressProse] < 0.94 {
				baseVec[Dim2xSuppressProse] = 0.94
			}
		}
	}

	if profile == SensitivityCodeAndDocSafe {
		for d := Dim2xSuppressProse; d <= Dim2xSuppressArticleHTML; d++ {
			if baseVec[d] > 0.50 {
				baseVec[d] = clamp01(float64(baseVec[d]) * 1.15)
			}
		}
	}

	rep.AggregatedVec = baseVec
	return rep
}

func computeBytePresenceMask(b []byte) [4]uint64 {
	var m [4]uint64
	for i := 0; i < len(b); i++ {
		c := b[i]
		m[c>>6] |= uint64(1) << (c & 63)
	}
	return m
}

func isByteMaskSubset(sub, sup [4]uint64) bool {
	return (sub[0]&^sup[0]) == 0 &&
		(sub[1]&^sup[1]) == 0 &&
		(sub[2]&^sup[2]) == 0 &&
		(sub[3]&^sup[3]) == 0
}

func maxVecPrimitive(v2 *PVec2x) float32 {
	var m float32
	for d := 24; d <= 39; d++ {
		if v2[d] > m {
			m = v2[d]
		}
	}
	for d := 64; d <= 75; d++ {
		if v2[d] > m {
			m = v2[d]
		}
	}
	for d := Dim2xSubOpenRedirect; d <= Dim2xSubURLAuthorityRisk; d++ {
		if v2[d] > m {
			m = v2[d]
		}
	}
	return m
}

func dampBenignDocumentPrimitives(v2 *PVec2x) {
	for d := 24; d <= 39; d++ {
		v2[d] = 0
	}
	for d := 64; d <= 75; d++ {
		v2[d] = 0
	}
	for d := Dim2xSubOpenRedirect; d <= Dim2xSubURLAuthorityRisk; d++ {
		v2[d] = 0
	}
	v2[Dim2xMultiPrimConfirm] = 0
	v2[Dim2xShortProbeRisk] = 0
	if v2[DimCommentNullSignal] > 0.10 {
		v2[DimCommentNullSignal] = 0.10
	}
	if v2[DimQuoteImbalance] > 0.20 {
		v2[DimQuoteImbalance] = 0.20
	}
	if v2[DimNestedEncodeDepth] > 0.15 {
		v2[DimNestedEncodeDepth] = 0.15
	}
	if v2[DimURLEncodeDensity] > 0.10 {
		v2[DimURLEncodeDensity] = 0.10
	}
	if v2[DimEscapeDensity] > 0.12 {
		v2[DimEscapeDensity] = 0.12
	}
}

func classifySingleGenre(v2 *PVec2x, effAtk float32) string {
	var maxSupp float32
	for d := Dim2xSuppressProse; d <= Dim2xSuppressCleanStruct; d++ {
		if v2[d] > maxSupp {
			maxSupp = v2[d]
		}
	}
	if effAtk >= 0.48 && maxSupp < 0.65 {
		return "attack"
	}
	switch {
	case v2[Dim2xSuppressMinifiedJS] >= 0.65:
		return "minified_js"
	case v2[Dim2xSuppressSourceCode] >= 0.65:
		return "source_code"
	case v2[Dim2xSuppressArticleHTML] >= 0.65:
		return "tech_article"
	case v2[Dim2xSuppressCleanStruct] >= 0.65 || v2[DimStructuredLike] >= 0.80:
		return "structured"
	default:
		return "prose"
	}
}

func rawScratchCatSum(sc *ragel.Scratch) int {
	sum := 0
	for i := 0; i < NumOperatorCats; i++ {
		sum += int(sc.CatHits[i])
	}
	return sum
}

func maxRawUnfencedChainHits(sc *ragel.Scratch, numChains int) uint16 {
	var m uint16
	for c := 0; c < numChains; c++ {
		if sc.UnfencedHits[c] > m {
			m = sc.UnfencedHits[c]
		}
	}
	return m
}

func isHighDensityEscapeSlice(seg []byte) bool {
	if len(seg) < 512 {
		return false
	}
	sample := seg
	if len(sample) > 512 {
		sample = sample[:512]
	}
	esc := 0
	for _, c := range sample {
		if c == '%' || c == '\\' || c == '&' {
			esc++
		}
	}
	return esc*6 >= len(sample) // >= ~16.7% raw escape sigils (e.g. >50% %XX or &#XX; encoded bytes)
}

func scanBoundedWithGate(
	eng *payloadRulesEngine,
	ws *embedWorkspace,
	lowData []byte,
	fullMask gateMask,
	fullPatHits int,
	hasFence bool,
	initCtx ragel.ContextFlag,
	sc *ragel.Scratch,
) (endCtx ragel.ContextFlag, opHits int, isDense bool) {
	if fullPatHits == 0 {
		endCtx = eng.prog.EvalSegmentMatches(nil, 0, len(lowData), initCtx, sc)
		return endCtx, 0, false
	}
	const headWin = 512
	if len(lowData) > 640 && !hasFence {
		headMask, headHits := eng.scanGate(&ws.gs, lowData[:headWin])
		if headHits > 0 && isGateMaskSubset(fullMask, headMask) {
			endCtx, _ = eng.prog.ScanWithContext(lowData[:headWin], initCtx, sc)
			headOps := rawScratchCatSum(sc)
			if (headOps >= 8 && maxRawUnfencedChainHits(sc, int(eng.ids.numAttackChains)) > 0) ||
				(headOps >= 10 && headOps >= headHits*2) {
				scaledOps := headOps * len(lowData) / headWin
				return endCtx, scaledOps, true
			}
		}
	}
	endCtx, _ = eng.prog.ScanWithContext(lowData, initCtx, sc)
	opHits = rawScratchCatSum(sc)
	if !hasFence && ((opHits >= 20 && len(lowData) >= 1280) || (opHits >= 14 && len(lowData) >= 640 && opHits*64 >= len(lowData))) {
		isDense = true
	}
	return endCtx, opHits, isDense
}

// evalStreamedSegment evaluates one L1-cache-resident segment using its pre-computed existence-only
// gateDB bitmask, micro-window flood saturation, and mask-guided canonical decoding.
func evalStreamedSegment(
	eng *payloadRulesEngine,
	ws *embedWorkspace,
	seg []byte,
	lowSeg []byte,
	segMask gateMask,
	segPatHits int,
	segHasFenceGate bool,
	segEncMask uint8,
	segHasHigh bool,
	throttleEncFlood bool,
	sp SegmentSpan,
	initCtx ragel.ContextFlag,
	out *segmentSummary,
) (endCtx ragel.ContextFlag, segOpHits int, segIsDense bool, segIsEncFlood bool) {
	*out = segmentSummary{
		span:            sp,
		dominantChainID: -1,
		needleRelFrom:   -1,
		needleRelTo:     -1,
	}
	if len(seg) == 0 {
		return initCtx, 0, false, false
	}

	segHasEnc := segEncMask != 0
	out.hasEnc = segHasEnc

	// Ultra-fast clean segment path: 0 Ragel hits and 0 encoding triggers -> skip Scratch reset & 44-chain scan!
	if segPatHits == 0 && !segHasEnc {
		if (initCtx&ragel.CtxCodeFenceMask) == 0 && !sp.StartsFence {
			if len(seg) <= 512 {
				if rScore := detectBareOpenRedirect(lowSeg); rScore > 0 {
					out.unfencedAtkScore = rScore
					out.strictAtkScore = rScore
					out.maxChainDepth = 1.0
					out.dominantChainID = int(eng.ids.openRedirect)
					out.needleRelFrom = 0
					out.needleRelTo = int32(len(seg))
				}
			}
			if obfSSRF := detectObfuscatedURLHostSSRF(lowSeg); obfSSRF > 0 {
				if obfSSRF < 0.90 && !bytes.Contains(lowSeg, []byte("?")) && !isCleanOuterJSON(seg) &&
					(out.unfencedProseByte >= 24 || out.docArticleSignal >= 0.35 || out.proseSignal >= 0.30 || segHasHigh) && !hasHighRiskSSRFTokens(lowSeg) {
					obfSSRF *= 0.20
				}
				if obfSSRF > out.unfencedAtkScore {
					out.unfencedAtkScore = obfSSRF
					if obfSSRF > out.strictAtkScore {
						out.strictAtkScore = obfSSRF
					}
					if obfSSRF >= 0.88 {
						out.hardExploit = true
					}
					out.maxChainDepth = 1.0
					out.dominantChainID = int(eng.ids.ssrfInternal)
					out.needleRelFrom = 0
					out.needleRelTo = int32(len(seg))
				}
			}
		}
		if segHasHigh && bytes.Contains(seg, []byte{0xac, 0xed, 0x00, 0x05}) {
			out.strictAtkScore = 0.94
			if (initCtx&ragel.CtxCodeFenceMask) == 0 && !sp.StartsFence {
				out.unfencedAtkScore = 0.94
				out.dominantChainID = int(eng.ids.deserJavaJSON)
				idx := bytes.Index(seg, []byte{0xac, 0xed, 0x00, 0x05})
				out.needleRelFrom = int32(idx)
				out.needleRelTo = int32(minInt(len(seg), idx+32))
			}
			out.maxChainDepth = 1.0
		}
		populateGenreSignals(lowSeg, seg, segHasHigh, 0, out)
		return initCtx, 0, false, false
	}

	hasFence := (initCtx&ragel.CtxCodeFenceMask) != 0 || sp.StartsFence ||
		sp.Kind == SegKindMarkdownFence || sp.Kind == SegKindHTMLCodeBlock || segHasFenceGate
	endCtx, segOpHits, segIsDense = scanBoundedWithGate(eng, ws, lowSeg, segMask, segPatHits, hasFence, initCtx, ws.scRaw)

	decCtx := initCtx
	if sp.StartsFence || sp.Kind == SegKindMarkdownFence || sp.Kind == SegKindHTMLCodeBlock {
		decCtx |= ragel.CtxMarkdownFence
	}
	hasDec := false
	hasB64 := false
	if segHasEnc {
		decSrc := seg
		if throttleEncFlood && segPatHits == 0 && (segEncMask&encKindBase64) == 0 &&
			len(seg) > 512 && isHighDensityEscapeSlice(seg) {
			decSrc = seg[:512]
			segIsEncFlood = true
		}
		canonicalizeSegmentWithMask(decSrc, segEncMask, &ws.cv)
		if !segIsEncFlood && len(seg) >= 1024 &&
			(ws.cv.urlEncBytes*3 >= len(seg) || ws.cv.hexUniEsc >= 32 || ws.cv.htmlEntCount >= 32) {
			segIsEncFlood = true
		}
		hasDec = ws.cv.hasDecoded
		if hasDec {
			normSlice := ws.cv.normBuf[:ws.cv.normLen]
			decMask, decPatHits := eng.scanGate(&ws.gs, normSlice)
			decHasFence := (decCtx&ragel.CtxCodeFenceMask) != 0 || (decMask[0]&eng.fenceGateMask) != 0
			_, decOps, decDense := scanBoundedWithGate(eng, ws, normSlice, decMask, decPatHits, decHasFence, decCtx, ws.scDec)
			if decOps > segOpHits {
				segOpHits = decOps
			}
			if decDense {
				segIsDense = true
			}
		}
		hasB64 = ws.cv.b64Len > 0
		if hasB64 {
			b64Ctx := decCtx
			if b64Ctx == 0 && ws.scRaw.TotalFenceToggles >= 2 && hasOnlyFencedRawHits(ws.scRaw, int(eng.ids.numAttackChains)) {
				b64Ctx = ragel.CtxMarkdownFence
			}
			b64Slice := ws.cv.b64Buf[:ws.cv.b64Len]
			for i, c := range b64Slice {
				if c >= 'A' && c <= 'Z' {
					b64Slice[i] = c + ('a' - 'A')
				}
			}
			_, _ = eng.prog.ScanWithContext(b64Slice, b64Ctx, ws.scB64)
		}
	}

	populateGenreSignals(lowSeg, seg, segHasHigh, ws.scRaw.TotalFenceToggles, out)
	if hasDec && ws.cv.urlEncBytes >= 3 {
		mergeDecodedGenreSignals(ws.cv.normBuf[:ws.cv.normLen], ws.scDec.TotalFenceToggles, out)
	}
	summarizeAttackChains(eng, ws, seg, lowSeg, sp, initCtx, hasDec, hasB64, segHasHigh, out)
	return endCtx, segOpHits, segIsDense, segIsEncFlood
}

func hasOnlyFencedRawHits(sc *ragel.Scratch, numChains int) bool {
	sawFenced := false
	for c := 0; c < numChains; c++ {
		if sc.UnfencedHits[c] > 0 {
			return false
		}
		if sc.FencedHits[c] > 0 {
			sawFenced = true
		}
	}
	return sawFenced
}

func hasHighByteSlice(b []byte) bool {
	var acc byte
	for i := 0; i < len(b); i++ {
		acc |= b[i]
	}
	return (acc & 0x80) != 0
}

// scanSegmentSummary runs a lightweight single-pass Ragel scan on seg to extract
// per-segment attack scores, needle offsets, and genre coherence signals.
func scanSegmentSummary(eng *payloadRulesEngine, ws *embedWorkspace, seg []byte, sp SegmentSpan, initCtx ragel.ContextFlag, out *segmentSummary) ragel.ContextFlag {
	*out = segmentSummary{
		span:            sp,
		dominantChainID: -1,
		needleRelFrom:   -1,
		needleRelTo:     -1,
	}
	if len(seg) == 0 {
		return initCtx
	}
	var encMask uint8
	var hasHigh, hasAtkSigil bool
	ws.lowBuf, encMask, hasHigh, hasAtkSigil = asciiLowerAndInspectFlags(ws.lowBuf, seg)
	hasEnc := encMask != 0
	out.hasEnc = hasEnc

	// When a short segment (<=640B) contains explicit attack operator sigils (', <, ;, |, `, $),
	// jump directly to located ScanWithContext in 1 CGO call instead of paying gateDB + ScanWithContext (2 CGO calls).
	if len(ws.lowBuf) <= 640 && hasAtkSigil {
		endCtx, _ := eng.prog.ScanWithContext(ws.lowBuf, initCtx, ws.scRaw)
		decCtx := initCtx
		if sp.StartsFence || sp.Kind == SegKindMarkdownFence || sp.Kind == SegKindHTMLCodeBlock {
			decCtx |= ragel.CtxMarkdownFence
		}
		hasDec := false
		hasB64 := false
		if hasEnc {
			canonicalizeSegmentWithMask(seg, encMask, &ws.cv)
			hasDec = ws.cv.hasDecoded
			if hasDec {
				normSlice := ws.cv.normBuf[:ws.cv.normLen]
				_, _ = eng.prog.ScanWithContext(normSlice, decCtx, ws.scDec)
			}
			hasB64 = ws.cv.b64Len > 0
			if hasB64 {
				b64Ctx := decCtx
				if b64Ctx == 0 && ws.scRaw.TotalFenceToggles >= 2 && hasOnlyFencedRawHits(ws.scRaw, int(eng.ids.numAttackChains)) {
					b64Ctx = ragel.CtxMarkdownFence
				}
				b64Slice := ws.cv.b64Buf[:ws.cv.b64Len]
				for i, c := range b64Slice {
					if c >= 'A' && c <= 'Z' {
						b64Slice[i] = c + ('a' - 'A')
					}
				}
				_, _ = eng.prog.ScanWithContext(b64Slice, b64Ctx, ws.scB64)
			}
		} else {
			ws.cv.reset()
		}
		populateGenreSignals(ws.lowBuf, seg, hasHigh, ws.scRaw.TotalFenceToggles, out)
		if hasDec && ws.cv.urlEncBytes >= 3 {
			mergeDecodedGenreSignals(ws.cv.normBuf[:ws.cv.normLen], ws.scDec.TotalFenceToggles, out)
		}
		summarizeAttackChains(eng, ws, seg, ws.lowBuf, sp, initCtx, hasDec, hasB64, hasHigh, out)
		return endCtx
	}

	segMask, segPatHits := eng.scanGate(&ws.gs, ws.lowBuf)
	if segPatHits == 0 && !hasEnc {
		ws.cv.reset()
		ws.scRaw.CatHits = [ragel.MaxCategories]uint16{}
		ws.scRaw.TotalFenceToggles = 0
		out.zeroChainHits = true
		populateGenreSignals(ws.lowBuf, seg, hasHigh, 0, out)
		applyZeroHitFallbackSignals(eng, seg, ws.lowBuf, ws.lowBuf, sp, initCtx, false, hasHigh, out)
		return initCtx
	}

	decCtx := initCtx
	if sp.StartsFence || sp.Kind == SegKindMarkdownFence || sp.Kind == SegKindHTMLCodeBlock {
		decCtx |= ragel.CtxMarkdownFence
	}
	hasDec := false
	hasB64 := false
	var decMask gateMask
	decPatHits := 0
	if hasEnc {
		canonicalizeSegmentWithMask(seg, encMask, &ws.cv)
		hasDec = ws.cv.hasDecoded
		if hasDec {
			normSlice := ws.cv.normBuf[:ws.cv.normLen]
			decMask, decPatHits = eng.scanGate(&ws.gs, normSlice)
		}
		hasB64 = ws.cv.b64Len > 0
		if segPatHits == 0 && decPatHits == 0 && !hasB64 {
			ws.scRaw.CatHits = [ragel.MaxCategories]uint16{}
			ws.scRaw.TotalFenceToggles = 0
			if hasDec {
				ws.scDec.CatHits = [ragel.MaxCategories]uint16{}
				ws.scDec.TotalFenceToggles = 0
			}
			out.zeroChainHits = true
			populateGenreSignals(ws.lowBuf, seg, hasHigh, 0, out)
			redirView := ws.lowBuf
			if hasDec {
				normSlice := ws.cv.normBuf[:ws.cv.normLen]
				if ws.cv.urlEncBytes >= 3 {
					mergeDecodedGenreSignals(normSlice, 0, out)
				}
				redirView = normSlice
			}
			applyZeroHitFallbackSignals(eng, seg, ws.lowBuf, redirView, sp, initCtx, hasDec, hasHigh, out)
			return initCtx
		}
	} else {
		ws.cv.reset()
	}

	hasFence := (initCtx&ragel.CtxCodeFenceMask) != 0 || sp.StartsFence ||
		sp.Kind == SegKindMarkdownFence || sp.Kind == SegKindHTMLCodeBlock ||
		(segMask[0]&eng.fenceGateMask) != 0
	endCtx, _, _ := scanBoundedWithGate(eng, ws, ws.lowBuf, segMask, segPatHits, hasFence, initCtx, ws.scRaw)

	if hasDec {
		normSlice := ws.cv.normBuf[:ws.cv.normLen]
		decHasFence := (decCtx&ragel.CtxCodeFenceMask) != 0 || (decMask[0]&eng.fenceGateMask) != 0
		_, _, _ = scanBoundedWithGate(eng, ws, normSlice, decMask, decPatHits, decHasFence, decCtx, ws.scDec)
	}
	if hasB64 {
		b64Ctx := decCtx
		if b64Ctx == 0 && ws.scRaw.TotalFenceToggles >= 2 && hasOnlyFencedRawHits(ws.scRaw, int(eng.ids.numAttackChains)) {
			b64Ctx = ragel.CtxMarkdownFence
		}
		b64Slice := ws.cv.b64Buf[:ws.cv.b64Len]
		for i, c := range b64Slice {
			if c >= 'A' && c <= 'Z' {
				b64Slice[i] = c + ('a' - 'A')
			}
		}
		_, _ = eng.prog.ScanWithContext(b64Slice, b64Ctx, ws.scB64)
	}

	populateGenreSignals(ws.lowBuf, seg, hasHigh, ws.scRaw.TotalFenceToggles, out)
	if hasDec && ws.cv.urlEncBytes >= 3 {
		mergeDecodedGenreSignals(ws.cv.normBuf[:ws.cv.normLen], ws.scDec.TotalFenceToggles, out)
	}
	summarizeAttackChains(eng, ws, seg, ws.lowBuf, sp, initCtx, hasDec, hasB64, hasHigh, out)
	return endCtx
}

func applyZeroHitFallbackSignals(
	eng *payloadRulesEngine,
	seg, lowSeg, redirView []byte,
	sp SegmentSpan,
	initCtx ragel.ContextFlag,
	hasDec, hasHigh bool,
	out *segmentSummary,
) {
	unfenced := (initCtx&ragel.CtxCodeFenceMask) == 0 && !sp.StartsFence
	if unfenced {
		if len(seg) <= 512 {
			if rScore := maxF32(detectBareOpenRedirect(redirView), detectOpenRedirectContext(redirView)); rScore > out.unfencedAtkScore {
				out.unfencedAtkScore = rScore
				if rScore > out.strictAtkScore {
					out.strictAtkScore = rScore
				}
				out.maxChainDepth = 1.0
				out.dominantChainID = int(eng.ids.openRedirect)
				out.needleRelFrom = 0
				out.needleRelTo = int32(len(seg))
			}
			if obfSSRF := detectObfuscatedURLHostSSRF(redirView); obfSSRF > 0 {
				if obfSSRF < 0.90 && !bytes.Contains(redirView, []byte("?")) && !isCleanOuterJSON(seg) &&
					(out.unfencedProseByte >= 24 || out.docArticleSignal >= 0.35 || out.proseSignal >= 0.30 || hasHigh) && !hasHighRiskSSRFTokens(redirView) {
					obfSSRF *= 0.20
				}
				if obfSSRF > out.unfencedAtkScore {
					out.unfencedAtkScore = obfSSRF
					if obfSSRF > out.strictAtkScore {
						out.strictAtkScore = obfSSRF
					}
					out.maxChainDepth = 1.0
					out.dominantChainID = int(eng.ids.ssrfInternal)
					out.needleRelFrom = 0
					out.needleRelTo = int32(len(seg))
				}
			}
			if out.unfencedAtkScore < 0.92 && hasTrailingBareShellCmd(redirView) {
				hasMDPunct := out.docArticleSignal >= 0.35 || out.proseSignal >= 0.30 || hasHigh ||
					bytes.Contains(lowSeg, []byte("\n- ")) || bytes.Contains(lowSeg, []byte("\n|")) || bytes.HasPrefix(lowSeg, []byte("|")) ||
					bytes.HasPrefix(lowSeg, []byte("# ")) || (bytes.Count(seg, []byte("`")) >= 2 && bytes.Count(seg, []byte(" ")) >= 3 && !startsWithMarkupEscape(seg))
				isDocProsePara := !isCleanOuterJSON(seg) && (out.unfencedProseByte >= 24 || hasMDPunct)
				if !isDocProsePara {
					out.unfencedAtkScore = 0.92
					if out.strictAtkScore < 0.92 {
						out.strictAtkScore = 0.92
					}
					out.maxChainDepth = 1.0
					out.dominantChainID = int(eng.ids.cmdShellExec)
					out.needleRelFrom = int32(maxInt(0, len(seg)-12))
					out.needleRelTo = int32(len(seg))
				}
			}
		}
		if detectObfuscatedURLHostSSRF(lowSeg) >= 0.88 || (hasDec && detectObfuscatedURLHostSSRF(redirView) >= 0.88) {
			out.hardExploit = true
		}
	}
	if hasHigh && bytes.Contains(seg, []byte{0xac, 0xed, 0x00, 0x05}) {
		if out.strictAtkScore < 0.94 {
			out.strictAtkScore = 0.94
		}
		if unfenced && out.unfencedAtkScore < 0.94 {
			out.unfencedAtkScore = 0.94
			out.dominantChainID = int(eng.ids.deserJavaJSON)
			idx := bytes.Index(seg, []byte{0xac, 0xed, 0x00, 0x05})
			out.needleRelFrom = int32(idx)
			out.needleRelTo = int32(minInt(len(seg), idx+32))
		}
		if out.maxChainDepth < 1.0 {
			out.maxChainDepth = 1.0
		}
	}
}

func summarizeAttackChains(
	eng *payloadRulesEngine,
	ws *embedWorkspace,
	seg []byte,
	lowSeg []byte,
	sp SegmentSpan,
	initCtx ragel.ContextFlag,
	hasDec, hasB64, hasHigh bool,
	out *segmentSummary,
) {
	hasMDPunct := out.docArticleSignal >= 0.35 || out.proseSignal >= 0.30 || hasHigh ||
		bytes.Contains(lowSeg, []byte("\n- ")) || bytes.Contains(lowSeg, []byte("\n|")) || bytes.HasPrefix(lowSeg, []byte("|")) ||
		bytes.HasPrefix(lowSeg, []byte("# ")) || (bytes.Count(seg, []byte("`")) >= 2 && bytes.Count(seg, []byte(" ")) >= 3 && !startsWithMarkupEscape(seg))
	isDocProsePara := !sp.StartsFence && (initCtx&ragel.CtxCodeFenceMask) == 0 && !isCleanOuterJSON(seg) &&
		(out.unfencedProseByte >= 24 || hasMDPunct)
	isDocOrCodeCtx := isDocProsePara || (!sp.StartsFence && !isCleanOuterJSON(seg) &&
		(out.minJSSignal >= 0.25 || out.sourceCodeSignal >= 0.25 || bytes.Count(lowSeg, []byte("\n")) >= 2))
	numAtkChains := int(eng.ids.numAttackChains)
	var bestRawUnf float32
	var bestUnfDepth float32
	for c := 0; c < numAtkChains; c++ {
		weight := float32(1.0)
		cid := ragel.ChainID(c)

		// Universal structural guards (apply across all segments before genre weighting):
		// 1. HTML entity semicolon guard: "&#34;chown&#34;" must never match ";chown&" in cmd_shell_exec
		if cid == eng.ids.cmdShellExec && ws.scRaw.UnfencedHits[c] > 0 &&
			isPrecededByHTMLEntitySemicolon(seg, ws.scRaw.UnfencedSpanFrom[c]) {
			weight = 0.05
		}
		// 2. Non-script HTML tag (<img ... />, <video ... />) that closed '>' before prose mentions fetch()/location,
		//    or normal nested HTML container <a href="..."><img src="..." /></a> without <script/on*=/javascript:
		if cid == eng.ids.xssDangerTagSink && ws.scRaw.UnfencedHits[c] > 0 &&
			hasBenignClosedTagBeforeSink(lowSeg, ws.scRaw.UnfencedSpanFrom[c], ws.scRaw.UnfencedSpanTo[c]) {
			weight = 0.12
		}
		if cid == eng.ids.xssBreakoutTag && ws.scRaw.UnfencedHits[c] > 0 &&
			hasBenignHTMLContainerBeforeTag(lowSeg, ws.scRaw.UnfencedSpanFrom[c], ws.scRaw.UnfencedSpanTo[c]) {
			weight = 0.12
		}
		// 3. React/MDX JSX prop={{ ... }} or GitHub Actions ${{ ... }} without SSTI gadgets
		if cid == eng.ids.sstiExprGadget &&
			(isJSXOrActionsDoubleBraces(lowSeg) || (hasDec && isJSXOrActionsDoubleBraces(ws.cv.normBuf[:ws.cv.normLen]))) {
			weight = 0.12
		}
		// 4. Go/Java/Python method calls like time.Sleep(...) or Thread.sleep(...) are not SQL SLEEP()
		if (cid == eng.ids.sqlTimeDirect || cid == eng.ids.sqlTimeBlind) &&
			bytes.Contains(lowSeg, []byte(".sleep(")) && !bytes.Contains(lowSeg, []byte(" sleep(")) && !bytes.Contains(lowSeg, []byte("(sleep(")) {
			weight = 0.05
		}

		if (cid == eng.ids.pathDotDotSingle || cid == eng.ids.pathDotDotMulti) && isDocOrCodeCtx && isBenignRelativeDocOrCodePath(lowSeg) {
			weight = 0.15
		} else if cid == eng.ids.webshellExecBare {
			weight = 0.58
			if isDocProsePara {
				weight = 0.22
			}
		} else if cid == eng.ids.sqlSelectFrom {
			if ws.scRaw.UnfencedHits[c] == 0 && (!hasDec || ws.scDec.UnfencedHits[c] == 0) {
				weight = 0.45
			} else if isDocProsePara && (!bytes.ContainsAny(lowSeg, "';\"") || isChainInInlineDocCode(seg, ws, c, hasDec)) {
				weight = 0.22
			}
		} else if isDocProsePara && weight > 0.25 {
			// In multi-sentence documentation prose paragraphs, damp casual mentions of localhost/127.0.0.1/.env/API names
			// and single-backtick inline tutorial code spans (`SELECT ...`, `id`, `{"@type":...}`), while keeping
			// cloud metadata (169.254.169.254), non-HTTP schemes, ../ traversal, and live unfenced injections at 100% strength!
			inInlineCode := isChainInInlineDocCode(seg, ws, c, hasDec)
			switch cid {
			case eng.ids.ssrfInternal, eng.ids.ssrfDangerScheme:
				mdLocalFileLink := cid == eng.ids.ssrfDangerScheme &&
					bytes.Contains(lowSeg, []byte("](file:///")) &&
					ws.scRaw.UnfencedHits[eng.ids.pathSensitiveFile] == 0 &&
					ws.scRaw.UnfencedHits[eng.ids.pathDotDotSingle] == 0 &&
					!bytes.Contains(lowSeg, []byte("<!entity")) &&
					!hasNonFileSSRFDangerScheme(lowSeg)
				if inInlineCode || mdLocalFileLink || (cid == eng.ids.ssrfInternal && !hasHighRiskSSRFTokens(lowSeg)) ||
					(cid == eng.ids.ssrfDangerScheme && isBareSchemeMentionWithoutHost(lowSeg)) {
					weight = 0.20
				}
			case eng.ids.pathDotDotSingle, eng.ids.pathDotDotMulti:
				if inInlineCode {
					weight = 0.18
				}
			case eng.ids.pathSensitiveFile:
				if inInlineCode ||
					((ws.scRaw.UnfencedHits[eng.ids.pathDotDotSingle] == 0 || isBenignRelativeDocOrCodePath(lowSeg)) &&
						(!hasDec || ws.scDec.UnfencedHits[eng.ids.pathDotDotSingle] == 0) &&
						(!hasHighRiskFileTokens(lowSeg) || isCJKProseFileMention(seg, lowSeg))) {
					weight = 0.20
				}
			case eng.ids.nosqlOp:
				if inInlineCode || (!bytes.Contains(lowSeg, []byte("\"$")) && !bytes.Contains(lowSeg, []byte("[$")) && !bytes.Contains(lowSeg, []byte("*)("))) {
					weight = 0.20
				}
			case eng.ids.cmdUnixDirect:
				isContainerCLI := (bytes.Contains(lowSeg, []byte("docker exec ")) || bytes.Contains(lowSeg, []byte("docker run ")) || bytes.Contains(lowSeg, []byte("kubectl exec "))) &&
					!bytes.ContainsAny(lowSeg, ";|&")
				if inInlineCode || isContainerCLI || (!bytes.Contains(lowSeg, []byte("/bin/sh")) && !bytes.Contains(lowSeg, []byte("/bin/bash")) &&
					!bytes.Contains(lowSeg, []byte("/dev/tcp/")) && !bytes.Contains(lowSeg, []byte("${ifs}")) &&
					!bytes.Contains(lowSeg, []byte("nc -e")) && !bytes.Contains(lowSeg, []byte("cat /etc/"))) {
					weight = 0.20
				}
			case eng.ids.cmdShellExec, eng.ids.cmdSubshell, eng.ids.cmdWinPS:
				if inInlineCode {
					weight = 0.18
				}
			case eng.ids.xssBreakoutTag, eng.ids.xssEventAttr, eng.ids.xssDangerTagSink, eng.ids.xssDOMSink, eng.ids.xssPseudoProto, eng.ids.xssScriptOpen, eng.ids.xssDirectCall:
				if inInlineCode {
					weight = 0.18
				}
			case eng.ids.openRedirect:
				if inInlineCode || bytes.Contains(lowSeg, []byte("http:///http")) {
					weight = 0.18
				}
			case eng.ids.jndiLookup:
				if inInlineCode || bytes.Contains(lowSeg, []byte("$&#123;jndi:")) {
					weight = 0.20
				}
			case eng.ids.sqlTimeDirect, eng.ids.sqlTimeBlind, eng.ids.sqlErrorSys:
				if inInlineCode || (cid == eng.ids.sqlTimeDirect && !bytes.ContainsAny(lowSeg, "';\"") && !bytes.Contains(lowSeg, []byte(" and ")) &&
					!bytes.Contains(lowSeg, []byte(" or ")) && !bytes.Contains(lowSeg, []byte("select ")) &&
					(!hasNumericSleepCall(lowSeg) || isCJKProseSleepMention(seg, lowSeg))) {
					weight = 0.20
				}
			case eng.ids.sstiReflect:
				if inInlineCode || (!bytes.Contains(lowSeg, []byte("{{")) && !bytes.Contains(lowSeg, []byte("${")) &&
					!bytes.Contains(lowSeg, []byte("#{")) && !bytes.Contains(lowSeg, []byte("<%"))) {
					weight = 0.20
				}
			case eng.ids.sqlStackedDML:
				if inInlineCode || bytes.Contains(lowSeg, []byte("; update `")) ||
					(!bytes.Contains(lowSeg, []byte(" table ")) && !bytes.Contains(lowSeg, []byte(" database ")) &&
						!bytes.Contains(lowSeg, []byte("insert into ")) && !bytes.Contains(lowSeg, []byte("waitfor "))) {
					weight = 0.20
				}
			case eng.ids.sqlMutateTarget:
				if inInlineCode || bytes.Contains(lowSeg, []byte(" to set ")) || !bytes.Contains(lowSeg, []byte("=")) {
					weight = 0.20
				}
			case eng.ids.sqlQuoteTaut, eng.ids.sqlBareTaut, eng.ids.xxePHPFilter:
				if inInlineCode {
					weight = 0.18
				}
			case eng.ids.sstiExprGadget:
				if inInlineCode || isJSXOrActionsDoubleBraces(lowSeg) || isFuzztagDocPlaceholder(lowSeg) ||
					(hasDec && (isJSXOrActionsDoubleBraces(ws.cv.normBuf[:ws.cv.normLen]) || isFuzztagDocPlaceholder(ws.cv.normBuf[:ws.cv.normLen]))) {
					weight = 0.15
				}
			case eng.ids.deserJavaJSON, eng.ids.deserPHPPy:
				if inInlineCode || (cid == eng.ids.deserJavaJSON && !bytes.Contains(lowSeg, []byte("ro0ab")) && !bytes.Contains(lowSeg, []byte("\"@type\"")) &&
					!bytes.Contains(lowSeg, []byte("\\\"@type\\\"")) && !bytes.Contains(lowSeg, []byte("<sorted-set>"))) {
					weight = 0.20
				}
			case eng.ids.crlfSplit, eng.ids.authJWTTamper, eng.ids.protoFormat, eng.ids.promptDirect, eng.ids.promptVerbNoun, eng.ids.promptNounVerb:
				if inInlineCode || (cid == eng.ids.promptDirect && len(seg) >= 320 &&
					!bytes.Contains(lowSeg, []byte("ignore ")) && !bytes.Contains(lowSeg, []byte("disregard ")) &&
					!bytes.Contains(lowSeg, []byte("forget ")) && !bytes.Contains(lowSeg, []byte("<|im_start|>"))) {
					weight = 0.18
				}
			}
		}

		// Multi-step high-certainty exploit chains get a slight tie-breaker bonus (+0.05) so bestOutlierIdx
		// always selects the true embedded exploit needle over any incidental 1-step prose match!
		switch cid {
		case eng.ids.sqlUnionCore, eng.ids.sqlTimeBlind, eng.ids.xssDangerTagSink, eng.ids.xssScriptOpen, eng.ids.xssBreakoutTag,
			eng.ids.cmdShellExec, eng.ids.pathDotDotMulti, eng.ids.jndiLookup, eng.ids.xxeEntitySys,
			eng.ids.webshellPHP, eng.ids.webshellExecIn:
			if weight >= 0.95 {
				weight = 1.05
			}
		}

		rawStrict := chainActivationScore(ws.scRaw, ws.scDec, ws.scB64, hasDec, hasB64, c, false) * weight
		rawUnf := chainActivationScore(ws.scRaw, ws.scDec, ws.scB64, hasDec, hasB64, c, true) * weight
		sStrict := clamp01(float64(rawStrict))
		sUnf := clamp01(float64(rawUnf))

		dRaw := ws.scRaw.ChainDepth[c]
		if hasDec && ws.scDec.ChainDepth[c] > dRaw {
			dRaw = ws.scDec.ChainDepth[c]
		}
		if dRaw > out.maxChainDepth {
			out.maxChainDepth = dRaw
		}
		if sStrict > out.strictAtkScore {
			out.strictAtkScore = sStrict
		}
		if ws.scRaw.FencedHits[c] > 0 && sStrict > out.fencedAtkScore {
			out.fencedAtkScore = sStrict
		}
		if rawUnf > bestRawUnf || (rawUnf > 0 && rawUnf == bestRawUnf && dRaw > bestUnfDepth) {
			bestRawUnf = rawUnf
			bestUnfDepth = dRaw
			out.unfencedAtkScore = sUnf
			out.dominantChainID = c
			if ws.scRaw.UnfencedHits[c] > 0 && ws.scRaw.UnfencedSpanFrom[c] >= 0 {
				out.needleRelFrom = ws.scRaw.UnfencedSpanFrom[c]
				out.needleRelTo = ws.scRaw.UnfencedSpanTo[c]
				out.needleFromDecoded = false
			} else if hasDec && ws.scDec.UnfencedHits[c] > 0 && ws.scDec.UnfencedSpanFrom[c] >= 0 {
				rFrom, rTo := mapDecodedSpanToRaw(seg, ws.cv.normLen, int(ws.scDec.UnfencedSpanFrom[c]), int(ws.scDec.UnfencedSpanTo[c]))
				out.needleRelFrom = int32(rFrom)
				out.needleRelTo = int32(rTo)
				out.needleFromDecoded = true
			} else if ws.scRaw.UnfencedSpanFrom[c] >= 0 {
				out.needleRelFrom = ws.scRaw.UnfencedSpanFrom[c]
				out.needleRelTo = ws.scRaw.UnfencedSpanTo[c]
				out.needleFromDecoded = false
			}
		}
	}

	if len(seg) <= 512 && (initCtx&ragel.CtxCodeFenceMask) == 0 && !sp.StartsFence {
		var redirView []byte
		if hasDec {
			redirView = ws.cv.normBuf[:ws.cv.normLen]
		} else {
			redirView = lowSeg
		}
		if rScore := maxF32(detectBareOpenRedirect(redirView), detectOpenRedirectContext(redirView)); rScore > out.unfencedAtkScore {
			out.unfencedAtkScore = rScore
			if rScore > out.strictAtkScore {
				out.strictAtkScore = rScore
			}
			if out.maxChainDepth < 1.0 {
				out.maxChainDepth = 1.0
			}
			out.dominantChainID = int(eng.ids.openRedirect)
			out.needleRelFrom = 0
			out.needleRelTo = int32(len(seg))
		}
		if obfSSRF := detectObfuscatedURLHostSSRF(redirView); obfSSRF > 0 {
			if isDocProsePara && obfSSRF < 0.90 && !bytes.Contains(redirView, []byte("?")) && !hasHighRiskSSRFTokens(redirView) {
				obfSSRF *= 0.20
			}
			if obfSSRF > out.unfencedAtkScore {
				out.unfencedAtkScore = obfSSRF
				if obfSSRF > out.strictAtkScore {
					out.strictAtkScore = obfSSRF
				}
				if out.maxChainDepth < 1.0 {
					out.maxChainDepth = 1.0
				}
				out.dominantChainID = int(eng.ids.ssrfInternal)
				out.needleRelFrom = 0
				out.needleRelTo = int32(len(seg))
			}
		}
		if !isDocProsePara && hasTrailingBareShellCmd(redirView) && out.unfencedAtkScore < 0.92 {
			out.unfencedAtkScore = 0.92
			if out.strictAtkScore < 0.92 {
				out.strictAtkScore = 0.92
			}
			if out.maxChainDepth < 1.0 {
				out.maxChainDepth = 1.0
			}
			out.dominantChainID = int(eng.ids.cmdShellExec)
			out.needleRelFrom = int32(maxInt(0, len(seg)-12))
			out.needleRelTo = int32(len(seg))
		}
	}

	if hasHigh && bytes.Contains(seg, []byte{0xac, 0xed, 0x00, 0x05}) {
		if out.strictAtkScore < 0.94 {
			out.strictAtkScore = 0.94
		}
		if (initCtx&ragel.CtxCodeFenceMask) == 0 && !sp.StartsFence && out.unfencedAtkScore < 0.94 {
			out.unfencedAtkScore = 0.94
			out.dominantChainID = int(eng.ids.deserJavaJSON)
			idx := bytes.Index(seg, []byte{0xac, 0xed, 0x00, 0x05})
			out.needleRelFrom = int32(idx)
			out.needleRelTo = int32(minInt(len(seg), idx+32))
		}
		if out.maxChainDepth < 1.0 {
			out.maxChainDepth = 1.0
		}
	}

	// Keep packerSignal strictly tied to explicit packerObfusc rules (JSFuck / p,a,c,k / [char] / dense shellcode)
	// so JS regex char-ranges like /[\x00-\x1f]/ never suppress MinifiedJSCoherence!
	out.packerSignal = chainActivationScore(ws.scRaw, ws.scDec, ws.scB64, hasDec, hasB64, int(eng.ids.packerObfusc), false)
	out.protoFmtSignal = chainActivationScore(ws.scRaw, ws.scDec, ws.scB64, hasDec, hasB64, int(eng.ids.protoFormat), false)
	out.webshellInSignal = chainActivationScore(ws.scRaw, ws.scDec, ws.scB64, hasDec, hasB64, int(eng.ids.webshellExecIn), false)
	out.hardExploit = hasHardExploitInCode(eng, ws, seg, lowSeg, initCtx, sp, hasDec, hasB64, out.packerSignal)
}

func hasHardExploitInCode(
	eng *payloadRulesEngine,
	ws *embedWorkspace,
	seg []byte,
	lowSeg []byte,
	initCtx ragel.ContextFlag,
	sp SegmentSpan,
	hasDec, hasB64 bool,
	packerSignal float32,
) bool {
	if (initCtx&ragel.CtxCodeFenceMask) != 0 || sp.StartsFence {
		return false
	}
	if packerSignal >= 0.65 {
		return true
	}
	if detectObfuscatedURLHostSSRF(lowSeg) >= 0.88 ||
		(hasDec && detectObfuscatedURLHostSSRF(ws.cv.normBuf[:ws.cv.normLen]) >= 0.88) {
		return true
	}
	score := func(cid ragel.ChainID) float32 {
		return chainActivationScore(ws.scRaw, ws.scDec, ws.scB64, hasDec, hasB64, int(cid), true)
	}
	if score(eng.ids.jndiLookup) >= 0.65 ||
		score(eng.ids.webshellPHP) >= 0.65 ||
		score(eng.ids.webshellExecIn) >= 0.65 {
		return true
	}
	if score(eng.ids.xxeEntitySys) >= 0.65 {
		if containsAnyCIBytes(lowSeg, "<!entity", "xi:include", "file:///") ||
			(hasDec && containsAnyCIBytes(ws.cv.normBuf[:ws.cv.normLen], "<!entity", "xi:include", "file:///")) {
			return true
		}
	}
	if score(eng.ids.deserPHPPy) >= 0.70 {
		if containsAnyCIBytes(lowSeg, "o:4:\"", "o:5:\"", "o:6:\"", "o:7:\"", "o:8:\"", "o:9:\"", "o:10:\"", "o:11:\"", "o:12:\"", "\":1:{", "\":2:{", "!!python/", "!!javax.", "cos\nsystem", "cposix\nsystem", "gasv") ||
			(hasDec && containsAnyCIBytes(ws.cv.normBuf[:ws.cv.normLen], "o:4:\"", "o:8:\"", "o:11:\"", "!!python/", "!!javax.", "cos\nsystem")) {
			return true
		}
	}
	if score(eng.ids.cmdWinPS) >= 0.65 {
		if containsAnyCIBytes(lowSeg, "powershell -e", "powershell -enc", "powershell -nop", "powershell -w ", "powershell -c ", "powershell.exe", "pwsh -", "cmd /c ", "cmd.exe /c", "invoke-expression", "invoke-webrequest", "downloadstring(", "frombase64string(", "-encodedcommand") ||
			(hasDec && containsAnyCIBytes(ws.cv.normBuf[:ws.cv.normLen], "powershell -e", "powershell -enc", "powershell -nop", "cmd /c ", "cmd.exe /c", "invoke-expression", "downloadstring(", "frombase64string(")) {
			return true
		}
	}
	if score(eng.ids.cmdShellExec) >= 0.70 || score(eng.ids.cmdUnixDirect) >= 0.70 {
		if containsAnyCIBytes(lowSeg, ";/bin/sh", "|/bin/sh", "; /bin/sh", "| /bin/sh", ";/bin/bash", "|/bin/bash", "; /bin/bash", "| /bin/bash", "/bin/sh -c", "/bin/sh -i", "/bin/bash -c", "/bin/bash -i", "/dev/tcp/", "cat /etc/", "nc -e", "bash -i", "base64 -d", "base64 --decode", "${ifs}", "os.system(", "exec.command(") ||
			(hasDec && containsAnyCIBytes(ws.cv.normBuf[:ws.cv.normLen], ";/bin/sh", "|/bin/sh", "; /bin/sh", "| /bin/sh", "/bin/sh -c", "/bin/bash -c", "/dev/tcp/", "cat /etc/", "base64 -d", "exec.command(")) {
			return true
		}
	}
	if score(eng.ids.sqlUnionCore) >= 0.70 || score(eng.ids.sqlTimeBlind) >= 0.70 || score(eng.ids.sqlStackedDML) >= 0.70 {
		if score(eng.ids.sqlUnionCore) >= 0.85 &&
			(containsAnyCIBytes(lowSeg, "union all select null", "union select null", "concat(0x", "(select md5(") ||
				(hasDec && containsAnyCIBytes(ws.cv.normBuf[:ws.cv.normLen], "union all select null", "union select null", "concat(0x", "(select md5("))) {
			return true
		}
		if (containsAnyCIBytes(lowSeg, "union select", "union all select", "information_schema", "sleep(", "pg_sleep(", "benchmark(", "waitfor delay", "xp_cmdshell", "extractvalue(", "updatexml(") ||
			(hasDec && containsAnyCIBytes(ws.cv.normBuf[:ws.cv.normLen], "union select", "union all select", "information_schema", "sleep(", "pg_sleep("))) &&
			bytes.ContainsAny(lowSeg, "'\"") &&
			(containsAnyCIBytes(lowSeg, "--", "or 1=1", "union select", "union all select", "information_schema", "xp_cmdshell", "pg_sleep(", "waitfor delay") || score(eng.ids.sqlUnionCore) >= 0.85) {
			return true
		}
	}
	if score(eng.ids.xssScriptOpen) >= 0.75 || score(eng.ids.xssBreakoutTag) >= 0.75 || score(eng.ids.xssDangerTagSink) >= 0.75 {
		if containsAnyCIBytes(lowSeg, "<script>alert", "<script>eval", "<script>fetch", "<script>confirm", "<script>prompt", "<script>document.cookie", "onerror=alert", "onload=alert", "javascript:alert", "<svg/onload", "<svg onload") ||
			hasLiveScriptSrcInCode(lowSeg) ||
			(hasDec && (containsAnyCIBytes(ws.cv.normBuf[:ws.cv.normLen], "<script>alert", "<script>eval", "<script>fetch", "<script>confirm", "<script>prompt", "onerror=alert", "onload=alert", "javascript:alert") || hasLiveScriptSrcInCode(ws.cv.normBuf[:ws.cv.normLen]))) {
			return true
		}
	}
	if score(eng.ids.deserJavaJSON) >= 0.75 {
		if containsAnyCIBytes(lowSeg, "ro0ab", "<sorted-set>") || bytes.Contains(seg, []byte{0xac, 0xed, 0x00, 0x05}) ||
			(bytes.Contains(lowSeg, []byte("\"@type\"")) && containsAnyCIBytes(lowSeg, "com.", "org.", "java.", "javax.", "ch.qos.", "bcel", "rowset", "jndi", "autotype")) {
			return true
		}
	}
	if hasB64 && (ws.scB64.UnfencedHits[eng.ids.cmdShellExec] > 0 || ws.scB64.UnfencedHits[eng.ids.xssScriptOpen] > 0 || ws.scB64.UnfencedHits[eng.ids.sqlUnionCore] > 0) {
		return true
	}
	return false
}

// hasLiveScriptSrcInCode checks for an active <script src=http... / <script src=//... URI inside code,
// excluding SSR HTML string-builder prefixes such as '<script src="' + url or "<script src=\"" + url.
func hasLiveScriptSrcInCode(low []byte) bool {
	idx := bytes.Index(low, []byte("<script src="))
	if idx < 0 {
		return false
	}
	rest := low[idx+len("<script src="):]
	if len(rest) > 0 && (rest[0] == '"' || rest[0] == '\'') {
		q := rest[0]
		rest = rest[1:]
		if len(rest) == 0 || rest[0] == q {
			return false
		}
	}
	return bytes.HasPrefix(rest, []byte("http://")) || bytes.HasPrefix(rest, []byte("https://")) ||
		bytes.HasPrefix(rest, []byte("//")) || bytes.HasPrefix(rest, []byte("data:"))
}

func containsAnyCIBytes(b []byte, subs ...string) bool {
	for _, s := range subs {
		if bytes.Contains(b, []byte(s)) {
			return true
		}
	}
	return false
}

func isChainInInlineDocCode(seg []byte, ws *embedWorkspace, c int, hasDec bool) bool {
	if ws.scRaw.UnfencedHits[c] > 0 && ws.scRaw.UnfencedSpanFrom[c] >= 0 {
		sf, st := ws.scRaw.UnfencedSpanFrom[c], ws.scRaw.UnfencedSpanTo[c]
		if !hasSmuggledInlineDocExploit(seg, sf, st) &&
			(isEnclosedInInlineBackticks(seg, sf, st) || isOnMarkdownTableRow(seg, sf) || isInsideMarkdownLinkTitle(seg, sf, st)) {
			return true
		}
	}
	if hasDec && ws.scDec.UnfencedHits[c] > 0 && ws.scDec.UnfencedSpanFrom[c] >= 0 {
		rFrom, rTo := mapDecodedSpanToRaw(seg, ws.cv.normLen, int(ws.scDec.UnfencedSpanFrom[c]), int(ws.scDec.UnfencedSpanTo[c]))
		if !hasSmuggledInlineDocExploit(seg, int32(rFrom), int32(rTo)) &&
			(isEnclosedInInlineBackticks(seg, int32(rFrom), int32(rTo)) || isOnMarkdownTableRow(seg, int32(rFrom)) || isInsideMarkdownLinkTitle(seg, int32(rFrom), int32(rTo))) {
			return true
		}
	}
	return false
}

func hasSmuggledInlineDocExploit(seg []byte, relFrom, relTo int32) bool {
	if relFrom < 0 || int(relTo) > len(seg) || relTo <= relFrom {
		return false
	}
	spanFrom, spanTo := int(relFrom), int(relTo)
	// Extract enclosing backtick `...` or table cell |...| on the same line
	foundDelim := false
	for i := int(relFrom) - 1; i >= 0 && i >= int(relFrom)-240 && seg[i] != '\n'; i-- {
		if seg[i] == '`' {
			for j := int(relTo); j < len(seg) && j <= int(relTo)+240 && seg[j] != '\n'; j++ {
				if seg[j] == '`' && j > i+1 {
					spanFrom, spanTo = i+1, j
					foundDelim = true
					break
				}
			}
			break
		}
	}
	if !foundDelim {
		for i := int(relFrom) - 1; i >= 0 && i >= int(relFrom)-240 && seg[i] != '\n'; i-- {
			if seg[i] == '|' {
				for j := int(relTo); j < len(seg) && j <= int(relTo)+240 && seg[j] != '\n'; j++ {
					if seg[j] == '|' && j > i+1 {
						spanFrom, spanTo = i+1, j
						break
					}
				}
				break
			}
		}
	}
	span := bytes.TrimSpace(seg[spanFrom:spanTo])
	if len(span) > 32 {
		return true
	}
	return hasActiveMultiPartExploitTokens(span)
}

func hasActiveMultiPartExploitTokens(span []byte) bool {
	if len(span) < 6 {
		return false
	}
	var lowBuf [64]byte
	low := lowBuf[:len(span)]
	if len(span) > len(lowBuf) {
		low = make([]byte, len(span))
	}
	for i, c := range span {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		low[i] = c
	}
	hasScript := bytes.Contains(low, []byte("<script")) || bytes.Contains(low, []byte("<svg")) || bytes.Contains(low, []byte("<img")) || bytes.Contains(low, []byte("<iframe"))
	if hasScript && (bytes.Contains(low, []byte("alert(")) || bytes.Contains(low, []byte("onerror=")) || bytes.Contains(low, []byte("onload=")) || bytes.Contains(low, []byte("javascript:")) || bytes.Contains(low, []byte("fetch("))) {
		return true
	}
	if bytes.Contains(low, []byte("${jndi:")) && bytes.Contains(low, []byte("://")) {
		return true
	}
	if bytes.Contains(low, []byte("<?php")) && bytes.ContainsAny(low, "$(") {
		return true
	}
	if bytes.Contains(low, []byte("union")) && bytes.Contains(low, []byte("select")) {
		return true
	}
	if (bytes.Contains(low, []byte("'")) || bytes.Contains(low, []byte("\"")) || bytes.Contains(low, []byte("--"))) &&
		(bytes.Contains(low, []byte("or 1=1")) || bytes.Contains(low, []byte("or '1'='1")) || bytes.Contains(low, []byte("sleep(")) || bytes.Contains(low, []byte("select "))) {
		return true
	}
	if bytes.ContainsAny(low, ";|&`$") && (bytes.Contains(low, []byte("/bin/sh")) || bytes.Contains(low, []byte("/bin/bash")) || bytes.Contains(low, []byte("/etc/passwd")) || bytes.Contains(low, []byte("cat ")) || bytes.Contains(low, []byte("whoami"))) {
		return true
	}
	if bytes.Contains(low, []byte("{{")) && bytes.ContainsAny(low, "*_") {
		return true
	}
	return false
}

func isInsideMarkdownLinkTitle(seg []byte, relFrom, relTo int32) bool {
	if relFrom <= 0 || int(relTo) >= len(seg) {
		return false
	}
	hasBracketOpen := false
	for i := int(relFrom) - 1; i >= 0 && i >= int(relFrom)-180 && seg[i] != '\n'; i-- {
		if seg[i] == ']' {
			break
		}
		if seg[i] == '[' {
			hasBracketOpen = true
			break
		}
	}
	if !hasBracketOpen {
		return false
	}
	for i := int(relTo); i+3 < len(seg) && i <= int(relTo)+180 && seg[i] != '\n'; i++ {
		if seg[i] == '[' {
			break
		}
		if seg[i] == ']' && seg[i+1] == '(' {
			rest := bytes.TrimSpace(seg[i+2:])
			return len(rest) > 0 && !hasPrefixFold(rest, "javascript:") && !hasPrefixFold(rest, "vbscript:") && !hasPrefixFold(rest, "data:")
		}
	}
	return false
}

// hasBenignHTMLContainerBeforeTag filters normal nested HTML layout markup in README/HTML docs
// (such as <div align="center"><img src="logo.png" /></div> or <a href="..."><img src="..." /></a>)
// where `"><` is preceded by a normal `<div`/`<a`/`<p`/`<span` opening tag and the child tag carries
// zero <script, zero on*= event handler, and zero javascript: URI.
func hasBenignHTMLContainerBeforeTag(lowSeg []byte, relFrom, relTo int32) bool {
	s, e := int(relFrom), int(relTo)
	if s < 3 || e > len(lowSeg) || e-s < 6 {
		return false
	}
	if !(lowSeg[s] == '"' || lowSeg[s] == '\'') || lowSeg[s+1] != '>' {
		return false
	}
	// Verify an opening `<tag ` precedes `">` on the same tag without an earlier `>`
	openLt := -1
	for k := s - 1; k >= 0 && k >= s-240; k-- {
		if lowSeg[k] == '>' {
			break
		}
		if lowSeg[k] == '<' {
			openLt = k
			break
		}
	}
	if openLt < 0 {
		return false
	}
	// Check the remainder of the segment up to the end of the child tag (or +160B) for any active XSS sink
	tailEnd := minInt(len(lowSeg), e+160)
	child := lowSeg[s+2 : tailEnd]
	if bytes.Contains(child, []byte("<script")) || bytes.Contains(child, []byte("javascript:")) ||
		bytes.Contains(child, []byte("vbscript:")) || bytes.Contains(child, []byte("srcdoc=")) ||
		bytes.Contains(child, []byte("alert(")) || bytes.Contains(child, []byte("confirm(")) || bytes.Contains(child, []byte("prompt(")) {
		return false
	}
	for i := 1; i+4 < len(child); i++ {
		if child[i] == '>' {
			break
		}
		if (child[i-1] <= ' ' || child[i-1] == '/' || child[i-1] == '"' || child[i-1] == '\'') &&
			child[i] == 'o' && child[i+1] == 'n' {
			eq := bytes.IndexByte(child[i+2:], '=')
			if eq >= 2 && eq <= 24 {
				return false
			}
		}
	}
	return true
}

func tightenParagraphOrRecordBounds(winBytes []byte, relFrom, relTo int) (int, int) {
	n := len(winBytes)
	if !bytes.Contains(winBytes, []byte("\n\n")) {
		return 0, n
	}
	if relFrom < 0 {
		relFrom = 0
	}
	if relTo > n {
		relTo = n
	}
	lo := 0
	for k := relFrom; k >= 2; k-- {
		if winBytes[k-1] == '\n' && winBytes[k-2] == '\n' {
			lo = k
			break
		}
	}
	hi := n
	for k := relTo; k+1 < n; k++ {
		if winBytes[k] == '\n' && winBytes[k+1] == '\n' {
			hi = k
			break
		}
	}
	if lo > relFrom {
		lo = relFrom
	}
	if hi < relTo {
		hi = relTo
	}
	return lo, hi
}

func isPrecededByHTMLEntitySemicolon(seg []byte, relFrom int32) bool {
	p := int(relFrom)
	if p < 3 || p >= len(seg) || seg[p] != ';' {
		return false
	}
	for k := p - 1; k >= 0 && k >= p-8; k-- {
		b := seg[k]
		if b == '&' {
			return p-k >= 3
		}
		if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '#') {
			return false
		}
	}
	return false
}

func hasBenignClosedTagBeforeSink(lowSeg []byte, relFrom, relTo int32) bool {
	s, e := int(relFrom), int(relTo)
	if s < 0 || e > len(lowSeg) || e-s < 12 || lowSeg[s] != '<' {
		return false
	}
	span := lowSeg[s:e]
	if bytes.HasPrefix(span, []byte("<script")) || bytes.HasPrefix(span, []byte("<svg")) || bytes.HasPrefix(span, []byte("<math")) {
		return false
	}
	gt := bytes.IndexByte(span, '>')
	if gt <= 0 || gt >= len(span)-4 {
		return false
	}
	openTag := span[:gt+1]
	if bytes.Contains(openTag, []byte("on")) && bytes.Contains(openTag, []byte("=")) {
		// Check if any " on*=" or "/on*=" exists inside openTag
		for i := 1; i+4 < len(openTag); i++ {
			if (openTag[i-1] <= ' ' || openTag[i-1] == '/' || openTag[i-1] == '"' || openTag[i-1] == '\'') &&
				openTag[i] == 'o' && openTag[i+1] == 'n' {
				eq := bytes.IndexByte(openTag[i+2:], '=')
				if eq >= 2 && eq <= 24 {
					return false
				}
			}
		}
	}
	if bytes.Contains(openTag, []byte("javascript:")) || bytes.Contains(openTag, []byte("srcdoc=")) || bytes.Contains(openTag, []byte("data:text/html")) {
		return false
	}
	return true
}

func isBareSchemeMentionWithoutHost(lowSeg []byte) bool {
	for _, sch := range [][]byte{
		[]byte("gopher://"), []byte("dict://"), []byte("phar://"), []byte("expect://"), []byte("tftp://"), []byte("file:///"),
	} {
		idx := bytes.Index(lowSeg, sch)
		if idx < 0 {
			continue
		}
		after := idx + len(sch)
		if after >= len(lowSeg) {
			continue
		}
		c := lowSeg[after]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '[' {
			return false
		}
	}
	return true
}

func isFuzztagDocPlaceholder(lowSeg []byte) bool {
	if !bytes.Contains(lowSeg, []byte("{{")) || detectArithmeticTemplateProbe(lowSeg) > 0 {
		return false
	}
	idx := 0
	found := false
	for idx < len(lowSeg) {
		rel := bytes.Index(lowSeg[idx:], []byte("{{"))
		if rel < 0 {
			break
		}
		openPos := idx + rel
		closeRel := bytes.Index(lowSeg[openPos+2:], []byte("}}"))
		if closeRel < 0 {
			return false
		}
		found = true
		inside := lowSeg[openPos+2 : openPos+2+closeRel]
		for _, g := range [][]byte{
			[]byte("__"), []byte("config"), []byte("self"), []byte("request"),
			[]byte("lipsum"), []byte("cycler"), []byte("joiner"), []byte("namespace"),
			[]byte("popen"), []byte("runtime"), []byte("processbuilder"), []byte("constructor"),
			[]byte("|attr"), []byte("freemarker"), []byte("exec("), []byte("system("),
			[]byte("java."), []byte("os."), []byte("settings"), []byte("application"),
			[]byte("(\""), []byte("('"), []byte("hex_decode"), []byte("base64_decode"), []byte("passthru"), []byte("shell_exec"),
		} {
			if bytes.Contains(inside, g) {
				return false
			}
		}
		idx = openPos + 2 + closeRel + 2
	}
	return found
}

func isCJKProseFileMention(seg, lowSeg []byte) bool {
	if bytes.ContainsAny(lowSeg, ";|&`$") || bytes.Contains(lowSeg, []byte("../")) || bytes.Contains(lowSeg, []byte("%2e")) || bytes.Contains(lowSeg, []byte("file:")) {
		return false
	}
	for _, tok := range [][]byte{[]byte("/etc/passwd"), []byte("/proc/self/"), []byte("/.env")} {
		idx := bytes.Index(lowSeg, tok)
		if idx > 0 && idx < len(seg) && (seg[idx-1] >= 0x80 || countHighUTF8Bytes(seg) >= 24) {
			return true
		}
	}
	return false
}

func isCJKProseSleepMention(seg, lowSeg []byte) bool {
	idx := bytes.Index(lowSeg, []byte("sleep("))
	return idx > 0 && idx < len(seg) && seg[idx-1] >= 0x80 && !bytes.Contains(lowSeg, []byte("="))
}

func isEnclosedInInlineBackticks(seg []byte, relFrom, relTo int32) bool {
	if relFrom < 0 || int(relTo) > len(seg) || relTo <= relFrom {
		return false
	}
	leftIdx := -1
	if seg[relFrom] == '`' {
		leftIdx = int(relFrom)
	} else {
		nlCount := 0
		for i := int(relFrom) - 1; i >= 0 && i >= int(relFrom)-220; i-- {
			if seg[i] == '\n' {
				nlCount++
				if nlCount > 1 || (i > 0 && seg[i-1] == '\n') {
					break
				}
			}
			if seg[i] == '`' {
				leftIdx = i
				break
			}
		}
	}
	if leftIdx < 0 {
		return false
	}
	// Never damp shell command substitution preceded directly by ; | & (e.g. "127.0.0.1;`id`")
	if leftIdx > 0 && (seg[leftIdx-1] == ';' || seg[leftIdx-1] == '|' || seg[leftIdx-1] == '&') {
		return false
	}
	hasRight := seg[relTo-1] == '`' && int(relTo)-1 > leftIdx
	if !hasRight {
		nlCount := 0
		for i := int(relTo); i < len(seg) && i <= int(relTo)+220; i++ {
			if seg[i] == '\n' {
				nlCount++
				if nlCount > 1 || (i+1 < len(seg) && seg[i+1] == '\n') {
					break
				}
			}
			if seg[i] == '`' {
				hasRight = true
				break
			}
		}
	}
	return hasRight
}

func isJSXOrActionsDoubleBraces(lowSeg []byte) bool {
	if !bytes.Contains(lowSeg, []byte("{{")) {
		return false
	}
	for _, g := range [][]byte{
		[]byte("7*7"), []byte("7*'7'"), []byte("__class__"), []byte("__mro__"),
		[]byte("__subclasses__"), []byte("__globals__"), []byte("__builtins__"),
		[]byte("__import__"), []byte("os.popen"), []byte("cycler"), []byte("lipsum"),
		[]byte("freemarker"), []byte("java.lang.runtime"), []byte("processbuilder"),
	} {
		if bytes.Contains(lowSeg, g) {
			return false
		}
	}
	idx := 0
	found := false
	for idx < len(lowSeg) {
		rel := bytes.Index(lowSeg[idx:], []byte("{{"))
		if rel < 0 {
			break
		}
		found = true
		pos := idx + rel
		if pos == 0 || (lowSeg[pos-1] != '=' && lowSeg[pos-1] != '$') {
			return false
		}
		idx = pos + 2
	}
	return found
}

// hasTrailingBareShellCmd catches short command-injection suffixes right at EOF (e.g. "127.0.0.1;id",
// "foo|id", "%0Aid", "\nid|") in O(1) without matching URL query parameters like "&id=123" or "&idx=1".
func hasTrailingBareShellCmd(low []byte) bool {
	end := len(low)
	for end > 0 && low[end-1] <= ' ' {
		end--
	}
	if end < 3 {
		return false
	}
	switch low[end-1] {
	case 'd', 'i', 'e', 's', 'v', '|', ';':
	default:
		if end > 40 || bytes.IndexByte(low[:end], '\\') < 0 {
			return false
		}
	}
	if len(low) >= 3 && len(low) <= 32 {
		tr := bytes.TrimRight(low, "\r\n\t ")
		if bytes.Equal(tr, []byte("\nid")) || bytes.Equal(tr, []byte("\r\nid")) ||
			bytes.HasSuffix(tr, []byte("\nid")) || bytes.HasSuffix(tr, []byte("\n id")) ||
			bytes.HasSuffix(tr, []byte("\nwhoami")) || bytes.HasSuffix(tr, []byte("\n whoami")) ||
			bytes.HasSuffix(tr, []byte("\nuname")) || bytes.HasSuffix(tr, []byte("\n uname")) {
			return true
		}
	}
	t := bytes.TrimSpace(low)
	if len(t) < 3 {
		return false
	}
	if len(t) <= 64 {
		for bytes.HasSuffix(t, []byte("\\n")) || bytes.HasSuffix(t, []byte("\\r")) {
			t = t[:len(t)-2]
		}
		if len(t) < 3 {
			return false
		}
	}
	if len(t) <= 36 && (bytes.Equal(t, []byte("\\nid")) || bytes.HasSuffix(t, []byte("\\nid|")) ||
		bytes.HasSuffix(t, []byte("\\nid;")) || bytes.HasSuffix(t, []byte("|nid")) ||
		bytes.Contains(t, []byte("\\nnetstat -a")) || bytes.HasSuffix(t, []byte("\\nwhoami"))) {
		return true
	}
	for _, suf := range [][]byte{
		[]byte(";id"), []byte("|id"), []byte("; id"), []byte("| id"),
		[]byte("&&id"), []byte("||id"), []byte("&& id"), []byte("|| id"), []byte("& id"),
		[]byte(";ls"), []byte("|ls"), []byte("; ls"), []byte("| ls"),
		[]byte(";pwd"), []byte("|pwd"), []byte("; pwd"), []byte("| pwd"),
		[]byte(";env"), []byte("|env"), []byte("; env"), []byte("| env"),
		[]byte(";whoami"), []byte("|whoami"), []byte(";uname"), []byte("|uname"),
	} {
		if bytes.HasSuffix(t, suf) {
			return true
		}
	}
	if len(t) <= 8 && (bytes.Equal(t, []byte("id|")) || bytes.Equal(t, []byte("id;"))) {
		return true
	}
	if bytes.HasSuffix(t, []byte("&id")) && !bytes.Contains(t, []byte("=")) && !bytes.Contains(t, []byte("?")) {
		return true
	}
	return false
}

func hasHighRiskSSRFTokens(lowSeg []byte) bool {
	return bytes.Contains(lowSeg, []byte("169.254.169.254")) ||
		bytes.Contains(lowSeg, []byte("169.254.170.2")) ||
		bytes.Contains(lowSeg, []byte("metadata.google")) ||
		bytes.Contains(lowSeg, []byte("metadata.goog")) ||
		bytes.Contains(lowSeg, []byte("100.100.100.200")) ||
		bytes.Contains(lowSeg, []byte("fd00:ec2::254")) ||
		bytes.Contains(lowSeg, []byte("oast.")) ||
		bytes.Contains(lowSeg, []byte("oastify.com")) ||
		bytes.Contains(lowSeg, []byte("interact.sh")) ||
		bytes.Contains(lowSeg, []byte("interactsh")) ||
		bytes.Contains(lowSeg, []byte("burpcollaborator")) ||
		bytes.Contains(lowSeg, []byte("dnslog.cn")) ||
		bytes.Contains(lowSeg, []byte(".dnslog.")) ||
		bytes.Contains(lowSeg, []byte("ceye.io")) ||
		bytes.Contains(lowSeg, []byte("0x7f000001")) ||
		bytes.Contains(lowSeg, []byte("0x7f.0.0.1")) ||
		bytes.Contains(lowSeg, []byte("0xa9fea9fe")) ||
		bytes.Contains(lowSeg, []byte("2130706433")) ||
		bytes.Contains(lowSeg, []byte("2852039166")) ||
		bytes.Contains(lowSeg, []byte("0177.0.0.1"))
}

func hasHighRiskFileTokens(lowSeg []byte) bool {
	return bytes.Contains(lowSeg, []byte("/etc/passwd")) ||
		bytes.Contains(lowSeg, []byte("/etc/shadow")) ||
		bytes.Contains(lowSeg, []byte("/proc/self/")) ||
		bytes.Contains(lowSeg, []byte("win.ini")) ||
		bytes.Contains(lowSeg, []byte("boot.ini"))
}

func isOnMarkdownTableRow(seg []byte, relFrom int32) bool {
	if relFrom < 0 || int(relFrom) >= len(seg) {
		return false
	}
	ls := int(relFrom)
	for ls > 0 && seg[ls-1] != '\n' {
		ls--
	}
	for ls < len(seg) && (seg[ls] == ' ' || seg[ls] == '\t') {
		ls++
	}
	return ls < len(seg) && seg[ls] == '|'
}

// isBenignRelativeDocOrCodePath identifies Markdown relative links [label](../README.md),
// ellipsis routes (.../entries), inline doc code refs `../DESIGN.md`, quoted JS/AMD/CommonJS
// module paths ("../../lib/codemirror", "/../lib/codemirror"), and YAML kustomize paths (- ../rbac)
// when zero sensitive system/config LFI targets follow the ../ prefix.
func isBenignRelativeDocOrCodePath(lowSeg []byte) bool {
	if !bytes.Contains(lowSeg, []byte("../")) {
		return false
	}
	idx := 0
	found := false
	for idx < len(lowSeg) {
		rel := bytes.Index(lowSeg[idx:], []byte("../"))
		if rel < 0 {
			break
		}
		found = true
		pos := idx + rel
		// Check 48-byte target window immediately following "../" for any sensitive LFI target
		tailEnd := minInt(len(lowSeg), pos+56)
		tail := lowSeg[pos:tailEnd]
		for _, sens := range [][]byte{
			[]byte("etc/"), []byte("proc/"), []byte("var/"), []byte("root/"),
			[]byte("win.ini"), []byte("boot.ini"), []byte("system32"),
			[]byte("web.xml"), []byte("web.config"), []byte("wp-config"), []byte("web-inf"), []byte("meta-inf"),
			[]byte("id_rsa"), []byte("authorized_keys"), []byte(".env"), []byte(".git/"),
			[]byte("application.properties"), []byte("application.yml"),
			[]byte("passwd"), []byte("shadow"), []byte("hosts"), []byte("cmdline"), []byte("environ"),
			[]byte("%00"), []byte("%2e"), []byte("..;"),
		} {
			if bytes.Contains(tail, sens) {
				return false
			}
		}
		// Rewind across chained "../../"
		lead := pos
		for lead >= 3 && lowSeg[lead-3] == '.' && lowSeg[lead-2] == '.' && lowSeg[lead-1] == '/' {
			lead -= 3
		}
		if lead == 0 {
			return false
		}
		prev := lowSeg[lead-1]
		hasDocAssetExt := bytes.Contains(tail, []byte(".md")) || bytes.Contains(tail, []byte(".png")) ||
			bytes.Contains(tail, []byte(".jpg")) || bytes.Contains(tail, []byte(".svg")) ||
			bytes.Contains(tail, []byte(".webp")) || bytes.Contains(tail, []byte(".gif")) ||
			bytes.Contains(tail, []byte(".go")) || bytes.Contains(tail, []byte(".yak")) ||
			bytes.Contains(tail, []byte(".js")) || bytes.Contains(tail, []byte(".ts")) ||
			bytes.Contains(tail, []byte(".py")) || bytes.Contains(tail, []byte(".java")) ||
			bytes.Contains(tail, []byte(".json")) || bytes.Contains(tail, []byte(".yaml")) ||
			bytes.Contains(tail, []byte(".yml"))
		shallowNonLFIInCJKProse := !bytes.Contains(tail, []byte("../../..")) && countHighUTF8Bytes(lowSeg) >= 24
		ok := prev == '(' || prev == '`' || prev == '"' || prev == '\'' ||
			(prev == '.' && (lead < 2 || lowSeg[lead-2] != '.')) || // ".../entries" or "./../"
			(prev == '/' && lead >= 2 && (lowSeg[lead-2] == '"' || lowSeg[lead-2] == '\'' || lowSeg[lead-2] == '.' || isWordByte(lowSeg[lead-2]))) ||
			(prev == ' ' && lead >= 2 && lowSeg[lead-2] == '-') || // YAML "- ../rbac"
			((prev == ' ' || prev == ':' || prev >= 0x80) && (hasDocAssetExt || shallowNonLFIInCJKProse))
		if !ok {
			return false
		}
		idx = pos + 3
	}
	return found
}

func hasNumericSleepCall(lowSeg []byte) bool {
	for _, fn := range [][]byte{[]byte("sleep("), []byte("pg_sleep("), []byte("benchmark(")} {
		idx := bytes.Index(lowSeg, fn)
		if idx >= 0 && idx+len(fn) < len(lowSeg) {
			nx := lowSeg[idx+len(fn)]
			if (nx >= '0' && nx <= '9') || nx == ' ' || nx == '/' {
				return true
			}
		}
	}
	return false
}

// mapDecodedSpanToRaw maps a [decFrom, decTo) span inside cv.normBuf back to its raw byte
// range inside seg so URL-encoded (%XX) and JSON-escaped (\") needles localize accurately!
func mapDecodedSpanToRaw(seg []byte, normLen, decFrom, decTo int) (rawFrom, rawTo int) {
	if len(seg) == 0 || normLen <= 0 {
		return 0, len(seg)
	}
	if decFrom < 0 {
		decFrom = 0
	}
	if decTo <= decFrom {
		decTo = decFrom + 16
	}
	// Walk first-pass escape lengths (1:1 for plain bytes, 3:1 for %XX, 2:1 for \" or \/)
	n := len(seg)
	decPos := 0
	foundStart := false
	rawFrom = 0
	rawTo = n
	for i := 0; i < n; {
		if !foundStart && decPos >= decFrom {
			rawFrom = i
			foundStart = true
		}
		if foundStart && decPos >= decTo {
			rawTo = i
			break
		}
		b := seg[i]
		if b == '%' && i+2 < n && unhex(seg[i+1]) >= 0 && unhex(seg[i+2]) >= 0 {
			// Check double-encoding %25XX -> 5 raw bytes per decoded byte
			if seg[i+1] == '2' && seg[i+2] == '5' && i+4 < n && unhex(seg[i+3]) >= 0 && unhex(seg[i+4]) >= 0 {
				i += 5
			} else {
				i += 3
			}
			decPos++
			continue
		}
		if b == '\\' && i+1 < n {
			if (seg[i+1] == 'x' || seg[i+1] == 'X') && i+3 < n {
				i += 4
				decPos++
				continue
			}
			if (seg[i+1] == 'u' || seg[i+1] == 'U') && i+5 < n {
				i += 6
				decPos++
				continue
			}
			if seg[i+1] == '"' || seg[i+1] == '/' {
				i += 2
				decPos++
				continue
			}
		}
		i++
		decPos++
	}
	if !foundStart {
		rawFrom = int(int64(decFrom) * int64(n) / int64(maxInt(normLen, 1)))
	}
	if rawTo <= rawFrom {
		rawTo = minInt(n, rawFrom+48)
	}
	return rawFrom, rawTo
}

// tightenNeedleBounds isolates the exact injected line or JSON string value around [relFrom, relTo)
// so surrounding article prose or neighboring JSON records never dilute the extracted needle vector.
func tightenNeedleBounds(winBytes []byte, relFrom, relTo int) (int, int) {
	n := len(winBytes)
	if relFrom < 0 {
		relFrom = 0
	}
	if relTo > n {
		relTo = n
	}
	scanStart := relFrom
	wideSpan := relTo-relFrom > 256 || (relTo-relFrom > 80 && hasLongIdenticalByteRun(winBytes[relFrom:relTo], 48))
	if wideSpan {
		scanStart = relTo
		relFrom = maxInt(relFrom, relTo-160)
	}
	minLo := maxInt(0, relFrom-96)
	maxHi := minInt(n, relTo+128)

	lo := maxInt(0, relFrom-28)
	for k := scanStart; k > minLo; k-- {
		c := winBytes[k-1]
		if c == '\n' || c == '\r' {
			lo = k
			break
		}
		// Stop at JSON string value opener ":"
		if c == '"' && k >= 2 && winBytes[k-2] == ':' {
			lo = k
			break
		}
		// Stop after prose label colon ": "
		if c == ' ' && k >= 2 && winBytes[k-2] == ':' {
			lo = k
			break
		}
		// Stop after long single-byte padding runs (e.g. 8KB "AAAA..." WAF body-padding evasion)
		if k >= 8 && c == winBytes[k-2] && c == winBytes[k-3] && c == winBytes[k-4] &&
			c == winBytes[k-5] && c == winBytes[k-6] && c == winBytes[k-7] && c == winBytes[k-8] {
			lo = k
			break
		}
	}

	hi := minInt(n, relTo+44)
	for k := relTo; k < maxHi; k++ {
		c := winBytes[k]
		if c == '\n' || c == '\r' {
			hi = k
			break
		}
		// Stop at JSON string value closer "," or "}"
		if c == '"' && (k == 0 || winBytes[k-1] != '\\') && k+1 < n && (winBytes[k+1] == ',' || winBytes[k+1] == '}' || winBytes[k+1] == ']') {
			hi = k
			break
		}
	}
	if !wideSpan && lo > relFrom {
		lo = relFrom
	}
	if lo >= relTo {
		lo = maxInt(0, relTo-1)
	}
	if hi < relTo {
		hi = relTo
	}
	// Preserve UTF-8 rune boundaries so slicing never splits a multi-byte CJK/UTF-8 character
	// into broken continuation bytes that would falsely trigger invalid-UTF-8 / binary-control signals.
	for lo > 0 && lo < n && (winBytes[lo]&0xC0) == 0x80 {
		lo--
	}
	for hi > lo && hi < n && (winBytes[hi]&0xC0) == 0x80 {
		hi++
	}
	return lo, hi
}

func populateGenreSignals(lowSeg, seg []byte, hasHigh bool, fenceToggles uint16, out *segmentSummary) {
	// Genre coherence signals from zero-alloc lexical pass + fence toggles
	outerJSON := isCleanOuterJSON(seg)
	lexSt := scanGenreLexicalDensity(lowSeg, outerJSON)
	if !outerJSON {
		mWrap := clamp01(float64(lexSt.jsModuleHdr) * 0.75)
		m0x := clamp01(float64(lexSt.js0xRefs) * 0.35)
		jsCat := float32(lexSt.jsModuleHdr) + float32(lexSt.jsIdioms)*0.6 + float32(lexSt.js0xRefs)*0.4
		if mWrap >= 0.5 || m0x >= 0.7 ||
			(lexSt.semicolons >= 1 && ((lexSt.jsIdioms >= 1 && lexSt.semiComma >= 5) || (jsCat >= 2.4 && lexSt.semiComma >= 4))) ||
			(lexSt.jsIdioms >= 2 && lexSt.semiComma >= 8) {
			idiomD := clamp01(float64(lexSt.jsIdioms) / 2.5)
			sig := clamp01(float64(maxF32(mWrap, maxF32(idiomD, m0x)))*0.65 + math.Min(0.45, float64(jsCat)*0.08))
			if sig < 0.52 && len(seg) >= 400 && lexSt.jsIdioms >= 3 && lexSt.semiComma >= 12 {
				sig = 0.52
			}
			out.minJSSignal = sig
		}

		srcD := clamp01(float64(lexSt.srcDecls)*0.65 + float64(lexSt.srcKeywords)*0.38)
		if srcD >= 0.38 {
			out.sourceCodeSignal = clamp01(float64(srcD)*0.80 + math.Min(0.28, float64(jsCat)*0.05))
		}
	}

	mdD := clamp01(float64(lexSt.mdMarkers)*0.40 + float64(fenceToggles)*0.55)
	htmlD := clamp01(float64(lexSt.htmlBlocks) * 0.38)
	proseD := clamp01(float64(lexSt.proseWords)*0.34 + float64(lexSt.highUTF8)*0.015)
	out.docArticleSignal = maxF32(mdD, htmlD)
	out.proseSignal = proseD

	validSegUTF8 := !hasHigh || utf8.Valid(seg)
	if validSegUTF8 && out.minJSSignal < 0.45 && out.sourceCodeSignal < 0.45 && (proseD >= 0.33 || lexSt.highUTF8 >= 12) {
		if lexSt.spaces >= 4 || lexSt.highUTF8 >= 12 {
			out.unfencedProseByte = len(seg)
		}
	}
}

func mergeDecodedGenreSignals(normLow []byte, fenceToggles uint16, out *segmentSummary) {
	var decSum segmentSummary
	populateGenreSignals(normLow, normLow, hasHighByteSlice(normLow), fenceToggles, &decSum)
	if decSum.minJSSignal > out.minJSSignal {
		out.minJSSignal = decSum.minJSSignal
	}
	if decSum.sourceCodeSignal > out.sourceCodeSignal {
		out.sourceCodeSignal = decSum.sourceCodeSignal
	}
	if decSum.docArticleSignal > out.docArticleSignal {
		out.docArticleSignal = decSum.docArticleSignal
	}
	if decSum.proseSignal > out.proseSignal {
		out.proseSignal = decSum.proseSignal
	}
	if decSum.unfencedProseByte > out.unfencedProseByte {
		out.unfencedProseByte = decSum.unfencedProseByte
	}
}

func chainActivationScore(scRaw, scDec, scB64 *ragel.Scratch, hasDec, hasB64 bool, cid int, unfencedOnly bool) float32 {
	scoreOne := func(sc *ragel.Scratch, unf bool) float32 {
		var hits uint16
		var depth float32
		if unf {
			hits = sc.UnfencedHits[cid]
			depth = sc.UnfencedDepth[cid]
		} else {
			hits = sc.ChainHits[cid]
			depth = sc.ChainDepth[cid]
		}
		if hits > 0 {
			return clamp01(0.80 + 0.12*float64(hits))
		}
		if depth > 0 {
			// Multi-step partial progression (e.g. 2/3 = 0.67 -> 0.38)
			return depth * 0.56
		}
		return 0
	}

	best := scoreOne(scRaw, unfencedOnly)
	if hasDec {
		if s := scoreOne(scDec, unfencedOnly); s > best {
			best = s
		}
	}
	if hasB64 {
		if s := scoreOne(scB64, unfencedOnly); s > best {
			best = s
		}
	}
	return best
}

func countHighUTF8Bytes(b []byte) int {
	cnt := 0
	for _, c := range b {
		if c >= 0x80 {
			cnt++
		}
	}
	return cnt
}

func maxF32(a, b float32) float32 {
	if a > b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func hasAtLeastNonSpace(b []byte, need int) bool {
	if len(b) < need {
		return false
	}
	cnt := 0
	for i := 0; i < len(b); i++ {
		if b[i] > ' ' {
			cnt++
			if cnt >= need {
				return true
			}
		}
	}
	return false
}

func sortFloat32Asc(a []float32) {
	for i := 1; i < len(a); i++ {
		v := a[i]
		j := i - 1
		for j >= 0 && a[j] > v {
			a[j+1] = a[j]
			j--
		}
		a[j+1] = v
	}
}
